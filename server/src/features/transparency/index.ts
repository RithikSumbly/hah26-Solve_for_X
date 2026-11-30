/**
 * The transparency log: every rule certificate issued and every retrohunt result becomes a leaf in an RFC 6962 Merkle log. The
 * service signs checkpoints (C2SP tlog-checkpoint); a witness, holding a different key in a different place, cosigns them only when
 * they extend the last one it cosigned. The service publishes nothing the witness will not cosign. See README.md.
 *
 * The transparency package is a dependency of the server (`"mithridate-transparency": "file:../transparency"`), plain TypeScript
 * with no build step; the seam allows importing that package and no other.
 */
import path from "node:path";
import { ServiceError, defineFeature, type FeatureContext } from "../runtime.ts";
import { loadServiceKeys } from "./keys.ts";
import { LogManager, LogRefused, WitnessUnreachable, type Published } from "./manager.ts";
import { RemoteWitness, type Cosigner } from "./witness-store.ts";
import { randomBytes } from "node:crypto";

const mgrs = new WeakMap<object, LogManager>();

const keysSchema = {
  type: "object", additionalProperties: false, required: ["log", "witnesses", "attestation", "certificate"],
  properties: {
    log: { type: "string", description: "Verifier key (note vkey) for the log's checkpoint signature." },
    witnesses: { type: "array", items: { type: "string" }, description: "Verifier keys (cosignature type) of the witnesses that cosign." },
    attestation: { type: "string", description: "Ed25519 public key, hex, that signs the DSSE attestations." },
    certificate: { type: ["string", "null"], description: "Ed25519 public key, hex, of the key that signed the newest certificate in the log." },
  },
} as const;

/** Said wherever the log is shown while no witness is configured: without one, nothing remembers what was published, so cutting entries off the end is not noticed. */
export const NO_WITNESS_WARNING = "no witness: truncation is not detected. The log is signed by this service only; a database writer can remove its newest entries without a trace. Run a witness (witness serve) and set MITHRIDATE_F_TRANSPARENCY_WITNESS_URL and _WITNESS_KEY.";

const certKeyOf = (m: LogManager, tenant: string): string | null => {
  const rows = m.rows(tenant).filter((r) => r.kind === "rule-attestation" && r.bundle).slice(-1);
  if (!rows[0]?.bundle) return null;
  try { return String((JSON.parse(rows[0].bundle) as { certificate?: { publicKey?: string } }).certificate?.publicKey ?? "").toLowerCase() || null; } catch { return null; }
};

export default defineFeature({
  name: "transparency",
  version: "1.0.0",
  requires: [],
  ledgerKinds: ["transparency.checkpoint", "transparency.refused", "transparency.witness_waived"],
  securityKinds: ["transparency.refused", "transparency.witness_waived"],
  migrations: "migrations",
  routePrefixes: ["/v1/log"],
  config: {
    keyDir: { type: "string", default: null },
    origin: { type: "string", default: "mithridate.local/log/v1" },
    /** Removed: the witness runs only as its own process (`cli.ts witness serve`). Setting it holds the feature with that reason. */
    witnessDir: { type: "string", default: null },
    witnessUrl: { type: "string", default: null },
    witnessKey: { type: "string", default: null },
    requireWitness: { type: "bool", default: false },
    syncSeconds: { type: "int", default: 30, min: 1, max: 86_400 },
    verifyTtlMs: { type: "int", default: 5000, min: 0, max: 600_000 },
  },
  register(ctx) {
    const cfg = ctx.cfg;
    const memory = ctx.coreConfig.dbPath === ":memory:";
    // The service's keys live next to the signing key, never in the database. An in-memory database (tests) gets in-memory keys.
    let logKey: Uint8Array, attestationKey: Uint8Array;
    if (cfg.keyDir || !memory) {
      const dir = cfg.keyDir ?? path.join(path.dirname(ctx.coreConfig.signingKeyFile), "transparency");
      ({ log: logKey, attestation: attestationKey } = loadServiceKeys(dir));
    } else { logKey = Uint8Array.from(randomBytes(32)); attestationKey = Uint8Array.from(randomBytes(32)); }

    let witness: Cosigner | null = null;
    if (cfg.witnessDir) {
      throw new Error("MITHRIDATE_F_TRANSPARENCY_WITNESS_DIR is no longer supported: a witness whose key directory the service can open is not a witness. Run the witness as its own process (`node src/features/transparency/cli.ts witness serve --dir <its own directory>`) and set MITHRIDATE_F_TRANSPARENCY_WITNESS_URL and _WITNESS_KEY.");
    } else if (cfg.witnessUrl) {
      if (!cfg.witnessKey) throw new Error("MITHRIDATE_F_TRANSPARENCY_WITNESS_KEY (the witness's verifier key) is required with a witness URL: the service pins it, it never learns it from the witness.");
      if (ctx.coreConfig.sandbox) {
        let h = "";
        try { h = new URL(cfg.witnessUrl).hostname; } catch { /* refused below */ }
        if (!["127.0.0.1", "localhost", "[::1]", "::1"].includes(h)) throw new Error("In the public sandbox the transparency witness must be on loopback (127.0.0.1, localhost or [::1]): the sandbox makes no outbound network calls.");
      }
      witness = new RemoteWitness(cfg.witnessUrl, cfg.witnessKey);
    }
    // F10: on a bind other than loopback a witness is required unless the operator turned that off in so many words; loopback binds (demo, tests) keep the old default.
    const host = ctx.coreConfig.host;
    const loopback = host === "localhost" || host === "::1" || host === "[::1]" || /^127\./.test(host);
    const explicit = !!process.env.MITHRIDATE_F_TRANSPARENCY_REQUIRE_WITNESS;
    const requireWitness = explicit ? cfg.requireWitness : !loopback;
    if (!witness && requireWitness) throw new Error("A witness is required (MITHRIDATE_F_TRANSPARENCY_REQUIRE_WITNESS; the default on a non-loopback address, set it to 0 to waive it) and none is configured. Set MITHRIDATE_F_TRANSPARENCY_WITNESS_URL and _WITNESS_KEY.");

    const mgr = new LogManager(ctx as FeatureContext<never>, { origin: cfg.origin ?? "mithridate.local/log/v1", logKey, attestationKey, witness, verifyTtlMs: cfg.verifyTtlMs });
    mgrs.set(ctx, mgr);
    if (explicit && !cfg.requireWitness && !loopback) {
      ctx.store.tx(() => { ctx.record("transparency", "transparency.witness_waived", mgr.origin, { bind: host, witness_configured: !!witness }); });
      ctx.log.warn({ host }, "The transparency witness is waived on a non-loopback address: truncation of the log is not detected unless a witness runs.");
    }

    /** Refusals reach the caller in the service's voice. */
    const sync = async (tenant: string): Promise<Published> => {
      try { return (await mgr.sync(tenant)).published; }
      catch (e) {
        if (e instanceof LogRefused) throw new ServiceError(409, "log_inconsistent", `${e.message} An operator checks the database against the witness before anything more is published.`);
        if (e instanceof WitnessUnreachable) throw new ServiceError(503, "witness_unreachable", `Not published. ${e.message} The last cosigned checkpoint stands. An operator restores the witness.`, 30);
        throw e;
      }
    };

    ctx.route({
      method: "GET", url: "/v1/log/checkpoint", role: "viewer",
      schema: {
        summary: "The latest signed, cosigned transparency checkpoint",
        description: "A C2SP tlog-checkpoint signed by the log key and cosigned by the witness. The service refuses (409 log_inconsistent) when the witness will not cosign the current tree, which is what a truncated or rewritten history looks like. The keys are public; pin them out of band, do not trust this response for them.",
        response: {
          200: {
            type: "object", additionalProperties: false, required: ["origin", "size", "root", "note", "cosigned", "witness_configured", "warning", "keys"],
            properties: {
              origin: { type: "string" }, size: { type: "integer" }, root: { type: "string", description: "Base64 root hash." },
              note: { type: "string", description: "The signed note, exactly as C2SP defines it." },
              cosigned: { type: "boolean" }, witness_configured: { type: "boolean" }, warning: { type: ["string", "null"], description: "Set while no witness is configured: truncation of the log is not detected." }, keys: keysSchema,
            },
          },
        },
      },
      async handler(req) {
        const t = ctx.tenant(req);
        const p = await sync(t);
        return { origin: mgr.origin, size: p.size, root: p.root, note: p.note, cosigned: p.cosigned, witness_configured: mgr.hasWitness, warning: mgr.hasWitness ? null : NO_WITNESS_WARNING, keys: mgr.keysInfo(p.log, certKeyOf(mgr, t)) };
      },
    });

    ctx.route({
      method: "GET", url: "/v1/log/checkpoints", role: "viewer",
      schema: {
        summary: "Checkpoints published so far, newest first",
        querystring: { type: "object", additionalProperties: false, properties: { limit: { type: "integer", minimum: 1, maximum: 200, default: 50 }, cursor: { type: "string", maxLength: 40 } } },
        response: {
          200: {
            type: "object", additionalProperties: false, required: ["checkpoints", "next_cursor"],
            properties: {
              checkpoints: { type: "array", items: { type: "object", additionalProperties: false, required: ["size", "root", "cosigned", "created_at", "note"], properties: { size: { type: "integer" }, root: { type: "string" }, cosigned: { type: "boolean" }, created_at: { type: "string" }, note: { type: "string" } } } },
              next_cursor: { type: ["string", "null"] },
            },
          },
        },
      },
      async handler(req) {
        const t = ctx.tenant(req);
        await sync(t);
        const q = req.query as { limit?: number; cursor?: string };
        const limit = q.limit ?? 50;
        let before = Number.MAX_SAFE_INTEGER;
        if (q.cursor) {
          const n = Number(Buffer.from(q.cursor, "base64url").toString("utf8"));
          if (!Number.isInteger(n) || n < 0) throw new ServiceError(400, "rejected", "Rejected. The cursor is not one this service issued.");
          before = n;
        }
        const rows = ctx.db.prepare("SELECT size, root, cosigned, created_at, note FROM transparency_checkpoints WHERE tenant_id = ? AND size < ? ORDER BY size DESC, created_at DESC LIMIT ?").all(t, before, limit + 1) as { size: number; root: string; cosigned: number; created_at: string; note: string }[];
        const page = rows.slice(0, limit);
        return { checkpoints: page.map((r) => ({ ...r, cosigned: !!r.cosigned })), next_cursor: rows.length > limit ? Buffer.from(String(page[page.length - 1]!.size)).toString("base64url") : null };
      },
    });

    ctx.route({
      method: "GET", url: "/v1/log/consistency", role: "viewer",
      schema: {
        summary: "Consistency proof between two checkpoints (RFC 9162)",
        description: "Proves the tree of `from` leaves is a prefix of the tree of `to` leaves. `to` defaults to the newest checkpoint. The signed notes are included when a checkpoint of that size was published, so a browser can check both signatures and the proof.",
        querystring: { type: "object", additionalProperties: false, required: ["from"], properties: { from: { type: "integer", minimum: 0 }, to: { type: "integer", minimum: 0 } } },
        response: {
          200: {
            type: "object", additionalProperties: false, required: ["from", "to", "hashes", "from_checkpoint", "to_checkpoint"],
            properties: { from: { type: "integer" }, to: { type: "integer" }, hashes: { type: "array", items: { type: "string" } }, from_checkpoint: { type: ["string", "null"] }, to_checkpoint: { type: ["string", "null"] } },
          },
        },
      },
      async handler(req) {
        const t = ctx.tenant(req);
        const p = await sync(t);
        const q = req.query as { from: number; to?: number };
        const to = q.to ?? p.size;
        if (q.from > to || to > p.size) throw new ServiceError(400, "rejected", `Rejected. Need from <= to <= ${p.size}, the size of the newest checkpoint.`);
        const noteOf = (size: number): string | null => {
          if (size === p.size) return p.note;
          const r = ctx.db.prepare("SELECT note FROM transparency_checkpoints WHERE tenant_id = ? AND size = ? AND cosigned = ? ORDER BY created_at DESC LIMIT 1").get(t, size, mgr.hasWitness ? 1 : 0) as { note: string } | undefined;
          return r?.note ?? null;
        };
        return { from: q.from, to, hashes: p.log.consistencyProof(q.from, to).hashes, from_checkpoint: noteOf(q.from), to_checkpoint: noteOf(to) };
      },
    });

    const envelope = { type: "object", additionalProperties: true, properties: { payloadType: { type: "string" }, payload: { type: "string" }, signatures: { type: "array", items: { type: "object", additionalProperties: true, properties: { keyid: { type: "string" }, sig: { type: "string" } } } } } } as const;
    ctx.route({
      method: "GET", url: "/v1/log/proof/:ruleId", role: "viewer",
      schema: {
        summary: "Inclusion proof for a rule's attestation, with the DSSE, in-toto and SLSA bundle",
        description: "A proof package a stranger can check with the transparency package's verifier and keys they pinned themselves: the DSSE envelope (in-toto Statement v1, SLSA Provenance v1), the certificate it binds, the signed and cosigned checkpoint, and the inclusion proof. 404 when the rule has no attestation in the log.",
        params: { type: "object", additionalProperties: false, required: ["ruleId"], properties: { ruleId: { type: "string", minLength: 1, maxLength: 100 } } },
        response: {
          200: {
            type: "object", additionalProperties: false, required: ["rule_id", "index", "size", "cosigned", "package", "keys"],
            properties: {
              rule_id: { type: "string" }, index: { type: "integer" }, size: { type: "integer" }, cosigned: { type: "boolean" }, keys: keysSchema,
              package: {
                type: "object", additionalProperties: false, required: ["schema", "bundle", "checkpoint", "inclusion"],
                properties: {
                  schema: { type: "string" }, checkpoint: { type: "string" },
                  inclusion: { type: "object", additionalProperties: false, required: ["index", "size", "hashes"], properties: { index: { type: "integer" }, size: { type: "integer" }, hashes: { type: "array", items: { type: "string" } } } },
                  bundle: { type: "object", additionalProperties: false, required: ["schema", "envelope"], properties: { schema: { type: "string" }, envelope, certificate: { type: "object", additionalProperties: true, properties: { bodySha256: { type: "string" }, publicKey: { type: "string" } } } } },
                },
              },
            },
          },
        },
      },
      async handler(req) {
        const t = ctx.tenant(req);
        const ruleId = (req.params as { ruleId: string }).ruleId;
        const p = await sync(t);
        const found = mgr.proofFor(t, ruleId, p);
        if (!found) throw new ServiceError(404, "not_found", "No such rule in the log. A rule's attestation is added when its certificate is issued, and shows here once a checkpoint covers it.");
        return { rule_id: ruleId, index: found.index, size: p.size, cosigned: p.cosigned, package: found.pkg, keys: mgr.keysInfo(p.log, certKeyOf(mgr, t)) };
      },
    });

    const kick = () => { sync(ctx.tenantId).catch((e: unknown) => ctx.log.warn({ err: (e as Error).message }, "The transparency log could not sync.")); };
    ctx.bus.on("response.completed", kick);
    ctx.jobs.every("sync", cfg.syncSeconds, async () => { await mgr.sync(ctx.tenantId); });
  },
  api(ctx) {
    const m = mgrs.get(ctx)!;
    return {
      sync: (tenant = ctx.tenantId) => m.sync(tenant), publish: (tenant = ctx.tenantId) => m.publish(tenant), halted: () => m.halted, stats: () => m.stats(),
      /** Shown in GET /v1/status under this feature. */
      statusDetail: () => ({ witness_configured: m.hasWitness, warning: m.hasWitness ? null : NO_WITNESS_WARNING, halted: m.halted ? m.halted.kind : null }),
    };
  },
});

