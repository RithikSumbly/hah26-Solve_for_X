/**
 * The log's working parts: rebuild the tree from the feature's table, append what the ledger recorded, ask the witness to cosign,
 * and refuse to publish what the witness would not cosign. The tree is always recomputed from the stored leaf data, never trusted
 * from a stored hash, so a changed or removed row changes the root and the witness's earlier cosignature no longer fits.
 */
import {
  TransparencyLog, WitnessError, attestRule, openNote, parseVkey, splitNote, canonicalJson, logEntryData, utf8ToBytes, bytesToUtf8, sha256Hex,
  type AttestationBundle, type CertificateLike, type ProofPackage, PROOF_PACKAGE_SCHEMA, b64encode,
} from "mithridate-transparency";
import type { FeatureContext } from "../runtime.ts";
import { WitnessUnreachable, type Cosigner } from "./witness-store.ts";

/** The log, or the witness's earlier cosignature, says history was changed. Nothing is published. */
export class LogRefused extends Error {
  readonly kind: string;
  constructor(kind: string, message: string) { super(message); this.kind = kind; this.name = "LogRefused"; }
}
export { WitnessUnreachable };

export interface ManagerOptions {
  origin: string; logKey: Uint8Array; attestationKey: Uint8Array; witness: Cosigner | null;
  /** How long a verified tree stands before the stored rows are read and checked again (0: every request). */
  verifyTtlMs?: number;
}
export interface Published { log: TransparencyLog; note: string; size: number; root: string; cosigned: boolean }

export interface EntryRow { idx: number; kind: string; rule_id: string; ledger_seq: number; data: string; bundle: string | null; created_at: string }
type Ctx = FeatureContext<any>;

const BATCH = 500;
const KINDS = new Set(["rule.created", "retrohunt.complete"]);

export class LogManager {
  private readonly ctx: Ctx;
  private readonly o: ManagerOptions;
  private chain: Promise<unknown> = Promise.resolve();
  private lastRefusal = "";
  /** Why the log is not being published right now (null when it is). In memory only: a database writer cannot clear it. */
  halted: { kind: string; message: string; at: string } | null = null;
  /** The verified tree per tenant, kept so a read does not rebuild it: rebuilt when a leaf is appended, or after `verifyTtlMs`. */
  private readonly cache = new Map<string, { log: TransparencyLog; count: number; at: number; published: Published | null }>();
  private rebuilds = 0;

  constructor(ctx: Ctx, o: ManagerOptions) { this.ctx = ctx; this.o = o; }

  get origin(): string { return this.o.origin; }
  get hasWitness(): boolean { return !!this.o.witness; }
  get witnessVkey(): string | null { return this.o.witness?.vkey ?? null; }
  stats(): { rebuilds: number } { return { rebuilds: this.rebuilds }; }

  /** Serialises sync and publish: one witness conversation at a time. */
  private serial<T>(fn: () => Promise<T>): Promise<T> {
    const run = this.chain.then(fn, fn);
    this.chain = run.catch(() => undefined);
    return run;
  }

  rows(tenant: string): EntryRow[] {
    return this.ctx.db.prepare("SELECT idx, kind, rule_id, ledger_seq, data, bundle, created_at FROM transparency_entries WHERE tenant_id = ? ORDER BY idx").all(tenant) as unknown as EntryRow[];
  }

  /** The tree from the stored leaf data. A gap in the indexes means rows were removed from inside the log: refused. */
  rebuild(tenant: string): { log: TransparencyLog; rows: EntryRow[] } {
    this.rebuilds++;
    this.cache.delete(tenant);
    const rows = this.rows(tenant);
    rows.forEach((r, i) => {
      if (r.idx !== i) throw new LogRefused("truncated", `Not published. The log's stored entries skip from ${i - 1} to ${r.idx}: a row was removed from inside the log. The witness's earlier cosignature no longer fits this history.`);
    });
    const log = TransparencyLog.restore({ origin: this.o.origin, secretKey: this.o.logKey }, rows.map((r) => utf8ToBytes(r.data)));
    this.cache.set(tenant, { log, count: rows.length, at: Date.now(), published: null });
    return { log, rows };
  }

  /**
   * The verified tree. A read inside the TTL, with the stored entry count and last index unchanged, reuses it (no row is read, hashed or
   * sent to the witness); anything else rebuilds from the stored leaf data. A rewrite of a leaf that leaves the count alone is therefore
   * found at the next rebuild, within `verifyTtlMs`, and at once on every append.
   */
  private tree(tenant: string): { log: TransparencyLog; cached: { published: Published | null } | null } {
    const c = this.cache.get(tenant);
    const ttl = this.o.verifyTtlMs ?? 5000;
    if (c && ttl > 0 && Date.now() - c.at < ttl) {
      const s = this.ctx.db.prepare("SELECT COUNT(*) n, COALESCE(MAX(idx), -1) m FROM transparency_entries WHERE tenant_id = ?").get(tenant) as { n: number; m: number };
      if (s.n === c.count && s.m === c.count - 1) return { log: c.log, cached: c };
    }
    return { log: this.rebuild(tenant).log, cached: null };
  }

  /** Sync, then publish: new ledger entries become leaves, and the new checkpoint is cosigned. */
  sync(tenant = "default"): Promise<{ appended: number; published: Published }> {
    return this.serial(async () => {
      this.safe(() => { this.tree(tenant); });
      // Before adding anything, the current history must still be one the witness will cosign.
      const before = await this.publishLocked(tenant, false);
      const appended = this.appendFromLedger(tenant);
      if (appended) this.cache.delete(tenant);
      const published = appended ? await this.publishLocked(tenant, true) : before;
      return { appended, published };
    });
  }

  /** The checkpoint to publish now, cosigned by the witness. Throws LogRefused when the witness would not cosign it. */
  publish(tenant = "default"): Promise<Published> {
    return this.serial(() => this.publishLocked(tenant, true));
  }

  private safe(fn: () => void): void {
    try { fn(); } catch (e) { if (e instanceof LogRefused) this.refuse(e, null); throw e; }
  }

  private async publishLocked(tenant: string, record: boolean): Promise<Published> {
    let built: { log: TransparencyLog; cached: { published: Published | null } | null };
    try { built = this.tree(tenant); } catch (e) { if (e instanceof LogRefused) this.refuse(e, null); throw e; }
    const { log } = built;
    // Nothing changed since the witness last cosigned this very tree: its answer stands, and the witness is not asked again.
    if (!record && built.cached?.published && built.cached.published.size === log.size) return built.cached.published;
    const size = log.size;
    const root = b64encode(log.rootHash());
    let note = log.signedCheckpoint();
    let cosigned = false;
    const w = this.o.witness;
    if (w) {
      let oldSize = this.lastCosignedSize(tenant);
      for (let attempt = 0; ; attempt++) {
        if (oldSize > size) {
          const e = new LogRefused("rollback", `Not published. The witness cosigned a log of ${oldSize} entries and this one has ${size}: entries were removed. The log's history was truncated or rewritten, and the witness's earlier cosignature proves it.`);
          this.refuse(e, { size, root });
          throw e;
        }
        try {
          const proof = log.consistencyProof(oldSize, size).hashes;
          const sent = log.signedCheckpoint();
          note = (await w.cosign({ checkpoint: sent, oldSize, proof })).note;
          this.verifyCosigned(sent, note, log.vkey, w.vkey);
          cosigned = true;
          break;
        } catch (err) {
          if (err instanceof WitnessError && err.kind === "size-mismatch" && attempt === 0 && err.latestSize !== undefined) { oldSize = err.latestSize; continue; }
          if (err instanceof WitnessError) {
            const e = new LogRefused(err.kind, `Not published. The witness refused to cosign this checkpoint (${err.kind}): ${err.message}.`);
            this.refuse(e, { size, root });
            throw e;
          }
          if (err instanceof WitnessUnreachable) throw err;
          throw err;
        }
      }
    }
    this.halted = null;
    if (record) this.storeCheckpoint(tenant, size, root, note, cosigned);
    const out = { log, note, size, root, cosigned };
    const c = this.cache.get(tenant);
    if (c && c.log === log) c.published = out;
    return out;
  }

  /**
   * The witness's note must be the checkpoint that was sent, carrying the log's own signature and a valid cosignature under the
   * witness key the service pinned (never one the witness announced). Anything else is an answer from somebody who is not the witness:
   * nothing is published as cosigned (F2).
   */
  private verifyCosigned(sent: string, note: string, logVkey: string, witnessVkey: string): void {
    const bad = (why: string): never => { throw new WitnessUnreachable(`The witness's answer did not verify against its pinned key (${why}). Nothing was cosigned.`); };
    let lv, wv;
    try { lv = parseVkey(logVkey); wv = parseVkey(witnessVkey); } catch (e) { return bad((e as Error).message); }
    let opened;
    try { opened = openNote(note, [lv, wv]); } catch (e) { return bad((e as Error).message); }
    if (!opened.verified.some((v) => v.name === wv.name)) bad("no cosignature by the pinned witness key");
    if (!opened.verified.some((v) => v.name === lv.name)) bad("the log's own signature is missing");
    let want: string;
    try { want = splitNote(sent).text; } catch (e) { return bad((e as Error).message); }
    if (opened.text !== want) bad("it is a note for a different checkpoint");
  }

  private lastCosignedSize(tenant: string): number {
    const r = this.ctx.db.prepare("SELECT MAX(size) s FROM transparency_checkpoints WHERE tenant_id = ? AND cosigned = 1").get(tenant) as { s: number | null };
    return r.s ?? 0;
  }

  /** The checkpoint history is kept for the console; a checkpoint already stored is not stored again. */
  private storeCheckpoint(tenant: string, size: number, root: string, note: string, cosigned: boolean): void {
    const have = this.ctx.db.prepare("SELECT 1 x FROM transparency_checkpoints WHERE tenant_id = ? AND size = ? AND root = ?").get(tenant, size, root);
    if (have) return;
    this.ctx.store.tx(() => {
      this.ctx.db.prepare("INSERT INTO transparency_checkpoints (tenant_id, size, root, note, cosigned, created_at) VALUES (?,?,?,?,?,?)").run(tenant, size, root, note, cosigned ? 1 : 0, new Date().toISOString());
      this.ctx.record("transparency", "transparency.checkpoint", this.o.origin, { size, root, cosigned, witness: this.o.witness?.vkey.split("+")[0] ?? null });
    });
  }

  private refuse(e: LogRefused, at: { size: number; root: string } | null): void {
    this.halted = { kind: e.kind, message: e.message, at: new Date().toISOString() };
    const key = `${e.kind}|${at?.size ?? "-"}|${at?.root ?? "-"}`;
    if (key === this.lastRefusal) return;
    this.lastRefusal = key;
    try { this.ctx.store.tx(() => { this.ctx.record("transparency", "transparency.refused", this.o.origin, { reason: e.kind, size: at?.size ?? null, root: at?.root ?? null }); }); }
    catch (err) { this.ctx.log.warn({ err: (err as Error).message }, "The refusal could not be recorded in the ledger."); }
  }

  /** Turns the ledger entries since the cursor into leaves. One transaction per batch, so a crash leaves cursor and leaves in step. */
  private appendFromLedger(tenant: string): number {
    const { ctx } = this;
    let total = 0;
    for (;;) {
      const st = ctx.db.prepare("SELECT cursor FROM transparency_state WHERE tenant_id = ?").get(tenant) as { cursor: number } | undefined;
      const cursor = st?.cursor ?? 0;
      const rows = ctx.db.prepare("SELECT seq, json, sig FROM ledger WHERE seq > ? ORDER BY seq LIMIT ?").all(cursor, BATCH) as { seq: number; json: string; sig: string | null }[];
      if (!rows.length) return total;
      const next = (ctx.db.prepare("SELECT COALESCE(MAX(idx) + 1, 0) n FROM transparency_entries WHERE tenant_id = ?").get(tenant) as { n: number }).n;
      const made: { kind: string; rule_id: string; ledger_seq: number; data: string; bundle: string | null }[] = [];
      const skipped: { seq: number; target: string; why: string }[] = [];
      for (const r of rows) {
        let e: { seq: number; kind: string; data: Record<string, unknown> };
        try { e = JSON.parse(r.json) as typeof e; } catch { continue; }
        if (!KINDS.has(e.kind)) continue;
        // The entry's own signature, checked with the ledger's verification, before it becomes a leaf (F16 residual).
        if (!ctx.facade.ledgerEntryAuthentic(r.json, r.sig)) { skipped.push({ seq: e.seq, target: String(e.data?.target ?? ""), why: `ledger entry ${e.seq} does not verify against the ledger's signing keys` }); continue; }
        const m = e.kind === "rule.created" ? this.attestation(e) : this.retrohuntLeaf(e);
        if ("why" in m) skipped.push({ seq: e.seq, target: String(e.data.target ?? ""), why: m.why });
        else made.push(m);
      }
      ctx.store.tx(() => {
        // An entry the log cannot trust is recorded and passed over, so one bad row neither enters the log nor stops it (F16).
        for (const k of skipped) ctx.record("transparency", "transparency.refused", k.target || this.o.origin, { reason: "untrusted_entry", detail: k.why, ledger_seq: k.seq });
        made.forEach((m, i) => {
          ctx.db.prepare("INSERT INTO transparency_entries (tenant_id, idx, kind, rule_id, ledger_seq, data, bundle, created_at) VALUES (?,?,?,?,?,?,?,?)")
            .run(tenant, next + i, m.kind, m.rule_id, m.ledger_seq, m.data, m.bundle, new Date().toISOString());
        });
        ctx.db.prepare("INSERT OR REPLACE INTO transparency_state (tenant_id, cursor) VALUES (?, ?)").run(tenant, rows[rows.length - 1]!.seq);
      });
      total += made.length;
      if (rows.length < BATCH) return total;
    }
  }

  /** `rule.created` is the certificate's issue: sign its in-toto/SLSA statement in a DSSE envelope and make its digest a leaf. */
  private attestation(e: { seq: number; data: Record<string, unknown> }) {
    const ruleId = String(e.data.target ?? "");
    const certId = String(e.data.certificate_id ?? "");
    const row = this.ctx.db.prepare("SELECT json FROM certificates WHERE id = ?").get(certId) as { json: string } | undefined;
    // The certificate is stored in the transaction that makes the rule, so a missing one is not "not yet": the row is not what the service wrote.
    if (!row) return { why: `the certificate ${certId} for ${ruleId} is not in the database` };
    let cert: CertificateLike;
    try { cert = JSON.parse(row.json) as CertificateLike; } catch { return { why: `the certificate ${certId} is not readable` }; }
    // The rule id is derived from the certified text; a certificate for another rule's text is not this rule's proof.
    const certSha = String((cert as { body?: { rule?: { sha256?: unknown } } }).body?.rule?.sha256 ?? "");
    if (ruleId !== `mth-${certSha.slice(0, 12)}`) return { why: `the certificate ${certId} is for different rule text than ${ruleId}` };
    const bundle = attestRule(cert, { secretKey: this.o.attestationKey, approvals: [] });
    return { kind: "rule-attestation", rule_id: ruleId, ledger_seq: e.seq, data: bytesToUtf8(logEntryData(bundle)), bundle: JSON.stringify(bundle) };
  }

  private retrohuntLeaf(e: { seq: number; data: Record<string, unknown> }) {
    const leaf = canonicalJson({
      schema: "mithridate.log-entry/1", kind: "retrohunt-complete", ruleId: String(e.data.target ?? ""), ruleSha256: String(e.data.rule_sha256 ?? ""),
      retrohuntId: String(e.data.retrohunt_id ?? ""), resultSha256: String(e.data.result_sha256 ?? ""), ledgerSeq: e.seq,
    });
    return { kind: "retrohunt-complete", rule_id: String(e.data.target ?? ""), ledger_seq: e.seq, data: leaf, bundle: null as string | null };
  }

  /** Inclusion proof and bundle for the newest attestation of a rule, against a cosigned checkpoint. */
  proofFor(tenant: string, ruleId: string, p: Published): { pkg: ProofPackage; index: number; sha: string } | null {
    const row = this.ctx.db.prepare("SELECT idx, bundle FROM transparency_entries WHERE tenant_id = ? AND rule_id = ? AND kind = 'rule-attestation' ORDER BY idx DESC LIMIT 1").get(tenant, ruleId) as { idx: number; bundle: string } | undefined;
    if (!row || row.idx >= p.size) return null;
    const bundle = JSON.parse(row.bundle) as AttestationBundle;
    return { pkg: { schema: PROOF_PACKAGE_SCHEMA, bundle, checkpoint: p.note, inclusion: p.log.inclusionProof(row.idx, p.size) }, index: row.idx, sha: sha256Hex(row.bundle) };
  }

  /** Public keys a verifier pins. The attestation key is the public half of the key that signs the DSSE envelopes. */
  keysInfo(log: TransparencyLog, certificatePublic: string | null) {
    const att = new TransparencyLog({ origin: "x", secretKey: this.o.attestationKey }).publicKey;
    return { origin: this.o.origin, log: log.vkey, witnesses: this.o.witness ? [this.o.witness.vkey] : [], attestation: Buffer.from(att).toString("hex"), certificate: certificatePublic };
  }
}
