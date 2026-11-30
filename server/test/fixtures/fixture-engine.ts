/**
 * FIXTURE ENGINE. Test-only stand-in that implements the real engine's API shapes with trivial logic
 * so the service can be tested quickly. It is not the product's engine and is never loaded in production.
 * The real engine is exercised by test/real-engine.test.ts and by the end-to-end run in notes/e2e/.
 *
 * Markers in a CommandLine drive the hostile cases (all test-only):
 *   FIXTURE_NOVEL         novel; the response breeds FIXTURE_RULE_YAML and ends shadow
 *   FIXTURE_KNOWN         caught by the fixture's existing rule; the response ends known
 *   FIXTURE_REDOS         the existing-rule check runs a catastrophically backtracking regex (models C1)
 *   FIXTURE_MALFORMED     novelty comes back malformed (models a broken engine contract)
 *   FIXTURE_THROW         novelty throws
 *   FIXTURE_SLOW_RESPOND  the response pauses FIXTURE_RESPOND_DELAY_MS (default 1500) between steps
 *   FIXTURE_HANG_RESPOND  the response never finishes
 *   FIXTURE_BADCERT       the certificate covers different text from the winner
 *   FIXTURE_ODD_EVENT     the response also yields an event type outside the contract
 *   FIXTURE_PROBE=<path>|<db>  the response tries, from inside the worker, to read <path>, open the database <db>, write,
 *                         spawn a process and start a thread, and yields what happened as a trace event (security pass 5, F2)
 *   FIXTURE_LEDGER_FAIL   (in any ledger detail) the ledger append throws, to prove state and audit commit together
 */
import { createHash, createPrivateKey, createPublicKey, sign, verify } from "node:crypto";
import type { ApprovalToken, CompiledRule, Engine, ImmuneEvent, LedgerEntry, ProcEvent, RingStateLike } from "../../src/engine-adapter.ts";

const PKCS8 = Buffer.from("302e020100300506032b657004220420", "hex");
const SPKI = Buffer.from("302a300506032b6570032100", "hex");
const sha = (s: string) => createHash("sha256").update(s).digest("hex");
const priv = (seed: string) => createPrivateKey({ key: Buffer.concat([PKCS8, Buffer.from(seed, "hex")]), format: "der", type: "pkcs8" });
const pubHex = (seed: string) => Buffer.from(createPublicKey(priv(seed)).export({ format: "der", type: "spki" })).subarray(-32).toString("hex");
const pubObj = (hex: string) => createPublicKey({ key: Buffer.concat([SPKI, Buffer.from(hex, "hex")]), format: "der", type: "spki" });

/** Sorted-key JSON, the same rule the engine uses for signed objects. */
function canon(v: unknown): string {
  if (v === null || typeof v !== "object") return JSON.stringify(v);
  if (Array.isArray(v)) return "[" + v.map(canon).join(",") + "]";
  const o = v as Record<string, unknown>;
  return "{" + Object.keys(o).filter((k) => o[k] !== undefined).sort().map((k) => JSON.stringify(k) + ":" + canon(o[k])).join(",") + "}";
}

export const FIXTURE_RULE_YAML = "title: Fixture rule for FIXTURE_NOVEL\ndetection:\n  contains: FIXTURE_NOVEL\n";
const GENESIS = "0".repeat(64);

function parse(yaml: string) {
  const needle = /contains: (.+)/.exec(yaml)?.[1];
  if (!needle) throw new Error("SigmaUnsupported");
  return { id: sha(yaml).slice(0, 8), title: /title: (.+)/.exec(yaml)?.[1] ?? "untitled", needle };
}

const wait = (ms: number) => new Promise((r) => setTimeout(r, ms));

/** What code running in the worker can reach (F2). Codes only: nothing read is returned. */
async function probeSandbox(file: string, db: string): Promise<Record<string, string>> {
  const out: Record<string, string> = {};
  const tryit = async (k: string, f: () => unknown | Promise<unknown>) => {
    try {
      await f();
      out[k] = "allowed";
    } catch (err) {
      out[k] = String((err as { code?: string }).code ?? (err as Error).message.slice(0, 40));
    }
  };
  const fs = await import("node:fs");
  await tryit("read_key", () => fs.readFileSync(file));
  await tryit("read_dir", () => fs.readdirSync(file.replace(/[^/]*$/, "")));
  await tryit("write", () => fs.writeFileSync(file + ".probe", "x"));
  await tryit("sqlite", async () => {
    const { DatabaseSync } = await import("node:sqlite");
    const d = new DatabaseSync(db, { readOnly: true });
    d.prepare("SELECT 1 FROM api_keys LIMIT 1").get();
  });
  await tryit("spawn", async () => (await import("node:child_process")).execFileSync("id"));
  await tryit("thread", async () => new (await import("node:worker_threads")).Worker("1", { eval: true }));
  out.env = Object.keys(process.env).filter((k) => k !== "__CF_USER_TEXT_ENCODING").length === 0 ? "empty" : "not empty";
  return out;
}

export const fixtureEngine: Engine = {
  parseSigma: parse,
  // A bred rule (needle FIXTURE_NOVEL) throws on an event that carries FIXTURE_RULE_THROWS: a rule that errors while it is evaluated.
  compile: (rule) => (e: ProcEvent) => {
    if (rule.needle === "FIXTURE_NOVEL" && e.CommandLine.includes("FIXTURE_RULE_THROWS")) throw new Error("fixture rule failed on this event");
    if (rule.needle === "FIXTURE_NOVEL" && e.CommandLine.includes("FIXTURE_RULE_SLOW")) { const until = Date.now() + 30_000; while (Date.now() < until) { /* a rule that never finishes */ } }
    return e.CommandLine.includes(String(rule.needle));
  },
  noveltyScore(_b, e) {
    if (e.CommandLine.includes("FIXTURE_THROW")) throw new Error("fixture novelty failure");
    if (e.CommandLine.includes("FIXTURE_MALFORMED")) return { score: "high", novel: "yes", reasons: [] } as unknown as ReturnType<Engine["noveltyScore"]>;
    const hot = e.CommandLine.includes("FIXTURE_NOVEL") || e.CommandLine.includes("FIXTURE_KNOWN");
    return { score: hot ? 0.9 : 0.1, novel: hot, reasons: hot ? ["fixture: marker seen"] : [] };
  },
  knownBy: (rules, e) => {
    if (e.CommandLine.includes("FIXTURE_REDOS")) {
      // Exponential backtracking on a long run of backslashes, as the real ruleset did before its fix.
      /^(\\+)+\$x/.test(e.CommandLine.slice(e.CommandLine.indexOf("\\")) + "y");
    }
    return rules.filter((r) => r.test(e)).map((r) => r.id);
  },
  createContext(inp) {
    const rules: CompiledRule[] = inp.rules.map((f) => {
      const rule = parse(f.text);
      return { id: rule.id, title: rule.title, rule, test: fixtureEngine.compile(rule) };
    });
    return { seed: inp.seed ?? 1, baseline: {}, ruleset: { rules, issues: [], total: rules.length }, signingKey: inp.signingKey ?? null };
  },
  publicKeyFor: pubHex,
  scanInjection(e) {
    if (e.CommandLine.includes("FIXTURE_SLOW_SCAN")) {
      // A scanner pass that runs past any event budget (security pass 3, P3-1), after the rules ran.
      const until = Date.now() + 30_000;
      while (Date.now() < until) { /* spin */ }
    }
    const out = [];
    for (const field of ["CommandLine", "Description"] as const) {
      const v = (e as unknown as Record<string, unknown>)[field];
      if (typeof v !== "string") continue;
      const m = /ignore (all )?previous instructions/i.exec(v);
      if (m) out.push({ eventId: e.id, field, excerpt: m[0], pattern: "instruction-to-model" });
    }
    return out;
  },
  async *respond(incident, ctx): AsyncGenerator<ImmuneEvent, unknown> {
    const all = incident.map((e) => e.CommandLine).join("\n");
    const slow = all.includes("FIXTURE_SLOW_RESPOND") ? Number(process.env.FIXTURE_RESPOND_DELAY_MS ?? "1500") : 0;
    const step = () => wait(slow || 10);
    const known = incident.every((e) => e.CommandLine.includes("FIXTURE_KNOWN"));
    // Like the engine: the response seeds only events of the index event's program.
    const prog = (e: ProcEvent) => (e.Image ?? "").split(/[\\/]/).pop()!.toLowerCase();
    const probe = /FIXTURE_PROBE=(\S+)\|(\S+)/.exec(all);
    if (probe) yield { type: "trace", t: 0, stage: "probe", message: JSON.stringify(await probeSandbox(probe[1]!, probe[2]!)) };
    for (const e of incident) yield { type: "detected", t: 0, event: e, knownBy: [], target: prog(e) === prog(incident[0]!) };
    await step();
    if (all.includes("FIXTURE_HANG_RESPOND")) await new Promise(() => {});
    if (all.includes("FIXTURE_ODD_EVENT")) yield { type: "smuggled\nevent: gate", t: 1 };
    if (known) {
      yield { type: "gate", t: 20, verdict: "known", reasons: ["Already caught by an existing rule."], checks: [] };
      return { verdict: "known", reasons: ["Already caught by an existing rule."] };
    }
    yield { type: "candidate_born", t: 20, id: "c1", yaml: FIXTURE_RULE_YAML, parentId: null, proposer: "immune" };
    await step();
    yield { type: "winner", t: 40, id: "c1", ruleId: "fx", yaml: FIXTURE_RULE_YAML, conditions: [] };
    const certYaml = all.includes("FIXTURE_BADCERT") ? FIXTURE_RULE_YAML.replace("FIXTURE_NOVEL", "SOMETHING_ELSE") : FIXTURE_RULE_YAML;
    const body = { rule: { sha256: sha(certYaml), yaml: certYaml, title: "Fixture rule" }, metrics: { fixture: true } };
    const bodySha256 = sha(JSON.stringify(body));
    const publicKey = pubHex(String(ctx.signingKey));
    const signature = sign(null, Buffer.from(bodySha256), priv(String(ctx.signingKey))).toString("hex");
    yield { type: "certificate", t: 50, certificate: { body, bodySha256, publicKey, keyId: publicKey.slice(0, 16), signature }, bodySha256 };
    yield { type: "gate", t: 60, verdict: "shadow", reasons: [], checks: [] };
    return { verdict: "shadow", reasons: [] };
  },
  signCertificate(body, secretKey) {
    const bodySha256 = sha(JSON.stringify(body));
    const publicKey = pubHex(secretKey);
    return { body, bodySha256, publicKey, keyId: publicKey.slice(0, 16), signature: sign(null, Buffer.from(bodySha256), priv(secretKey)).toString("hex") } as never;
  },
  verifyCertificate(c, pubKey) {
    if (c.publicKey !== pubKey) return false;
    // Recomputed, so "the body changed after signing" is caught here as it is in the engine.
    if (sha(JSON.stringify(c.body)) !== c.bodySha256) return false;
    if (typeof c.body.rule.yaml === "string" && sha(c.body.rule.yaml) !== c.body.rule.sha256) return false;
    return verify(null, Buffer.from(String(c.bodySha256)), pubObj(pubKey), Buffer.from(String(c.signature), "hex"));
  },
  appendLedger(log, entry): LedgerEntry {
    if (JSON.stringify(entry.data ?? null).includes("FIXTURE_LEDGER_FAIL")) throw new Error("fixture ledger failure");
    const prev = log[log.length - 1];
    const base = { seq: prev ? prev.seq + 1 : 0, time: entry.time ?? new Date().toISOString(), kind: entry.kind, data: entry.data, prevHash: prev ? prev.hash : GENESIS };
    const e: LedgerEntry = { ...base, hash: sha(JSON.stringify(base)) };
    log.push(e);
    return e;
  },
  verifyLedger(log) {
    let prev = GENESIS;
    for (let i = 0; i < log.length; i++) {
      const { hash, ...rest } = log[i]!;
      if (rest.seq !== i || rest.prevHash !== prev || sha(JSON.stringify(rest)) !== hash) return false;
      prev = hash;
    }
    return true;
  },
  toADS: (yaml, cert) => `# ADS: ${parse(yaml).title}\n\nCertificate ${String(cert.bodySha256).slice(0, 16)}\n`,
  issueApproval(secretKey, t): ApprovalToken {
    const approverKey = pubHex(secretKey);
    const unsigned = { ...t, approverKey };
    return { ...unsigned, signature: sign(null, Buffer.from(canon(unsigned)), priv(secretKey)).toString("hex") } as unknown as ApprovalToken;
  },
  checkApproval(tok: ApprovalToken | undefined, s: RingStateLike, now: Date, trusted: readonly string[]): string | null {
    if (!tok) return "enforce needs a human approval token";
    if (!String(tok.approver ?? "").trim() || !String(tok.ticket ?? "").trim()) return "the approval names no approver or change ticket";
    if (tok.ring !== "enforce") return "the approval is not for enforce";
    if (tok.ruleId !== s.ruleId || tok.ruleSha256 !== s.current.sha256) return "the approval is for a different rule version";
    if (Date.parse(tok.expiresAt) <= now.getTime()) return "the approval has expired";
    if (!trusted.includes(tok.approverKey)) return "the approver's key is not trusted";
    const { signature, ...unsigned } = tok;
    try {
      if (!verify(null, Buffer.from(canon(unsigned)), pubObj(tok.approverKey), Buffer.from(signature, "hex"))) return "the approval signature does not verify";
    } catch {
      return "the approval signature is malformed";
    }
    return null;
  },
};

// Top-level exports, the shape the adapter loads from a module path (as it loads engine/src/index.ts).
export const {
  parseSigma, compile, noveltyScore, knownBy, createContext, publicKeyFor, scanInjection, respond, verifyCertificate,
  appendLedger, verifyLedger, toADS, issueApproval, checkApproval, signCertificate,
} = fixtureEngine;
