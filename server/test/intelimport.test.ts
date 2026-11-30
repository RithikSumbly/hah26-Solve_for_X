/** Intel import: runs listed from engine/out/intel, a bred rule imported into shadow only after its certificate verifies. */
import { createHash, createPrivateKey, createPublicKey, generateKeyPairSync, sign } from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { afterAll, afterEach, beforeAll, describe, expect, it } from "vitest";
import { defaultEngineEntry } from "../src/engine-adapter.ts";
import { ServiceFacade } from "../src/features/facade.ts";
import { ServiceError } from "../src/service.ts";
import { makeFeatureApp } from "./features-helpers.ts";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..", "..");
const RUN = path.join(ROOT, "engine", "out", "intel", "aa23-144a");
const GOOD = "a3c12267-5c87-5c3c-9e71-4e5dfa2c9ce7";
const REJECTED = "496e5218-f1d4-5813-ba21-77fbae1b1c81";
const URL_ = "https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-144a";
const have = fs.existsSync(path.join(RUN, "certificates", `${GOOD}.json`)) && fs.existsSync(defaultEngineEntry());
const sha = (s: string) => createHash("sha256").update(s).digest("hex");
const readCert = (id: string) => JSON.parse(fs.readFileSync(path.join(RUN, "certificates", `${id}.json`), "utf8"));
const readRule = (id: string) => fs.readFileSync(path.join(RUN, "rules", `${id}.yml`), "utf8");

/** The engine's canonical JSON, to sign a body of our own with a test key. */
const canon = (v: unknown): string => v === null || typeof v !== "object" ? JSON.stringify(v) : Array.isArray(v) ? "[" + v.map(canon).join(",") + "]" : "{" + Object.keys(v as object).filter((k) => (v as any)[k] !== undefined).sort().map((k) => JSON.stringify(k) + ":" + canon((v as any)[k])).join(",") + "}";
const testKey = (() => {
  const { privateKey, publicKey } = generateKeyPairSync("ed25519");
  return { privateKey, pub: Buffer.from(publicKey.export({ format: "der", type: "spki" })).subarray(-32).toString("hex") };
})();
const resign = (body: any) => {
  const c = canon(body);
  return { body, bodySha256: sha(c), alg: "Ed25519", publicKey: testKey.pub, keyId: sha(Buffer.from(testKey.pub, "hex").toString("binary")).slice(0, 16), signature: sign(null, Buffer.from(c), testKey.privateKey).toString("hex") };
};

type T = Awaited<ReturnType<typeof makeFeatureApp>>;
const open: T[] = [];
const tmpRoots: string[] = [];
let realKey = "";
const envKey = "MITHRIDATE_F_INTELIMPORT_TRUSTED_KEYS";
const savedEnv = process.env[envKey];
let current: T | null = null;
const proto = ServiceFacade.prototype as unknown as { importCertifiedRule?: unknown };
/** The door is the core's own (ServiceFacade.importCertifiedRule, Service.importCertified): these tests run it for real. */
const installDoor = () => {};
const removeDoor = () => {};

beforeAll(() => {
  if (have) realKey = readCert(GOOD).publicKey;
  process.env[envKey] = `${realKey},${testKey.pub}`;
});
afterAll(() => { if (savedEnv === undefined) delete process.env[envKey]; else process.env[envKey] = savedEnv; });
afterEach(async () => { removeDoor(); current = null; while (open.length) await open.pop()!.app.close(); while (tmpRoots.length) fs.rmSync(tmpRoots.pop()!, { recursive: true, force: true }); });

const mk = async (trusted = true) => {
  const t = await makeFeatureApp(["intelimport"], {}, { engineEntry: defaultEngineEntry(), trustedKeys: trusted ? [{ publicKey: realKey, keyId: realKey.slice(0, 16), purpose: "certificate", notAfter: null }, { publicKey: testKey.pub, keyId: testKey.pub.slice(0, 16), purpose: "certificate", notAfter: null }] : [] });
  open.push(t);
  current = t;
  tmpRoots.push(path.join(os.tmpdir(), `mithridate-intel-runs-${process.pid}`));
  return t;
};
const post = (t: T, body: object, role = "analyst" as "analyst" | "viewer") => t.app.inject({ method: "POST", url: "/v1/intel/import", headers: { ...t.h(role), "content-type": "application/json" }, payload: JSON.stringify(body) });
const ring = (t: T, id: string) => (t.db.prepare("SELECT ring FROM rules WHERE id=?").get(id) as { ring: string } | undefined)?.ring;
const ruleCount = (t: T) => (t.db.prepare("SELECT COUNT(*) c FROM rules").get() as { c: number }).c;

describe.skipIf(!have)("POST /v1/intel/import", () => {
  it("imports a bred rule into shadow, with the provenance in the ledger, and refuses it a second time", async () => {
    const t = await mk();
    installDoor();
    const r = await post(t, { run: "aa23-144a", rule_id: GOOD });
    expect(r.statusCode, r.body).toBe(201);
    const b = r.json();
    expect(b.rule_id).toBe("mth-" + sha(readRule(GOOD)).slice(0, 12));
    expect(b.ring).toBe("shadow");
    expect(b.provenance).toBe(`synthetic seed from ${URL_}`);
    expect(ring(t, b.rule_id)).toBe("shadow");
    const e = t.ledgerKinds(["intelimport.imported"]);
    expect(e).toHaveLength(1);
    expect(e[0]!.data).toMatchObject({ provenance: `synthetic seed from ${URL_}`, report_url: URL_, verdict: "shadow", rule_sha256: sha(readRule(GOOD)) });
    expect(JSON.stringify(e[0]!.data)).not.toContain("secret");
    const created = t.ledgerKinds(["rule.created"]);
    expect(created.length).toBe(1);
    expect(created[0]!.data).toMatchObject({ ring: "shadow", via: "intel-import", provenance: `synthetic seed from ${URL_}`, rule_sha256: sha(readRule(GOOD)) });
    // the core's own checks: the state is signed and the certificate covers the rule, and the retrohunt on birth is queued
    const row = t.db.prepare("SELECT * FROM rules WHERE id=?").get(b.rule_id) as any;
    expect((t.svc as any).verifyRule(row).ok).toBe(true);
    expect((t.db.prepare("SELECT COUNT(*) c FROM retrohunts WHERE rule_id=?").get(b.rule_id) as { c: number }).c).toBe(1);
    const lv = await (t.svc as any).ledger.verify();
    expect(lv.ok, JSON.stringify(lv)).toBe(true);
    const again = await post(t, { run: "aa23-144a", rule_id: GOOD });
    expect(again.statusCode).toBe(409);
    expect(again.json().error.code).toBe("already_imported");
  }, 60_000);

  it("takes an uploaded certificate and rule as well", async () => {
    const t = await mk();
    installDoor();
    const r = await post(t, { certificate: readCert(GOOD), rule: readRule(GOOD) });
    expect(r.statusCode, r.body).toBe(201);
  }, 60_000);

  it("refuses a tampered certificate and imports nothing", async () => {
    const t = await mk();
    installDoor();
    const base = readCert(GOOD);
    const changed = structuredClone(base);
    changed.body.gate.reasons = ["Passed all 8 checks. Released to shadow: recorded, alerting off.", "edited"];
    const a = await post(t, { certificate: changed, rule: readRule(GOOD) });
    expect(a.statusCode).toBe(422);
    expect(a.json().error.code).toBe("certificate_invalid");
    expect(a.json().error.message).toContain("changed after signing");
    // Edited and re-hashed, but not re-signed: the signature no longer covers it.
    const rehashed = structuredClone(changed);
    rehashed.bodySha256 = sha(canon(rehashed.body));
    const b = await post(t, { certificate: rehashed, rule: readRule(GOOD) });
    expect(b.statusCode).toBe(422);
    expect(b.json().error.message).toContain("signature does not verify");
    // A flipped signature byte.
    const flipped = structuredClone(base);
    flipped.signature = (flipped.signature[0] === "0" ? "1" : "0") + flipped.signature.slice(1);
    expect((await post(t, { certificate: flipped, rule: readRule(GOOD) })).json().error.code).toBe("certificate_invalid");
    expect(ruleCount(t)).toBe(0);
    expect(t.ledgerKinds(["intelimport.imported"])).toHaveLength(0);
  }, 60_000);

  it("refuses a certificate that is not bound to the rule, an unsigned stub, a rejected verdict and a key it does not trust", async () => {
    const t = await mk();
    installDoor();
    const other = readRule("24f452ab-80b2-5aab-8967-92bcfa7c75af");
    const unbound = await post(t, { certificate: readCert(GOOD), rule: other });
    expect(unbound.statusCode).toBe(422);
    expect(unbound.json().error.code).toBe("not_bound");
    const edited = await post(t, { certificate: readCert(GOOD), rule: readRule(GOOD) + "# edited\n" });
    expect(edited.json().error.code).toBe("not_bound");
    const stub = await post(t, { run: "aa23-144a", rule_id: REJECTED });
    expect(stub.statusCode).toBe(422);
    expect(stub.json().error.code).toBe("unverified");
    // A correctly signed certificate (our own trusted test key) whose gate verdict is reject.
    const body = structuredClone(readCert(GOOD).body);
    body.gate.verdict = "reject";
    const rej = await post(t, { certificate: resign(body), rule: readRule(GOOD) });
    expect(rej.statusCode).toBe(422);
    expect(rej.json().error.code).toBe("verdict_not_shadow");
    // The same body with a correct signature and verdict, but from a key nobody trusts.
    const stranger = generateKeyPairSync("ed25519");
    const goodBody = structuredClone(readCert(GOOD).body);
    const pub = Buffer.from(stranger.publicKey.export({ format: "der", type: "spki" })).subarray(-32).toString("hex");
    const c = canon(goodBody);
    const forged = { body: goodBody, bodySha256: sha(c), alg: "Ed25519", publicKey: pub, keyId: pub.slice(0, 16), signature: sign(null, Buffer.from(c), createPrivateKey(stranger.privateKey.export({ format: "pem", type: "pkcs8" }))).toString("hex") };
    const un = await post(t, { certificate: forged, rule: readRule(GOOD) });
    expect(un.statusCode).toBe(422);
    expect(un.json().error.code).toBe("untrusted_key");
    // A trusted, verified certificate that names no report is refused for want of provenance.
    const noSrc = structuredClone(readCert(GOOD).body);
    noSrc.incident.source = "lab:fixture";
    expect((await post(t, { certificate: resign(noSrc), rule: readRule(GOOD) })).json().error.code).toBe("no_provenance");
    expect(ruleCount(t)).toBe(0);
  }, 60_000);

  it("verifies, then says plainly when the core has no import door; needs analyst; validates its body", async () => {
    const t = await mk();
    const door = proto.importCertifiedRule;
    delete proto.importCertifiedRule; // a build of the core without the door
    const r = await post(t, { run: "aa23-144a", rule_id: GOOD });
    proto.importCertifiedRule = door;
    expect(r.statusCode).toBe(501);
    expect(r.json().error.code).toBe("import_unavailable");
    expect(ruleCount(t)).toBe(0);
    expect((await post(t, { run: "aa23-144a", rule_id: GOOD }, "viewer")).statusCode).toBe(403);
    expect((await post(t, {})).statusCode).toBe(400);
    expect((await post(t, { run: "../../etc", rule_id: GOOD })).statusCode).toBe(404);
    expect((await post(t, { run: "aa23-144a", rule_id: "../x" })).statusCode).toBe(400);
    expect((await post(t, { run: "aa23-144a", rule_id: GOOD, rule: "x" })).statusCode).toBe(400);
  }, 60_000);

  it("refuses a key that is trusted nowhere", async () => {
    const saved = process.env[envKey];
    delete process.env[envKey];
    try {
      const t = await mk(false);
      installDoor();
      const r = await post(t, { run: "aa23-144a", rule_id: GOOD });
      expect(r.statusCode).toBe(422);
      expect(r.json().error.code).toBe("untrusted_key");
    } finally {
      process.env[envKey] = saved!;
    }
  }, 60_000);
});

describe.skipIf(!have)("intel runs", () => {
  it("lists the runs and a run's opportunities as covered, brittle and gap, with importable bred rules", async () => {
    const t = await mk();
    installDoor();
    const list = (await t.app.inject({ method: "GET", url: "/v1/intel/runs", headers: t.h("viewer") })).json();
    expect(list.runs.map((r: { id: string }) => r.id)).toContain("aa23-144a");
    const d = (await t.app.inject({ method: "GET", url: "/v1/intel/runs/aa23-144a", headers: t.h("viewer") })).json();
    const tdo = JSON.parse(fs.readFileSync(path.join(RUN, "tdo.json"), "utf8"));
    expect(d.report_url).toBe(URL_);
    expect(d.summary).toMatchObject({ tdos: tdo.summary.tdos, covered: tdo.summary.covered, brittle: tdo.summary.brittle, gaps: tdo.summary.gaps, rules_bred: tdo.summary.rulesBred });
    const by = (c: string) => d.opportunities.filter((o: { class: string }) => o.class === c).length;
    expect([by("covered"), by("brittle"), by("gap")]).toEqual([tdo.summary.covered, tdo.summary.brittle, tdo.summary.gaps]);
    const bred = d.opportunities.flatMap((o: { bred: any[] }) => o.bred);
    const good = bred.find((b: { rule_id: string }) => b.rule_id === GOOD);
    expect(good).toMatchObject({ verdict: "shadow", signed: true, importable: true, imported: false });
    const rej = bred.find((b: { verdict: string }) => b.verdict === "reject");
    expect(rej.importable).toBe(false);
    await post(t, { run: "aa23-144a", rule_id: GOOD });
    const after = (await t.app.inject({ method: "GET", url: "/v1/intel/runs/aa23-144a", headers: t.h("viewer") })).json();
    expect(after.opportunities.flatMap((o: { bred: any[] }) => o.bred).find((b: { rule_id: string }) => b.rule_id === GOOD).imported).toBe(true);
    expect((await t.app.inject({ method: "GET", url: "/v1/intel/runs/nope", headers: t.h("viewer") })).statusCode).toBe(404);
    expect((await t.app.inject({ method: "GET", url: "/v1/intel/runs/..%2f..", headers: t.h("viewer") })).statusCode).toBe(404);
  }, 60_000);

  it("POST /v1/intel/run runs the engine on report text and stores the run", async () => {
    const textFile = path.join(ROOT, "data", "intel", "text", "aa23-144a.txt");
    if (!fs.existsSync(textFile)) return;
    const t = await mk();
    const text = fs.readFileSync(textFile, "utf8");
    const r = await t.app.inject({ method: "POST", url: "/v1/intel/run", headers: { ...t.h("analyst"), "content-type": "application/json" }, payload: JSON.stringify({ text, url: URL_, id: "upload-test-1" }) });
    expect(r.statusCode, r.body).toBe(201);
    const b = r.json();
    expect(b.id).toBe("upload-test-1");
    expect(b.tdos).toBeGreaterThan(0);
    expect(b.covered + b.brittle + b.gaps).toBe(b.tdos);
    const list = (await t.app.inject({ method: "GET", url: "/v1/intel/runs", headers: t.h("viewer") })).json();
    expect(list.runs.find((x: { id: string }) => x.id === "upload-test-1")).toMatchObject({ report_url: URL_, tdos: b.tdos });
    expect(t.ledgerKinds(["intelimport.run"])).toHaveLength(1);
    const dup = await t.app.inject({ method: "POST", url: "/v1/intel/run", headers: { ...t.h("analyst"), "content-type": "application/json" }, payload: JSON.stringify({ text, url: URL_, id: "upload-test-1" }) });
    expect(dup.statusCode).toBe(409);
    expect((await t.app.inject({ method: "POST", url: "/v1/intel/run", headers: { ...t.h("viewer"), "content-type": "application/json" }, payload: JSON.stringify({ text, url: URL_, id: "upload-test-2" }) })).statusCode).toBe(403);
  }, 120_000);
});
