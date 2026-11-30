/** GET /v1/rules/:id/algebra: the engine's rule algebra against the installed ruleset (real engine, a small rules directory). */
import { createHash } from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, describe, expect, it } from "vitest";
import { makeFeatureApp } from "./features-helpers.ts";
import { signCertificate } from "./fixtures/fixture-engine.ts";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..", "..");
const BRED = path.join(ROOT, "engine", "out", "intel", "aa23-144a", "rules", "a3c12267-5c87-5c3c-9e71-4e5dfa2c9ce7.yml");
const have = fs.existsSync(BRED) && fs.existsSync(path.join(ROOT, "engine", "src", "cli", "main.ts"));
const sha = (s: string) => createHash("sha256").update(s).digest("hex");

type T = Awaited<ReturnType<typeof makeFeatureApp>>;
const open: T[] = [];
const dirs: string[] = [];
afterEach(async () => { while (open.length) await open.pop()!.app.close(); while (dirs.length) fs.rmSync(dirs.pop()!, { recursive: true, force: true }); });
const rulesDir = (files: Record<string, string>) => {
  const d = fs.mkdtempSync(path.join(os.tmpdir(), "mith-algebra-test-"));
  dirs.push(d);
  for (const [n, y] of Object.entries(files)) fs.writeFileSync(path.join(d, n), y);
  return d;
};
const mk = async (dir: string) => { process.env.MITHRIDATE_F_ALGEBRA_FINGERPRINT_TTL_MS = "0"; const t = await makeFeatureApp(["algebra"], { rulesDir: dir }); open.push(t); return t; };

function installRule(t: T, yaml: string): string {
  const id = "mth-" + sha(yaml).slice(0, 12);
  const keys = (t.svc as unknown as { keys: { certificateSeed: string } }).keys;
  const cert = signCertificate!({ rule: { sha256: sha(yaml), yaml, title: "t" }, metrics: {} } as never, keys.certificateSeed) as unknown as { bodySha256: string };
  const certId = cert.bodySha256.slice(0, 16);
  t.db.prepare("INSERT INTO certificates (id, rule_id, json, created_at) VALUES (?,?,?,?)").run(certId, id, JSON.stringify(cert), new Date().toISOString());
  t.db.prepare("INSERT INTO rules (id, response_id, yaml, title, ring, certificate_id, created_at, yaml_sha256, integrity) VALUES (?,?,?,?,?,?,?,?,?)").run(id, "test", yaml, "t", "shadow", certId, new Date().toISOString(), sha(yaml), "ok");
  (t.svc as unknown as { sealState(id: string): void }).sealState(id);
  return id;
}
const get = (t: T, id: string, role: "viewer" | "sensor" = "viewer") => t.app.inject({ method: "GET", url: `/v1/rules/${id}/algebra`, headers: t.h(role) });

const UNRELATED = `title: Net view
id: 11111111-1111-4111-8111-111111111111
status: test
logsource: { category: process_creation, product: windows }
detection:
  selection:
    Image|endswith: '\\net.exe'
    CommandLine|contains: ' view'
  condition: selection
level: low
`;

describe.skipIf(!have)("GET /v1/rules/:id/algebra", () => {
  it("says New coverage, with an example event, when no rule of the set fires on what the rule fires on", async () => {
    const t = await mk(rulesDir({ "net.yml": UNRELATED }));
    const id = installRule(t, fs.readFileSync(BRED, "utf8"));
    const r = await get(t, id);
    expect(r.statusCode, r.body).toBe(200);
    const b = r.json();
    expect(b.verdict).toBe("new");
    expect(b.covered_by).toEqual([]);
    expect(b.compared).toBe(1);
    expect(b.coverage.status).toBe("new");
    expect(b.coverage.witness.engine_checked).toBe(true);
    expect(b.coverage.witness.fields.length).toBeGreaterThan(0);
    expect(b.faults).toBe(0);
    expect(b.scope).toContain("Sysmon");
    expect(b.cached).toBe(false);
  }, 60_000);

  it("says Already covered by <rule> when a rule of the set is equivalent, and caches by sha256", async () => {
    const yaml = fs.readFileSync(BRED, "utf8");
    const twin = yaml.replace(/^id: .*$/m, "id: 22222222-2222-4222-8222-222222222222").replace(/^title: .*$/m, "title: Twin of the bred rule");
    const t = await mk(rulesDir({ "net.yml": UNRELATED, "twin.yml": twin }));
    const id = installRule(t, yaml);
    const b = (await get(t, id)).json();
    expect(b.verdict).toBe("covered");
    expect(b.covered_by).toEqual([{ id: "22222222-2222-4222-8222-222222222222", title: "Twin of the bred rule" }]);
    expect(b.equivalent).toHaveLength(1);
    expect(b.counts.equivalent).toBe(1);
    expect(b.cached).toBe(false);
    const again = (await get(t, id)).json();
    expect(again.cached).toBe(true);
    expect(again.covered_by).toEqual(b.covered_by);
    expect((t.db.prepare("SELECT COUNT(*) c FROM algebra_cache").get() as { c: number }).c).toBe(1);
  }, 60_000);

  it("recomputes when the ruleset changes, 404s an unknown rule, and refuses a sensor key", async () => {
    const dir = rulesDir({ "net.yml": UNRELATED });
    const t = await mk(dir);
    const id = installRule(t, fs.readFileSync(BRED, "utf8"));
    expect((await get(t, id)).json().verdict).toBe("new");
    const yaml = fs.readFileSync(BRED, "utf8");
    fs.writeFileSync(path.join(dir, "twin.yml"), yaml.replace(/^id: .*$/m, "id: 33333333-3333-4333-8333-333333333333"));
    const b = (await get(t, id)).json();
    expect(b.cached).toBe(false);
    expect(b.verdict).toBe("covered");
    expect((await get(t, "mth-000000000000")).statusCode).toBe(404);
    expect((await get(t, id, "sensor")).statusCode).toBe(403);
  }, 90_000);
});
