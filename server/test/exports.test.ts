/** GET /v1/rules/:id/export: queries from harness/export with a parity status per target (real harness, real pySigma). */
import { createHash } from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, describe, expect, it } from "vitest";
import { makeFeatureApp } from "./features-helpers.ts";
import { signCertificate } from "./fixtures/fixture-engine.ts";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..", "..");
const BRED = path.join(ROOT, "engine", "out", "intel", "aa23-144a", "rules", "a3c12267-5c87-5c3c-9e71-4e5dfa2c9ce7.yml");
const PARITY = path.join(ROOT, "harness", "export", "out", "parity.json");
const have = fs.existsSync(BRED) && fs.existsSync(PARITY) && fs.existsSync(path.join(ROOT, "harness", "export", "export.py"));
const sha = (s: string) => createHash("sha256").update(s).digest("hex");

type T = Awaited<ReturnType<typeof makeFeatureApp>>;
const open: T[] = [];
afterEach(async () => { while (open.length) await open.pop()!.app.close(); });
const mk = async () => { const t = await makeFeatureApp(["exports"]); open.push(t); return t; };

/** A rule the service holds with a certificate that verifies and a sealed state (what the core makes when the engine releases one). */
function installRule(t: T, yaml: string, verified = true): string {
  const id = "mth-" + sha(yaml).slice(0, 12);
  const keys = (t.svc as unknown as { keys: { certificateSeed: string } }).keys;
  const cert = signCertificate!({ rule: { sha256: sha(verified ? yaml : yaml + "x"), yaml: verified ? yaml : yaml + "x", title: "t" }, metrics: {} } as never, keys.certificateSeed) as unknown as { bodySha256: string };
  const certId = cert.bodySha256.slice(0, 16);
  t.db.prepare("INSERT INTO certificates (id, rule_id, json, created_at) VALUES (?,?,?,?)").run(certId, id, JSON.stringify(cert), new Date().toISOString());
  t.db.prepare("INSERT INTO rules (id, response_id, yaml, title, ring, certificate_id, created_at, yaml_sha256, integrity) VALUES (?,?,?,?,?,?,?,?,?)").run(id, "test", yaml, "t", "shadow", certId, new Date().toISOString(), sha(yaml), "ok");
  (t.svc as unknown as { sealState(id: string): void }).sealState(id);
  return id;
}
function storeEvent(t: T, e: Record<string, unknown>) {
  t.db.prepare("INSERT INTO events (id, received_at, key_id, signature, json, disposition) VALUES (?,?,?,?,?,?)").run(String(e["id"]), new Date().toISOString(), "k", "s", JSON.stringify(e), "self");
}
const get = (t: T, id: string, q = "", role: "viewer" | "sensor" = "viewer") => t.app.inject({ method: "GET", url: `/v1/rules/${id}/export${q}`, headers: t.h(role) });

describe.skipIf(!have)("GET /v1/rules/:id/export", () => {
  it("exports a bred rule to all six targets, with parity computed on the stored events, and caches by sha256", async () => {
    const t = await mk();
    const yaml = fs.readFileSync(BRED, "utf8");
    const id = installRule(t, yaml);
    storeEvent(t, { id: "ev-attack", UtcTime: "2026-01-01 00:00:00.000", Image: "C:\\Windows\\System32\\reg.exe", OriginalFileName: "reg.exe", CommandLine: "reg query REDACTED", Computer: "h1" });
    storeEvent(t, { id: "ev-benign", UtcTime: "2026-01-01 00:00:01.000", Image: "C:\\Windows\\notepad.exe", OriginalFileName: "NOTEPAD.EXE", CommandLine: "notepad.exe a.txt", Computer: "h1" });
    const r = await get(t, id);
    expect(r.statusCode, r.body).toBe(200);
    const b = r.json();
    expect(b.rule_sha256).toBe(sha(yaml));
    expect(b.cached).toBe(false);
    expect(b.parity_source, JSON.stringify(b.targets[0].parity)).toBe("stored_events");
    expect(b.targets.map((x: { target: string }) => x.target)).toEqual(["splunk_spl", "kql_xdr", "kql_sentinel_asim", "es_lucene", "es_esql", "es_eql"]);
    const splunk = b.targets[0];
    expect(splunk.status).toBe("exported");
    expect(splunk.query).toContain("EventCode=1");
    expect(splunk.sha256).toBe(sha(splunk.query));
    // The attack event is the one hit; the exported query and the engine agree on it.
    expect(splunk.parity).toMatchObject({ status: "identical", source: "stored_events", engine_hits: 1, query_hits: 1, events: 2 });
    for (const x of b.targets) {
      expect(["exported", "not_expressible"]).toContain(x.status);
      if (x.status === "exported") expect(["identical", "identical_if_normalised", "differs", "not_checked"]).toContain(x.parity.status);
      else expect(x.parity.status).toBe("not_expressible");
    }
    // Second call: the queries come from the cache.
    const again = (await get(t, id)).json();
    expect(again.cached).toBe(true);
    expect(again.targets[0].query).toBe(splunk.query);
    expect(again.targets[0].parity.status).toBe("identical");
    expect((t.db.prepare("SELECT COUNT(*) c FROM exports_cache").get() as { c: number }).c).toBe(1);
  }, 120_000);

  it("filters targets by product name, and refuses an unknown one", async () => {
    const t = await mk();
    const id = installRule(t, fs.readFileSync(BRED, "utf8"));
    const r = (await get(t, id, "?target=splunk,elastic")).json();
    expect(r.targets.map((x: { target: string }) => x.target)).toEqual(["splunk_spl", "es_lucene", "es_esql", "es_eql"]);
    // No events are stored: parity says so instead of inventing a comparison.
    expect(r.parity_source).toBe("none");
    expect(r.targets[0].parity).toMatchObject({ status: "not_checked", source: "none" });
    expect(r.targets[0].parity.reason).toContain("No events are stored");
    const bad = await get(t, id, "?target=qradar");
    expect(bad.statusCode).toBe(400);
    expect(bad.json().error.code).toBe("rejected");
    expect((await get(t, id, "?target=sentinel")).json().targets.map((x: { target: string }) => x.target)).toEqual(["kql_sentinel_asim"]);
  }, 120_000);

  it("reads parity from harness/export/out/parity.json when the rule is in it", async () => {
    const t = await mk();
    const lab = JSON.parse(fs.readFileSync(PARITY, "utf8")) as { rows: { rule_id: string; title: string; file: string; cells: Record<string, { status: string }> }[] };
    const dir = path.join(ROOT, "data", "rules", "sigmahq");
    const files = new Map<string, string>();
    const walk = (d: string) => { for (const e of fs.readdirSync(d, { withFileTypes: true })) { const p = path.join(d, e.name); if (e.isDirectory()) walk(p); else files.set(e.name, p); } };
    walk(dir);
    let picked: { id: string; yaml: string; status: string } | null = null;
    for (const row of lab.rows) {
      if (row.cells["splunk_spl"]?.status !== "identical" || !files.has(row.file)) continue;
      const yaml = fs.readFileSync(files.get(row.file)!, "utf8");
      if (new RegExp(`^id:\\s*['"]?${row.rule_id}`, "m").test(yaml) && new RegExp(`^title:\\s*['"]?${row.title.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}['"]?\\s*$`, "m").test(yaml)) { picked = { id: row.rule_id, yaml, status: "identical" }; break; }
    }
    expect(picked, "a SigmaHQ rule that is in parity.json").not.toBeNull();
    const id = installRule(t, picked!.yaml);
    const r = (await get(t, id, "?target=splunk")).json();
    expect(r.parity_source).toBe("parity.json");
    expect(r.targets[0].parity).toMatchObject({ status: "identical", source: "parity.json" });
    expect(r.targets[0].parity.events).toBeGreaterThan(10_000);
  }, 120_000);

  it("refuses a rule whose certificate does not cover its text, an unknown rule, and a sensor key", async () => {
    const t = await mk();
    const id = installRule(t, fs.readFileSync(BRED, "utf8"), false);
    const r = await get(t, id);
    expect(r.statusCode).toBe(409);
    expect(r.json().error.code).toBe("not_verified");
    expect((await get(t, "mth-000000000000")).statusCode).toBe(404);
    expect((await get(t, id, "", "sensor")).statusCode).toBe(403);
    expect((await t.app.inject({ method: "GET", url: `/v1/rules/${id}/export` })).statusCode).toBe(401);
  });
});
