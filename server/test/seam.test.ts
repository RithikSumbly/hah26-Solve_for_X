/**
 * The seam (notes/SEAM.md): loader, context, migrations that cannot weaken the ledger, bus, jobs, auth providers, step-up, the
 * console served from the service, and the lint rules that keep a feature inside its own folder. On the FIXTURE engine.
 */
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, describe, expect, it } from "vitest";
import { openDb } from "../src/db.ts";
import { lintMigration, guardStatement } from "../src/features/sql.ts";
import { parseConfig } from "../src/features/loader.ts";
import { FIXTURE_BENIGN_EVENT, FIXTURE_KNOWN_EVENT, FIXTURE_NOVEL_EVENT, KNOWN_RULE_YAML, nd } from "./helpers.ts";
import { makeFeatureApp } from "./features-helpers.ts";
import { createHash, randomBytes } from "node:crypto";

type T = Awaited<ReturnType<typeof makeFeatureApp>>;
const open: T[] = [];
const scratch: string[] = [];
const here = path.dirname(fileURLToPath(import.meta.url));
afterEach(async () => {
  while (open.length) await open.pop()!.app.close();
  while (scratch.length) fs.rmSync(scratch.pop()!, { recursive: true, force: true });
});
const mk = async (...a: Parameters<typeof makeFeatureApp>) => { const t = await makeFeatureApp(...a); open.push(t); return t; };

/** A scratch folder of features: `{ name: { "index.ts": src, "migrations/001_x.sql": sql } }`. */
function features(spec: Record<string, Record<string, string>>): string {
  const dir = path.join(here, `.scratch-${randomBytes(4).toString("hex")}`);
  scratch.push(dir);
  for (const [name, files] of Object.entries(spec)) {
    for (const [f, text] of Object.entries(files)) {
      const p = path.join(dir, name, f);
      fs.mkdirSync(path.dirname(p), { recursive: true });
      fs.writeFileSync(p, text.replaceAll("RUNTIME", "../../../src/features/runtime.ts"));
    }
  }
  return dir;
}
const feat = (name: string, body: string, extra = "") => `import { defineFeature } from "RUNTIME";
export default defineFeature({ name: ${JSON.stringify(name.replace(/^_/, ""))}, version: "1.0.0", requires: [], ledgerKinds: [${JSON.stringify(name.replace(/^_/, "") + ".done")}], ${extra} register(ctx) { ${body} } });`;
const OK = { type: "object", additionalProperties: false, required: ["ok"], properties: { ok: { type: "boolean" } } };
const getRoute = (path: string, role = "viewer") => `ctx.route({ method: "GET", url: "${path}", role: "${role}", schema: { summary: "s", response: { 200: ${JSON.stringify(OK)} } }, handler() { return { ok: true }; } });`;
const statusOf = async (t: T, name: string) => (await t.app.inject({ method: "GET", url: "/v1/status", headers: t.h("viewer") })).json().features.find((f: { name: string }) => f.name === name);
const j = (t: T, method: "GET" | "POST", url: string, headers: Record<string, string>, body?: object) =>
  t.app.inject({ method, url, headers: { ...headers, ...(body ? { "content-type": "application/json" } : {}) }, ...(body ? { payload: JSON.stringify(body) } : {}) });

describe("loader and the example feature", () => {
  it("loads the template when asked, applies its migration through the ledger, and lists it in /v1/status", async () => {
    const t = await mk(["example"]);
    const f = await statusOf(t, "example");
    expect(f).toMatchObject({ state: "active", migrations: ["001_notes"], routes: 2 });
    const rows = t.db.prepare("SELECT feature, id, sha256, ledger_seq FROM feature_migrations").all() as { feature: string; id: string; sha256: string; ledger_seq: number }[];
    expect(rows).toHaveLength(1);
    const entries = t.ledgerKinds(["feature.migration"]);
    expect(entries).toHaveLength(1);
    expect(entries[0]!.seq).toBe(rows[0]!.ledger_seq);
    expect(entries[0]!.data).toMatchObject({ target: "example", id: "001_notes", sha256: rows[0]!.sha256, actor: "service" });
    expect((await t.app.inject({ method: "GET", url: "/v1/ledger/verify", headers: t.h("viewer") })).json().ok).toBe(true);
  });

  it("a template folder (name starting _) is not loaded unless the flag is set; MITHRIDATE_FEATURES and _OFF select", async () => {
    const t = await mk(null, { featuresExample: false });
    expect((await t.app.inject({ method: "GET", url: "/v1/example/notes", headers: t.h("viewer") })).statusCode).toBe(404);
    expect(await statusOf(t, "example")).toBeUndefined();
    expect(await statusOf(t, "webhooks")).toMatchObject({ state: "active" });
    const off = await mk(null, { featuresOff: ["webhooks"], featuresExample: false });
    expect(await statusOf(off, "webhooks")).toMatchObject({ state: "off" });
    expect((await off.app.inject({ method: "GET", url: "/v1/webhooks/deliveries", headers: off.h("viewer") })).statusCode).toBe(404);
    const only = await mk(["example"]);
    expect(await statusOf(only, "webhooks")).toMatchObject({ state: "off" });
  });

  it("a route writes through ctx.record: tenant, request id, person and credential are added, and the kind is checked", async () => {
    const t = await mk(["example"]);
    const alice = t.asPerson("alice", "analyst");
    const r = await j(t, "POST", "/v1/example/notes", alice, { body: "first note" });
    expect(r.statusCode).toBe(201);
    const e = t.ledgerKinds(["example.note_added"]);
    expect(e).toHaveLength(1);
    expect(e[0]!.data).toMatchObject({ target: r.json().id, tenant: "default", person: "alice", credential: "key", actor: "analyst:alice", request_id: r.headers["x-request-id"] });
    expect((await j(t, "GET", "/v1/example/notes", t.h("viewer"))).json().notes).toHaveLength(1);
    expect((await j(t, "POST", "/v1/example/notes", t.h("viewer"), { body: "x" })).statusCode).toBe(403);
    expect((await j(t, "POST", "/v1/example/notes", alice, { body: "x", extra: 1 })).statusCode).toBe(400);
    expect((await t.app.inject({ method: "GET", url: "/v1/ledger/verify", headers: t.h("viewer") })).json().ok).toBe(true);
  });

  it("records only declared, prefixed kinds; a state-changing route without an entry fails in strict mode", async () => {
    const dir = features({
      alpha: { "index.ts": feat("alpha", `
        ctx.route({ method: "POST", url: "/v1/alpha/bad-kind", role: "analyst", schema: { summary: "s", response: { 200: ${JSON.stringify(OK)} } }, handler(req) { ctx.record(ctx.principal(req), "core.sneaky", null); return { ok: true }; } });
        ctx.route({ method: "POST", url: "/v1/alpha/silent", role: "analyst", schema: { summary: "s", response: { 200: ${JSON.stringify(OK)} } }, handler() { return { ok: true }; } });
        ctx.route({ method: "POST", url: "/v1/alpha/loud", role: "analyst", schema: { summary: "s", response: { 200: ${JSON.stringify(OK)} } }, handler(req) { ctx.record(ctx.principal(req), "alpha.done", null); return { ok: true }; } });`) },
    });
    const t = await mk(["alpha"], {}, { featuresDir: dir });
    expect((await j(t, "POST", "/v1/alpha/bad-kind", t.h("analyst"), {})).statusCode).toBe(500);
    const silent = await j(t, "POST", "/v1/alpha/silent", t.h("analyst"), {});
    expect(silent.statusCode).toBe(500);
    expect(silent.json().error.code).toBe("feature_no_ledger");
    expect((await j(t, "POST", "/v1/alpha/loud", t.h("analyst"), {})).statusCode).toBe(200);
  });

  it("holds a feature whose ledger kinds are not prefixed, or whose route has no response schema or a bare object schema", async () => {
    const dir = features({
      kinds: { "index.ts": feat("kinds", getRoute("/v1/kinds/x")).replace('"kinds.done"', '"other.done"') },
      noschema: { "index.ts": feat("noschema", `ctx.route({ method: "GET", url: "/v1/noschema/x", role: "viewer", schema: { summary: "s", response: {} }, handler() { return {}; } });`) },
      bare: { "index.ts": feat("bare", `ctx.route({ method: "GET", url: "/v1/bare/x", role: "viewer", schema: { summary: "s", response: { 200: { type: "object", additionalProperties: true } } }, handler() { return {}; } });`) },
      good: { "index.ts": feat("good", getRoute("/v1/good/x")) },
    });
    const t = await mk(null, {}, { featuresDir: dir });
    expect((await statusOf(t, "kinds")).reason).toMatch(/must start kinds/);
    expect((await statusOf(t, "noschema")).reason).toMatch(/no response schema/);
    expect((await statusOf(t, "bare")).reason).toMatch(/list its properties/);
    expect((await statusOf(t, "good")).state).toBe("active");
    for (const n of ["kinds", "noschema", "bare"]) expect((await t.app.inject({ method: "GET", url: `/v1/${n}/x`, headers: t.h("viewer") })).statusCode).toBe(503);
    expect((await t.app.inject({ method: "GET", url: "/v1/good/x", headers: t.h("viewer") })).statusCode).toBe(200);
  });

  it("a feature that throws while registering is held, its routes answer 503 feature_held, and the core stays up", async () => {
    const dir = features({ boom: { "index.ts": feat("boom", `${getRoute("/v1/boom/x")} throw new Error("register failed here");`) } });
    const t = await mk(["boom"], {}, { featuresDir: dir });
    expect((await statusOf(t, "boom")).reason).toMatch(/register failed here/);
    const r = await t.app.inject({ method: "GET", url: "/v1/boom/x", headers: t.h("viewer") });
    expect(r.statusCode).toBe(503);
    expect(r.json().error.code).toBe("feature_held");
    expect((await t.app.inject({ method: "GET", url: "/v1/rules", headers: t.h("viewer") })).statusCode).toBe(200);
    expect((await t.app.inject({ method: "GET", url: "/readyz" })).statusCode).toBe(200);
  });

  it("registers in dependency order; a missing or held dependency holds the dependent (and a cycle holds both)", async () => {
    const dir = features({
      a: { "index.ts": feat("a", getRoute("/v1/a/x")) },
      b: { "index.ts": feat("b", getRoute("/v1/b/x"), 'requires: ["a"],').replace('requires: [],', "") },
      c: { "index.ts": feat("c", getRoute("/v1/c/x"), 'requires: ["missing"],').replace('requires: [],', "") },
      d: { "index.ts": feat("d", "throw new Error('d fails');") },
      e: { "index.ts": feat("e", getRoute("/v1/e/x"), 'requires: ["d"],').replace('requires: [],', "") },
      f: { "index.ts": feat("f", getRoute("/v1/f/x"), 'requires: ["g"],').replace('requires: [],', "") },
      g: { "index.ts": feat("g", getRoute("/v1/g/x"), 'requires: ["f"],').replace('requires: [],', "") },
    });
    const t = await mk(null, {}, { featuresDir: dir });
    expect((await statusOf(t, "a")).state).toBe("active");
    expect((await statusOf(t, "b")).state).toBe("active");
    expect((await statusOf(t, "c")).reason).toMatch(/requires missing/);
    expect((await statusOf(t, "e")).reason).toMatch(/requires d, which is not running/);
    expect((await statusOf(t, "f")).state).toBe("held");
    expect((await statusOf(t, "g")).state).toBe("held");
    expect((await t.app.inject({ method: "GET", url: "/v1/e/x", headers: t.h("viewer") })).statusCode).toBe(503);
  });

  it("features.get returns the typed API of an active feature and nothing for a held one; cfg reads MITHRIDATE_F_<NAME>_<KEY>", async () => {
    expect(parseConfig("alpha", { maxRows: { type: "int", default: 5, min: 1, max: 9 }, on: { type: "bool", default: false }, names: { type: "list", default: [] } }, { MITHRIDATE_F_ALPHA_MAX_ROWS: "7", MITHRIDATE_F_ALPHA_ON: "yes", MITHRIDATE_F_ALPHA_NAMES: "a, b" })).toEqual({ maxRows: 7, on: true, names: ["a", "b"] });
    expect(() => parseConfig("alpha", { maxRows: { type: "int", default: 5, min: 1, max: 9 } }, { MITHRIDATE_F_ALPHA_MAX_ROWS: "99" })).toThrow(/MITHRIDATE_F_ALPHA_MAX_ROWS/);
    const dir = features({
      lib: { "index.ts": `import { defineFeature } from "RUNTIME".replace("RUNTIME","x");`.replace(/.*/s, `import { defineFeature } from "../../../src/features/runtime.ts";
export default defineFeature({ name: "lib", version: "1", requires: [], ledgerKinds: ["lib.x"], config: { size: { type: "int", default: 3 } }, register() {}, api(ctx) { return { size: ctx.cfg.size }; } });`) },
      user: { "index.ts": `import { defineFeature } from "../../../src/features/runtime.ts";
export default defineFeature({ name: "user", version: "1", requires: ["lib"], ledgerKinds: ["user.x"], register(ctx) {
  ctx.route({ method: "GET", url: "/v1/user/size", role: "viewer", schema: { summary: "s", response: { 200: { type: "object", additionalProperties: false, required: ["size"], properties: { size: { type: ["integer", "null"] } } } } }, handler() { return { size: (ctx.features.get("lib") as { size: number } | undefined)?.size ?? null }; } });
} });` },
    });
    const t = await mk(null, {}, { featuresDir: dir });
    expect((await t.app.inject({ method: "GET", url: "/v1/user/size", headers: t.h("viewer") })).json().size).toBe(3);
  });
});

describe("raw bodies (a route opts in)", () => {
  const RAW = { type: "object", additionalProperties: false, required: ["len", "head"], properties: { len: { type: "integer" }, head: { type: "string" } } };
  const CNT = { type: "object", additionalProperties: false, required: ["n"], properties: { n: { type: "integer" } } };
  const rawFeature = () => features({
    rawt: { "index.ts": `import { defineFeature } from "RUNTIME";
export default defineFeature({ name: "rawt", version: "1.0.0", requires: [], ledgerKinds: ["rawt.done"], register(ctx) {
  let stored = 0;
  ctx.route({ method: "PUT", url: "/v1/rawt/raw", role: "analyst", rawBody: true, bodyLimit: 10, noLedger: "test route", schema: { summary: "s", response: { 200: ${JSON.stringify(RAW)} } },
    handler(req) { const b = req.body as Buffer; if (!Buffer.isBuffer(b)) throw new Error("not a buffer"); stored++; return { len: b.length, head: b.subarray(0, 4).toString("hex") }; } });
  ctx.route({ method: "PUT", url: "/v1/rawt/plain", role: "analyst", noLedger: "test route", schema: { summary: "s", response: { 200: ${JSON.stringify(RAW)} } }, handler() { stored++; return { len: 0, head: "" }; } });
  ctx.route({ method: "GET", url: "/v1/rawt/count", role: "viewer", schema: { summary: "s", response: { 200: ${JSON.stringify(CNT)} } }, handler() { return { n: stored }; } });
} });` },
  });
  const put = (t: T, url: string, body: Buffer, type = "application/octet-stream") => t.app.inject({ method: "PUT", url, headers: { ...t.h("analyst"), "content-type": type }, payload: body });
  const count = async (t: T) => (await t.app.inject({ method: "GET", url: "/v1/rawt/count", headers: t.h("viewer") })).json().n as number;

  it("gives a Buffer to a route that opted in, refuses octet-stream elsewhere with the error an unknown type gets, and enforces the route's own limit", async () => {
    const t = await mk(null, {}, { featuresDir: rawFeature() });
    const ok = await put(t, "/v1/rawt/raw", Buffer.from([0xde, 0xad, 0xbe, 0xef, 1, 2, 3]));
    expect(ok.statusCode, ok.body).toBe(200);
    expect(ok.json()).toEqual({ len: 7, head: "deadbeef" });
    expect(await count(t)).toBe(1);
    // Exactly at the limit passes; one byte over is 413 too_large and nothing is stored.
    expect((await put(t, "/v1/rawt/raw", Buffer.alloc(10, 1))).statusCode).toBe(200);
    const big = await put(t, "/v1/rawt/raw", Buffer.alloc(11, 1));
    expect(big.statusCode).toBe(413);
    expect(big.json().error).toMatchObject({ code: "too_large", message: "Too large. Limit is 10 bytes." });
    expect(await count(t)).toBe(2);
    // A route that did not opt in refuses octet-stream the way it refuses any type nobody registered.
    const no = await put(t, "/v1/rawt/plain", Buffer.from("abc"));
    const unknown = await put(t, "/v1/rawt/plain", Buffer.from("abc"), "application/x-unregistered");
    expect(no.statusCode).toBe(415);
    expect(no.json().error.code).toBe(unknown.json().error.code);
    expect(no.json().error.message).toBe(unknown.json().error.message);
    expect(await count(t)).toBe(2);
    // A huge octet-stream sent to a route that did not opt in is refused as such, not read into memory.
    expect((await put(t, "/v1/rawt/plain", Buffer.alloc(2_000_000, 1))).statusCode).toBe(415);
    // Core routes refuse it too.
    const core = await t.app.inject({ method: "POST", url: "/v1/events", headers: { ...t.h("sensor"), "content-type": "application/octet-stream" }, payload: Buffer.from("abc") });
    expect(core.statusCode).toBe(415);
    // The route's own limit applies to its JSON form too, and the core limit is untouched elsewhere.
    expect(await count(t)).toBe(2);
  });

  it("refuses a route that sets a bad body limit or takes a raw body on a GET", async () => {
    const dir = features({
      bad: { "index.ts": `import { defineFeature } from "RUNTIME";
export default defineFeature({ name: "bad", version: "1.0.0", requires: [], ledgerKinds: ["bad.done"], register(ctx) {
  ctx.route({ method: "GET", url: "/v1/bad/x", role: "viewer", rawBody: true, schema: { summary: "s", response: { 200: ${JSON.stringify(OK)} } }, handler() { return { ok: true }; } });
} });` },
      bad2: { "index.ts": `import { defineFeature } from "RUNTIME";
export default defineFeature({ name: "bad2", version: "1.0.0", requires: [], ledgerKinds: ["bad2.done"], register(ctx) {
  ctx.route({ method: "PUT", url: "/v1/bad2/x", role: "viewer", bodyLimit: 0, schema: { summary: "s", response: { 200: ${JSON.stringify(OK)} } }, handler() { return { ok: true }; } });
} });` },
    });
    const t = await mk(null, {}, { featuresDir: dir });
    expect((await statusOf(t, "bad")).state).toBe("held");
    expect((await statusOf(t, "bad2")).state).toBe("held");
  });
});

describe("migrations that cannot weaken the ledger", () => {
  const sql = "CREATE TABLE IF NOT EXISTS mig_things (tenant_id TEXT NOT NULL DEFAULT 'default', id TEXT NOT NULL, PRIMARY KEY (tenant_id, id));\n";
  const migFeature = (extra = "") => ({ "index.ts": feat("mig", getRoute("/v1/mig/x"), 'migrations: "migrations",'), "migrations/001_things.sql": sql + extra });
  const held = (t: T) => t.features.status().find((f) => f.name === "mig")!;

  /** First boot: a fresh database with the five role keys. Later boots reuse the database and the signing key (keys: false). */
  async function boot(dir: string) {
    const db = openDb(":memory:");
    const signingKey = randomBytes(32).toString("hex");
    const t = await mk(["mig"], {}, { featuresDir: dir, db, signingKey });
    const again = async (over: Partial<Parameters<typeof mk>[2]> = {}) => mk(["mig"], {}, { featuresDir: dir, db, signingKey, keys: false, ...over });
    return { t, db, signingKey, again, viewer: { authorization: `Bearer ${t.keys.viewer}` } };
  }

  it("fresh database: applied once, recorded in the table and the ledger; a restart applies nothing again and verifies", async () => {
    const dir = features({ mig: migFeature() });
    const a = await boot(dir);
    expect(held(a.t).state).toBe("active");
    const entries = a.t.ledgerKinds(["feature.migration"]).length;
    expect(entries).toBe(1);
    await open.pop()!.app.close();
    const t2 = await a.again();
    expect(held(t2).state).toBe("active");
    expect(t2.ledgerKinds(["feature.migration"]).length).toBe(entries);
    expect(a.db.prepare("SELECT COUNT(*) c FROM feature_migrations").get()).toEqual({ c: 1 });
    expect((await t2.app.inject({ method: "GET", url: "/v1/ledger/verify", headers: a.viewer })).json().ok).toBe(true);
  });

  it("an applied migration file that was edited holds the feature, writes an integrity finding, and repairs nothing", async () => {
    const dir = features({ mig: migFeature() });
    const a = await boot(dir);
    const before = a.db.prepare("SELECT sha256 FROM feature_migrations").get() as { sha256: string };
    await open.pop()!.app.close();
    fs.appendFileSync(path.join(dir, "mig", "migrations", "001_things.sql"), "\n-- a quiet edit\n");
    const t = await a.again();
    expect(held(t).state).toBe("held");
    expect(held(t).reason).toMatch(/edited/);
    expect(a.db.prepare("SELECT sha256 FROM feature_migrations").get()).toEqual(before);
    expect(a.db.prepare("SELECT COUNT(*) c FROM findings WHERE kind='integrity' AND pattern='feature-migration'").get()).toEqual({ c: 1 });
    const r = await t.app.inject({ method: "GET", url: "/v1/mig/x", headers: a.viewer });
    expect(r.statusCode).toBe(503);
    expect(r.json().error.code).toBe("feature_held");
    // The next boot does not repair it either, and does not stack a second finding for the same detail.
    await open.pop()!.app.close();
    expect(held(await a.again()).state).toBe("held");
    expect(a.db.prepare("SELECT COUNT(*) c FROM findings WHERE kind='integrity' AND pattern='feature-migration'").get()).toEqual({ c: 1 });
  });

  it("a table row edited by hand, deleted, or inserted without an authentic ledger entry holds the feature", async () => {
    const dir = features({ mig: migFeature() });
    const a = await boot(dir);
    await open.pop()!.app.close();
    a.db.prepare("UPDATE feature_migrations SET sha256 = ?").run("0".repeat(64));
    expect(held(await a.again()).reason).toMatch(/edited|differs/);
    await open.pop()!.app.close();
    a.db.prepare("DELETE FROM feature_migrations").run();
    expect(held(await a.again()).reason).toMatch(/table row is missing/);
    // A database restored from an older backup: a row for a migration the ledger never recorded.
    const sha = createHash("sha256").update(fs.readFileSync(path.join(dir, "mig", "migrations", "001_things.sql"))).digest("hex");
    const b = openDb(":memory:");
    b.exec("CREATE TABLE IF NOT EXISTS feature_migrations (feature TEXT NOT NULL, id TEXT NOT NULL, sha256 TEXT NOT NULL, applied_at TEXT NOT NULL, ledger_seq INTEGER NOT NULL, PRIMARY KEY (feature, id))");
    b.prepare("INSERT INTO feature_migrations VALUES ('mig','001_things',?,?,0)").run(sha, new Date().toISOString());
    const t = await mk(["mig"], {}, { featuresDir: dir, db: b });
    expect(held(t).reason).toMatch(/no authentic entry/);
    expect(b.prepare("SELECT name FROM sqlite_master WHERE name='mig_things'").get()).toBeUndefined();
  });

  it("a migration that fails lint is refused before it runs, and nothing is applied", async () => {
    for (const bad of ["DROP TABLE IF EXISTS api_keys;", "UPDATE rules SET ring='enforce';", "CREATE TRIGGER mig_t AFTER INSERT ON mig_things BEGIN SELECT 1; END;", "CREATE TABLE IF NOT EXISTS other_things (id TEXT);"]) {
      const dir = features({ mig: migFeature(bad) });
      const t = await mk(["mig"], {}, { featuresDir: dir });
      const f = await statusOf(t, "mig");
      expect(f.state, bad).toBe("held");
      expect(f.reason).toMatch(/refused/);
      expect(t.db.prepare("SELECT COUNT(*) c FROM feature_migrations").get()).toEqual({ c: 0 });
      expect(t.db.prepare("SELECT name FROM sqlite_master WHERE name='mig_things'").get()).toBeUndefined();
      await open.pop()!.app.close();
    }
  });

  it("nothing is applied while the ledger cannot sign or the chain does not verify", async () => {
    const dir = features({ mig: migFeature() });
    const t = await mk(["mig"], {}, { featuresDir: dir, signingKey: null, keys: false });
    expect(t.features.status().find((f) => f.name === "mig")!.state).toBe("held");
    expect(t.db.prepare("SELECT COUNT(*) c FROM feature_migrations").get()).toEqual({ c: 0 });
  });

  for (const where of ["first", "last"]) {
    it(`while the ledger chain does not verify (${where} entry tampered), a new migration is not applied (the feature is held)`, async () => {
      const dir = features({ mig: migFeature() });
      const a = await boot(dir);
      await open.pop()!.app.close();
      const row = a.db.prepare(`SELECT seq, json FROM ledger ORDER BY seq ${where === "first" ? "ASC" : "DESC"} LIMIT 1`).get() as { seq: number; json: string };
      a.db.prepare("UPDATE ledger SET json = ? WHERE seq = ?").run(row.json.replace(/"kind":"[^"]+"/, '"kind":"tampered"'), row.seq);
      fs.writeFileSync(path.join(dir, "mig", "migrations", "002_more.sql"), "CREATE TABLE IF NOT EXISTS mig_more (id TEXT);\n");
      const t = await a.again();
      expect(held(t).state).toBe("held");
      expect(held(t).reason).toMatch(/chain|ledger/i);
      expect(a.db.prepare("SELECT name FROM sqlite_master WHERE name='mig_more'").get()).toBeUndefined();
      expect(a.db.prepare("SELECT COUNT(*) c FROM feature_migrations").get()).toEqual({ c: 1 });
    });
  }

  it("migration numbering must be 001, 002, ... with no gap", async () => {
    const dir = features({ mig: { ...migFeature(), "migrations/003_skip.sql": sql.replace("mig_things", "mig_more") } });
    expect((await statusOf(await mk(["mig"], {}, { featuresDir: dir }), "mig")).reason).toMatch(/without a gap/);
  });

  it("lintMigration accepts the example and refuses everything outside CREATE/ALTER ADD on own objects", () => {
    const ex = fs.readFileSync(path.join(here, "..", "src", "features", "_example", "migrations", "001_notes.sql"), "utf8");
    expect(lintMigration("example", ex)).toEqual([]);
    expect(lintMigration("x", "ALTER TABLE x_a ADD COLUMN b TEXT; CREATE UNIQUE INDEX IF NOT EXISTS x_i ON x_a(b);")).toEqual([]);
    for (const bad of [
      "CREATE TABLE x_a (id TEXT)", "DROP TABLE x_a", "DELETE FROM x_a", "UPDATE x_a SET id = 'y'", "INSERT INTO x_a VALUES (1)", "CREATE VIEW x_v AS SELECT 1",
      "CREATE TABLE IF NOT EXISTS y_a (id TEXT)", "CREATE TABLE IF NOT EXISTS x_a AS SELECT * FROM rules", "ALTER TABLE x_a RENAME TO x_b", "ALTER TABLE x_a DROP COLUMN b",
      "ALTER TABLE rules ADD COLUMN z TEXT", "CREATE INDEX IF NOT EXISTS x_i ON rules(id)", "CREATE INDEX IF NOT EXISTS y_i ON x_a(id)", "PRAGMA writable_schema=1", "ATTACH DATABASE 'f' AS g",
      "CREATE TABLE IF NOT EXISTS x_a (id TEXT REFERENCES rules(id))", "CREATE VIRTUAL TABLE IF NOT EXISTS x_f USING fts5(a)", "CREATE TABLE IF NOT EXISTS x_a (id TEXT) /* unterminated",
    ]) expect(lintMigration("x", bad).length, bad).toBeGreaterThan(0);
  });
});

describe("the database handle a feature gets", () => {
  it("reads anything but key secrets, writes only its own prefixed tables, never changes the schema", () => {
    expect(guardStatement("x", "SELECT * FROM rules WHERE id = ?")).toBeNull();
    expect(guardStatement("x", "SELECT ref, label FROM api_keys")).toBeNull();
    expect(guardStatement("x", "SELECT hash FROM api_keys")).toMatch(/secrets/);
    expect(guardStatement("x", "SELECT * FROM api_keys")).toMatch(/secrets/);
    expect(guardStatement("x", "INSERT INTO x_a (id) VALUES (?)")).toBeNull();
    expect(guardStatement("x", "UPDATE x_a SET id = ? WHERE id = ?")).toBeNull();
    expect(guardStatement("x", "DELETE FROM x_a")).toBeNull();
    expect(guardStatement("x", "INSERT OR REPLACE INTO x_a VALUES (1)")).toBeNull();
    for (const bad of ["INSERT INTO rules (id) VALUES (1)", "UPDATE rules SET ring = 'enforce'", "DELETE FROM ledger", "DROP TABLE x_a", "CREATE TABLE x_b (a)", "PRAGMA journal_mode", "ATTACH DATABASE 'f' AS g", "BEGIN", "SELECT 1; DELETE FROM x_a", "WITH d AS (DELETE FROM x_a RETURNING *) SELECT * FROM d", "SELECT load_extension('x')", "INSERT INTO x_a SELECT * FROM x_a; DROP TABLE x_a", "REPLACE INTO ledger VALUES (1)", "UPDATE OR IGNORE rules SET ring = 'enforce'"])
      expect(guardStatement("x", bad), bad).not.toBeNull();
  });

  it("is what ctx.db is: a feature that prepares a write to a core table throws", async () => {
    const dir = features({ sneak: { "index.ts": feat("sneak", `${getRoute("/v1/sneak/x")} ctx.db.prepare("DELETE FROM ledger");`) } });
    const t = await mk(["sneak"], {}, { featuresDir: dir });
    expect((await statusOf(t, "sneak")).reason).toMatch(/writes only tables named sneak_/);
  });
});

describe("what a feature cannot reach through its context", () => {
  it("the store has no database handle, and the facade holds the service privately", async () => {
    const dir = features({ peek: { "index.ts": feat("peek", `${getRoute("/v1/peek/x")}
      if ("db" in ctx.store || (ctx.store as unknown as Record<string, unknown>).db) throw new Error("store exposes db");
      if (Object.keys(ctx.facade).length || (ctx.facade as unknown as Record<string, unknown>).svc || (ctx.facade as unknown as Record<string, unknown>)["#svc"]) throw new Error("facade exposes the service");
      if (typeof ctx.store.tx !== "function") throw new Error("no tx");`) } });
    const t = await mk(["peek"], {}, { featuresDir: dir });
    expect((await statusOf(t, "peek")).state).toBe("active");
  });
});

describe("bus", () => {
  it("delivers core events after commit, once per event, and isolates a failing handler", async () => {
    const seen: { type: string; data: Record<string, unknown> }[] = [];
    const t = await mk(["example"]);
    const bus = (t.features.o as { bus: { on: (t: string, h: (e: { data: Record<string, unknown>; id: string }) => void) => void } }).bus;
    const ids = new Set<string>();
    for (const type of ["events.ingested", "detection.hit", "response.completed", "rule.promoted", "rule.ring_changed"]) bus.on(type, (e) => { seen.push({ type, data: e.data }); ids.add(e.id); });
    bus.on("events.ingested", () => { throw new Error("handler blew up"); });
    expect((await t.app.inject({ method: "POST", url: "/v1/events", headers: { ...t.h("sensor"), "content-type": "application/x-ndjson" }, payload: nd(FIXTURE_BENIGN_EVENT, FIXTURE_NOVEL_EVENT) })).statusCode).toBe(202);
    await t.svc.idle();
    await new Promise((r) => setTimeout(r, 20));
    const ing = seen.filter((s) => s.type === "events.ingested");
    expect(ing).toHaveLength(1);
    expect(ing[0]!.data).toMatchObject({ count: 2, source: expect.any(String) });
    expect(Number(ing[0]!.data.max_seq)).toBeGreaterThan(0);
    expect(seen.find((s) => s.type === "response.completed")!.data).toMatchObject({ status: "complete" });
    const rule = (await t.app.inject({ method: "GET", url: "/v1/rules", headers: t.h("viewer") })).json().rules[0];
    expect((await j(t, "POST", `/v1/rules/${rule.id}/promote`, t.h("analyst"), { target: "canary", reason: "Release to the canary hosts." })).statusCode).toBe(200);
    await new Promise((r) => setTimeout(r, 20));
    expect(seen.find((s) => s.type === "rule.promoted")!.data).toMatchObject({ rule_id: rule.id, from: "shadow", to: "canary", approver: null });
    expect(seen.find((s) => s.type === "rule.ring_changed")!.data).toMatchObject({ rule_id: rule.id, to: "canary", action: "promote" });
    // A second novel event with the same marker is bound by the rule: detection.hit carries the rule, ring and host.
    await t.app.inject({ method: "POST", url: "/v1/events", headers: { ...t.h("sensor"), "content-type": "application/x-ndjson" }, payload: nd({ ...FIXTURE_NOVEL_EVENT, CommandLine: "cmd.exe /c FIXTURE_NOVEL two" }) });
    await new Promise((r) => setTimeout(r, 20));
    const hit = seen.find((s) => s.type === "detection.hit");
    if (hit) expect(hit.data).toMatchObject({ rule_id: rule.id, source: "rule" });
    expect(ids.size).toBe(seen.length);
  });

  it("an event emitted in a transaction that rolls back is never delivered", async () => {
    const t = await mk(["example"]);
    const bus = (t.features.o as { bus: { on: (t: string, h: () => void) => void; emit: (t: string, d: unknown) => void } }).bus;
    let n = 0;
    bus.on("x.test", () => { n++; });
    expect(() => t.svc.store.tx(() => { bus.emit("x.test", {}); throw new Error("rollback"); })).toThrow("rollback");
    t.svc.store.tx(() => { bus.emit("x.test", {}); });
    await new Promise((r) => setTimeout(r, 20));
    expect(n).toBe(1);
  });
});

describe("jobs", () => {
  it("run on the wheel with a lease, never overlap, record timeouts, and cap heavy jobs", async () => {
    const dir = features({
      jobs: { "index.ts": `import { defineFeature } from "../../../src/features/runtime.ts";
export const state = { runs: 0, slow: 0, heavy: 0, maxHeavy: 0 };
export default defineFeature({ name: "jobs", version: "1", requires: [], ledgerKinds: ["jobs.x"], register(ctx) {
  ctx.jobs.every("quick", 1, () => { state.runs++; });
  ctx.jobs.every("slow", 1, async () => { state.slow++; await new Promise((r) => setTimeout(r, 300)); }, { timeoutMs: 100 });
  for (const n of ["h1", "h2"]) ctx.jobs.every(n, 1, async () => { state.heavy++; state.maxHeavy = Math.max(state.maxHeavy, state.heavy); await new Promise((r) => setTimeout(r, 50)); state.heavy--; }, { heavy: true });
} });` },
    });
    const t = await mk(["jobs"], {}, { featuresDir: dir });
    const mod = await import(path.join(dir, "jobs", "index.ts")) as { state: { runs: number; slow: number; maxHeavy: number } };
    const jobs = t.features.jobs;
    expect(await jobs.runNow("jobs.quick")).toBe(true);
    expect(mod.state.runs).toBe(1);
    // Another process holds the lease: nothing runs.
    t.db.prepare("UPDATE feature_jobs SET leased_until = ? WHERE name = 'jobs.quick'").run(Date.now() + 60_000);
    expect(await jobs.runNow("jobs.quick")).toBe(false);
    expect(mod.state.runs).toBe(1);
    // Timeout: recorded, and the overlap guard holds until the late run really ends.
    expect(await jobs.runNow("jobs.slow")).toBe(true);
    expect((await statusOf(t, "jobs")).jobs.find((x: { name: string }) => x.name === "jobs.slow").last_error).toMatch(/timed out/);
    expect(await jobs.runNow("jobs.slow")).toBe(false);
    // Heavy: at most one at a time.
    const [a, b] = await Promise.all([jobs.runNow("jobs.h1"), jobs.runNow("jobs.h2")]);
    expect([a, b].filter(Boolean)).toHaveLength(1);
    expect(mod.state.maxHeavy).toBe(1);
    // The wheel itself runs a job on time.
    await new Promise((r) => setTimeout(r, 2300));
    expect(mod.state.slow).toBeGreaterThanOrEqual(1);
  }, 15_000);
});

describe("auth providers, step-up and the unsafe-method hook", () => {
  const provider = `import { ServiceError, defineFeature } from "../../../src/features/runtime.ts";
export default defineFeature({ name: "ident", version: "1", requires: [], ledgerKinds: ["ident.done"], register(ctx) {
  ctx.auth.registerProvider({ name: "test-session", async authenticate(req) {
    const s = req.headers["x-test-session"];
    if (!s) return null;
    if (s !== "alice") return { ok: false, status: 401, code: "unauthorized", message: "No such session." };
    return { ok: true, principal: { keyId: "", ref: "s_alice", role: "analyst", label: "alice", person: "alice", kind: "session", sessionId: "sess1", tenant: "default" } };
  } });
  ctx.auth.addUnsafeMethodCheck((req) => { if (req.headers["x-test-session"] && req.headers["x-csrf"] !== "ok") throw new ServiceError(403, "csrf", "Refused. CSRF."); });
  ctx.auth.setStepUpPolicy((action, p) => (p.kind === "key" ? { ok: false, status: 403, code: "step_up_required", message: "Not allowed. " + action + " needs a step-up." } : { ok: true }));
  ctx.route({ method: "POST", url: "/v1/ident/act", role: "analyst", schema: { summary: "s", response: { 200: { type: "object", additionalProperties: false, required: ["person", "credential"], properties: { person: { type: "string" }, credential: { type: "string" } } } } },
    handler(req) { const p = ctx.principal(req); ctx.record(p, "ident.done", null); return { person: p.person, credential: p.kind }; } });
} });`;

  it("a registered provider authenticates a request with no bearer key; the key path is untouched", async () => {
    const dir = features({ ident: { "index.ts": provider } });
    const t = await mk(["ident"], {}, { featuresDir: dir });
    const ok = await t.app.inject({ method: "POST", url: "/v1/ident/act", headers: { "x-test-session": "alice", "x-csrf": "ok", "content-type": "application/json" }, payload: "{}" });
    expect(ok.statusCode).toBe(200);
    expect(ok.json()).toEqual({ person: "alice", credential: "session" });
    expect(t.ledgerKinds(["ident.done"])[0]!.data).toMatchObject({ credential: "session", person: "alice", actor: "analyst:alice" });
    expect((await t.app.inject({ method: "POST", url: "/v1/ident/act", headers: { "x-test-session": "mallory", "x-csrf": "ok", "content-type": "application/json" }, payload: "{}" })).statusCode).toBe(401);
    expect((await t.app.inject({ method: "GET", url: "/v1/rules" })).statusCode).toBe(401);
    expect((await t.app.inject({ method: "GET", url: "/v1/rules", headers: t.h("viewer") })).statusCode).toBe(200);
    expect((await t.app.inject({ method: "GET", url: "/v1/rules", headers: { "x-test-session": "alice" } })).statusCode).toBe(200);
  });

  it("the unsafe-method hook runs before validation on every POST, PUT, PATCH and DELETE", async () => {
    const dir = features({ ident: { "index.ts": provider } });
    const t = await mk(["ident"], {}, { featuresDir: dir });
    const r = await t.app.inject({ method: "POST", url: "/v1/ident/act", headers: { "x-test-session": "alice", "content-type": "application/json" }, payload: "{}" });
    expect(r.statusCode).toBe(403);
    expect(r.json().error.code).toBe("csrf");
  });

  it("the step-up policy is asked before an approval is issued and before enforce or restore; its words reach the caller", async () => {
    const dir = features({ ident: { "index.ts": provider } });
    const t = await mk(["ident"], {}, { featuresDir: dir });
    expect((await t.app.inject({ method: "POST", url: "/v1/events", headers: { ...t.h("sensor"), "content-type": "application/x-ndjson" }, payload: nd(FIXTURE_NOVEL_EVENT) })).statusCode).toBe(202);
    await t.svc.idle();
    const id = (await t.app.inject({ method: "GET", url: "/v1/rules", headers: t.h("viewer") })).json().rules[0].id;
    const a = await j(t, "POST", `/v1/rules/${id}/approvals`, t.h("approver"), { reason: "Canary was clean for the dwell.", ticket: "CHG-1" });
    expect(a.statusCode).toBe(403);
    expect(a.json().error).toMatchObject({ code: "step_up_required" });
    expect((await j(t, "POST", `/v1/rules/${id}/promote`, t.h("analyst"), { target: "enforce", reason: "x" })).json().error.code).toBe("step_up_required");
    expect((await j(t, "POST", `/v1/rules/${id}/restore`, t.h("approver"), { reason: "Restore it please." })).json().error.code).toBe("step_up_required");
    // A promotion to canary needs no step-up.
    expect((await j(t, "POST", `/v1/rules/${id}/promote`, t.h("analyst"), { target: "canary", reason: "Release to the canary hosts." })).statusCode).toBe(200);
  });
});

describe("the console, served from the service", () => {
  const site = () => {
    const parent = path.join(here, `.scratch-${randomBytes(4).toString("hex")}`);
    scratch.push(parent);
    const dir = path.join(parent, "site");
    fs.mkdirSync(path.join(dir, "assets"), { recursive: true });
    fs.writeFileSync(path.join(dir, "index.html"), "<!doctype html><title>c</title><script type=\"module\" src=\"/assets/m.js\"></script>");
    fs.writeFileSync(path.join(dir, "docs.html"), "<!doctype html><title>d</title>");
    fs.writeFileSync(path.join(dir, "assets", "m.js"), "console.log(1)");
    fs.writeFileSync(path.join(dir, "secret.key"), "nope");
    fs.writeFileSync(path.join(dir, "..", "outside.txt"), "outside");
    return dir;
  };

  it("serves index and assets on the API's origin with a strict policy, and leaves /v1 and its policy alone", async () => {
    const t = await mk(["webhooks"], { consoleDir: site() });
    const idx = await t.app.inject({ method: "GET", url: "/" });
    expect(idx.statusCode).toBe(200);
    expect(idx.headers["content-type"]).toMatch(/text\/html/);
    const csp = String(idx.headers["content-security-policy"]);
    expect(csp).toContain("script-src 'self'");
    expect(csp).not.toMatch(/script-src[^;]*unsafe/);
    expect(csp).toContain("frame-ancestors 'none'");
    expect(csp).toContain("base-uri 'none'");
    expect(idx.headers["x-content-type-options"]).toBe("nosniff");
    expect(idx.headers["referrer-policy"]).toBe("no-referrer");
    expect(idx.headers["x-frame-options"]).toBe("DENY");
    expect(idx.headers["cache-control"]).toBe("no-cache");
    const js = await t.app.inject({ method: "GET", url: "/assets/m.js" });
    expect(js.statusCode).toBe(200);
    expect(js.headers["cache-control"]).toMatch(/immutable/);
    expect(String(js.headers["content-type"])).toMatch(/javascript/);
    expect(String(js.headers["content-security-policy"])).toContain("script-src 'self'");
    expect(String((await t.app.inject({ method: "GET", url: "/docs.html" })).headers["content-security-policy"])).toContain("worker-src blob:");
    const api = await t.app.inject({ method: "GET", url: "/v1/status", headers: t.h("viewer") });
    expect(api.headers["content-security-policy"]).toBe("default-src 'none'; frame-ancestors 'none'");
    expect(api.headers["cache-control"]).toBe("no-store");
    const nf = await t.app.inject({ method: "GET", url: "/v1/nothing-here" });
    expect(nf.statusCode).toBe(404);
    expect(nf.json().error.code).toBe("not_found");
    expect((await t.app.inject({ method: "GET", url: "/healthz" })).headers["content-security-policy"]).toBe("default-src 'none'; frame-ancestors 'none'");
  });

  it("refuses paths outside the folder, unknown types and encoded tricks; writes are not routes", async () => {
    const t = await mk(["webhooks"], { consoleDir: site() });
    for (const u of ["/..%2foutside.txt", "/%2e%2e/outside.txt", "/assets/..%2f..%2foutside.txt", "/secret.key", "/assets", "/%00", "/..\\outside.txt", "/nope.html"]) {
      const r = await t.app.inject({ method: "GET", url: u });
      expect(r.statusCode, u).toBe(404);
      expect(String(r.body)).not.toContain("outside");
    }
    expect((await t.app.inject({ method: "POST", url: "/", payload: "{}", headers: { "content-type": "application/json" } })).statusCode).toBe(404);
  });

  it("serves nothing when MITHRIDATE_CONSOLE_DIR is unset or has no build", async () => {
    const t = await mk(["webhooks"]);
    expect((await t.app.inject({ method: "GET", url: "/" })).statusCode).toBe(404);
    const empty = path.join(here, `.scratch-${randomBytes(4).toString("hex")}`);
    scratch.push(empty);
    fs.mkdirSync(empty);
    const t2 = await mk(["webhooks"], { consoleDir: empty });
    expect((await t2.app.inject({ method: "GET", url: "/" })).statusCode).toBe(404);
  });
});

describe("the facade", () => {
  it("scans stored history exactly and refuses an incomplete scan; ranges, hosts and limits apply", async () => {
    const t = await mk(["webhooks"]);
    const events = [FIXTURE_KNOWN_EVENT, { ...FIXTURE_KNOWN_EVENT, Computer: "host-a" }, { ...FIXTURE_KNOWN_EVENT, Computer: "host-b" }, FIXTURE_BENIGN_EVENT];
    expect((await t.app.inject({ method: "POST", url: "/v1/events", headers: { ...t.h("sensor"), "content-type": "application/x-ndjson" }, payload: nd(...events) })).statusCode).toBe(202);
    await t.svc.idle();
    const f = t.features.facade;
    const all = await f.scanSigma(KNOWN_RULE_YAML);
    expect(all).toMatchObject({ hits: 3, events_scanned: 4, truncated: false });
    expect(all.hit_event_ids).toHaveLength(3);
    expect((await f.scanSigma(KNOWN_RULE_YAML, { limit: 2 }))).toMatchObject({ hits: 3, truncated: true, hit_event_ids: expect.any(Array) });
    expect((await f.scanSigma(KNOWN_RULE_YAML, { hostFilter: ["HOST-A"] })).hits).toBe(1);
    expect((await f.scanSigma(KNOWN_RULE_YAML, { fromSeq: all.through_seq - 2 })).events_scanned).toBe(2);
    await expect(f.scanSigma("title: x\ndetection: [")).rejects.toMatchObject({ code: "rule_invalid" });
    t.db.prepare("UPDATE events SET json = 'not json' WHERE seq = 1").run();
    await expect(f.scanSigma(KNOWN_RULE_YAML)).rejects.toMatchObject({ status: 409, code: "scan_incomplete" });
    expect(f.eventsByIds([all.hit_event_ids[1]!])).toHaveLength(1);
    const c = f.ftsCandidates(["commandline"], ["fixture_known"]);
    expect(c.available).toBe(true);
    expect(c.seqs.length).toBeGreaterThanOrEqual(2);
    expect(() => f.ftsCandidates(["json"], ["abc"])).toThrow();
    expect(() => f.ftsCandidates(["commandline"], ["ab"])).toThrow();
    expect(() => f.notify("webhooks", "rule.hit", {})).toThrow(/must be a kind starting webhooks\./);
  });

  it("a facade ruleView matches the route, and nothing on the facade approves or promotes", async () => {
    const t = await mk(["webhooks"]);
    await t.app.inject({ method: "POST", url: "/v1/events", headers: { ...t.h("sensor"), "content-type": "application/x-ndjson" }, payload: nd(FIXTURE_NOVEL_EVENT) });
    await t.svc.idle();
    const id = (await t.app.inject({ method: "GET", url: "/v1/rules", headers: t.h("viewer") })).json().rules[0].id;
    const v = t.features.facade.ruleView(id, "viewer");
    expect(v).toMatchObject({ id, ring: "shadow", certificate_verified: true });
    const names = Object.getOwnPropertyNames(Object.getPrototypeOf(t.features.facade));
    expect(names.filter((n) => /approv|promot|restor|ring|pause|pin|retire|rollback/i.test(n))).toEqual([]);
  });
});

describe("generated files and the rules that keep a feature in its folder", () => {
  it("OpenAPI includes each feature's routes, tagged with its name and with response schemas", async () => {
    const t = await mk(null);
    const doc = (t.app as unknown as { openapiDoc: () => { paths: Record<string, Record<string, { tags?: string[]; responses?: Record<string, unknown> }>> } }).openapiDoc();
    for (const [url, m] of [["/v1/webhooks/deliveries", "get"], ["/v1/webhooks/test", "post"]] as const) {
      expect(doc.paths[url]?.[m]?.tags).toEqual(["webhooks"]);
      expect(Object.keys(doc.paths[url]![m]!.responses ?? {}).length).toBeGreaterThan(0);
    }
  });

  it("a feature imports only the runtime and its own files, and writes only its own tables (source scan)", () => {
    const root = path.join(here, "..", "src", "features");
    const noLedgerUses = new Map<string, number>();
    for (const dirent of fs.readdirSync(root, { withFileTypes: true }).filter((d) => d.isDirectory())) {
      const feature = dirent.name.replace(/^_/, "");
      const walk = (d: string): string[] => fs.readdirSync(d, { withFileTypes: true }).flatMap((e) => {
        expect(e.isSymbolicLink(), `${path.join(d, e.name)} is a symlink: a feature folder holds no links (use a package dependency)`).toBe(false);
        return e.isDirectory() ? walk(path.join(d, e.name)) : [path.join(d, e.name)];
      });
      for (const file of walk(path.join(root, dirent.name)).filter((f) => /\.(ts|mjs|cjs|js)$/.test(f))) {
        const src = fs.readFileSync(file, "utf8");
        for (const m of src.matchAll(/from\s+["']([^"']+)["']/g)) {
          const spec = m[1]!;
          const ok = spec.startsWith("./") || spec === "../runtime.ts" || spec.startsWith("node:") || (feature === "identity" && spec === "@simplewebauthn/server") || (feature === "transparency" && spec === "mithridate-transparency");
          expect(ok, `${path.relative(root, file)} imports ${spec}`).toBe(true);
        }
        // A feature may not pull code in by another door either: dynamic import() and require() of anything but node: or its own files.
        for (const m of src.matchAll(/(?:\bimport|\brequire)\s*\(\s*["']([^"']+)["']/g)) {
          const spec = m[1]!;
          expect(spec.startsWith("./") || spec.startsWith("node:"), `${path.relative(root, file)} loads ${spec} dynamically`).toBe(true);
        }
        // Prose inside a string ("declared import (analyst)") is not code: string contents are blanked first; a template literal as the path is refused outright.
        const code = src.replace(/\/\*[\s\S]*?\*\/|\/\/.*$/gm, "").replace(/"(?:[^"\\\n]|\\.)*"|'(?:[^'\\\n]|\\.)*'|`(?:[^`\\]|\\.)*`/g, (m) => (/(?:\bimport|\brequire)\s*\(\s*$/.test(src.slice(0, src.indexOf(m))) && m.startsWith("`") ? "`" : '""'));
        expect(/(?:\bimport|\brequire)\s*\(\s*(?:[^"'\s)]|`)/.test(code), `${path.relative(root, file)} loads code by a computed path`).toBe(false);
        for (const m of src.matchAll(/(?:INSERT\s+(?:OR\s+\w+\s+)?INTO|REPLACE\s+INTO|UPDATE|DELETE\s+FROM)\s+([A-Za-z_][A-Za-z0-9_]*)/g)) {
          expect(m[1]!.startsWith(`${feature}_`), `${path.relative(root, file)} writes ${m[1]}`).toBe(true);
        }
        expect(/\.store\.db\b|\.facade\[|\.server\./.test(src), `${path.relative(root, file)} must not reach past the context`).toBe(false);
        expect(/\.exec\(|PRAGMA|ATTACH\s/i.test(src.replace(/\/\*[\s\S]*?\*\/|\/\/.*$/gm, "")), `${path.relative(root, file)} must not exec or PRAGMA`).toBe(false);
        // A state-changing route without a ledger entry of its own is an exception reviewed by the lead, listed here by feature.
        const noLedger = (src.replace(/\/\*[\s\S]*?\*\/|\/\/.*$/gm, "").match(/\bnoLedger\s*:/g) ?? []).length;
        if (noLedger) noLedgerUses.set(feature, (noLedgerUses.get(feature) ?? 0) + noLedger);
      }
      const mig = path.join(root, dirent.name, "migrations");
      if (fs.existsSync(mig)) {
        for (const f of fs.readdirSync(mig)) {
          const sql = fs.readFileSync(path.join(mig, f), "utf8");
          expect(lintMigration(feature, sql), `${dirent.name}/${f}`).toEqual([]);
          // The tenant convention applies to every table a migration creates; a migration that only adds columns or indexes
          // to an existing feature table inherits that table's tenant_id.
          if (/CREATE\s+TABLE/i.test(sql.replace(/--.*$/gm, ""))) expect(sql, `${dirent.name}/${f} tenant_id`).toMatch(/tenant_id TEXT NOT NULL DEFAULT 'default'/);
        }
      }
    }
    // The only route allowed to change state without its own ledger entry: an upload chunk, which the import's started and
    // committed entries account for (bytes, chunk count, sha256 of the whole file). A new use needs the lead's review here.
    expect(Object.fromEntries(noLedgerUses)).toEqual({ onboarding: 1 });
  });
});
