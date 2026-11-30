/**
 * Contract test against the REAL engine (engine/src/index.ts through the adapter), the real baseline
 * (data/corpus/benign.*.jsonl), the real existing ruleset (data/rules/sigmahq, 1,193 rules) and one real
 * attack file (data/corpus/attacks/T1197__bitsadmin.jsonl). It walks ingest -> immune response -> shadow
 * -> canary -> signed approval -> enforce -> ledger verification, and proves that a hostile 32 KB
 * command line does not stall the server while it is analysed.
 */
import fs from "node:fs";
import path from "node:path";
import { createHash } from "node:crypto";
import { fileURLToPath, pathToFileURL } from "node:url";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { defaultEngineEntry } from "../src/engine-adapter.ts";
import { makeApp } from "./helpers.ts";
import { programOf } from "../src/service.ts";
import type { ProcEvent } from "../src/engine-adapter.ts";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..", "..");
const CORPUS = path.join(ROOT, "data", "corpus");
const RULES = path.join(ROOT, "data", "rules", "sigmahq");
const ATTACK = path.join(CORPUS, "attacks", "T1197__bitsadmin.jsonl");
const have = fs.existsSync(path.join(CORPUS, "benign.train.jsonl")) && fs.existsSync(RULES) && fs.existsSync(ATTACK) && fs.existsSync(defaultEngineEntry());

type T = Awaited<ReturnType<typeof makeApp>>;
let t: T;
let base: string;
const sha = (s: string) => createHash("sha256").update(s).digest("hex");

describe.skipIf(!have)("real engine contract", () => {
  beforeAll(async () => {
    t = await makeApp(
      { canaryHosts: ["win-dc-877"], canaryPercent: 0, canaryDwellS: 0, eventBudgetMs: 3000, analysisSpare: true, shadowMinEvents: 0, shadowMaxHits: 1_000_000 },
      { engineEntry: defaultEngineEntry(), source: { kind: "files", corpusDir: CORPUS, rulesDir: RULES } },
    );
    base = await t.app.listen({ port: 0, host: "127.0.0.1" });
  }, 120_000);
  afterAll(async () => {
    await t?.app.close();
  });

  it("loads the real baseline and ruleset in the workers", async () => {
    expect(t.svc.ready).toBe(true);
    const s = (await t.app.inject({ method: "GET", url: "/v1/status", headers: t.h("viewer") })).json();
    expect(s.baseline.existingRules).toBeGreaterThanOrEqual(1000);
    expect(s.baseline.benignEvents).toBeGreaterThan(1000);
    expect(s.baseline.holdoutEvents).toBeGreaterThan(1000);
  });

  it("T1197: ingest, shadow rule with a bound certificate, canary, signed approval, enforce, verified ledger", async () => {
    const body = fs.readFileSync(ATTACK, "utf8");
    const ing = await t.app.inject({ method: "POST", url: "/v1/events", headers: { ...t.h("sensor"), "content-type": "application/x-ndjson" }, payload: body });
    expect(ing.statusCode).toBe(202);
    const j = ing.json();
    expect(j.accepted).toBe(9);
    expect(j.dispositions.quarantined ?? 0).toBe(0);
    expect(j.dispositions.known).toBeGreaterThanOrEqual(1);
    await t.svc.idle(120_000);
    // The innate layer may or may not flag these events as novel (the engine's baseline decides). Either
    // way an analyst can hand the incident in; the engine then breeds for every event SigmaHQ misses.
    let resp = j.response_id ? (await t.app.inject({ method: "GET", url: `/v1/responses/${j.response_id}`, headers: t.h("viewer") })).json() : null;
    if (!resp || resp.verdict !== "shadow") {
      const ids = j.events.filter((e: { disposition: string }) => e.disposition !== "known").map((e: { id: string }) => e.id);
      expect(ids.length).toBeGreaterThanOrEqual(1);
      const rep = await t.app.inject({
        method: "POST", url: "/v1/responses", headers: { ...t.h("analyst"), "content-type": "application/json" },
        payload: JSON.stringify({ event_ids: ids, reason: "Analyst report: BITS jobs on the domain controller." }),
      });
      expect(rep.statusCode).toBe(202);
      await t.svc.idle(120_000);
      resp = (await t.app.inject({ method: "GET", url: `/v1/responses/${rep.json().response_id}`, headers: t.h("viewer") })).json();
      expect(resp.kind).toBe("reported");
    }
    expect(resp).toMatchObject({ status: "complete", verdict: "shadow" });
    const stream = await fetch(`${base}/v1/responses/${resp.id}/stream`, { headers: t.h("viewer") });
    const types = new Set([...(await stream.text()).matchAll(/^event: (\w+)$/gm)].map((m) => m[1]));
    for (const k of ["detected", "antigen", "candidate_born", "winner", "experiment", "certificate", "gate", "end"]) expect(types.has(k), k).toBe(true);

    const rule = (await t.app.inject({ method: "GET", url: `/v1/rules/${resp.rule_id}`, headers: t.h("analyst") })).json();
    expect(rule).toMatchObject({ ring: "shadow", certificate_verified: true, integrity: "ok" });
    expect(rule.certificate.body.rule.sha256).toBe(sha(t.db.prepare("SELECT yaml FROM rules WHERE id=?").get(rule.id)!.yaml as string));
    const pub = (await t.app.inject({ method: "GET", url: "/v1/keys/public" })).json();
    expect(rule.certificate.keyId).toBe(pub.key_id);
    const cv = (await t.app.inject({ method: "GET", url: `/v1/certificates/${rule.certificate_id}/verify`, headers: t.h("viewer") })).json();
    expect(cv).toMatchObject({ valid: true, bound_to_rule: true });

    const P = (role: "analyst" | "approver", action: string, b: object = {}) =>
      t.app.inject({ method: "POST", url: `/v1/rules/${rule.id}/${action}`, headers: { ...t.h(role), "content-type": "application/json" }, payload: JSON.stringify(b) });
    const canary = await P("analyst", "promote", { reason: "Shadow clean on the replayed incident." });
    expect(canary.json()).toMatchObject({ ring: "canary", canary_group: { hosts: ["win-dc-877"] } });
    const replayed = await t.app.inject({ method: "POST", url: "/v1/events", headers: { ...t.h("sensor"), "content-type": "application/x-ndjson" }, payload: body });
    const rings = replayed.json().events.flatMap((e: { bound_by: { rule_id: string; ring: string }[] }) => e.bound_by.filter((b) => b.rule_id === rule.id).map((b) => b.ring));
    expect(rings.length).toBeGreaterThanOrEqual(1);
    expect(new Set(rings)).toEqual(new Set(["canary"]));
    const approval = await P("approver", "approvals", { reason: "Canary on the DC group bound the replay; no benign hits.", ticket: "CHG-2026-1197" });
    expect(approval.statusCode).toBe(200);
    const tok = approval.json().approval;
    expect(tok).toMatchObject({ ruleId: rule.id, ruleSha256: rule.rule_sha256, certificateSha256: rule.certificate.bodySha256, ring: "enforce", approver: "fixture-approver" });
    const enforce = await P("analyst", "promote", { approval: tok });
    expect(enforce.statusCode).toBe(200);
    expect(enforce.json().ring).toBe("enforce");
    expect((await P("analyst", "promote", { approval: tok })).statusCode).toBe(409);

    const v = (await t.app.inject({ method: "GET", url: "/v1/ledger/verify", headers: t.h("viewer") })).json();
    expect(v.ok).toBe(true);
    expect(v.signed).toBe(v.entries);
    const kinds = t.svc.ledger!.page(0, 200).map((e) => e.kind);
    for (const k of ["events.ingest", "response.open", "rule.created", "response.complete", "rule.promote", "approval.issued"]) expect(kinds).toContain(k);
    const sigma = await t.app.inject({ method: "GET", url: `/v1/rules/${rule.id}/sigma`, headers: t.h("viewer") });
    expect(sha(sigma.body)).toBe(rule.certificate.body.rule.sha256);
  }, 180_000);

  it("a hostile 32 KB backslash command line does not stall /healthz while it is analysed", async () => {
    const prefix = "cmd.exe /c echo ";
    const hostile = { UtcTime: "2026-11-29 20:00:00.000", Image: "C:\\Windows\\System32\\cmd.exe", CommandLine: prefix + "\\".repeat(32_768 - prefix.length), ParentImage: "C:\\Windows\\explorer.exe", Computer: "win-dc-877.attackrange.local" };
    expect(hostile.CommandLine.length).toBe(32_768);
    const t0 = performance.now();
    const ing = fetch(`${base}/v1/events`, { method: "POST", headers: { ...t.h("sensor"), "content-type": "application/x-ndjson" }, body: JSON.stringify(hostile) });
    await new Promise((r) => setTimeout(r, 100));
    const lat: number[] = [];
    let pending = true;
    void ing.finally(() => { pending = false; });
    do {
      const h0 = performance.now();
      const h = await fetch(`${base}/healthz`);
      expect(h.status).toBe(200);
      lat.push(performance.now() - h0);
      await new Promise((r) => setTimeout(r, 50));
    } while (pending && lat.length < 200);
    const res = await ing;
    const elapsed = performance.now() - t0;
    expect(res.status).toBe(202);
    expect(Math.max(...lat)).toBeLessThan(200);
    const e = ((await res.json()) as { events: { disposition: string; findings: { pattern: string }[] }[] }).events[0]!;
    // Before the engine's linear-time matcher this event runs past the budget and is held; after it, it is analysed in time.
    if (elapsed >= 2900) {
      expect(e.disposition).toBe("quarantined");
      expect(e.findings.map((f) => f.pattern)).toContain("analysis-budget-exceeded");
    } else {
      expect(e.disposition).not.toBe("quarantined");
    }
    expect(elapsed).toBeLessThan(15_000);
    console.info(`hostile 32 KB event: ${Math.round(elapsed)} ms, disposition ${e.disposition}, /healthz max ${Math.round(Math.max(...lat))} ms over ${lat.length} probes`);
  }, 60_000);

  it("N1: a decoy and a payload in one incident: two groups, decoy rejected, payload shadow with its own rule, payload not deduplicated", async () => {
    const payload = fs.readFileSync(path.join(CORPUS, "attacks", "T1053.005__schtasks-create.jsonl"), "utf8").trim().split("\n").map((l) => JSON.parse(l)).find((e: { id: string }) => e.id === "3ba7172a82276915");
    const decoy = { UtcTime: "2026-11-30 01:00:00.000", Computer: payload.Computer, Image: "C:\\Users\\Public\\Libraries\\q7x9zk2.exe", CommandLine: "C:\\Users\\Public\\Libraries\\q7x9zk2.exe --u=https://198.51.100.7:8443/a/b?c=ZXhwbG9pdA== /z 0x7ffe -k qq", ParentImage: "C:\\Windows\\System32\\spoolsv.exe", OriginalFileName: "xmrig.exe" };
    const H = (role: "sensor" | "analyst" | "viewer") => ({ ...t.h(role), "content-type": "application/x-ndjson" });
    // Stored first with the response queue closed (so ingest opens no per-program response), then handed
    // in as ONE incident, so the engine sees both events in one respond() stream.
    const cfg = t.cfg as { maxQueuedResponses: number };
    const cap = cfg.maxQueuedResponses;
    cfg.maxQueuedResponses = 0;
    const ing = (await t.app.inject({ method: "POST", url: "/v1/events", headers: H("analyst"), payload: [decoy, payload].map((e) => JSON.stringify(e)).join("\n") })).json();
    const [decoyId, payloadId] = ing.events.map((e: { id: string }) => e.id);
    expect(ing.events.map((e: { disposition: string }) => e.disposition)).toEqual(["novel_deferred", "novel_deferred"]);
    t.db.prepare("UPDATE events SET disposition='novel' WHERE id IN (?, ?)").run(decoyId, payloadId);
    cfg.maxQueuedResponses = cap;
    const rep = await t.app.inject({ method: "POST", url: "/v1/responses", headers: { ...t.h("analyst"), "content-type": "application/json" }, payload: JSON.stringify({ event_ids: [decoyId, payloadId], reason: "Decoy and payload from one host, one incident." }) });
    expect(rep.statusCode).toBe(202);
    const rid = rep.json().response_id;
    await t.svc.idle(240_000);
    const gates = (t.db.prepare("SELECT json FROM response_events WHERE response_id=? AND type='gate'").all(rid) as { json: string }[]).map((r) => JSON.parse(r.json) as { group?: number; verdict: string });
    const done = t.svc.ledger!.page(0, 5000).find((e) => e.kind === "response.complete" && (e.data as { target: string }).target === rid)!;
    const coverage = (done.data as { coverage: { event_id: string; group: number | null; verdict: string; bound_by: string[] }[] }).coverage;
    const groupOf = (id: string) => coverage.find((c) => c.event_id === id)?.group;
    expect(new Set(gates.map((g) => g.group ?? 0)).size).toBe(2);
    expect(gates.find((g) => (g.group ?? 0) === groupOf(decoyId))?.verdict).toBe("reject");
    expect(gates.find((g) => (g.group ?? 0) === groupOf(payloadId))?.verdict).toBe("shadow");
    const resp = (await t.app.inject({ method: "GET", url: `/v1/responses/${rid}`, headers: t.h("viewer") })).json();
    expect(resp.rule_ids).toHaveLength(1);
    const ruleId = resp.rule_ids[0];
    expect((await t.app.inject({ method: "GET", url: `/v1/rules/${ruleId}`, headers: t.h("viewer") })).json().certificate_verified).toBe(true);
    // The certificate states where self came from (engine 0.4.0, body.corpus.self).
    const cert = (await t.app.inject({ method: "GET", url: `/v1/rules/${ruleId}`, headers: t.h("viewer") })).json().certificate;
    expect(String(cert.body.corpus?.self?.provenance ?? "")).toMatch(/benign\.train\.jsonl .* sha256 [0-9a-f]{64}/);
    // boundBy names the engine's own rule id (the service's id is derived from the rule text).
    expect(coverage.find((c) => c.event_id === payloadId)?.bound_by).toHaveLength(1);
    expect(coverage.find((c) => c.event_id === decoyId)?.bound_by).toEqual([]);
    // The payload runs again: bound by its own rule, not deduplicated into a dead response.
    const again = (await t.app.inject({ method: "POST", url: "/v1/events", headers: H("sensor"), payload: JSON.stringify(payload) })).json();
    expect(again.events[0].bound_by.map((b: { rule_id: string }) => b.rule_id)).toContain(ruleId);
    // The decoy is not deduplicated against this response (re-queued once, its own response).
    const d = (await t.app.inject({ method: "GET", url: `/v1/events/${decoyId}`, headers: t.h("viewer") })).json();
    expect(d.response_id).not.toBe(rid);
  }, 600_000);

  it("P3-11: the service and the engine use one program identity", () => {
    const eng = t.svc.engine!;
    if (!eng.programIdentity) return; // engine before 0.4.1: the service's copy is used
    const cases = [
      { Image: "C:\\Windows\\System32\\schtasks.exe", OriginalFileName: "-" },
      { Image: " C:\\Tools\\a.exe ", OriginalFileName: "  " },
      { Image: "C:\\x\\renamed.exe", OriginalFileName: " SCHTASKS.EXE " },
      { Image: "/usr/bin/curl" },
      { Image: '"C:\\Program Files\\App\\Tool.EXE"', OriginalFileName: "-" },
      { Image: "", OriginalFileName: "" },
    ] as unknown as ProcEvent[];
    for (const e of cases) {
      expect(programOf(e, eng)).toBe(eng.programIdentity(e));
      expect(programOf(e)).toBe(eng.programIdentity(e));
    }
  });

  it("P4-5: the engine's relatedness classifies a replayed variant of the seed as the attack, a different program as not", () => {
    const eng = t.svc.engine!;
    expect(typeof eng.relatedness).toBe("function");
    const seed = JSON.parse(fs.readFileSync(ATTACK, "utf8").trim().split("\n")[0]!) as ProcEvent;
    const variant = { ...seed, CommandLine: String(seed.CommandLine).toUpperCase().replace(/ /g, "  "), Computer: "ws-other" } as ProcEvent;
    expect(eng.relatedness!(seed, variant).related).toBe(true);
    const other = { ...seed, Image: "C:\\Windows\\notepad.exe", OriginalFileName: "NOTEPAD.EXE", CommandLine: "notepad.exe report.txt" } as ProcEvent;
    expect(eng.relatedness!(seed, other).related).toBe(false);
  });

  it("dashboard reads: settings carry the engine's gate; summary timings come from the responses table", async () => {
    const eng = (await import(pathToFileURL(defaultEngineEntry()).href)) as { DEFAULT_GATE: Record<string, unknown> };
    const st = await t.app.inject({ method: "GET", url: "/v1/settings", headers: t.h("viewer") });
    expect(st.statusCode).toBe(200);
    expect(st.json().gate).toMatchObject(eng.DEFAULT_GATE);
    expect(st.json().canary.hosts_count).toBe(1);
    expect(st.json().canary.hosts).toBeUndefined();
    const sum = (await t.app.inject({ method: "GET", url: "/v1/stats/summary", headers: t.h("viewer") })).json();
    const n = (t.db.prepare("SELECT COUNT(*) c FROM rules r JOIN responses s ON s.id=r.response_id").get() as { c: number }).c;
    expect(sum.incident_to_shadow_s.n).toBe(n);
    if (n) expect(sum.incident_to_shadow_s.median).toBeGreaterThanOrEqual(0);
    expect(sum.ledger.chain.ok).toBe(true);
    expect(sum.events.total).toBe((t.db.prepare("SELECT COUNT(*) c FROM events").get() as { c: number }).c);
  });
});
