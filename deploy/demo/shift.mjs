// The sandbox's "mid-shift SOC": a fictional organisation (Example Corp, corp.example) whose analysts have been at work for hours.
//
// Everything here goes through the product's own doors: recorded telemetry from data/corpus replayed by the real sensor CLI, and
// ordinary API calls made as the four demo people (alice, bob, carol, dana). Nothing is written to the database and no alert is
// invented. The only things this file changes about a recording are two fields, so one lab recording can stand for a company:
//   Computer  -> a fictional host of corp.example (the tables below; deterministic, listed in deploy/demo/README.md)
//   UtcTime   -> the same instants moved to the last few hours (a block shift per recording; see retime())
// Every other field is exactly as recorded.
import fs from "node:fs";
import path from "node:path";

export const DOMAIN = "corp.example";

/** Collectors, one per site. The first two are the demo's original pair (the canary group's sensors). */
export const SITES = [
  { label: "demo-sensor", site: "hq" },
  { label: "demo-sensor-branch", site: "branch" },
  { label: "sensor-finance-floor", site: "fin" },
  { label: "sensor-people-and-sales", site: "people" },
  { label: "sensor-datacenter", site: "dc" },
  { label: "sensor-engineering", site: "eng" },
];
const siteOfHost = (h) => (/^(fin|acc)-/.test(h) ? "fin" : /^hr-/.test(h) ? "people" : /^(sales|mkt)-/.test(h) ? "branch" : /^srv-dc/.test(h) ? "hq" : /^srv-/.test(h) ? "dc" : /^eng-/.test(h) ? "eng" : "hq");

/** The hosts that stand for the canary group (the walkthrough's rules go through canary on these). Short names, as the service compares them. */
export const CANARY_HOSTS = ["srv-dc-01", "mkt-lt-011", "hr-lt-022"];

/** Benign baselines: each corpus host's events, in blocks of BLOCK lines, belong to one of two fictional hosts of a department. */
const BENIGN_HOSTS = { Agamemnon: ["acc-ws-003", "acc-ws-004"], "DESKTOP-A8CALR3": ["sales-lt-017", "sales-lt-018"], "DESKTOP-6D0DBMB": ["eng-ws-052", "eng-ws-053"], "evtx-PC": ["it-ws-008", "srv-print-01"] };
const BLOCK = 150;

/**
 * The attack recordings used, in the order replayed. `hosts` lists the fictional host for each distinct Computer value of the
 * recording, in order of first appearance. `at` is minutes before the start of the run at which the recording begins.
 */
export const ATTACKS = [
  { id: "bits", file: "T1197__bitsadmin", hosts: ["srv-dc-01"], at: 330 },
  { id: "regsvr32", file: "T1218.010__regsvr32-scrobj", hosts: ["mkt-lt-011", "mkt-lt-012"], at: 290 },
  { id: "fodhelper", file: "T1548.002__uac-bypass-fodhelper-eventvwr", hosts: ["hr-lt-022"], at: 262 },
  { id: "schtasks", file: "T1053.005__schtasks-create", hosts: ["eng-ws-031"], at: 240 },
  { id: "psenc", file: "T1059.001__encoded-hidden-powershell", hosts: ["fin-ws-014"], at: 215 },
  { id: "lsass", file: "T1003.001__lsass-dump", hosts: ["srv-db-02", "srv-db-03"], at: 190 },
  { id: "defender", file: "T1562.001__defender-disable-atomics", hosts: ["fin-ws-009", "srv-app-03"], at: 160 },
  { id: "mshta", file: "T1218.005__mshta", hosts: ["sales-lt-040", "sales-lt-041"], at: 140 },
  { id: "rundll32", file: "T1218.011__rundll32-mshtml-and-dll", hosts: ["eng-ws-044", "eng-ws-045", "eng-ws-046"], at: 118 },
  { id: "wmic", file: "T1047__wmic-atomics", hosts: ["srv-app-01"], at: 96 },
  { id: "shadow", file: "T1490__shadow-copy-delete", hosts: ["srv-file-01"], at: 74 },
  { id: "certutil", file: "T1105__certutil-urlcache", hosts: ["fin-ws-021", "srv-web-01"], at: 55 },
  { id: "wevtutil", file: "T1070.001__wevtutil-clear", hosts: ["srv-db-02"], at: 38 },
  { id: "decode", file: "T1140__certutil-decode", hosts: ["fin-ws-021"], at: 30 },
  { id: "renamed", file: "T1036.003__renamed-system-binary", hosts: ["hr-lt-030"], at: 22 },
  // The same techniques again on other machines, after the rules from the incidents above are live (the second wave).
  { id: "bits2", file: "T1197__otrf-bitsadmin-download", hosts: ["fin-ws-021"], at: 19 },
  { id: "bits3", file: "T1197__bitsadmin", hosts: ["eng-ws-044"], at: 18 },
  { id: "bits4", file: "T1197__bitsadmin", hosts: ["srv-app-01"], at: 17 },
  { id: "bits5", file: "T1197__bitsadmin", hosts: ["fin-ws-014"], at: 16 },
  { id: "bits6", file: "T1197__bitsadmin", hosts: ["srv-file-01"], at: 15 },
  { id: "bits7", file: "T1197__bitsadmin", hosts: ["acc-ws-003"], at: 14 },
  { id: "bits8", file: "T1197__bitsadmin", hosts: ["srv-web-01"], at: 13 },
  { id: "fod2", file: "T1548.002__otrf-fodhelper", hosts: ["fin-ws-014"], at: 12 },
  { id: "fod3", file: "T1548.002__uac-bypass-fodhelper-eventvwr", hosts: ["eng-ws-031"], at: 11 },
  { id: "fod4", file: "T1548.002__uac-bypass-fodhelper-eventvwr", hosts: ["eng-ws-044"], at: 10 },
  { id: "fod5", file: "T1548.002__uac-bypass-fodhelper-eventvwr", hosts: ["srv-app-01"], at: 9 },
  { id: "fod6", file: "T1548.002__uac-bypass-fodhelper-eventvwr", hosts: ["hr-lt-030"], at: 8 },
  { id: "reg2", file: "T1218.010__regsvr32-scrobj", hosts: ["hr-lt-022", "hr-lt-030"], at: 7 },
  { id: "reg3", file: "T1218.010__regsvr32-scrobj", hosts: ["fin-ws-021", "sales-lt-040"], at: 6 },
  { id: "reg4", file: "T1218.010__regsvr32-scrobj", hosts: ["eng-ws-044", "eng-ws-045"], at: 5 },
  { id: "sch2", file: "T1053.005__schtasks-create", hosts: ["srv-app-01"], at: 4 },
  { id: "sch3", file: "T1053.005__schtasks-create", hosts: ["fin-ws-014"], at: 3 },
  { id: "sch4", file: "T1053.005__schtasks-create", hosts: ["srv-db-03"], at: 2 },
  { id: "sch5", file: "T1053.005__otrf-empire-schtasks", hosts: ["eng-ws-046"], at: 1 },
];
const BY_ID = Object.fromEntries(ATTACKS.map((a) => [a.id, a]));

const pad = (n, w = 2) => String(n).padStart(w, "0");
function fmt(ms) {
  const d = new Date(ms);
  return `${d.getUTCFullYear()}-${pad(d.getUTCMonth() + 1)}-${pad(d.getUTCDate())} ${pad(d.getUTCHours())}:${pad(d.getUTCMinutes())}:${pad(d.getUTCSeconds())}.${pad(d.getUTCMilliseconds(), 3)}`;
}
const parseTime = (s) => Date.parse(`${String(s).replace(" ", "T")}Z`);
const fq = (h) => `${h.toUpperCase()}.${DOMAIN}`;

/**
 * A recording moved into the shift: every distinct Computer value becomes one segment with its own fictional host. A segment keeps the
 * recorded gaps between its events and starts at `startMs` (plus 7 minutes per further segment). A segment that spans more than 25
 * minutes in the recording (two lab runs joined in one file, days apart) is compressed to 25 minutes. Order and content are untouched.
 */
export function retime(lines, hosts, startMs, fallback = "srv-misc") {
  const events = lines.map((l) => JSON.parse(l));
  const order = [];
  for (const e of events) if (!order.includes(e.Computer)) order.push(e.Computer);
  const seg = new Map(order.map((c, i) => {
    const mine = events.filter((e) => e.Computer === c).map((e) => parseTime(e.UtcTime));
    const t0 = Math.min(...mine); const span = Math.max(...mine) - t0;
    return [c, { host: hosts[i] ?? `${fallback}-${pad(i + 1)}`, t0, scale: span > 25 * 60_000 ? (25 * 60_000) / span : 1, start: startMs + i * 7 * 60_000 }];
  }));
  return events.map((e) => {
    const s = seg.get(e.Computer);
    const out = { ...e, Computer: fq(s.host), UtcTime: fmt(Math.round(s.start + (parseTime(e.UtcTime) - s.t0) * s.scale)) };
    return JSON.stringify(out);
  });
}

/**
 * Normal activity: `items` are { line, t } (a corpus line and the instant it is moved to). Each corpus host's events, in blocks of BLOCK
 * lines, belong to one of two fictional hosts of a department. Order and content are untouched.
 */
export function retimeBenign(items) {
  const count = new Map();
  return items.map(({ line, t }) => {
    const e = JSON.parse(line);
    const n = count.get(e.Computer) ?? 0; count.set(e.Computer, n + 1);
    const pool = BENIGN_HOSTS[e.Computer] ?? ["it-ws-099"];
    const host = pool[Math.floor(n / BLOCK) % pool.length];
    return { host, line: JSON.stringify({ ...e, Computer: fq(host), UtcTime: fmt(t) }) };
  });
}

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

/** One demo person with a real session (demo mode: switched, not signed in). Every call is the same HTTP the console makes. */
export function makePerson(base, name, origin) {
  let cookie = ""; let csrf = "";
  async function login() {
    let r;
    for (let i = 0; i < 40; i++) { // the identity feature seeds the demo people as it loads: ask again for a few seconds
      r = await fetch(`${base}/v1/auth/demo`, { method: "POST", headers: { "content-type": "application/json", origin }, body: JSON.stringify({ person: `${name}@soc.example` }) });
      if (r.ok || (r.status !== 403 && r.status !== 404 && r.status !== 503)) break;
      await sleep(500);
    }
    if (!r.ok) throw new Error(`${name} could not start a session: ${r.status}`);
    cookie = r.headers.get("set-cookie").split(";")[0]; csrf = (await r.json()).csrf;
  }
  async function call(method, url, body, headers = {}, tries = 0) {
    if (!cookie) await login();
    const r = await fetch(`${base}${url}`, { method, headers: { cookie, origin, "x-csrf": csrf, "content-type": "application/json", ...headers }, ...(body === undefined ? {} : { body: JSON.stringify(body) }) });
    if (r.status === 429 && tries < 8) { await sleep(Math.min(30, Number(r.headers.get("retry-after") ?? "2")) * 1000); return call(method, url, body, headers, tries + 1); }
    if (r.status === 401 && tries < 1) { cookie = ""; return call(method, url, body, headers, tries + 1); }
    const text = await r.text();
    let json = null; try { json = JSON.parse(text); } catch { /* not JSON */ }
    return { status: r.status, ok: r.ok, body: json ?? text };
  }
  /** A demo-mode step-up: the service's own challenge and its single-use token, bound to the action and the rule. */
  async function stepup(action, target) {
    const o = await call("POST", "/v1/auth/stepup/options", { action, target });
    if (!o.ok) throw new Error(`step-up options refused for ${name}: ${o.body?.error?.message}`);
    const v = await call("POST", "/v1/auth/stepup/verify", { challenge_id: o.body.challenge_id, demo: true });
    if (!v.ok) throw new Error(`step-up refused for ${name}: ${v.body?.error?.message}`);
    return v.body.stepup_token;
  }
  return { name, call, stepup, get: (u) => call("GET", u), post: (u, b) => call("POST", u, b ?? {}), patch: (u, b) => call("PATCH", u, b), put: (u, b) => call("PUT", u, b) };
}

/**
 * The shift. `o`: { say, root, tmp, port, replay(file, rate, keyFile), keyFiles: {label: path}, viewer: (path)=>Promise<json>, benignN, stopping() }
 */
export async function runShift(o) {
  const { say, root, tmp, port } = o;
  const base = `http://127.0.0.1:${port}`;
  const t0 = Date.now();
  const mins = (m) => t0 - m * 60_000;
  const [alice, bob, carol, dana] = ["alice", "bob", "carol", "dana"].map((n) => makePerson(base, n, o.origin));
  const keyFor = (host) => o.keyFiles[SITES.find((s) => s.site === siteOfHost(host)).label];
  const attackLines = (a) => fs.readFileSync(path.join(root, "data", "corpus", "attacks", `${a.file}.jsonl`), "utf8").split("\n").filter(Boolean);
  const tag = (s) => say(`[shift ${((Date.now() - t0) / 1000).toFixed(0)}s] ${s}`);
  const viewer = (u) => o.viewer(u);

  // The organisation's asset list: which hosts matter more (an admin sets it, so urgency reflects it).
  const assets = await dana.put("/v1/alerts/assets", { assets: [
    { glob: "srv-dc-*", level: 4 }, { glob: "srv-db-*", level: 4 }, { glob: "srv-file-*", level: 3 }, { glob: "srv-app-*", level: 3 }, { glob: "srv-web-*", level: 3 },
    { glob: "fin-ws-*", level: 3 }, { glob: "hr-lt-*", level: 3 }, { glob: "acc-ws-*", level: 3 }, { glob: "sales-lt-*", level: 1 }, { glob: "mkt-lt-*", level: 1 },
  ] });
  tag(assets.ok ? "Host criticality set by dana@soc.example." : `Host criticality refused: ${assets.body?.error?.message}`);

  // ---- normal activity, spread over the shift, each host through its site's collector ----------------------------------------
  const train = fs.readFileSync(path.join(root, "data", "corpus", "benign.train.jsonl"), "utf8").split("\n").filter(Boolean);
  /** Every `step`-th line of the corpus, so every corpus host is represented (the file is grouped by host), spread over the shift. */
  const total = o.benignN + o.shadowN;
  const sample = Array.from({ length: total }, (_, i) => ({ line: train[Math.floor((i * train.length) / total)], t: Math.round(mins(360) + (i * (340 * 60_000)) / total) }));
  const share = o.benignN / total;
  const firstPart = sample.filter((_, i) => Math.floor((i + 1) * share) > Math.floor(i * share));
  const secondPart = sample.filter((_, i) => Math.floor((i + 1) * share) <= Math.floor(i * share));
  async function benign(name, items) {
    const slice = retimeBenign(items);
    const groups = new Map();
    for (const r of slice) { const label = SITES.find((s) => s.site === siteOfHost(r.host)).label; groups.set(label, [...(groups.get(label) ?? []), r.line]); }
    for (const [label, ls] of groups) {
      const f = path.join(tmp, `benign.${name}.${label}.jsonl`);
      fs.writeFileSync(f, ls.join("\n") + "\n");
      await o.replay(f, 250, o.keyFiles[label]);
    }
    tag(`${slice.length} normal events replayed through ${groups.size} collectors, ${new Set(slice.map((r) => r.host)).size} hosts.`);
  }
  // The collectors replay recordings whose events carry earlier times, so ingest lag is hours: the lag limit is set for that (an admin
  // change, in the ledger), and each collector then keeps sending a current event, as a live sensor does while its host is working.
  const health = await dana.put("/v1/health/thresholds", { lag_p95_s: 43200 });
  tag(health.ok ? "Health limits set by dana@soc.example." : `Health limits refused: ${health.body?.error?.message}`);
  const BEAT_HOSTS = { hq: "it-ws-008", branch: "sales-lt-017", fin: "acc-ws-003", people: "hr-lt-050", dc: "srv-print-01", eng: "eng-ws-052" };
  // Heartbeat lines are ordinary program starts (browsers, editor, .NET runtime), so no rule has any reason to touch them.
  const beatPool = train.filter((l) => /^(chrome|msedge|firefox|code|mscorsvw|taskhostw)\.exe$/i.test(String(JSON.parse(l).Image ?? "").split("\\").pop()));
  let beat = 0;
  const startBeat = () => (async () => {
    while (!o.stopping()) {
      for (const s of SITES) {
        if (o.stopping()) return;
        const e = JSON.parse(beatPool[(beat * 97 + 13) % beatPool.length]); beat++;
        const f = path.join(tmp, `beat.${s.label}.jsonl`);
        fs.writeFileSync(f, JSON.stringify({ ...e, Computer: fq(BEAT_HOSTS[s.site]), UtcTime: fmt(Date.now() - 1500) }) + "\n");
        await o.replay(f, 50, o.keyFiles[s.label]).catch(() => {});
      }
      await sleep(15_000);
    }
  })();
  await benign("a", firstPart);

  /** Replays one recording as its fictional hosts through the site collectors; returns the ids of events nothing caught. */
  async function attack(id) {
    const a = BY_ID[id];
    const lines = retime(attackLines(a), a.hosts, mins(a.at));
    const hosts = [...new Set(lines.map((l) => JSON.parse(l).Computer))];
    const f = path.join(tmp, `attack.${id}.jsonl`);
    fs.writeFileSync(f, lines.join("\n") + "\n");
    const r = await o.replay(f, 50, keyFor(a.hosts[0]));
    const evs = (await viewer(`/v1/events?limit=${lines.length}`)).events ?? [];
    const missed = evs.filter((e) => e.disposition === "self" && !e.response_id).map((e) => e.id);
    tag(`${a.file}: ${lines.length} events on ${hosts.map((h) => h.split(".")[0]).join(", ")}; ${missed.length} not caught by the existing rules. ${r.out.split("\n").slice(-1)[0] ?? ""}`.slice(0, 260));
    return missed;
  }
  async function waitResponse(rid) {
    const end = Date.now() + 120_000;
    let r = null;
    while (Date.now() < end && !o.stopping()) {
      r = await viewer(`/v1/responses/${rid}`);
      if (r.status === "complete" || r.status === "failed") break;
      await sleep(1000);
    }
    return r;
  }
  async function handIn(id, missed, reason) {
    if (!missed.length) { tag(`${id}: nothing to hand in.`); return null; }
    const r = await alice.post("/v1/responses", { event_ids: missed.slice(0, 25), reason });
    if (!r.ok) { tag(`${id}: hand-in refused: ${r.body?.error?.message}`); return null; }
    const resp = await waitResponse(r.body.response_id);
    tag(`alice@soc.example handed in ${Math.min(25, missed.length)} events as an incident (${r.body.response_id}); ${resp?.status}, rules: ${(resp?.rule_ids ?? []).join(", ") || "none"}.`);
    return { rid: r.body.response_id, rules: resp?.rule_ids ?? [] };
  }

  // ---- the day: the first wave of attacks, and what the analyst hands in ----------------------------------------------------
  const inc = {};
  for (const id of ["bits", "regsvr32", "fodhelper", "schtasks"]) {
    const missed = await attack(id);
    inc[id] = await handIn(id, missed, {
      bits: "Analyst report: BITS jobs on the domain controller that no rule caught.",
      regsvr32: "Analyst report: regsvr32 loading a remote scriptlet on the marketing laptops, no rule fired.",
      fodhelper: "Analyst report: UAC bypass through fodhelper and eventvwr on an HR laptop.",
      schtasks: "Analyst report: a scheduled task created from a script on an engineering workstation.",
    }[id]);
  }
  for (const id of ["psenc", "lsass", "defender", "mshta", "rundll32", "wmic", "shadow", "certutil", "wevtutil", "decode", "renamed"]) await attack(id);
  // More normal activity past the new shadow rules, so the rules have something to be measured on outside their seed incidents.
  await benign("b", secondPart);

  // ---- rules: through the rings, the way a real shift would -----------------------------------------------------------------
  const step = async (what, p) => { const r = await p; if (!r.ok) tag(`${what}: refused (${r.status}) ${r.body?.error?.message ?? ""}`.slice(0, 240)); return r; };
  const canary = async (id, reason) => (await step(`canary ${id}`, alice.post(`/v1/rules/${id}/promote`, { target: "canary", reason }))).ok;
  /** The two-person gate: one approver issues the approval (step-up), a person presents it and the rule moves to enforce (step-up). */
  async function enforce(id, issuer, presenter, ticket, reason) {
    const t1 = await issuer.stepup("approval.issue", id);
    const ap = await step(`approval ${id}`, issuer.call("POST", `/v1/rules/${id}/approvals`, { reason, ticket }, { "x-stepup": t1 }));
    if (!ap.ok) return false;
    const t2 = await presenter.stepup("rule.enforce", id);
    return (await step(`enforce ${id}`, presenter.call("POST", `/v1/rules/${id}/promote`, { target: "enforce", reason: `Approved by ${issuer.name}@soc.example after canary review (${ticket}).`, approval: ap.body.approval }, { "x-stepup": t2 }))).ok;
  }
  async function severity(who, id, level, reason) {
    const t = await who.stepup("library.severity", id);
    await step(`severity ${id}`, who.call("POST", `/v1/library/rules/${id}/severity`, { level, reason }, { "x-stepup": t }));
  }
  const R = (k) => inc[k]?.rules ?? [];
  const canaryOk = [];
  for (const [k, why] of [["bits", "Seed incident: BITS transfers abusing bitsadmin on the domain controller."], ["regsvr32", "Seed incident: regsvr32 scriptlet loads on the marketing laptops."], ["fodhelper", "Seed incident: fodhelper UAC bypass on an HR laptop."]]) {
    for (const id of R(k)) if (await canary(id, `${why} Shadow evidence reviewed; moving to canary.`)) canaryOk.push(id);
  }
  tag(`${canaryOk.length} rules are in canary (alice@soc.example).`);
  const enforced = [];
  const go = async (id, a, b, ticket, why) => { if (id && canaryOk.includes(id) && (await enforce(id, a, b, ticket, why))) enforced.push(id); };
  // bob approves and carol presents it (two different people besides the analyst); the others are approved and enforced by one approver each.
  await go(R("bits")[0], bob, carol, "CHG-4821", "Canary hits are the incident's own behaviour on the domain controller; enforcing blocks BITS abuse.");
  await go(R("bits")[1], bob, bob, "CHG-4822", "Same incident, second behaviour; no canary hits outside it.");
  await go(R("bits")[2], carol, carol, "CHG-4823", "Reviewed the certificate and the canary hits; enforcing.");
  await go(R("bits")[3], carol, bob, "CHG-4824", "Third BITS behaviour from the incident; evidence and holdout bound reviewed.");
  await go(R("regsvr32")[0], carol, bob, "CHG-4830", "Scriptlet load from regsvr32 is not used by our software; enforcing.");
  await go(R("regsvr32")[1], bob, bob, "CHG-4831", "Second regsvr32 behaviour from the same incident; enforcing.");
  await go(R("fodhelper")[0], bob, bob, "CHG-4837", "UAC bypass through fodhelper has no business use here; enforcing.");
  for (const id of R("schtasks").slice(0, 3)) if (await canary(id, "Seed incident: scheduled tasks created from scripts on an engineering workstation. Shadow evidence reviewed; moving to canary.")) canaryOk.push(id);
  await go(R("schtasks")[0], bob, carol, "CHG-4845", "Scheduled-task creation from a script host is rare here; enforcing.");
  tag(`${enforced.length} rules are in enforce after two-person approval; ${canaryOk.filter((id) => !enforced.includes(id)).length} wait in canary for an approver.`);
  // Severity set by approvers for the alerts these rules make (a Sigma level is the default; an override is a real, ledgered decision).
  if (enforced[0]) await severity(bob, enforced[0], "critical", "BITS transfers on a domain controller are an exfiltration or staging channel.");
  if (enforced[7]) await severity(bob, enforced[7], "low", "Scheduled tasks from a script host are common in build tooling; low until reviewed.");
  if (enforced[1]) await severity(carol, enforced[1], "high", "Second BITS behaviour from the same incident: high until reviewed.");
  if (enforced[4]) await severity(bob, enforced[4], "high", "Scriptlet execution is a common initial-access step.");
  if (enforced[6]) await severity(carol, enforced[6], "low", "UAC bypass alone is noisy on admin laptops; low until combined with other signals.");

  // ---- correlation rules over the new rules' hits: one goes active through two people, one stays in shadow, one is a draft ---------------
  const cy = (n, title, desc, level, body) => `title: ${title}\nid: 6c1d2a10-0000-4000-8000-00000000c00${n}\nstatus: experimental\ndescription: ${desc}\nlevel: ${level}\ncorrelation:\n${body}`;
  const corrRules = [
    ["BITS transfer then UAC bypass on one host", cy(1, "BITS transfer then UAC bypass on one host", "A BITS transfer and a UAC bypass on the same host within two hours.", "high", `  type: temporal\n  rules:\n    - ${R("bits")[0]}\n    - ${R("fodhelper")[0]}\n  group-by:\n    - host\n  timespan: 2h\n`), "active"],
    ["Repeated BITS behaviour on one host", cy(2, "Repeated BITS behaviour on one host", "The same BITS rule firing twice on one host within an hour.", "medium", `  type: event_count\n  rules:\n    - ${R("bits")[1]}\n  group-by:\n    - host\n  timespan: 1h\n  condition:\n    gte: 2\n`), "shadow"],
    ["Scriptlet load followed by a scheduled task", cy(3, "Scriptlet load followed by a scheduled task", "regsvr32 scriptlet behaviour and then a scheduled task on the same host.", "high", `  type: temporal_ordered\n  rules:\n    - ${R("regsvr32")[0]}\n    - ${R("schtasks")[0]}\n  group-by:\n    - host\n  timespan: 90m\n`), "draft"],
  ];
  for (const [title, yaml, want] of corrRules) {
    if (R("bits").length < 2 || R("fodhelper").length < 1 || R("regsvr32").length < 1 || R("schtasks").length < 1) break;
    const c = await step(`correlation ${title}`, alice.post("/v1/correlations", { yaml }));
    if (!c.ok || want === "draft") continue;
    const cid = c.body.id;
    await step("correlation test", alice.post(`/v1/correlations/${cid}/test`, {}));
    const end = Date.now() + 60_000;
    while (Date.now() < end && !o.stopping()) { const g = await viewer(`/v1/correlations/${cid}`); if (g.tested && g.tested.status !== "queued" && g.tested.status !== "running") break; await sleep(700); }
    const sh = await step("correlation shadow", alice.post(`/v1/correlations/${cid}/promote`, { target: "shadow", reason: "History test is quiet and the rule reads as intended; running it in shadow." }));
    if (!sh.ok || want !== "active") continue;
    const t1 = await bob.stepup("correlation.approve", cid);
    await step("correlation approval", bob.call("POST", `/v1/correlations/${cid}/approvals`, { reason: "Reviewed the history test: it fires only where both behaviours really happened." }, { "x-stepup": t1 }));
    const t2 = await carol.stepup("correlation.activate", cid);
    const act = await step("correlation active", carol.call("POST", `/v1/correlations/${cid}/promote`, { target: "active", reason: "Second person, second look: activating." }, { "x-stepup": t2 }));
    if (act.ok) tag(`Correlation rule "${title}" is active (alice shadow, bob approved, carol activated).`);
  }

  // ---- the same techniques again, now against live rules: this is what makes alerts --------------------------------------------
  for (const a of ATTACKS.slice(ATTACKS.findIndex((x) => x.id === "bits2"))) await attack(a.id);
  await sleep(1500);
  const list = async (q = "") => (await viewer(`/v1/alerts?limit=200${q}`));
  let al = await list();
  tag(`The alert queue holds ${al.alerts.length} alerts (${JSON.stringify(al.counts)}).`);

  // ---- triage as alice and bob ------------------------------------------------------------------------------------------------
  const queue = [...al.alerts].sort((x, y) => y.priority - x.priority || x.id.localeCompare(y.id));
  const pick = (i) => queue[i]?.id;
  const upd = (who, id, body) => id ? step(`alert ${id}`, who.patch(`/v1/alerts/${id}`, body)) : null;
  const n = queue.length;
  const top = Math.min(4, n), ack = Math.min(top + Math.round(n * 0.22), n), res = Math.min(ack + Math.round(n * 0.25), n);
  for (let i = 0; i < top; i++) { await upd(alice, pick(i), { status: "investigating", assignee: "alice@soc.example", note: "Taking this one: checking the host and the parent process chain." }); }
  for (let i = top; i < ack; i++) { await upd(bob, pick(i), { status: "acknowledged", assignee: i % 2 ? "bob@soc.example" : "alice@soc.example" }); }
  for (let i = ack; i < res; i++) {
    const fp = (i - ack) % 3 === 2;
    await upd(i % 2 ? alice : bob, pick(i), { status: "resolved", verdict: fp ? "false_positive" : "true_positive", assignee: i % 2 ? "alice@soc.example" : "bob@soc.example", note: fp ? "Admin maintenance script; confirmed with the system owner." : "Confirmed malicious. Host contained and credentials rotated." });
  }
  tag(`Triage done: ${top} investigating, ${ack - top} acknowledged, ${res - ack} resolved; the rest left open.`);

  // ---- a case that groups related alerts ------------------------------------------------------------------------------------------
  al = await list("&status=new");
  const bitsAlerts = (await list()).alerts.filter((a) => /bitsadmin/i.test(a.rule_title ?? "")).map((a) => a.id).slice(0, 12);
  if (bitsAlerts.length) {
    const c = await step("case", alice.post("/v1/cases", { title: "BITS transfer abuse across servers and workstations", priority: "high", source: { alert_ids: bitsAlerts } }));
    if (c.ok) {
      const cid = c.body.id;
      await step("case owner", alice.patch(`/v1/cases/${cid}`, { status: "investigating", owner: "alice@soc.example" }));
      for (const [title, who] of [["Pull the BITS job list from the affected hosts", "alice@soc.example"], ["Check proxy logs for the destination URLs", "bob@soc.example"], ["Decide whether to isolate srv-dc-01", "carol@soc.example"]]) await step("case task", alice.post(`/v1/cases/${cid}/tasks`, { title, assignee: who }));
      await step("case comment", alice.post(`/v1/cases/${cid}/comments`, { body: "Same technique on a domain controller, a finance workstation and two servers within an hour. Treating as one campaign until the destinations say otherwise." }));
      await step("case comment", bob.post(`/v1/cases/${cid}/comments`, { body: "Destination is a code-hosting domain. Checking whether engineering has a legitimate use." }));
      await step("case link", alice.post(`/v1/cases/${cid}/links`, { kind: "response", ref: inc.bits.rid }));
      tag(`Case ${c.body.number ?? cid} opened by alice@soc.example with ${bitsAlerts.length} alerts, three tasks and two comments.`);
    }
  }
  const fodAlerts = (await list()).alerts.filter((a) => /cmd\.exe/i.test(a.rule_title ?? "") && /hr-lt|fin-ws-014|eng-ws-031/.test(a.host ?? "")).map((a) => a.id).slice(0, 8);
  if (fodAlerts.length) await step("case 2", bob.post("/v1/cases", { title: "UAC bypass attempts on workstations", priority: "medium", source: { alert_ids: fodAlerts } }));

  // ---- hunts, saved searches, retrohunts, a correlation rule ---------------------------------------------------------------------
  for (const h of [
    ["Download cradles: certutil and bitsadmin fetching files", { command: "urlcache" }, 600],
    ["Encoded PowerShell on workstations", { command: "-enc" }, 900],
    ["Shadow copy deletion and log clearing", { command: "shadow" }, 900],
    ["mshta launching script content", { image: "mshta.exe" }, 1800],
  ]) await step("hunt", alice.post("/v1/hunts", { name: h[0], kind: "query", body: JSON.stringify(h[1]), every_s: h[2], backfill: true }));
  for (const [name, query, shared] of [
    ["Everything on the domain controller", { host: "srv-dc-01" }, true],
    ["PowerShell with an encoded command", { image: "powershell.exe", command: "-enc" }, true],
    ["Elevated processes with an Office parent", { parent: "winword.exe", integrity: "High" }, false],
    ["Finance workstations: certutil", { host: "fin-ws", image: "certutil.exe" }, true],
  ]) await step("saved search", alice.post("/v1/searches", { name, shared, query }));
  for (const id of [...R("bits").slice(0, 1), ...R("regsvr32").slice(0, 1)]) await step("retrohunt", alice.post(`/v1/rules/${id}/retrohunt`, { wait: false }));

  // The hunts run on their own schedule (the first run is due at once): when findings exist, bob triages two of them.
  {
    const end = Date.now() + 25_000;
    let f = [];
    while (Date.now() < end && !o.stopping()) { f = (await viewer("/v1/hunts/findings")).findings ?? []; if (f.length >= 3) break; await sleep(1000); }
    if (f[0]) await step("finding", bob.patch(`/v1/hunts/findings/${f[0].id}`, { status: "triaged" }));
    if (f[1]) await step("finding", bob.patch(`/v1/hunts/findings/${f[1].id}`, { status: "dismissed" }));
    tag(`${f.length} hunt findings; bob@soc.example triaged one and dismissed one.`);
  }
  for (const who of [alice, bob, carol, dana]) await who.post("/v1/auth/logout").catch(() => {}); // the scenario's own sessions end, so a visitor sees only their own
  startBeat(); // after the scenario, so no heartbeat is mistaken for an event nothing caught
  tag("Shift scenario complete.");
  return { alice, bob, carol, dana, inc, tag };
}
