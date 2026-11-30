/**
 * Incidents: responses a person handed in, or that grew a rule. The queue sorts by what waits on a person. An
 * incident opens in fixed sections: Summary, Justification, Tools and steps, Evidence, Decision. Everything is
 * read from the service: the response, its event stream, its events and its rules.
 */
import { api, stream, type Frame } from "../api.ts";
import { openCertificate } from "../certificate.ts";
import { type Ctx, type Page, esc, fmt, count, once, setHTML, head, empty, when, ago, isIncident, incidentOpen, respWord, ringOf, dispWord, personOf, eventOf, basename, pct, secs, tag } from "./ui.ts";
import { behaviourOf, needsNext, proofOf, ringWord, techniquesOf } from "./shared.ts";

const statusOf = (r: any, rules: any[]) => (r.status === "failed" ? "failed" : incidentOpen(r, rules) ? "open" : "closed");
const rulesOf = (r: any, rules: any[]) => rules.filter((x) => (r.rule_ids ?? []).includes(x.id));
const RANGES: Record<string, number> = { "1h": 3600e3, "24h": 86400e3, "7d": 7 * 86400e3 };
const openedAs = (r: any) => (r.kind === "reported" ? "Handed in by an analyst" : r.kind === "novel" ? "Foreign to self" : r.kind === "known" ? "Known" : r.kind);

/** Waiting on a person comes first: a rule in canary, then a rule in shadow, then the rest by time. */
function weight(r: any, rules: any[]): number {
  const mine = rulesOf(r, rules).filter((x) => !x.retired);
  if (mine.some((x) => ringOf(x) === "canary")) return 0;
  if (mine.some((x) => ringOf(x) === "shadow")) return 1;
  if (r.status === "running" || r.status === "queued") return 2;
  return 3;
}

function toShadow(r: any, rules: any[]): number | null {
  const ts = rulesOf(r, rules).map((x) => Date.parse(x.created_at) - Date.parse(r.created_at)).filter((n) => n >= 0);
  return ts.length ? Math.min(...ts) / 1000 : null;
}

function list(root: HTMLElement, ctx: Ctx) {
  const S = ctx.S;
  const q = ctx.query;
  const built = once(root, `${head("Incidents", `<a class="btn" href="#/events?report=1">Report an incident</a><a class="btn" href="#/live">Watch a response breed</a>`)}
    <form class="filters" id="i-f" aria-label="Filter incidents">
      <select name="status" aria-label="Status"><option value="">Any status</option><option value="open">Open</option><option value="closed">Closed</option><option value="failed">Failed</option></select>
      <select name="technique" aria-label="Technique"></select>
      <select name="program" aria-label="Program"></select>
      <select name="time" aria-label="Time"><option value="">Any time</option><option value="1h">Last hour</option><option value="24h">Last 24 hours</option><option value="7d">Last 7 days</option></select>
      <span class="faint" id="i-n"></span>
    </form>
    <div id="i-t"></div>`);
  const f = root.querySelector<HTMLFormElement>("#i-f")!;
  if (built) {
    for (const k of ["status", "time"]) (f.elements.namedItem(k) as HTMLSelectElement).value = q.get(k) ?? "";
    f.addEventListener("change", () => {
      const p = new URLSearchParams();
      for (const k of ["status", "technique", "program", "time"]) { const v = (f.elements.namedItem(k) as HTMLSelectElement).value; if (v) p.set(k, v); }
      history.replaceState(null, "", `#/incidents${p.size ? `?${p}` : ""}`);
      for (const k of [...ctx.query.keys()]) ctx.query.delete(k);
      p.forEach((v, k) => ctx.query.set(k, v));
      ctx.schedule();
    });
  }
  const program = (r: any) => { const e = r.event_ids?.[0] ? eventOf(r.event_ids[0], ctx) : null; return basename(e?.event?.Image ?? e?.event?.OriginalFileName ?? ""); };
  const all = S.responses.filter(isIncident).map((r: any) => ({ r, status: statusOf(r, S.rules), tech: rulesOf(r, S.rules).flatMap(techniquesOf)[0] ?? "", prog: program(r), w: weight(r, S.rules) }))
    .sort((a: any, b: any) => a.w - b.w || Date.parse(b.r.created_at) - Date.parse(a.r.created_at));
  const opts = (name: string, label: string, vals: string[]) => {
    const sel = f.elements.namedItem(name) as HTMLSelectElement;
    const h = `<option value="">${label}</option>${[...new Set(vals.filter(Boolean))].sort().map((v) => `<option value="${esc(v)}">${esc(v)}</option>`).join("")}`;
    if (sel.dataset.opts !== h) { const keep = sel.value || q.get(name) || ""; sel.dataset.opts = h; sel.innerHTML = h; sel.value = keep; }
  };
  opts("technique", "Any technique", all.map((x: any) => x.tech));
  opts("program", "Any program", all.map((x: any) => x.prog));
  const v = (k: string) => (f.elements.namedItem(k) as HTMLSelectElement).value;
  const now = Date.now();
  const rows = all.filter((x: any) => (!v("status") || x.status === v("status")) && (!v("technique") || x.tech === v("technique"))
    && (!v("program") || x.prog === v("program")) && (!v("time") || now - Date.parse(x.r.created_at) <= RANGES[v("time")]!));
  setHTML("#i-n", `${count(rows.length, "incident")} shown of ${fmt(all.length)}`, root);
  setHTML("#i-t", !all.length ? empty("No incidents yet. One opens when a person hands events in, or when a response grows a rule.")
    : !rows.length ? `<p class="dim">No incident matches these filters.</p>`
    : `<table class="grid"><thead><tr><th>Incident</th><th>Status</th><th>Opened as</th><th>Rules</th><th>Technique</th><th>Program</th><th>Events</th><th>To shadow</th><th>Opened</th></tr></thead><tbody>${rows.map((x: any) => {
      const mine = rulesOf(x.r, S.rules);
      const ts = toShadow(x.r, S.rules);
      return `<tr class="link" data-go="#/incidents/${esc(x.r.id)}"><td><a class="mono" href="#/incidents/${esc(x.r.id)}">${esc(x.r.id)}</a></td>
      <td>${tag(x.status === "open" ? "canary" : "", x.status)}${x.w === 0 ? `<br><span class="faint small">waits for an approver</span>` : x.w === 1 ? `<br><span class="faint small">waits for an analyst</span>` : ""}</td>
      <td>${esc(openedAs(x.r))}</td>
      <td>${mine.length ? `${esc(count(mine.length, "rule"))} <span class="faint small">${esc(["shadow", "canary", "enforce", "retired"].map((k) => [k, mine.filter((m) => ringWord(m) === k).length] as const).filter(([, n]) => n).map(([k, n]) => `${n} ${k}`).join(", "))}</span>` : `<span class="faint">${esc(respWord(x.r))}</span>`}</td>
      <td class="mono">${esc(x.tech || "Not recorded")}</td><td class="mono">${esc(x.prog || "...")}</td><td class="num">${fmt((x.r.event_ids ?? []).length)}</td>
      <td class="num">${ts == null ? `<span class="faint">...</span>` : esc(secs(ts))}</td><td title="${esc(x.r.created_at)}">${esc(ago(x.r.created_at))}</td></tr>`;
    }).join("")}</tbody></table>`, root);
}

/* ---- one incident ------------------------------------------------------------------------------------------ */
interface Detail { id: string; resp?: any; frames: Frame[]; ended: boolean; stop?: () => void; error?: string; rules: Map<string, any> }
let cur: Detail | null = null;

function load(id: string, ctx: Ctx) {
  if (cur?.id === id) return;
  cur?.stop?.();
  const d: Detail = { id, frames: [], ended: false, rules: new Map() };
  cur = d;
  api(`/v1/responses/${encodeURIComponent(id)}`).then(async (v) => {
    d.resp = v.response ?? v;
    ctx.schedule();
    for (const rid of d.resp.rule_ids ?? []) {
      try { const x = await api(`/v1/rules/${encodeURIComponent(rid)}`); d.rules.set(rid, x.rule ?? x); } catch { /* the list's copy is shown */ }
    }
    ctx.schedule();
  }).catch((e) => { d.error = e?.message ?? "The service did not answer."; ctx.schedule(); });
  d.stop = stream(id, (f) => { d.frames.push(f); ctx.schedule(); }, () => { d.ended = true; ctx.schedule(); });
}

interface Group {
  i: number; eventIds: string[]; atoms: any[]; born: number; self: number; invalid: number; destroyed: any[]; generations: number;
  rounds: number; tested: number; caught: number; families: Set<string>; winner?: any; gate?: any; ring?: any; cert?: any; bound?: any; lastT: number;
}
function analyse(frames: Frame[]) {
  const g = new Map<number, Group>();
  const at = (i: unknown) => { const k = typeof i === "number" ? i : 0; if (!g.has(k)) g.set(k, { i: k, eventIds: [], atoms: [], born: 0, self: 0, invalid: 0, destroyed: [], generations: 0, rounds: 0, tested: 0, caught: 0, families: new Set(), lastT: 0 }); return g.get(k)!; };
  const detected = new Set<string>();
  let split = "";
  for (const f of frames) {
    const d = f.data ?? {};
    if (typeof d.t === "number") at(d.group).lastT = Math.max(at(d.group).lastT, d.t);
    switch (f.type) {
      case "detected": if (d.event?.id) detected.add(d.event.id); break;
      case "trace": if (d.stage === "targets" && Array.isArray(d.data)) { d.data.forEach((ids: unknown, i: number) => { if (Array.isArray(ids) && d.group === undefined) at(i).eventIds = ids; }); if (d.group === undefined) split = d.message ?? ""; } break;
      case "antigen": at(d.group).atoms = d.atoms ?? []; break;
      case "candidate_born": at(d.group).born++; break;
      case "candidate_destroyed": { const x = at(d.group); if (d.reason === "self") x.self++; else x.invalid++; x.destroyed.push(d); break; }
      case "generation": at(d.group).generations++; break;
      case "dose_round": { const x = at(d.group); x.rounds++; x.tested += d.tested ?? 0; x.caught += d.caught ?? 0; if (d.family) x.families.add(d.family); break; }
      case "winner": at(d.group).winner = d; break;
      case "gate": at(d.group).gate = d; break;
      case "ring": at(d.group).ring = d; break;
      case "bound": at(d.group).bound = d; break;
      case "certificate": at(d.group).cert = d.certificate; break;
    }
  }
  return { groups: [...g.values()].sort((a, b) => a.i - b.i), detected: detected.size, split };
}

/** Process tree of the incident's events: each event under the process that started it, from the ids Sysmon records. */
function processTree(evs: any[]): string {
  interface N { guid: string; image: string; cmd: string; user: string; host: string; id?: string; kids: N[]; stub: boolean }
  const nodes = new Map<string, N>();
  for (const e of evs) {
    const x = e.event ?? {};
    if (!x.ProcessGuid) continue;
    nodes.set(x.ProcessGuid, { guid: x.ProcessGuid, image: x.Image ?? "", cmd: x.CommandLine ?? "", user: x.User ?? "", host: x.Computer ?? "", id: x.id, kids: [], stub: false });
  }
  for (const e of evs) {
    const x = e.event ?? {};
    if (x.ParentProcessGuid && !nodes.has(x.ParentProcessGuid)) nodes.set(x.ParentProcessGuid, { guid: x.ParentProcessGuid, image: x.ParentImage ?? "", cmd: x.ParentCommandLine ?? "", user: x.ParentUser ?? "", host: x.Computer ?? "", kids: [], stub: true });
  }
  const roots: N[] = [];
  for (const e of evs) {
    const x = e.event ?? {};
    const n = nodes.get(x.ProcessGuid);
    if (!n) continue;
    const p = nodes.get(x.ParentProcessGuid);
    if (p && p !== n) { if (!p.kids.includes(n)) p.kids.push(n); } else if (!roots.includes(n)) roots.push(n);
  }
  for (const n of nodes.values()) if (n.stub && !roots.includes(n) && ![...nodes.values()].some((m) => m.kids.includes(n))) roots.push(n);
  const draw = (n: N): string => `<li><span class="proc ${n.stub ? "stub" : "ev"}"><b>${esc(basename(n.image) || "unknown")}</b>${n.id ? ` <span class="mono faint">${esc(n.id)}</span>` : ""}<span class="mono dim clip">${esc(n.cmd)}</span><span class="faint small">${esc([n.user, n.host].filter(Boolean).join(" on "))}${n.stub ? " · parent, not an event in this incident" : ""}</span></span>${n.kids.length ? `<ul>${n.kids.map(draw).join("")}</ul>` : ""}</li>`;
  return roots.length ? `<ul class="tree">${roots.map(draw).join("")}</ul>` : `<p class="dim">No process ids are recorded on these events.</p>`;
}

const STAGES: [string, string][] = [["detected", "Detected"], ["antigen", "Antigen"], ["breed", "Breed"], ["self", "Select on self"], ["dose", "Dose"], ["winner", "Winner"], ["certificate", "Certificate"], ["gate", "Gate"], ["ring", "Ring"]];

function detail(root: HTMLElement, ctx: Ctx) {
  const id = ctx.args[0]!;
  load(id, ctx);
  const d = cur!;
  const S = ctx.S;
  once(root, `<nav class="crumbs"><a href="#/incidents">Incidents</a> / <span class="mono">${esc(id)}</span></nav>
    <div id="d-head"></div>
    <nav class="sections" aria-label="Sections of this incident"><a href="#/incidents/${esc(id)}" data-jump="d-sum">Summary</a><a href="#/incidents/${esc(id)}" data-jump="d-just">Justification</a><a href="#/incidents/${esc(id)}" data-jump="d-steps">Tools and steps</a><a href="#/incidents/${esc(id)}" data-jump="d-evid">Evidence</a><a href="#/incidents/${esc(id)}" data-jump="d-dec">Decision</a></nav>
    <section class="block" id="d-sum" aria-labelledby="d-sum-h"><h2 id="d-sum-h">Summary</h2><div id="s-sum"></div></section>
    <section class="block" id="d-just" aria-labelledby="d-just-h"><h2 id="d-just-h">Justification</h2><div id="s-just"></div></section>
    <section class="block" id="d-steps" aria-labelledby="d-steps-h"><h2 id="d-steps-h">Tools and steps</h2><div id="s-steps"></div></section>
    <section class="block" id="d-evid" aria-labelledby="d-evid-h"><h2 id="d-evid-h">Evidence</h2><div id="s-evid"></div></section>
    <section class="block" id="d-dec" aria-labelledby="d-dec-h"><h2 id="d-dec-h">Decision</h2><div id="s-dec"></div></section>`);
  if (d.error) { setHTML("#d-head", head("Incident not found") + `<p class="dim">${esc(d.error)}</p>`, root); return; }
  const r = d.resp ?? S.responses.find((x: any) => x.id === id);
  if (!r) { setHTML("#d-head", head("Reading the incident from the service."), root); return; }
  const rules = rulesOf(r, S.rules).map((x: any) => d.rules.get(x.id) ?? x);
  const A = analyse(d.frames);
  const evIds: string[] = r.event_ids ?? [];
  const evs = evIds.slice(0, 40).map((eid) => ({ id: eid, ev: eventOf(eid, ctx) }));
  const loaded = evs.filter((e) => e.ev).map((e) => e.ev);
  const live = r.status === "running" || r.status === "queued";

  const title = r.status === "failed" ? "The response failed." : live ? "Breeding. Rules appear as each behaviour finishes." : rules.length ? `${count(rules.length, "rule")} grown from ${count(evIds.length, "event").toLowerCase()}.` : r.verdict === "known" ? "Known. The existing rules already catch this." : "No rule survived.";
  setHTML("#d-head", `${head(title, live ? `<a class="btn" href="#/live" data-resp="${esc(r.id)}">Watch it breed</a>` : "")}`, root);

  // Summary
  const ts = toShadow(r, S.rules);
  const firstNov = loaded.find((e: any) => e?.novelty);
  setHTML("#s-sum", `<dl class="facts wide">
    <dt>Opened</dt><dd>${esc(openedAs(r))}, ${esc(when(r.created_at))} <span class="faint">${esc(ago(r.created_at))}</span></dd>
    ${r.reason ? `<dt>Reason given</dt><dd>${esc(r.reason)}</dd>` : ""}
    <dt>Status</dt><dd>${esc(r.status)}${r.finished_at ? `, took ${esc(secs((Date.parse(r.finished_at) - Date.parse(r.created_at)) / 1000))}` : ""}${r.error ? `. ${esc(r.error)}` : ""}</dd>
    <dt>Events</dt><dd class="mono">${fmt(evIds.length)}${A.groups.length > 1 ? `, in ${fmt(A.groups.length)} behaviours` : ""}</dd>
    <dt>Verdict</dt><dd>${esc(respWord(r))}${firstNov ? "" : ""}</dd>
    <dt>To shadow</dt><dd class="mono">${ts == null ? "No rule yet" : esc(secs(ts))}</dd>
    <dt>Rules</dt><dd>${rules.length ? rules.map((x: any) => `<a href="#/detections/${esc(x.id)}">${esc(behaviourOf(x))}</a> ${tag(ringWord(x), ringWord(x))}`).join("<br>") : "None"}</dd></dl>`, root);

  // Justification: why the machine thinks this is foreign, from the innate layer and the antigen.
  const seen = new Map<string, any>();
  const seeds = A.groups.map((g) => g.eventIds[0]).filter(Boolean) as string[];
  for (const sid of (seeds.length ? seeds : evIds.slice(0, 3)).slice(0, 6)) { const e = eventOf(sid, ctx); if (e) seen.set(sid, e); }
  const just = [...seen.entries()].map(([sid, e]) => {
    const n = e.novelty;
    const known = (e.known_by ?? []).length;
    const head = n ? (n.novel ? `Scored <b class="num">${n.score.toFixed(1)}</b> bits against a threshold of <b class="num">${Number(n.threshold).toFixed(1)}</b>: foreign.` : `Scored <b class="num">${n.score.toFixed(1)}</b> bits against a threshold of <b class="num">${Number(n.threshold).toFixed(1)}</b>: within self. ${r.kind === "reported" ? "A person handed it in anyway, so the engine bred against it." : ""}`) : "No novelty score is recorded for this event.";
    return `<div class="just"><div><span class="mono">${esc(sid)}</span> <b>${esc(basename(e.event?.Image ?? ""))}</b> ${known ? `<span class="faint">caught by ${fmt(known)} existing rule${known === 1 ? "" : "s"}</span>` : `<span class="faint">no existing rule catches it</span>`}</div><div class="mono dim clip">${esc(e.event?.CommandLine ?? "")}</div><p>${head}</p>
      ${n?.reasons?.length ? `<details><summary>${fmt(n.reasons.length)} reason${n.reasons.length === 1 ? "" : "s"}, each with how many normal events are as unusual</summary><ul class="reasons">${n.reasons.map((x: string) => `<li>${esc(x)}</li>`).join("")}</ul></details>` : ""}</div>`;
  }).join("");
  /** A behaviour group, named by the rule it grew, when it grew one. */
  const nameOf = (g: Group) => { const x = rules.find((y: any) => y.certificate?.body?.rule?.id && y.certificate.body.rule.id === g.winner?.ruleId); return x ? behaviourOf(x) : `Behaviour ${g.i + 1}`; };
  const atomRows = A.groups.map((g) => {
    const top = [...g.atoms].filter((a) => a.selfHits === 0).sort((a, b) => Number(b.seedHits) - Number(a.seedHits)).slice(0, 3);
    return top.length ? `<tr><td>${esc(nameOf(g))}</td><td>${top.map((a: any) => `<span class="mono">${esc(a.field)}${a.modifiers?.length ? ` ${esc(a.modifiers.join(" "))}` : ""} ${esc(a.value)}</span> <span class="faint small">seed ${fmt(a.seedHits)} of ${fmt(a.seedTotal)}, normal ${fmt(a.selfHits)} of ${fmt(a.selfTotal)}</span>`).join("<br>")}</td></tr>` : "";
  }).join("");
  setHTML("#s-just", `${just || `<p class="dim">${d.ended || !evIds.length ? "No event is readable." : "Reading the events."}</p>`}
    ${atomRows ? `<h3 class="sub">What the engine chose to bind, and what it did to normal activity</h3><table class="grid"><thead><tr><th>Behaviour</th><th>Conditions that fire on the seed and on none of the normal events</th></tr></thead><tbody>${atomRows}</tbody></table>` : ""}
    ${A.split ? `<p class="note">${esc(A.split)}</p>` : ""}`, root);

  // Tools and steps: the stages that actually ran, counted from the response's own stream.
  const sum = (f: (g: Group) => number) => A.groups.reduce((a, g) => a + f(g), 0);
  const certs = A.groups.map((g) => g.cert).filter(Boolean);
  const model = certs[0]?.body?.model?.id;
  const engine = certs[0]?.body ? `${certs[0].body.engine?.name} ${certs[0].body.engine?.version}` : "";
  const passed = A.groups.filter((g) => g.gate?.verdict === "shadow").length;
  const row = (key: string, text: string, ran: boolean) => `<li class="${ran ? "ran" : ""}"><span class="st">${esc(STAGES.find(([k]) => k === key)![1])}</span><span>${text}</span><span class="faint small">${ran ? "ran" : "not reached"}</span></li>`;
  setHTML("#s-steps", d.frames.length ? `<ol class="steps">
    ${row("detected", `${fmt(A.detected)} event${A.detected === 1 ? "" : "s"} read${A.groups.length > 1 ? `, split into ${fmt(A.groups.length)} behaviours` : ""}`, A.detected > 0)}
    ${row("antigen", `${fmt(sum((g) => g.atoms.length))} candidate conditions extracted from the events`, sum((g) => g.atoms.length) > 0)}
    ${row("breed", `${fmt(sum((g) => g.born))} candidate rules born over ${fmt(sum((g) => g.generations))} generations`, sum((g) => g.born) > 0)}
    ${row("self", `${fmt(sum((g) => g.self))} destroyed for firing on normal activity, ${fmt(sum((g) => g.invalid))} for not binding a specific behaviour`, sum((g) => g.born) > 0)}
    ${row("dose", `${fmt(sum((g) => g.tested))} doses of variants, ${fmt(sum((g) => g.caught))} caught`, sum((g) => g.rounds) > 0)}
    ${row("winner", `${fmt(A.groups.filter((g) => g.winner).length)} survivor${A.groups.filter((g) => g.winner).length === 1 ? "" : "s"} chosen`, A.groups.some((g) => g.winner))}
    ${row("certificate", `${fmt(certs.length)} certificate${certs.length === 1 ? "" : "s"} signed`, certs.length > 0)}
    ${row("gate", `${fmt(passed)} of ${fmt(A.groups.filter((g) => g.gate).length)} passed every check`, A.groups.some((g) => g.gate))}
    ${row("ring", `${fmt(A.groups.filter((g) => g.ring?.to === "shadow").length)} released to shadow, recording and alerting no one`, A.groups.some((g) => g.ring))}</ol>
    <p class="note">${engine ? `Run by ${esc(engine)}. ` : ""}${model === "none" ? "Model: none. Each stage is computed by code, not written by a model." : model ? `Model ${esc(model)}.` : ""} The stages are counted from this response's own event stream${live ? ", still open" : ""}.</p>`
    : `<p class="dim">${d.ended ? "The stream recorded no stages for this response." : "Reading the response's stream."}</p>`, root);

  // Evidence
  const tbl = `<table class="grid"><thead><tr><th>Event</th><th>Disposition</th><th>Program</th><th>Host</th><th>Command line</th></tr></thead><tbody>${evs.map(({ id: eid, ev }) => {
    const x = ev?.event ?? {};
    return `<tr><td class="mono">${esc(eid)}</td><td>${ev ? tag(ev.disposition === "novel" ? "foreign" : "", dispWord(ev.disposition)) : "..."}</td><td class="mono">${esc(basename(x.Image ?? ""))}</td><td class="mono">${esc(x.Computer ?? "")}</td><td class="mono clip" title="${esc(x.CommandLine ?? "")}">${esc(x.CommandLine ?? "")}</td></tr>`;
  }).join("")}</tbody></table>${evIds.length > 40 ? `<p class="note">The first 40 of ${fmt(evIds.length)} events.</p>` : ""}`;
  const destroyed = A.groups.flatMap((g) => g.destroyed.map((x) => ({ ...x, g: g.i })));
  const selfKilled = destroyed.filter((x) => x.reason === "self");
  const doseRows = rules.map((x: any) => { const p = proofOf(x); return `<tr><td><a href="#/detections/${esc(x.id)}?tab=evidence">${esc(behaviourOf(x))}</a></td><td class="num">${p.dose ? `${fmt(p.dose.caught)} of ${fmt(p.dose.tested)}` : "..."}</td><td class="num">${p.dose?.held ? `${esc(p.dose.held.family)} ${esc(pct(p.dose.held.recall, 0))}` : "..."}</td><td class="num">${p.self ? `${fmt(p.self.hits)} of ${fmt(p.self.events)}` : "..."}</td></tr>`; }).join("");
  setHTML("#s-evid", `<h3 class="sub">Events</h3>${tbl}
    <h3 class="sub">Process tree</h3>${processTree(loaded)}
    <h3 class="sub">Candidates destroyed</h3>${destroyed.length ? `<p>${fmt(selfKilled.length)} destroyed for firing on normal activity, ${fmt(destroyed.length - selfKilled.length)} for not binding a specific behaviour.</p><table class="grid"><thead><tr><th>Candidate</th><th>Behaviour</th><th>Reason</th></tr></thead><tbody>${destroyed.slice(0, 12).map((x) => `<tr><td class="mono">${esc(x.id)}</td><td>${esc(nameOf(A.groups.find((g) => g.i === x.g)!))}</td><td>${esc(x.reason === "self" ? "Touched self. " : "")}${esc(x.detail ?? "")}</td></tr>`).join("")}</tbody></table>${destroyed.length > 12 ? `<p class="note">The first 12 of ${fmt(destroyed.length)}.</p>` : ""}` : `<p class="dim">${d.frames.length ? "None destroyed on normal activity in this response." : "Reading the stream."}</p>`}
    <h3 class="sub">Doses and normal activity, per rule</h3>${rules.length ? `<table class="grid"><thead><tr><th>Rule</th><th>Variants caught</th><th>Held-out family</th><th>Normal events fired on</th></tr></thead><tbody>${doseRows}</tbody></table><p class="note">A held-out family is one the breeding never saw. Open a rule for every family and the signed certificate.</p>` : `<p class="dim">No rule, so nothing was dosed to a verdict.</p>`}`, root);

  // Decision
  const rejected = A.groups.filter((g) => g.gate && g.gate.verdict !== "shadow");
  setHTML("#s-dec", (rules.length ? `<ul class="decide">${rules.map((x: any) => {
    const nx = needsNext(x, S);
    return `<li><div><a class="rule-name" href="#/detections/${esc(x.id)}">${esc(behaviourOf(x))}</a> ${tag(ringWord(x), ringWord(x))}<div class="mono faint small">${esc(x.id)} · certificate ${x.certificate_verified ? "verifies" : "does not verify"}</div></div>
      <div>${nx ? `<span class="who">${esc(nx.who)}</span> ${esc(nx.what)}` : `<span class="dim">Nothing is needed. It is enforced everywhere.</span>`}</div>
      <div class="actions-inline"><a class="btn${nx ? " gold" : ""}" href="${ringOf(x) === "canary" ? `#/approvals/${esc(x.id)}` : `#/detections/${esc(x.id)}?tab=rollout`}">${ringOf(x) === "canary" ? "Open the approval" : "Open the rollout"}</a><button class="btn" type="button" data-inc-cert="${esc(x.id)}">Certificate</button></div></li>`;
  }).join("")}</ul>` : `<p class="dim">${live ? "No rule yet." : "No rule was grown from this incident, so nothing waits for a person. Nothing was released."}</p>`) + (rejected.length ? `<h3 class="sub">Not released</h3><ul class="decide">${rejected.map((g) => `<li><div><b>${esc(nameOf(g))}</b></div><div>${esc(g.gate.reasons?.[0] ?? "The gate did not release it.")}</div><div class="faint small">${esc(g.gate.verdict === "known" ? "Existing rules cover it." : "Nothing was released. No person needs to act.")}</div></li>`).join("")}</ul>` : ""), root);
}

document.addEventListener("click", (e) => {
  const t = e.target as HTMLElement;
  const b = t.closest<HTMLElement>("[data-inc-cert]");
  if (b) {
    e.preventDefault();
    const S = (window as any).__mithridate?.S;
    const r = S?.rules.find((x: any) => x.id === b.dataset.incCert);
    if (r?.certificate) openCertificate(r.certificate, r.certificate_id, b);
    return;
  }
  const j = t.closest<HTMLElement>("[data-jump]");
  if (j) { e.preventDefault(); document.getElementById(j.dataset.jump!)?.scrollIntoView({ behavior: matchMedia("(prefers-reduced-motion: reduce)").matches ? "auto" : "smooth", block: "start" }); }
});

export const incidents: Page = {
  id: "incidents",
  title: "Incidents",
  render(root, ctx) {
    if (ctx.args[0]) detail(root, ctx); else list(root, ctx);
  },
};
