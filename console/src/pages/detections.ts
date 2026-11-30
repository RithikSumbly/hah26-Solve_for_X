/**
 * Detections. The library leads every rule with its proof: the certificate, the dose, the result on normal
 * activity, the ring and who approved it. Coverage reads only what rules record. A rule opens in rule.ts.
 */
import { api, ApiError } from "../api.ts";
import { type Ctx, type Page, esc, fmt, once, setHTML, head, tabs, empty, ago, ringOf, stepper, pct } from "./ui.ts";
import { approversOf, behaviourOf, isHeld, proofOf, ringWord, techniquesOf } from "./shared.ts";
import { renderRule, enterRule } from "./rule.ts";

export { useBehaviour } from "./shared.ts";
const RING_ORDER: Record<string, number> = { enforce: 0, canary: 1, shadow: 2, retired: 3 };
const TABS: [string, string][] = [["library", "Library"], ["coverage", "Coverage"]];

function row(r: any, S: any): string {
  const p = proofOf(r);
  const h = r.hits ?? {};
  const ring = ringWord(r);
  const flags = [r.paused && "paused", r.pinned && "pinned", r.integrity && r.integrity !== "ok" && "held"].filter(Boolean).join(", ");
  const ap = approversOf(S, r.id);
  const approvers = S.approvalsAll ? (ap.length ? [...new Set(ap.map((a) => a.approver))].join(", ") : ring === "enforce" ? "Not recorded" : "None yet") : "...";
  const rh = r.retrohunt;
  return `<a class="rule-row" href="#/detections/${esc(r.id)}">
    <div class="rr-name"><span class="rr-title">${esc(behaviourOf(r))}</span><span class="mono faint">${esc(r.id)}${r.response_id ? ` from ${esc(r.response_id)}` : ""}</span>${flags ? `<span class="faint small">${esc(flags)}</span>` : ""}</div>
    <div class="pf" data-l="Certificate"><b>${p.certified ? "Verifies" : p.certified === false ? "Does not verify" : "..."}</b><span>${p.verdict ? `gate: ${esc(p.verdict)}` : ""}</span></div>
    <div class="pf" data-l="Dose"><b class="num">${p.dose ? `${fmt(p.dose.caught)} of ${fmt(p.dose.tested)}` : "..."}</b><span>${p.dose?.held ? `held-out ${esc(p.dose.held.family)}: ${esc(pct(p.dose.held.recall, 0))}` : "variants caught"}</span></div>
    <div class="pf" data-l="Normal activity"><b class="num">${p.self ? `${fmt(p.self.hits)} of ${fmt(p.self.events)}` : "..."}</b><span>normal events fired on</span></div>
    <div class="pf ring" data-l="Ring">${stepper(ring, !!r.retired)}</div>
    <div class="pf" data-l="Approved by"><b>${esc(approvers)}</b><span>${ring === "enforce" ? "two people" : "needed for enforce"}</span></div>
    <div class="pf" data-l="Hits"><b class="num">${fmt(h.shadow ?? 0)} · ${fmt(h.canary ?? 0)} · ${fmt(h.enforce ?? 0)}</b><span>${rh?.last_hit_at ? `last in history ${esc(ago(rh.last_hit_at))}` : "shadow, canary, enforce"}</span></div>
  </a>`;
}

function library(root: HTMLElement, ctx: Ctx) {
  const S = ctx.S;
  const built = once(root.querySelector<HTMLElement>("#d-body")!, `<form class="filters" id="d-f" aria-label="Filter detections">
      <select name="ring" aria-label="Ring"><option value="">Every ring</option><option value="shadow">Shadow</option><option value="canary">Canary</option><option value="enforce">Enforce</option><option value="retired">Retired</option></select>
      <select name="flag" aria-label="State"><option value="">Any state</option><option value="held">Held, paused or pinned</option><option value="unverified">Certificate does not verify</option></select>
      <input name="q" type="search" placeholder="Behaviour, rule or incident" aria-label="Search detections" autocomplete="off" />
      <span class="faint" id="d-n"></span>
    </form><div class="rules-head" aria-hidden="true"><span>Rule</span><span>Certificate</span><span>Dose</span><span>Normal activity</span><span>Ring</span><span>Approved by</span><span>Hits</span></div><div id="d-t"></div>`);
  const f = root.querySelector<HTMLFormElement>("#d-f")!;
  if (built) {
    (f.elements.namedItem("ring") as HTMLSelectElement).value = ctx.query.get("ring") ?? "";
    (f.elements.namedItem("flag") as HTMLSelectElement).value = ctx.query.get("flag") ?? "";
    f.addEventListener("input", () => ctx.schedule());
    f.addEventListener("submit", (e) => e.preventDefault());
  }
  const ring = (f.elements.namedItem("ring") as HTMLSelectElement).value;
  const flag = (f.elements.namedItem("flag") as HTMLSelectElement).value;
  const q = (f.elements.namedItem("q") as HTMLInputElement).value.trim().toLowerCase();
  const all = [...S.rules].sort((a: any, b: any) => (RING_ORDER[ringWord(a)]! - RING_ORDER[ringWord(b)]!) || Date.parse(b.created_at) - Date.parse(a.created_at));
  const rows = all.filter((r: any) => (!ring || ringWord(r) === ring) && (!flag || (flag === "held" ? isHeld(r) : r.certificate_verified === false))
    && (!q || [r.id, r.title, r.response_id, behaviourOf(r)].some((s) => String(s ?? "").toLowerCase().includes(q))));
  setHTML("#d-n", `${fmt(rows.length)} of ${fmt(all.length)} rules`, root);
  setHTML("#d-t", !all.length ? empty("No rules yet. A rule appears here when a response releases it to shadow.") : !rows.length ? `<p class="dim">No rule matches.</p>` : `<div class="rules">${rows.map((r: any) => row(r, S)).join("")}</div>`, root);
}

const setCache: { data?: any; error?: string; at: number } = { at: 0 };
function loadSet(ctx: Ctx) {
  if (Date.now() - setCache.at < 15000) return;
  setCache.at = Date.now();
  api("/v1/coverage").then((v) => { setCache.data = v; setCache.error = undefined; ctx.schedule(); })
    .catch((e) => { setCache.error = e instanceof ApiError ? e.message : "The service did not answer."; ctx.schedule(); });
}

function coverage(root: HTMLElement, ctx: Ctx) {
  const S = ctx.S;
  once(root.querySelector<HTMLElement>("#d-body")!, `<section class="block"><h2>Techniques with a Mithridate rule</h2><div id="c-tech"></div></section>
    <section class="block"><h2>New over SigmaHQ, per rule</h2><div id="c-new"></div></section>
    <section class="block"><h2>The existing ruleset's ATT&amp;CK tags</h2><div id="c-set"></div></section>`);
  const live = S.rules.filter((r: any) => !r.retired);
  const by = new Map<string, any[]>();
  const unmapped: any[] = [];
  for (const r of live) { const t = techniquesOf(r); if (!t.length) unmapped.push(r); for (const x of t) by.set(x, [...(by.get(x) ?? []), r]); }
  const ringCount = (rs: any[]) => ["enforce", "canary", "shadow"].map((k) => [k, rs.filter((r) => ringWord(r) === k).length] as const).filter(([, n]) => n).map(([k, n]) => `${n} ${k}`).join(", ");
  setHTML("#c-tech", `${by.size ? `<table class="grid"><thead><tr><th>Technique</th><th>Rules</th><th>By ring</th></tr></thead><tbody>${[...by.entries()].sort().map(([t, rs]) => `<tr><td class="mono">${esc(t)}</td><td>${rs.map((r) => `<a href="#/detections/${esc(r.id)}">${esc(behaviourOf(r))}</a>`).join("<br>")}</td><td>${esc(ringCount(rs))}</td></tr>`).join("")}</tbody></table>` : `<p class="dim">No rule records an ATT&amp;CK technique yet.</p>`}
    <p class="note">${unmapped.length ? `${fmt(unmapped.length)} of ${fmt(live.length)} live rules record no technique, so they appear in no row above. ` : ""}A technique is shown only when the incident or the rule text carries one. Nothing is inferred from a rule's name, and this table says nothing about the organisation's other rules.</p>`, root);
  const rows = live.map((r: any) => ({ r, p: proofOf(r) })).filter((x: any) => x.p.coverage);
  const tot = rows.reduce((a: any, x: any) => ({ only: a.only + x.p.coverage.onlyCandidate, both: a.both + x.p.coverage.both, sg: a.sg + x.p.coverage.onlySigmahq, none: a.none + x.p.coverage.neither }), { only: 0, both: 0, sg: 0, none: 0 });
  setHTML("#c-new", rows.length ? `<table class="grid"><thead><tr><th>Rule</th><th>Only this rule</th><th>Both</th><th>Only SigmaHQ</th><th>Neither</th><th>SigmaHQ's recall on the variants</th></tr></thead><tbody>${rows.map(({ r, p }: any) => `<tr><td><a href="#/detections/${esc(r.id)}">${esc(behaviourOf(r))}</a></td><td class="num">${fmt(p.coverage.onlyCandidate)}</td><td class="num">${fmt(p.coverage.both)}</td><td class="num">${fmt(p.coverage.onlySigmahq)}</td><td class="num">${fmt(p.coverage.neither)}</td><td class="num">${esc(pct(p.coverage.mutantRecall, 0))}</td></tr>`).join("")}
    <tr class="total"><td>Together</td><td class="num">${fmt(tot.only)}</td><td class="num">${fmt(tot.both)}</td><td class="num">${fmt(tot.sg)}</td><td class="num">${fmt(tot.none)}</td><td></td></tr></tbody></table>
    <p class="note">Counts are seed events plus fresh variants, as the certificate recorded them against ${fmt(rows[0]!.p.coverage.rules)} SigmaHQ rules. A rule must catch something no SigmaHQ rule catches before it is released to shadow.</p>` : `<p class="dim">No certificate carries a SigmaHQ comparison yet.</p>`, root);
  loadSet(ctx);
  const cv = setCache.data;
  const bred = new Map<string, number>();
  for (const b of cv?.bred ?? []) bred.set(b.technique, (bred.get(b.technique) ?? 0) + 1);
  setHTML("#c-set", setCache.error ? `<p class="result bad" role="status">${esc(setCache.error)}</p>` : !cv ? `<p class="dim">Reading the ruleset's tags from the service.</p>`
    : !cv.ruleset.rules ? empty("The service has no existing ruleset loaded.")
    : `<p class="note"><span class="mono">${fmt(cv.ruleset.rules)}</span> existing rules, <span class="mono">${fmt(cv.ruleset.techniques.length)}</span> techniques tagged. A Mithridate rule covers ${fmt([...bred.keys()].filter((t) => cv.ruleset.techniques.some((x: any) => x.id === t)).length)} of them, and adds ${fmt([...bred.keys()].filter((t) => !cv.ruleset.techniques.some((x: any) => x.id === t)).length)} the ruleset does not tag.</p>
      <table class="grid"><thead><tr><th>Technique</th><th>Existing rules</th><th>Mithridate rules</th></tr></thead><tbody>${[...new Set([...cv.ruleset.techniques.map((x: any) => x.id), ...bred.keys()])].sort().map((t) => `<tr><td class="mono">${esc(t)}</td><td class="num">${fmt(cv.ruleset.techniques.find((x: any) => x.id === t)?.rules ?? 0)}</td><td class="num">${fmt(bred.get(t) ?? 0)}</td></tr>`).join("")}</tbody></table>
      <p class="note">Tags are read from each rule's own <span class="mono">tags:</span> list. ${cv.bred_unmapped ? `${fmt(cv.bred_unmapped)} live Mithridate rules record no technique and appear in no row. ` : ""}Nothing is inferred. Scope: Sysmon process creation.</p>`, root);
}

export const detections: Page = {
  id: "detections",
  title: "Detections",
  enter(ctx) { enterRule(ctx); },
  render(root, ctx) {
    if (ctx.args[0]) { renderRule(root, ctx, "detections"); return; }
    const S = ctx.S;
    const t = ctx.query.get("tab") === "coverage" ? "coverage" : "library";
    if (root.dataset.tab !== t) { root.dataset.tab = t; root.dataset.built = ""; root.innerHTML = `<header class="page-head"><h1 id="d-h"></h1></header>${tabs("#/detections", TABS, t)}<div id="d-body"></div>`; }
    const live = S.rules.filter((r: any) => !r.retired);
    const ok = live.filter((r: any) => r.certificate_verified).length;
    const title = !S.rules.length ? "No rules yet." : `${fmt(live.length)} rules. ${ok === live.length ? "Every certificate verifies." : `${fmt(ok)} certificates verify.`}`;
    const h = root.querySelector<HTMLElement>("#d-h")!;
    if (h.textContent !== title) h.textContent = title;
    if (t === "library") library(root, ctx); else coverage(root, ctx);
    void head;
    void ringOf;
  },
};
