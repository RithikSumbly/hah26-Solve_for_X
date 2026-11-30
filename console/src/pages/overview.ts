/**
 * Overview, for a CISO first: what waits for a person, how fast a gap closes, what is protected and whether it can
 * be proven. Then the detection engineer's strip. Every number is read from the service; every figure links through.
 */
import { type Ctx, type Page, esc, fmt, count, once, setHTML, head, ago, isIncident, incidentOpen, respWord, ringOf } from "./ui.ts";
import { behaviourOf, isHeld, needsNext, ringWord } from "./shared.ts";
import { ledgerSentence } from "./audit.ts";
import { SILENT_MIN } from "./sensors.ts";
import { useResource, type Resource } from "../api.ts";

interface Tile { id: string; feature: string; title: string; value: number | string | null; unit: string | null; detail: string; href: string; state: "ok" | "attention" | "unavailable" }
let tiles: Resource<{ tiles: Tile[] }> | null = null;

/** Figures the features put on this page (GET /v1/overview/tiles). Nothing is drawn while there are none. */
function featureTiles(): string {
  const r = tiles?.get();
  if (!r || r.state === "loading") return "";
  if (r.state !== "ready") return `<h2 id="o-f">From the features</h2><p class="dim">${esc(r.error.refusal ? r.error.message : "The feature figures could not be read from the service.")}</p>`;
  if (!r.data.tiles.length) return "";
  const cards = r.data.tiles.map((t) => {
    if (t.state === "unavailable") return `<div class="fig"><span class="fig-n num dimmer">n/a</span><span class="fig-l">${esc(t.title)}</span><span class="fig-w">${esc(t.detail)}</span></div>`;
    const v = typeof t.value === "number" ? fmt(t.value) : esc(String(t.value ?? ""));
    return fig(esc(t.href), v, t.unit ? `${t.title}, ${t.unit}` : t.title, esc(t.detail), t.state === "attention" ? "attn" : "");
  }).join("");
  return `<h2 id="o-f">From the features</h2><div class="figs">${cards}</div>`;
}

const fig = (href: string, value: string, label: string, who: string, tone = "") =>
  `<a class="fig ${tone}" href="${href}"><span class="fig-n num">${value}</span><span class="fig-l">${esc(label)}</span><span class="fig-w">${who}</span></a>`;


function numbers(S: any) {
  const sum = S.summary;
  const rules: any[] = S.rules;
  const live = rules.filter((r) => !r.retired);
  const ring = (k: string) => sum?.rules?.by_ring ? Number(sum.rules.by_ring[k] ?? 0) : live.filter((r) => ringOf(r) === k).length;
  const incidents = S.responses.filter(isIncident);
  const open = incidents.filter((r: any) => incidentOpen(r, rules));
  const certOk = live.filter((r) => r.certificate_verified).length;
  // Held: paused, pinned, or out of step with the ledger, each rule counted once. Only the last kind is listed under Integrity.
  const outOfStep = live.filter((r) => r.integrity && r.integrity !== "ok").length;
  const held = live.filter(isHeld).length;
  return { sum, live, ring, incidents, open, certOk, held, outOfStep, canary: ring("canary"), shadow: ring("shadow"), enforce: ring("enforce"), pending: sum?.approvals?.pending };
}

function statement(S: any, n: ReturnType<typeof numbers>): string {
  const chain = S.verify ?? S.status?.ledger?.chain;
  if (chain && chain.ok === false) return "The ledger chain is broken. Promotions are held.";
  if (n.canary) return `${count(n.canary, "rule")} in canary ${n.canary === 1 ? "waits" : "wait"} for an approver.`;
  if (n.pending) return `${count(n.pending, "approval")} issued, not yet presented.`;
  if (n.open.length) return `${count(n.open.length, "incident")} ${n.open.length === 1 ? "is" : "are"} open.`;
  if (!n.live.length) return "No rule yet. Nothing is bred until a person hands an incident in.";
  return "Nothing waits for a person.";
}

function decisions(S: any, n: ReturnType<typeof numbers>): string {
  return `<div class="figs">
    ${fig("#/incidents?status=open", fmt(n.open.length), "Open incidents", `Still breeding, or a rule not yet at enforce. ${fmt(n.incidents.length)} in all.`)}
    ${fig("#/approvals", fmt(n.canary), "Rules in canary", "An approver decides enforce, and it is not the person who promoted it.", n.canary ? "attn" : "")}
    ${fig("#/approvals", n.pending == null ? "..." : fmt(n.pending), "Approvals issued, not used", "Signed, single use, and they expire.", n.pending ? "attn" : "")}
  </div>`;
}

function speed(S: any): string {
  const t = S.summary?.incident_to_shadow_s;
  const e = S.summary?.incident_to_enforce_s;
  const tt = (x: number) => `${fmt(Math.round(x * 10) / 10)} s`;
  return `<div class="figs">
    ${t?.n ? `<a class="fig" href="#/incidents"><span class="fig-n num">${tt(t.median)}</span><span class="fig-l">Incident to shadow, median</span><span class="fig-w">Over ${fmt(t.n)} rules.</span></a>
    <a class="fig" href="#/incidents"><span class="fig-n num">${tt(t.p90)}</span><span class="fig-l">Incident to shadow, p90</span><span class="fig-w">Nearest rank, newest ${fmt(t.sample_limit)} rules at most.</span></a>`
      : `<div class="fig"><span class="fig-n num">...</span><span class="fig-l">Incident to shadow</span><span class="fig-w">${S.summary ? "No rule has been grown yet." : "Reading it from the service."}</span></div>`}
    ${e?.n ? `<a class="fig" href="#/approvals"><span class="fig-n num">${tt(e.median)}</span><span class="fig-l">Incident to enforce, median</span><span class="fig-w">Over ${fmt(e.n)} enforced rules. p90 ${tt(e.p90)}.</span></a>`
      : `<div class="fig"><span class="fig-n num dimmer">None</span><span class="fig-l">Incident to enforce</span><span class="fig-w">${S.summary ? "No rule has been enforced yet." : "Reading it from the service."}</span></div>`}
  </div>`;
}

function proof(S: any, n: ReturnType<typeof numbers>): string {
  const chain = S.verify ?? S.status?.ledger?.chain;
  const ok = chain ? chain.ok : null;
  const total = n.live.length;
  const stepRow = `<a class="ringrow" href="#/detections" aria-label="Rules by ring">
    <span class="ringcell shadow"><b class="num">${fmt(n.shadow)}</b><span>shadow</span></span><i></i>
    <span class="ringcell canary"><b class="num">${fmt(n.canary)}</b><span>canary</span></span><i></i>
    <span class="ringcell enforce"><b class="num">${fmt(n.enforce)}</b><span>enforce</span></span></a>`;
  return `<div class="figs">
    <div class="fig wide"><span class="fig-l">Rules by ring</span>${stepRow}<span class="fig-w">${n.sum?.rules?.retired ? `${fmt(n.sum.rules.retired)} retired. ` : ""}Shadow records and alerts no one.</span></div>
    ${fig("#/detections", `${fmt(n.certOk)} of ${fmt(total)}`, "Certificates verified", "Each covers the stored rule text and verifies against its key.", total && n.certOk < total ? "attn" : "")}
    ${fig("#/audit", ok == null ? "..." : ok ? "Intact" : "Broken", "Ledger chain", `${fmt(S.status?.ledger?.entries ?? S.summary?.ledger?.entries ?? 0)} entries${chain?.checked_at ? `, checked ${esc(ago(chain.checked_at))}` : ""}.`, ok === false ? "attn" : "")}
    ${fig(n.outOfStep || n.sum?.held?.promotions_held ? "#/audit?tab=integrity" : "#/detections?flag=held", fmt(n.held), "Held rules", n.held ? "Paused, pinned, or out of step with the ledger." : "None paused, pinned or out of step.", n.held ? "attn" : "")}
  </div>`;
}

function engineer(S: any, ctx: Ctx): string {
  const incs = S.responses.filter(isIncident).slice(0, 6);
  const waiting = S.rules.filter((r: any) => !r.retired && ringOf(r) !== "enforce").slice(0, 6);
  const tail: any[] = [...(S.ledgerTail ?? [])].reverse().slice(0, 7);
  const col = (title: string, more: string, body: string) => `<section class="strip"><h2>${esc(title)}<a class="more" href="${more}">All</a></h2>${body}</section>`;
  return `<div class="strips">
    ${col("Latest incidents", "#/incidents", incs.length ? `<ul class="rows lead">${incs.map((r: any) => `<li><a href="#/incidents/${esc(r.id)}"><span class="mono">${esc(r.id)}</span><span>${esc(respWord(r))}</span><span class="faint">${esc(ago(r.created_at))}</span></a></li>`).join("")}</ul>` : `<p class="dim">No incident yet.</p>`)}
    ${col("Rules waiting", "#/detections", waiting.length ? `<ul class="rows">${waiting.map((r: any) => { const nx = needsNext(r, S); return `<li><a href="#/detections/${esc(r.id)}"><span class="clip">${esc(behaviourOf(r))}</span><span class="tag ${esc(ringWord(r))}"><i></i>${esc(ringWord(r))}</span><span class="faint">${esc(nx?.who ?? "")}</span></a></li>`; }).join("")}</ul>` : `<p class="dim">No rule waits in shadow or canary.</p>`)}
    ${col("Recent ledger actions", "#/audit", tail.length ? `<ul class="rows lead">${tail.map((e: any) => `<li><a href="#/audit"><span class="mono">${e.seq}</span><span class="clip">${ledgerSentence(e)}</span><span class="faint">${esc(ago(e.time))}</span></a></li>`).join("")}</ul>` : `<p class="dim">Reading the ledger.</p>`)}
  </div>`;
}

/** Events per bucket from the service's timeseries; the window before it is read in the same call, for comparison. */
function chart(S: any): string {
  const ts = S.timeseries;
  if (!ts || !Array.isArray(ts.buckets) || ts.buckets.length < 2) return `<p class="dim">The service has too few minutes of events to draw yet.</p>`;
  const all = ts.buckets as any[];
  const half = Math.floor(all.length / 2);
  const cur = all.slice(half), prev = all.slice(0, half);
  const fo = (b: any) => Number(b.by_disposition?.novel ?? 0) + Number(b.by_disposition?.novel_deferred ?? 0);
  const tot = (a: any[]) => a.reduce((x, b) => x + Number(b.total ?? 0), 0);
  const tfo = (a: any[]) => a.reduce((x, b) => x + fo(b), 0);
  const W = 640, H = 140, P = 22;
  const max = Math.max(1, ...cur.map((b) => Number(b.total ?? 0)));
  const bw = (W - P * 2) / cur.length;
  const bars = cur.map((b, i) => {
    const h = (Number(b.total ?? 0) / max) * (H - P * 2), f = (fo(b) / max) * (H - P * 2), x = P + i * bw;
    return `<rect x="${x + 1}" y="${H - P - h}" width="${Math.max(1, bw - 2)}" height="${h}" rx="1.5" fill="rgba(234,223,216,0.42)"><title>${new Date(b.start).toLocaleTimeString("en-GB", { hour12: false, hour: "2-digit", minute: "2-digit" })}: ${b.total} events, ${fo(b)} foreign</title></rect>${fo(b) ? `<rect x="${x + 1}" y="${H - P - f}" width="${Math.max(1, bw - 2)}" height="${f}" rx="1.5" fill="#5FE0D6"/>` : ""}`;
  }).join("");
  const tl = (iso: string) => new Date(iso).toLocaleTimeString("en-GB", { hour12: false, hour: "2-digit", minute: "2-digit" });
  const d = tot(cur) - tot(prev);
  return `<svg viewBox="0 0 ${W} ${H}" class="chart" role="img" aria-label="Events per ${esc(ts.bucket ?? "minute")}, last ${cur.length} buckets">
      <line x1="${P}" x2="${W - P}" y1="${H - P}" y2="${H - P}" stroke="rgba(234,223,216,0.22)"/>${bars}
      <text x="${P}" y="${H - 6}" class="axis">${tl(cur[0].start)}</text><text x="${W - P}" y="${H - 6}" text-anchor="end" class="axis">${tl(cur[cur.length - 1].start)}</text>
      <text x="${P}" y="12" class="axis">${fmt(max)} a minute at most</text></svg>
    <p class="chart-key"><span><i class="k pearl"></i>self and known</span><span><i class="k cyan"></i>foreign</span></p>
    <p class="note">Last ${cur.length} min: <b class="num">${fmt(tot(cur))}</b> events, <b class="num">${fmt(tfo(cur))}</b> foreign. The ${prev.length} min before: <b class="num">${fmt(tot(prev))}</b>, <b class="num">${fmt(tfo(prev))}</b> foreign${d === 0 ? ", the same total" : `, so ${d > 0 ? "up" : "down"} ${fmt(Math.abs(d))}`}.</p>`;
}

function sensorLine(S: any): string {
  const d = S.sensors;
  if (!d || d.unavailable) return `<p class="dim">${d?.unavailable ? "Sensors are not available from this service yet." : "Reading sensors."}</p>`;
  const list = (d.sensors ?? []).filter((s: any) => s.active);
  const silent = list.filter((s: any) => !s.last_seen_at || Date.now() - Date.parse(s.last_seen_at) > SILENT_MIN * 60_000);
  const sent = list.length - silent.length;
  const tail = !list.length ? "No sensor key is active." : !sent ? `No active sensor has sent an event in the last ${SILENT_MIN} min.` : `${fmt(sent)} of ${fmt(list.length)} active sensors sent an event in the last ${SILENT_MIN} min${silent.length ? `, and ${fmt(silent.length)} ${silent.length === 1 ? "has" : "have"} been silent longer` : ""}.`;
  return `<p><a href="#/sensors">${esc(tail)}</a></p>`;
}

export const overview: Page = {
  id: "overview",
  title: "Overview",
  enter() { tiles?.stop(); tiles = null; },
  render(root, ctx) {
    const S = ctx.S;
    once(root, `<header class="page-head"><h1 id="o-h"></h1></header>
      <section class="block" aria-labelledby="o-d"><h2 id="o-d">Decisions waiting</h2><div id="o-dec"></div></section>
      <section class="block" id="o-feat" aria-labelledby="o-f"></section>
      <section class="block" aria-labelledby="o-s"><h2 id="o-s">How fast a gap closes</h2><div id="o-speed"></div></section>
      <section class="block" aria-labelledby="o-p"><h2 id="o-p">Protected, and provable</h2><div id="o-proof"></div></section>
      <section class="block" aria-labelledby="o-e"><h2 id="o-e">The detection engineer's strip</h2><div id="o-eng"></div></section>
      <section class="block" aria-labelledby="o-v"><h2 id="o-v">Events in the last hour</h2><div id="o-chart"></div><div id="o-sens"></div></section>`);
    const n = numbers(S);
    const h = root.querySelector<HTMLElement>("#o-h")!;
    const t = S.status || S.summary ? statement(S, n) : "Reading the service.";
    if (h.textContent !== t) h.textContent = t;
    setHTML("#o-dec", decisions(S, n), root);
    if (!tiles) tiles = useResource<{ tiles: Tile[] }>("/v1/overview/tiles", { every: 10_000, onChange: ctx.schedule });
    const ft = featureTiles();
    root.querySelector<HTMLElement>("#o-feat")!.hidden = !ft;
    setHTML("#o-feat", ft, root);
    setHTML("#o-speed", speed(S), root);
    setHTML("#o-proof", proof(S, n), root);
    setHTML("#o-eng", engineer(S, ctx), root);
    setHTML("#o-chart", chart(S), root);
    setHTML("#o-sens", sensorLine(S), root);
  },
};
