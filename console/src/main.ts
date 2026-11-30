import { api, ApiError, stream, type Frame, type Person, type PersonId } from "./api.ts";
import { establish, mountIdentityBar, roster } from "./auth.ts";
import { startPlasma } from "./plasma.ts";
import { openCertificate } from "./certificate.ts";
import { nameBehaviour, conditionsFromYaml, type Condition } from "./behaviour.ts";
import { PAGES, LEGACY, ROUTES, landing, navFor, reachable } from "./pages/index.ts";
import { useBehaviour, integrityItems } from "./pages/shared.ts";
import { installHold, loadPromotes, loadDetail } from "./pages/actions.ts";
import { optional, setHTML, type Ctx } from "./pages/ui.ts";

/* =============================================================================================================
   State. Everything shown comes from the service through the console's proxy; nothing is invented here.
   ============================================================================================================= */
type View = "response" | string;
interface Group {
  index: number; eventIds: string[];
  born: string[]; gone: Set<string>; destroyedSelf: number; destroyedInvalid: number;
  rounds: number; tested: number; caught: number; generations: number;
  winner?: any; gate?: any; ring?: any; certificate?: any; bound: boolean; live: boolean;
}
interface RespState {
  id: string; frames: number; detected: Map<string, any>; targets: string[][] | null; groups: Map<number, Group>;
  stations: Set<string>; ended: boolean; stop?: () => void; liveFrom: number; summary?: string; split?: string;
}

const S = {
  view: "response" as View,
  people: [] as Person[],
  actor: "" as PersonId,
  /** Demo mode: people are switched, not signed in (the service says so; the banner and the switch follow it). */
  demo: false,
  status: null as any,
  events: [] as any[],
  eventCursor: 0,
  responses: [] as any[],
  rules: [] as any[],
  focus: null as string | null,
  pinned: false,
  resp: new Map<string, RespState>(),
  details: new Map<string, any>(),
  ledgerTail: [] as any[],
  ledger: null as any,
  verify: null as any,
  verifyError: null as string | null,
  openEntry: -1,
  findings: [] as any[],
  quarantined: [] as any[],
  voice: { text: "", refused: false, rule: "", n: 0 },
  ledgerPromotes: [] as any[],
  openGroup: new Map<string, number>(),
  totals: null as null | { received: number; by: Record<string, { n: number; capped: boolean }> },
  replay: { enabled: false, attacks: [] as any[], busy: "", result: null as any, error: "" },
  /* Enterprise shell: the route, and what only the new pages read. */
  page: "overview",
  args: [] as string[],
  query: new URLSearchParams(),
  recent: [] as any[],
  summary: null as any,
  timeseries: null as any,
  sensors: null as any,
  peopleDir: null as any,
  settings: null as any,
  approvalsAll: null as any,
  approvalsError: "",
};

/* The 90 BPM grid (667 ms): live candidate changes land on a beat, so simultaneous events land together. */
const BEAT = 667;
let beat = 0;
setInterval(() => { beat++; if (S.view === "response" && S.responses.some((r) => r.id === S.focus && live(r))) schedule(); }, BEAT);

const $ = <T extends HTMLElement = HTMLElement>(sel: string, root: ParentNode = document) => root.querySelector(sel) as T;
const esc = (s: unknown) => String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]!);
const fmt = (n: number) => n.toLocaleString("en-GB");
const short = (h: string, n = 10) => (h ? String(h).slice(0, n) : "");
const base = (p: string) => String(p ?? "").split(/[\\/]/).pop() ?? "";
const personOf = (actor: string) => String(actor ?? "").replace(/^[a-z]+:/, "");
/** One id for a rule's origin: the engine's incident digest in the title reads as the response id the service uses. */
const ruleTitle = (r: any) => (r?.response_id ? String(r.title ?? "").replace(/from incident [0-9a-f]{6,}/, `from response ${r.response_id}`) : String(r?.title ?? ""));
const ago = (iso: string) => {
  const s = Math.max(0, Math.round((Date.now() - Date.parse(iso)) / 1000));
  return s < 60 ? `${s} s ago` : s < 3600 ? `${Math.floor(s / 60)} min ago` : `${Math.floor(s / 3600)} h ago`;
};
const time = (iso: string) => (iso ? new Date(iso).toLocaleTimeString("en-GB", { hour12: false }) : "");
const cap = (s: string) => (s ? s[0]!.toUpperCase() + s.slice(1) : s);
const sentence = (s: string) => { const t = cap(String(s ?? "").trim()); return /[.!?]$/.test(t) ? t : `${t}.`; };
const words = ["No", "One", "Two", "Three", "Four", "Five", "Six", "Seven", "Eight", "Nine", "Ten"];
const count = (n: number, one: string, many = one + "s") => `${n <= 10 ? words[n] : fmt(n)} ${n === 1 ? one : many}`;
const reduced = matchMedia("(prefers-reduced-motion: reduce)").matches;

const Y = (size = 28, filled = false) => `<svg viewBox="0 0 32 32" width="${size}" height="${size}" aria-hidden="true"><path d="M16 29V17M16 17L8.5 8.5M16 17l7.5-8.5" fill="none" stroke="currentColor" stroke-width="2.4" stroke-linecap="round"/><circle cx="7" cy="6.8" r="3" fill="${filled ? "currentColor" : "none"}" stroke="currentColor" stroke-width="2"/><circle cx="25" cy="6.8" r="3" fill="${filled ? "currentColor" : "none"}" stroke="currentColor" stroke-width="2"/></svg>`;

/* =============================================================================================================
   Polling and streams
   ============================================================================================================= */
async function poll<T>(fn: () => Promise<T>, every: number, after?: (v: T) => void) {
  const tick = async () => {
    try { const v = await fn(); after?.(v); } catch { /* the status line says when the service is unreachable */ }
    setTimeout(tick, every);
  };
  await tick();
}

function incidentEventIds(): Set<string> {
  const out = new Set<string>();
  for (const r of S.responses) if (r.kind === "reported" || (r.rule_ids ?? []).length) for (const id of r.event_ids ?? []) out.add(id);
  return out;
}

function chooseFocus() {
  if (S.pinned && S.focus && S.responses.some((r) => r.id === S.focus)) return;
  const pick = S.responses.find((r) => r.status === "running" && (r.kind === "reported" || r.kind === "novel"))
    ?? S.responses.find((r) => r.status === "queued" && r.kind === "reported")
    ?? S.responses.find((r) => (r.rule_ids ?? []).length)
    ?? S.responses.find((r) => r.kind === "reported")
    ?? S.responses[0];
  if (pick && pick.id !== S.focus) focusResponse(pick.id, false);
}

function newGroup(index: number, eventIds: string[] = []): Group {
  return { index, eventIds, born: [], gone: new Set(), destroyedSelf: 0, destroyedInvalid: 0, rounds: 0, tested: 0, caught: 0, generations: 0, bound: false, live: false };
}

function focusResponse(id: string, pinned: boolean) {
  S.focus = id;
  S.pinned = pinned;
  if (!S.resp.has(id)) {
    const st: RespState = { id, frames: 0, detected: new Map(), targets: null, groups: new Map(), stations: new Set(), ended: false, liveFrom: Date.now() + 1200 };
    S.resp.set(id, st);
    st.stop = stream(id, (f) => onFrame(st, f), () => { st.ended = true; schedule(); });
  }
  schedule();
}

function group(st: RespState, g: number | undefined): Group {
  const i = typeof g === "number" ? g : 0;
  let x = st.groups.get(i);
  if (!x) { x = newGroup(i, st.targets?.[i] ?? []); st.groups.set(i, x); }
  return x;
}

const STATION_OF: Record<string, string> = {
  detected: "Detected", antigen: "Antigen", candidate_born: "Breed", candidate_destroyed: "Self", generation: "Self",
  dose_round: "Doses", winner: "Winner", experiment: "Winner", certificate: "Certificate", gate: "Gate", ring: "Ring", bound: "Ring",
};
const STATIONS = ["Detected", "Antigen", "Breed", "Self", "Doses", "Winner", "Certificate", "Gate", "Ring"];

function onFrame(st: RespState, f: Frame) {
  st.frames++;
  const d = f.data;
  const live = Date.now() > st.liveFrom;
  if (STATION_OF[f.type]) st.stations.add(STATION_OF[f.type]!);
  switch (f.type) {
    case "detected": if (d.event?.id) st.detected.set(d.event.id, d); break;
    case "trace":
      if (d.stage === "targets" && Array.isArray(d.data)) {
        if (d.group === undefined && d.data.every((x: unknown) => Array.isArray(x))) st.targets = d.data;
        if (typeof d.message === "string" && d.group === undefined) st.split = d.message;
        d.data.forEach((ids: unknown, i: number) => { if (Array.isArray(ids) && d.group === undefined) group(st, i).eventIds = ids; });
      }
      if (d.stage === "groups") st.summary = d.message;
      break;
    case "candidate_born": group(st, d.group).born.push(d.id); break;
    case "candidate_destroyed": {
      const g = group(st, d.group);
      g.gone.add(d.id);
      if (d.reason === "self") g.destroyedSelf++; else g.destroyedInvalid++;
      break;
    }
    case "dose_round": { const g = group(st, d.group); g.rounds++; g.tested += d.tested ?? 0; g.caught += d.caught ?? 0; break; }
    case "generation": group(st, d.group).generations++; break;
    case "winner": group(st, d.group).winner = d; break;
    case "certificate": group(st, d.group).certificate = d.certificate; break;
    case "gate": group(st, d.group).gate = d; break;
    case "ring": { const g = group(st, d.group); g.ring = d; if (d.to === "shadow") { g.bound = true; g.live = live; } break; }
    case "bound": group(st, d.group).bound = true; break;
  }
  schedule();
}

/* =============================================================================================================
   Rendering: one requestAnimationFrame per burst of frames.
   ============================================================================================================= */
let queued = false;
function schedule() {
  if (queued) return;
  queued = true;
  requestAnimationFrame(() => { queued = false; render(); });
}

function ctx(): Ctx {
  // `actor` is read when used: a page that keeps this ctx in a click handler must act as the person chosen now.
  return { S, args: S.args, query: S.query, get actor() { return S.actor; }, schedule, go: (h: string) => { location.hash = h; }, loadLedger: () => void loadLedger(), verifyNow: () => void runVerify() };
}

function render() {
  renderBar();
  const main = $("#view");
  const key = S.view;
  const legacy = key === "response";
  const mkey = legacy ? key : `${S.page}/${S.args.join("/")}`;
  if (main.dataset.view !== mkey) {
    main.dataset.view = mkey;
    main.innerHTML = `<div class="view" id="v-${legacy ? key : S.page}"></div>`;
  }
  const root = $(`#v-${legacy ? key : S.page}`, main);
  if (key === "response") renderResponse(root);
  else PAGES[S.page]?.render(root, ctx());
}

/**
 * Sidebar links for pages found by the registry's glob: this person's role may see them and their server feature is active.
 * They sit between the original links and "API docs", in the sidebar's own markup and classes. Redrawn only when they change.
 */
let navKey = "";
function renderNavExtra() {
  const me = S.people.find((p) => p.id === S.actor);
  const items = navFor(me?.role ?? "viewer", S.status?.features ?? null);
  const key = items.map((i) => `${i.id}|${i.href}|${i.label}|${i.badge(S) ?? ""}`).join(";");
  if (key === navKey) return;
  navKey = key;
  const nav = document.querySelector(".nav")!;
  for (const a of nav.querySelectorAll("a[data-extra]")) a.remove();
  const ext = nav.querySelector("a.ext");
  for (const i of items) {
    const a = document.createElement("a");
    a.href = i.href; a.dataset.page = i.id; a.dataset.extra = "1";
    const n = i.badge(S);
    a.innerHTML = `<svg viewBox="0 0 20 20" width="18" height="18" aria-hidden="true"><path d="${i.icon}" fill="none" stroke="currentColor" stroke-width="1.3" stroke-linecap="round" stroke-linejoin="round"/></svg><span></span>${n ? ` <span class="count">${n}</span>` : ""}`;
    a.querySelector("span")!.textContent = i.label;
    nav.insertBefore(a, ext);
  }
}

function renderBar() {
  renderNavExtra();
  for (const a of document.querySelectorAll<HTMLAnchorElement>(".nav a[data-page]")) {
    if (a.dataset.page === S.page) a.setAttribute("aria-current", "page"); else a.removeAttribute("aria-current");
  }
  const s = S.status;
  const el = $("#service");
  if (!s) { el.textContent = "Connecting to the service."; }
  else {
    const chain = s.ledger?.chain;
    const ok = S.verify && Date.parse(S.verify.checked_at) > Date.parse(chain?.checked_at ?? 0) ? S.verify.ok : chain?.ok;
    const running = s.responses?.running ?? 0;
    const line = `${s.ready ? "<b>ready</b>" : "<b>not ready</b>"} · ledger ${count(s.ledger?.entries ?? 0, "entry", "entries").toLowerCase()} · ${ok ? "chain intact" : "<b>chain broken</b>"}${running ? ` · <b>breeding</b>` : ""}`;
    if (el.innerHTML !== line) el.innerHTML = line;
  }
  const held = integrityItems(S, time, (r) => ruleBehaviour(r)).length;
  const c = $("#integrity-count");
  c.hidden = held === 0;
  c.textContent = String(held);
  const waiting = S.rules.filter((r) => !r.retired && r.ring === "canary").length;
  const ac = $("#approvals-count");
  ac.hidden = waiting === 0;
  ac.textContent = String(waiting);
}

/* ---- Response ----------------------------------------------------------------------------------------------- */
function renderResponse(root: HTMLElement) {
  if (!root.dataset.built) {
    root.dataset.built = "1";
    root.innerHTML = `
      <section class="statement" aria-live="polite"><h1 id="r-title"></h1><p id="r-sub"></p><div class="meta mono dim" id="r-meta"></div></section>
      <div class="stage-grid">
        <div class="stage">
          <ol class="stations" id="r-stations" aria-label="Stations of the response">${STATIONS.map((s) => `<li data-s="${s}"><i></i>${s}</li>`).join("")}</ol>
          <div class="lanes" id="r-lanes"></div>
        </div>
        <aside class="aside">
          <div><h2>Arriving from the sensor</h2><p class="mono faint" id="r-received"></p><div class="counts" id="r-counts"></div><ul class="feed" id="r-feed" aria-label="Latest events" style="margin-top:14px"></ul></div>
          <div class="replay" id="r-replay" hidden><h2>Replay an attack</h2><p class="note">Demo only. A recording from the lab corpus goes through the real sensor, as the first attack did. Each is one SigmaHQ mostly misses on fresh variants.</p><ul id="rp-list"></ul><p class="rp-status" id="rp-status" role="status" aria-live="polite"></p></div>
          <div><h2>Responses</h2><ul class="resp-list" id="r-list"></ul></div>
        </aside>
      </div>`;
  }
  const r = S.responses.find((x) => x.id === S.focus);
  const st = S.focus ? S.resp.get(S.focus) : undefined;
  const total = S.eventCursor;
  let title = "", sub = "";
  if (!r) {
    title = S.eventCursor ? `Watching ${fmt(total)} events. Nothing foreign yet.` : "Waiting for the first event.";
    sub = "Events arrive from the sensor and are scored against the organisation's normal activity. A response opens when something no rule catches looks foreign, or when an analyst hands events in.";
  } else {
    const groups = st?.targets?.length ?? 0;
    const rules = (r.rule_ids ?? []).length;
    const why = st?.split ? /\(([^)]+)\)/.exec(st.split)?.[1] : undefined;
    const n = (r.event_ids ?? []).length;
    if (r.status === "queued") { title = "Handed in. Waiting for a breeding slot."; sub = r.reason ? `Reason given: ${r.reason}` : "Queued behind the response that is running."; }
    else if (r.status === "running") {
      const shadow = [...(st?.groups.values() ?? [])].filter((g) => g.bound).length;
      title = groups > 1 ? `One incident, ${count(groups, "behaviour").toLowerCase()}. ${shadow ? `${count(shadow, "rule")} bound, breeding the rest.` : "Breeding a rule for each."}` : groups ? (shadow ? "Bound. Measuring it." : "One behaviour. Breeding.") : "Response opened. Reading the incident.";
      sub = groups > 1
        ? `The engine split ${count(n, "event").toLowerCase()} into ${count(groups, "behaviour").toLowerCase()}${why ? ` (${why})` : ""} and breeds one rule per behaviour. Each candidate that fires on normal activity is destroyed; survivors are dosed with variants of the attack.`
        : "Each candidate that fires on normal activity is destroyed. Survivors are dosed with variants of the attack, then measured on held-out events they never saw.";
    } else if (r.status === "failed") { title = "Failed. The response did not finish."; sub = r.error ?? ""; }
    else if (rules && groups > 1) {
      title = rules === groups ? `One incident. ${count(groups, "behaviour")}, one rule each.` : `One incident, ${count(groups, "behaviour").toLowerCase()}. ${count(rules, "rule")} in shadow.`;
      sub = `${count(n, "event")} handed in. The engine found ${count(groups, "distinct behaviour").toLowerCase()} in them${why ? ` (${why})` : ""}, so it bred one rule per behaviour. Each rule binds one thing and moves through the rings on its own. All are in shadow: recorded, never alerted.`;
    }
    else if (rules) {
      title = `Bound. ${count(rules, "rule")} in shadow.`;
      sub = "Shadow records every match and alerts no one. A person moves each rule to canary, and a second person approves enforce.";
    } else if (r.verdict === "known") { title = "Known. The existing rules already catch this."; sub = "No rule was bred. SigmaHQ covers this behaviour."; }
    else { title = "Not deployed. No candidate survived."; sub = "Every candidate either touched self or failed the gate. Nothing was released."; }
  }
  setText("#r-title", title, root);
  setText("#r-sub", sub, root);
  const meta = r ? [r.id, r.kind === "reported" ? "handed in by an analyst" : `opened by the innate layer${r.reason ? ` (${r.reason})` : ""}`, `${count((r.event_ids ?? []).length, "event")}`, r.status, r.finished_at ? `took ${Math.round((Date.parse(r.finished_at) - Date.parse(r.created_at)) / 100) / 10} s` : `opened ${ago(r.created_at)}`] : [];
  setHTML("#r-meta", meta.map((m) => `<span>${esc(m)}</span>`).join(""), root);

  for (const li of root.querySelectorAll<HTMLElement>("#r-stations li")) li.classList.toggle("on", !!st?.stations.has(li.dataset.s!));
  renderLanes($("#r-lanes", root), r, st);

  // Aside: the feed and the responses list (secondary).
  const inc = incidentEventIds();
  const T = S.totals;
  setText("#r-received", T ? `${fmt(T.received)} received, by sequence number` : "Counting.", root);
  const tot = (k: string) => { const x = T?.by[k]; return x ? `${fmt(x.n)}${x.capped ? "+" : ""}` : fmt(dispCount(k)); };
  setHTML("#r-counts", [["self", "self"], ["known", "known"], ["novel", "foreign"]].map(([k, l]) => `<div><b>${tot(k!)}</b><span>${l}</span></div>`).join(""), root);
  renderReplay(root);
  const feed = $("#r-feed", root);
  const top = S.events.slice(0, 14);
  const sig = top.map((e) => e.id + e.disposition + (inc.has(e.id) ? 1 : 0)).join();
  if (feed.dataset.sig !== sig) {
    feed.dataset.sig = sig;
    feed.innerHTML = top.map((e) => `<li class="${inc.has(e.id) ? "incident" : ""} ${e.disposition === "known" ? "known" : ""}"><i></i><span class="mono ${inc.has(e.id) ? "cyan" : "dim"}">${esc(e.id)}</span><span class="disp">${esc(dispWord(e.disposition))}</span></li>`).join("");
  }
  const list = $("#r-list", root);
  const shown = S.responses.slice(0, 30);
  const lsig = shown.map((x) => x.id + x.status + (x.rule_ids ?? []).length).join() + S.focus;
  if (list.dataset.sig !== lsig) {
    list.dataset.sig = lsig;
    list.innerHTML = shown.map((x) => `<li><button data-resp="${esc(x.id)}" aria-current="${x.id === S.focus}"><span class="what">${esc(respWord(x))}</span><span class="mono faint">${esc(time(x.created_at))}</span><span class="mono faint">${esc(x.id)}</span><span class="mono faint">${count((x.event_ids ?? []).length, "event")}</span></button></li>`).join("") || `<li class="faint">None yet.</li>`;
  }
}

/* ---- Replay an attack (demo only) --------------------------------------------------------------------------- */
const attackName = (a: any) => String(a.id).split("__")[1] ?? a.id;
function renderReplay(root: HTMLElement) {
  const box = $("#r-replay", root);
  if (!box) return;
  box.hidden = !S.replay.enabled || !S.replay.attacks.length;
  if (box.hidden) return;
  const R = S.replay;
  // Written exactly as the browser serialises it (one space, disabled=""), so setHTML sees no change and leaves
  // the buttons alone between polls; otherwise they were replaced twice a second and clicks and focus were lost.
  const list = R.attacks.map((a) => `<li><button class="rp" data-replay="${esc(a.id)}"${R.busy ? ' disabled=""' : ""} aria-describedby="rp-status"><span class="t">${esc(attackName(a))}</span><span class="mono faint">${esc(a.technique)} · ${count(a.events, "event").toLowerCase()} · SigmaHQ caught ${fmt(a.sigmahq.caught)} of ${fmt(a.sigmahq.tested)} variants</span></button></li>`).join("");
  setHTML("#rp-list", list, root);
  let st = "";
  if (R.busy) st = `<span>Replaying ${esc(R.busy)} through the sensor. Watch the feed.</span>`;
  else if (R.error) st = `<span>${esc(R.error)}</span>`;
  else if (R.result) {
    const x = R.result;
    if (!x.ok) st = `<span>${esc(x.message)}</span>`;
    else {
      const d = x.dispositions as Record<string, number>;
      const sent = Object.values(d).reduce((a, b) => a + b, 0);
      const parts = [`Replayed ${esc(attackName(x.attack))}: ${count(sent, "event").toLowerCase()} through the sensor.`];
      if (d.known) parts.push(`The existing rules caught ${fmt(d.known)} (known).`);
      if (d.novel || d.novel_deferred) parts.push(`${fmt((d.novel ?? 0) + (d.novel_deferred ?? 0))} scored foreign by the innate layer.`);
      if (d.duplicate) parts.push(`${fmt(d.duplicate)} seen before, so not analysed again.`);
      if (x.handed_in) parts.push(`${esc(S.actor)} handed in ${count(x.handed_in.events, "event").toLowerCase()} that no rule caught.`);
      else if (x.refused) parts.push(`The hand-in was refused: ${esc(x.refused)}`);
      else if (!d.duplicate) parts.push("Nothing was left for the analyst to hand in.");
      const ids = [...new Set([...(x.opened ?? []), ...(x.handed_in ? [x.handed_in.response_id] : [])])] as string[];
      st = `<span>${parts.join(" ")}</span>${ids.length ? `<span class="rp-resps">${ids.map((id) => `<button class="link" data-resp="${esc(id)}">${esc(id)}</button>`).join("")}</span>` : ""}`;
    }
  }
  setHTML("#rp-status", st, root);
}

async function loadReplay() {
  try {
    const j = await api("/v1/demo/replay");
    S.replay.enabled = !!j.enabled; S.replay.attacks = j.attacks ?? [];
  } catch { /* off */ }
  schedule();
}

async function runReplay(id: string) {
  const a = S.replay.attacks.find((x) => x.id === id);
  if (!a || S.replay.busy) return;
  S.replay.busy = attackName(a); S.replay.error = ""; S.replay.result = null;
  S.pinned = false; // follow whatever the replay opens
  window.scrollTo({ top: 0, behavior: reduced ? "auto" : "smooth" });
  schedule();
  try {
    S.replay.result = await api("/v1/demo/replay", { method: "POST", body: { id } });
  } catch (e) { S.replay.error = e instanceof ApiError ? e.message : "The service did not answer. Nothing was replayed."; }
  S.replay.busy = "";
  schedule();
}

/* Totals beyond the last 60 events: the API has no count, so each disposition is paged (200 a page, up to 2,000). */
async function countDisposition(d: string): Promise<{ n: number; capped: boolean }> {
  let n = 0;
  let before = 0;
  for (let page = 0; page < 10; page++) {
    const r = await api(`/v1/events?disposition=${d}&limit=200${before ? `&before=${before}` : ""}`);
    const evs = (r.events ?? []) as any[];
    n += evs.length;
    if (evs.length < 200) return { n, capped: false };
    before = evs[evs.length - 1].cursor;
  }
  return { n, capped: true };
}
async function loadTotals() {
  const [self, known, novel, deferred] = await Promise.all(["self", "known", "novel", "novel_deferred"].map(countDisposition));
  // The head is read after the counts, so the sequence number is never behind what was counted.
  const head = await api("/v1/events?limit=1");
  S.totals = { received: head.events?.[0]?.cursor ?? 0, by: { self: self!, known: known!, novel: { n: novel!.n + deferred!.n, capped: novel!.capped || deferred!.capped } } };
}

function dispCount(k: string) { return S.events.filter((e) => e.disposition === k).length; }
function dispWord(d: string) {
  return ({ self: "self", known: "known", novel: "foreign", novel_deferred: "foreign, waiting", duplicate: "seen before", quarantined: "held", injection: "injection" } as Record<string, string>)[d] ?? d;
}
function respWord(r: any) {
  if (r.status === "queued") return "Waiting";
  if (r.status === "running") return "Breeding now";
  if (r.status === "failed") return "Failed";
  const n = (r.rule_ids ?? []).length;
  if (n) return `${count(n, "rule")} in shadow`;
  if (r.verdict === "known") return "Known";
  return "Not deployed";
}

function setText(sel: string, t: string, root: ParentNode) { const el = $(sel, root); if (el && el.textContent !== t) el.textContent = t; }

/** The behaviour a group's rule binds, named from the winner's own conditions and the seed event's program. */
function behaviourOf(g: Group, st: RespState) {
  const ev = g.eventIds.map((id) => st.detected.get(id)).find(Boolean)?.event;
  const conds = (g.winner?.conditions ?? []) as Condition[];
  return { ev, b: conds.length ? nameBehaviour(conds, ev?.Image ?? "", ev?.CommandLine ?? "") : null };
}

function openGroupOf(r: any, st: RespState, groups: Group[]): number {
  const pinned = S.openGroup.get(r.id);
  if (pinned !== undefined) return pinned;
  // Follow the breeding: the group being bred now, else the first.
  const breeding = groups.filter((g) => g.born.length && !g.gate).pop();
  return breeding?.index ?? groups[0]?.index ?? 0;
}

function renderLanes(box: HTMLElement, r: any, st: RespState | undefined) {
  if (!r || !st) {
    if (box.dataset.for !== "none") { box.dataset.for = "none"; box.innerHTML = `<div class="vessel" aria-label="The latest events as cells"><div class="cells"></div><p class="vessel-note">Each cell is one event the sensor sent, newest first. Pearl is self. A ring is known to the existing rules.</p></div>`; }
    const cells = $(".cells", box);
    const sig = S.events.map((e) => e.id + e.disposition).join();
    if (cells.dataset.sig !== sig) {
      cells.dataset.sig = sig;
      cells.innerHTML = S.events.map((e) => `<i class="cell ${e.disposition === "known" ? "known" : e.disposition === "novel" || e.disposition === "novel_deferred" ? "foreign" : ""}" title="${esc(e.id)} ${esc(dispWord(e.disposition))}"></i>`).join("");
    }
    return;
  }
  if (box.dataset.for !== r.id) { box.dataset.for = r.id; box.innerHTML = ""; }
  const groups = [...st.groups.values()].sort((a, b) => a.index - b.index);
  if (!groups.length) {
    const pending = (r.event_ids ?? []).length;
    const h = `<div class="arrival ${live(r) ? "live" : ""}"><span class="cold"></span><div><div class="prog">${count(pending, "event")} in the incident</div><div class="mono dim">${r.status === "queued" ? "Waiting for a breeding slot." : "The engine is reading them."}</div></div></div>`;
    if (box.dataset.pending !== "1") { box.dataset.pending = "1"; box.innerHTML = h; }
    return;
  }
  if (box.dataset.pending === "1") { box.dataset.pending = ""; box.innerHTML = ""; }
  // Live frames land on the 90 BPM grid: candidate dots change only on a beat, so a burst arrives together.
  const gate = live(r) && !reduced;
  const open = openGroupOf(r, st, groups);
  const many = groups.length > 1;
  let list = box.querySelector<HTMLElement>(":scope > ol.behaviours");
  if (!list) { list = document.createElement("ol"); list.className = "behaviours"; list.setAttribute("aria-label", "Behaviours in this incident, one rule each"); box.appendChild(list); }
  list.classList.toggle("single", !many);
  for (const g of groups) {
    let item = list.querySelector<HTMLElement>(`:scope > li[data-g="${g.index}"]`);
    if (!item) {
      item = document.createElement("li");
      item.dataset.g = String(g.index);
      item.className = "beh";
      item.innerHTML = `<button class="beh-row" data-beh="${g.index}" aria-expanded="false" aria-controls="lane-${esc(r.id)}-${g.index}"><span class="glyph" aria-hidden="true"><i class="cold"></i>${Y(22).replace("<svg", '<svg class="y"')}</span><span class="beh-name"></span><span class="beh-prog mono dim"></span><span class="beh-mini" aria-hidden="true"></span><span class="beh-state"></span></button>
        <article class="lane" id="lane-${esc(r.id)}-${g.index}" ${gate ? 'data-live="1"' : ""}><div class="specimen"></div><div class="field"><div class="dots"></div><div class="tally mono"></div></div><div class="outcome"></div></article>`;
      list.appendChild(item);
    }
    const lane = $(".lane", item);
    const isOpen = g.index === open;
    lane.hidden = !isOpen;
    item.classList.toggle("open", isOpen);
    $(".beh-row", item).setAttribute("aria-expanded", String(isOpen));
    const { ev, b } = behaviourOf(g, st);
    const verdict = g.gate?.verdict;
    item.classList.toggle("bound", g.bound);
    item.classList.toggle("reject", !!verdict && verdict !== "shadow");
    item.classList.toggle("formed", !!g.winner);
    // The row: the behaviour's name, from the rule's conditions once a rule exists, the program before.
    const nm = b ? b.name : g.born.length ? "Breeding a rule for this behaviour." : "Reading the behaviour.";
    setText(".beh-name", nm, item);
    setText(".beh-prog", [ev ? base(ev.Image) : "", count(g.eventIds.length || 1, "event").toLowerCase()].filter(Boolean).join(" · "), item);
    const state = verdict === "shadow" ? "In shadow" : verdict === "known" ? "Known" : verdict ? "Not deployed" : g.winner ? "Measuring" : g.born.length ? `${fmt(g.born.length - g.gone.size)} alive` : "Waiting";
    setText(".beh-state", state, item);
    const mini = $(".beh-mini", item);
    const mfill = g.born.length ? Math.min(1, (g.born.length - g.gone.size) / Math.max(1, g.born.length)) : 0;
    mini.style.setProperty("--p", g.gate ? "1" : String(g.born.length ? Math.min(0.92, g.born.length / 160) : 0));
    mini.dataset.fill = mfill.toFixed(2);
    if (!isOpen) continue;
    renderLane(lane, g, st, r, b, gate);
  }
}

function live(r: any) { return r && (r.status === "running" || r.status === "queued"); }

function renderLane(lane: HTMLElement, g: Group, st: RespState, r: any, b: ReturnType<typeof nameBehaviour> | null, gate: boolean) {
  const ids = g.eventIds.length ? g.eventIds : (r.event_ids ?? []);
  const det = ids.map((id: string) => st.detected.get(id)).find(Boolean) ?? (st.groups.size === 1 ? [...st.detected.values()][0] : undefined);
  const ev = det?.event;
  const spec = ev
    ? `<div class="prog"><i></i>${esc(base(ev.Image))}</div><div class="cmd mono" title="${esc(ev.CommandLine)}">${esc(ev.CommandLine)}</div><div class="novel mono">${esc(ev.Computer ?? "")}${det.novelty ? ` · ${det.novelty.score.toFixed(1)} bits, threshold ${Number(det.novelty.threshold ?? 0).toFixed(1)}` : ""}</div>`
    : `<div class="prog"><i></i>Group ${g.index + 1}</div><div class="novel mono">${count(ids.length, "event")}</div>`;
  setHTML(".specimen", spec, lane);
  const dots = $(".dots", lane);
  const beatNow = String(beat);
  if (!gate || dots.dataset.beat !== beatNow) {
    dots.dataset.beat = beatNow;
    while (dots.children.length < g.born.length) {
      const id = g.born[dots.children.length]!;
      const d = document.createElement("i");
      d.className = "dot";
      d.dataset.id = id;
      dots.appendChild(d);
    }
    const winId = g.winner?.id;
    for (const d of dots.children as HTMLCollectionOf<HTMLElement>) {
      d.classList.toggle("gone", g.gone.has(d.dataset.id!));
      d.classList.toggle("win", d.dataset.id === winId);
    }
  }
  const tally = [
    g.born.length ? `<span><b>${fmt(g.born.length)}</b> born</span>` : "",
    g.gone.size ? `<span><b>${fmt(g.gone.size)}</b> destroyed${g.destroyedSelf ? ` (${g.destroyedSelf} touched self)` : ""}</span>` : "",
    g.rounds ? `<span><b>${fmt(g.tested)}</b> doses, <b>${fmt(g.caught)}</b> caught</span>` : "",
    g.generations ? `<span><b>${g.generations}</b> generations</span>` : "",
  ].join("");
  setHTML(".tally", tally, lane);
  lane.classList.toggle("bound", g.bound);
  const verdict = g.gate?.verdict;
  lane.classList.toggle("reject", !!verdict && verdict !== "shadow");
  const binds = b ? `<div class="binds"><span class="dim">Binds</span><div class="conds mono">${b.binds.map((c) => esc(c)).join("<br>")}</div></div>` : "";
  let out = `<span class="waiting">${g.born.length ? "Selecting." : "Reading the antigen."}</span>`;
  if (g.winner && !g.gate) out = `<div class="verdict">${Y(26).replace("<svg", '<svg class="forming"')}<span class="line">A survivor. Measuring it.</span></div>${binds}`;
  if (g.gate) {
    const mutant = (g.gate.checks ?? []).find((c: any) => c.name === "mutant recall");
    const fp = (g.gate.checks ?? []).find((c: any) => c.name === "holdout false positives");
    const failed = (g.gate.checks ?? []).find((c: any) => !c.pass);
    if (verdict === "shadow") {
      out = `<div class="verdict">${Y(28, g.bound).replace("<svg", `<svg class="${g.live ? "forming" : ""}"`)}<span class="line">Bound. In shadow.</span></div>
        ${binds}
        <div class="mono dim">${esc(mutant?.detail ?? "")}</div>
        <div class="mono dim">${esc(fp ? `${fp.value} benign holdout events fired` : "")}</div>
        <button class="link" data-cert-group="${g.index}">Read the certificate</button>`;
    } else if (verdict === "known") {
      out = `<div class="verdict"><span class="line">Known.</span></div><div class="mono dim">${esc(g.gate.reasons?.[0] ?? "")}</div>`;
    } else {
      out = `<div class="verdict"><span class="line">Not deployed.</span></div><div class="mono dim">${esc(failed?.detail ?? g.gate.reasons?.[0] ?? "")}</div>`;
    }
  }
  const o = $(".outcome", lane);
  if (o.dataset.sig !== out) { o.dataset.sig = out; o.innerHTML = out; }
  if (g.bound && g.live && !lane.dataset.rippled) {
    lane.dataset.rippled = "1";
    if (!reduced) {
      const rp = document.createElement("span");
      rp.className = "ripple";
      const rect = lane.getBoundingClientRect();
      rp.style.left = `${rect.width - 150}px`; rp.style.top = `${rect.height / 2}px`; rp.style.transform = "translate(-50%, -50%)";
      lane.appendChild(rp);
      setTimeout(() => rp.remove(), 2400);
    }
  }
}

/** A rule's behaviour, named from its stored conditions; the seed command line orders the words when it is loaded. */
const behaviourCache = new Map<string, string>();
function ruleBehaviour(r: any): string {
  const yaml = r.certificate?.body?.rule?.yaml ?? "";
  const seed = r.certificate?.body?.incident?.seedEventIds?.[0];
  let det: any;
  for (const st of S.resp.values()) { det = st.detected.get(seed); if (det) break; }
  const key = r.id + (det ? "+" : "");
  const hit = behaviourCache.get(key);
  if (hit) return hit;
  const prog = /Foreign (\S+) behaviour/.exec(r.title ?? "")?.[1] ?? "";
  const name = yaml ? nameBehaviour(conditionsFromYaml(yaml), det?.event?.Image ?? prog, det?.event?.CommandLine ?? "").name : r.title;
  behaviourCache.set(key, name);
  return name;
}

/* =============================================================================================================
   Events and boot
   ============================================================================================================= */
function routeFromHash() {
  // "#/detections/r-12" and the earlier "#rings", "#ledger" and "#integrity" all resolve; an unknown route opens the landing page.
  const [raw = "", qs = ""] = location.hash.replace(/^#\/?/, "").split("?");
  S.query = new URLSearchParams(qs);
  const [first = "", ...rest] = raw.split("/").map((x) => decodeURIComponent(x));
  if (!first) {
    // No route: the person's own landing page, by role.
    const me = S.people.find((p) => p.id === S.actor);
    location.replace(landing(me?.role ?? "viewer", S.status?.features ?? null));
    return;
  }
  if (first === "integrity" && !S.query.has("tab")) S.query.set("tab", "integrity");
  const page = reachable(ROUTES[first] ?? "", S.status?.features ?? null) ? ROUTES[first] ?? "" : "";
  const from = `${S.page}/${S.args.join("/")}`;
  S.page = page || "overview";
  S.args = page ? rest : [];
  // A new page opens at its top; a change of query alone (a filter, an expanded sensor, a tab) keeps the scroll.
  if (from !== `${S.page}/${S.args.join("/")}`) window.scrollTo(0, 0);
  S.view = LEGACY[S.page] ?? S.page;
  PAGES[S.page]?.enter?.(ctx());
  const pg = PAGES[S.page];
  document.title = `${pg?.title ?? "Overview"} · Mithridate console`;
  schedule();
}

/** The latest events, up to 1,000, for the overview's chart when the service has no timeseries. */
async function loadRecent() {
  const out: any[] = [];
  let before = 0;
  for (let i = 0; i < 5; i++) {
    const r = await api(`/v1/events?limit=200${before ? `&before=${before}` : ""}`);
    const evs = (r.events ?? []) as any[];
    out.push(...evs);
    if (evs.length < 200) break;
    before = evs[evs.length - 1].cursor;
  }
  S.recent = out;
}

/** Endpoints the service may not have yet: a refusal leaves the value null, and the page says so. */
async function loadOptional() {
  const [sum, ts, sen, ppl, set] = await Promise.all(["/v1/stats/summary", "/v1/stats/timeseries?bucket=minute&buckets=120", "/v1/sensors", "/v1/people", "/v1/settings"].map((p) => optional(p, S.actor, api)));
  S.settings = set?.ok ? set.body : { unavailable: true, status: set?.body?.status ?? 0, message: set?.body?.message ?? "" };
  S.summary = sum?.ok ? sum.body : null;
  S.timeseries = ts?.ok ? ts.body : null;
  S.sensors = sen?.ok ? sen.body : { unavailable: true, status: sen?.body?.status ?? 0, message: sen?.body?.message ?? "" };
  S.peopleDir = ppl?.ok ? ppl.body : { unavailable: true, status: ppl?.body?.status ?? 0, message: ppl?.body?.message ?? "" };
}

/** Approvals are listed to approvers and admins only, so the console reads them only as such a person; anyone else is
 *  told who can see them, and no request is made that the service would refuse. */
async function loadApprovals() {
  const me = S.people.find((p) => p.id === S.actor);
  const reader = me?.role === "approver" || me?.role === "admin" ? me : null;
  if (!reader) { S.approvalsAll = null; S.approvalsError = me ? `Approvals are listed to approvers. ${me.label} is ${/^[aeiou]/i.test(me.role) ? "an" : "a"} ${me.role}, so the list is not shown here. An approver sees it.` : "Reading approvals from the service."; return; }
  try { S.approvalsAll = { as: reader, list: (await api("/v1/approvals?limit=200")).approvals ?? [] }; S.approvalsError = ""; }
  catch (e) { S.approvalsAll = null; S.approvalsError = e instanceof ApiError ? e.message : "The service did not answer."; }
}

async function runVerify() {
  try { S.verify = await api("/v1/ledger/verify"); S.verifyError = null; }
  catch (err) { S.verify = null; S.verifyError = err instanceof ApiError ? err.message : "The service did not answer."; }
  schedule();
}

async function loadLedger() {
  try {
    const total = S.status?.ledger?.entries ?? (await api("/v1/status")).ledger?.entries ?? 0;
    S.ledger = await api(`/v1/ledger?from=${Math.max(0, total - 500)}&limit=500`);
  } catch { /* status shows it */ }
  schedule();
}

document.addEventListener("click", (e) => {
  const t = e.target as HTMLElement;
  const beh = t.closest<HTMLElement>("[data-beh]");
  if (beh && S.focus) {
    const g = Number(beh.dataset.beh);
    const cur = document.querySelector<HTMLElement>(`[data-beh="${g}"]`)?.getAttribute("aria-expanded") === "true";
    S.openGroup.set(S.focus, cur ? -1 : g);
    schedule();
    return;
  }
  const rp = t.closest<HTMLElement>("[data-replay]");
  if (rp) { void runReplay(rp.dataset.replay!); return; }
  const resp = t.closest<HTMLElement>("[data-resp]");
  if (resp) { focusResponse(resp.dataset.resp!, true); window.scrollTo({ top: 0, behavior: reduced ? "auto" : "smooth" }); return; }
  const cg = t.closest<HTMLElement>("[data-cert-group]");
  if (cg && S.focus) {
    const g = S.resp.get(S.focus)?.groups.get(Number(cg.dataset.certGroup));
    if (g?.certificate) {
      const match = S.rules.find((r) => r.rule_sha256 === g.certificate.body?.rule?.sha256);
      openCertificate(g.certificate, match?.certificate_id ?? null, cg);
    }
    return;
  }
  const act = t.closest<HTMLElement>("[data-act]");
  if (act?.dataset.act === "verify") {
    (act as HTMLButtonElement).disabled = true;
    api("/v1/ledger/verify").then((v) => { S.verify = v; S.verifyError = null; }).catch((err) => { S.verify = null; S.verifyError = err instanceof ApiError ? err.message : "The service did not answer."; })
      .finally(() => { void loadLedger(); });
    return;
  }
  const entry = t.closest<HTMLElement>("[data-entry]");
  if (entry) { const n = Number(entry.dataset.entry); S.openEntry = S.openEntry === n ? -1 : n; schedule(); }
});

window.addEventListener("hashchange", routeFromHash);
(window as any).__mithridate = { S, schedule };
installHold(S, schedule);
useBehaviour((r) => ruleBehaviour(r));

async function boot() {
  startPlasma($("#plasma") as unknown as HTMLCanvasElement);
  // Nothing is read from the service until a person is signed in: the sign-in page (outside the shell) comes first.
  const who = await establish();
  S.people = roster(who);
  S.actor = who.person;
  S.demo = who.demo;
  // Demo mode switches people (a new session each, the page reloads as them); otherwise the bar shows who is signed in.
  mountIdentityBar(who, () => { history.replaceState(null, "", location.pathname + "#/"); location.reload(); });
  routeFromHash();

  void poll(() => api("/v1/status"), 3000, (v) => { S.status = v; schedule(); });
  void poll(async () => {
    const r = await api(`/v1/events?limit=60`);
    const fresh = (r.events ?? []) as any[];
    const top = fresh[0]?.cursor ?? 0;
    if (top > S.eventCursor) S.eventCursor = top;
    S.events = fresh;
  }, 1500, () => schedule());
  void poll(() => api("/v1/responses?limit=60"), 1500, (v) => { S.responses = v.responses ?? []; chooseFocus(); schedule(); });
  void poll(() => api("/v1/rules"), 3000, (v) => { S.rules = v.rules ?? []; schedule(); });
  void poll(loadTotals, 6000, () => schedule());
  void loadReplay();
  void poll(loadRecent, 10000, () => schedule());
  void poll(loadOptional, 6000, () => schedule());
  void poll(loadApprovals, 5000, () => schedule());
  void poll(async () => {
    const total = S.status?.ledger?.entries ?? 0;
    if (total) S.ledgerTail = (await api(`/v1/ledger?from=${Math.max(0, total - 10)}&limit=10`)).entries ?? [];
  }, 4000, () => schedule());
  void poll(() => api("/v1/ledger/verify"), 30000, (v) => { S.verify = v; S.verifyError = null; schedule(); });
  void poll(async () => {
    const [f, q] = await Promise.all([api("/v1/findings?limit=500"), api("/v1/events?disposition=quarantined&limit=50")]);
    S.findings = f.findings ?? []; S.quarantined = q.events ?? [];
  }, 5000, () => schedule());
  // The rule page and the approvals inbox read the rule's history and approvals again while they are open.
  setInterval(() => {
    if ((S.page === "detections" || S.page === "approvals") && S.args[0]) { void loadDetail(S, S.args[0]!, schedule); void loadPromotes(S, schedule); }
    if (S.page === "audit" && (S.query.get("tab") ?? "ledger") === "ledger") void loadLedger();
  }, 4000);
  setInterval(() => { if (S.page === "audit" && S.query.get("tab") === "integrity") void runVerify(); }, 10000);
}

void boot();
