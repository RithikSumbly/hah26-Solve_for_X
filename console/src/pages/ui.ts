/** Small shared helpers for the console's page modules. Nothing here invents data. */
import { api, type PersonId } from "../api.ts";

export interface Ctx {
  /** The console's shared state, polled from the service (see main.ts). */
  S: any;
  /** The route after the page id, for detail pages: `#/incidents/abc` gives ["abc"]. */
  args: string[];
  /** The route's query, for filters that survive a reload: `#/incidents?status=open`. */
  query: URLSearchParams;
  actor: PersonId;
  schedule(): void;
  /** Opens a route in this console. */
  go(hash: string): void;
  /** Reads the ledger tail and the chain again (the Audit page and the Overview use them). */
  loadLedger(): void;
  verifyNow(): void;
}

export interface Page {
  id: string;
  title: string;
  /** Called on every frame the page is visible; pages build once and update parts in place. */
  render(root: HTMLElement, ctx: Ctx): void;
  /** Called when the route opens the page (load what only this page needs). */
  enter?(ctx: Ctx): void;
}

export const $ = <T extends HTMLElement = HTMLElement>(sel: string, root: ParentNode = document) => root.querySelector(sel) as T;
import { esc } from "./kit/text.ts";
import { badge } from "./kit/badge.ts";
import { emptyState, NOT_YET } from "./kit/states.ts";
export { esc, NOT_YET };
export const fmt = (n: number) => Number(n ?? 0).toLocaleString("en-GB");
export const short = (h: string, n = 10) => (h ? String(h).slice(0, n) : "");
export const cap = (s: string) => (s ? s[0]!.toUpperCase() + s.slice(1) : s);
const words = ["No", "One", "Two", "Three", "Four", "Five", "Six", "Seven", "Eight", "Nine", "Ten"];
export const count = (n: number, one: string, many = one + "s") => `${n <= 10 ? words[n] : fmt(n)} ${n === 1 ? one : many}`;
export const ago = (iso: string) => {
  if (!iso) return "";
  const s = Math.max(0, (Date.now() - Date.parse(iso)) / 1000);
  if (s < 60) return `${Math.round(s)} s ago`;
  if (s < 3600) return `${Math.round(s / 60)} min ago`;
  if (s < 86400) return `${Math.round(s / 3600)} h ago`;
  return `${Math.round(s / 86400)} d ago`;
};
export const when = (iso: string) => (iso ? new Date(iso).toLocaleString("en-GB", { hour12: false, day: "2-digit", month: "short", hour: "2-digit", minute: "2-digit", second: "2-digit" }) : "");
export const personOf = (actor: string) => String(actor ?? "").replace(/^[a-z]+:/, "");

/**
 * While a pointer is pressed inside a block, the block is not redrawn: a row whose "12 s ago" ticks every second
 * would otherwise be replaced between press and release, and the click would be lost. The next poll redraws it.
 */
let pressed: Element | null = null;
document.addEventListener("pointerdown", (e) => { pressed = e.target instanceof Element ? e.target : null; }, true);
for (const t of ["pointerup", "pointercancel"]) document.addEventListener(t, () => { setTimeout(() => { pressed = null; }, 0); }, true);

/**
 * Replace only when changed, so focus, selection and scroll survive the poll. "Changed" is measured against the
 * string this function last wrote, not against innerHTML: the browser serialises esc()'s &quot; and &#39; back as
 * plain quotes and SVG's self-closing tags as pairs, so an innerHTML comparison never matched for any block with a
 * quote in it (a behaviour name, a command line, the chart) and those blocks were redrawn on every poll.
 */
const written = new WeakMap<Element, string>();
export function setHTML(sel: string, h: string, root: ParentNode) {
  const el = $(sel, root);
  if (!el || written.get(el) === h) return;
  if (pressed && el.contains(pressed)) return;
  // A hold to approve is never redrawn under the person's hand.
  if (el.querySelector(".commit.holding")) return;
  // Keyboard focus inside the block moves to the same control in the new HTML (same href, data-* or name), and
  // what was typed into a named field survives the redraw.
  const active = document.activeElement;
  const key = active && active !== el && el.contains(active) ? focusKey(active) : "";
  const typed = new Map<string, string>();
  for (const f of el.querySelectorAll<HTMLInputElement | HTMLTextAreaElement | HTMLSelectElement>("[name]")) if (f.type !== "checkbox" && f.type !== "radio") typed.set(f.name, f.value);
  const checked = new Map<string, boolean>();
  for (const f of el.querySelectorAll<HTMLInputElement>('input[type="checkbox"][name]')) checked.set(`${f.name}=${f.value}`, f.checked);
  written.set(el, h);
  el.innerHTML = h;
  for (const f of el.querySelectorAll<HTMLInputElement | HTMLTextAreaElement | HTMLSelectElement>("[name]")) {
    if (f.type === "checkbox") { const c = checked.get(`${f.name}=${(f as HTMLInputElement).value}`); if (c !== undefined) (f as HTMLInputElement).checked = c; }
    else if (f.type !== "radio" && typed.has(f.name) && typed.get(f.name) !== "") f.value = typed.get(f.name)!;
  }
  if (key) el.querySelector<HTMLElement>(key)?.focus({ preventScroll: true });
}
function focusKey(a: Element): string {
  for (const k of ["data-sensor", "data-hold", "data-tab", "data-entry", "data-pick", "href", "data-go", "data-op", "data-export", "data-rule", "data-resp", "data-replay", "name"]) {
    const v = a.getAttribute(k);
    if (v) return `${a.tagName.toLowerCase()}[${k}="${CSS.escape(v)}"]`;
  }
  return "";
}

/** Build the page skeleton once per container. */
export function once(root: HTMLElement, html: string): boolean {
  if (root.dataset.built) return false;
  root.dataset.built = "1";
  root.innerHTML = html;
  return true;
}

export function head(title: string, actions = ""): string {
  return `<header class="page-head"><h1>${esc(title)}</h1>${actions ? `<div class="page-actions">${actions}</div>` : ""}</header>`;
}

/** Tabs as links, so a tab survives a reload and the back button: `#/audit?tab=checkpoints`. */
export function tabs(base: string, items: [string, string][], current: string): string {
  return `<nav class="tabs" aria-label="Sections">${items.map(([k, label]) => `<a href="${base}${k === items[0]![0] ? "" : `?tab=${k}`}" data-tab="${k}"${k === current ? ' aria-current="page"' : ""}>${esc(label)}</a>`).join("")}</nav>`;
}

/** The three rings as a stepper: shadow, canary, enforce. The current ring is gold; enforce, once reached, is filled. */
export function stepper(ring: string, retired = false): string {
  const order = ["shadow", "canary", "enforce"];
  const at = retired ? -1 : order.indexOf(ring);
  return `<ol class="stepper" aria-label="Ring: ${retired ? "retired" : esc(ring)}">${order.map((o, i) => `<li class="${i === at ? "here" : i < at ? "past" : ""} ${o}"><i></i><span>${o}</span></li>`).join("")}${retired ? `<li class="retired here"><i></i><span>retired</span></li>` : ""}</ol>`;
}

export const tag = badge;

/** One event read once and kept: the Events and Incidents pages share it. */
const evCache = new Map<string, any>();
const evAsking = new Set<string>();
export function eventOf(id: string, ctx: Ctx): any | null {
  const e = evCache.get(id);
  if (e) return e;
  if (!evAsking.has(id)) {
    evAsking.add(id);
    api(`/v1/events/${encodeURIComponent(id)}`).then((v: any) => { evCache.set(id, v); ctx.schedule(); }).catch(() => { evCache.set(id, { event: {}, unreadable: true }); ctx.schedule(); });
  }
  return null;
}
export const basename = (p: string) => String(p ?? "").split(/[\\/]/).pop() ?? "";
export const pct = (x: number | null | undefined, d = 1) => (x == null ? "" : `${(x * 100).toFixed(d)}%`);
export const secs = (n: number) => (n < 90 ? `${Math.round(n * 10) / 10} s` : n < 5400 ? `${Math.round(n / 6) / 10} min` : `${Math.round(n / 360) / 10} h`);

export const empty = emptyState;


export function dispWord(d: string) {
  return ({ self: "self", known: "known", novel: "foreign", novel_deferred: "foreign, waiting", duplicate: "seen before", quarantined: "held", injection: "injection" } as Record<string, string>)[d] ?? d;
}

export function ringOf(r: any): string { return String(r?.ring ?? r?.state ?? "shadow"); }

export function respWord(r: any) {
  if (r.status === "queued") return "Waiting";
  if (r.status === "running") return "Breeding now";
  if (r.status === "failed") return "Failed";
  const n = (r.rule_ids ?? []).length;
  if (n) return `${count(n, "rule")} grown`;
  if (r.verdict === "known") return "Known";
  return "Not deployed";
}

/** An incident is a response someone handed in, or one that grew a rule. */
export function isIncident(r: any) { return r && (r.kind === "reported" || (r.rule_ids ?? []).length > 0); }

/** Open: still breeding, or one of its rules is not yet decided (shadow or canary, not retired). */
export function incidentOpen(r: any, rules: any[]) {
  if (r.status === "queued" || r.status === "running") return true;
  const ids = new Set(r.rule_ids ?? []);
  return rules.some((x) => ids.has(x.id) && !x.retired && ringOf(x) !== "enforce");
}

/** Optional endpoints the parallel server work adds; a 404 is remembered so the page says so honestly. */
const probe = new Map<string, { at: number; ok: boolean; body: any }>();
export async function optional(path: string, as: PersonId, call: (p: string, o: { as: PersonId }) => Promise<any>): Promise<{ ok: boolean; body: any } | null> {
  const p = probe.get(path);
  if (p && Date.now() - p.at < 5000) return p;
  try {
    const body = await call(path, { as });
    const v = { at: Date.now(), ok: true, body };
    probe.set(path, v);
    return v;
  } catch (e: any) {
    const v = { at: Date.now(), ok: false, body: { status: e?.status ?? 0, message: e?.message ?? "" } };
    probe.set(path, v);
    return v;
  }
}

export function download(name: string, text: string, type: string) {
  const url = URL.createObjectURL(new Blob([text], { type }));
  const a = document.createElement("a");
  a.href = url; a.download = name; document.body.appendChild(a); a.click(); a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 2000);
}

/** A table row that carries data-go opens its route, unless the click was on a link or a control inside it. */
document.addEventListener("click", (e) => {
  const t = e.target as HTMLElement;
  const row = t.closest<HTMLElement>("tr[data-go]");
  if (row && !t.closest("a,button,input,select,textarea")) location.hash = row.dataset.go!;
});

/** Remaining time for anything marked data-until, redrawn in place so a form beside it is never disturbed. */
/** "12 s ago" that ticks in place: the surrounding HTML stays identical, so a form beside it is never redrawn. */
export const agoEl = (iso: string) => `<span data-ago="${String(iso ?? "").replace(/"/g, "")}">${ago(iso)}</span>`;
function tickUntil() {
  for (const el of document.querySelectorAll<HTMLElement>("[data-ago]")) { const t = ago(el.dataset.ago!); if (el.textContent !== t) el.textContent = t; }
  for (const el of document.querySelectorAll<HTMLElement>("[data-until]")) {
    const s = Math.round((Date.parse(el.dataset.until!) - Date.now()) / 1000);
    const t = s <= 0 ? "expired" : s < 90 ? `${s} s` : `${Math.floor(s / 60)} min ${String(s % 60).padStart(2, "0")} s`;
    if (el.textContent !== t) el.textContent = t;
  }
}
setInterval(tickUntil, 1000);
new MutationObserver(tickUntil).observe(document.documentElement, { childList: true, subtree: true });
