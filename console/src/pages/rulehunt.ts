/**
 * One rule's retrohunt panel: the latest run, the run history, and the stored hits, from
 * GET /v1/rules/:id/retrohunt and GET /v1/rules/:id/hits. Running one is POST /v1/rules/:id/retrohunt
 * (the Run button is handled in rule.ts through actions.retrohunt). Nothing here alerts anyone.
 */
import { api, ApiError } from "../api.ts";
import { type Ctx, agoEl, empty, esc, fmt, personOf } from "./ui.ts";

interface Hunt { retro?: any; hits?: any[]; next?: string | null; total?: number; lastHit?: string | null; byRing?: Record<string, number>; error?: string; at: number; busy: boolean }
const cache = new Map<string, Hunt>();

/** Reads the panel's data for a rule, at most every 5 s while the panel is on screen. */
export function loadHunt(ctx: Ctx, id: string, force = false) {
  const h = cache.get(id) ?? { at: 0, busy: false };
  cache.set(id, h);
  if (h.busy || (!force && Date.now() - h.at < 5000)) return;
  h.busy = true; h.at = Date.now();
  const enc = encodeURIComponent(id);
  Promise.all([api(`/v1/rules/${enc}/retrohunt?runs=10`), api(`/v1/rules/${enc}/hits?limit=25`)]).then(([r, hits]) => {
    h.retro = r; h.hits = hits.hits; h.next = hits.next_cursor; h.total = hits.total; h.lastHit = hits.last_hit_at; h.byRing = hits.by_ring; h.error = undefined;
  }).catch((e) => { h.error = e instanceof ApiError ? e.message : "The service did not answer."; })
    .finally(() => { h.busy = false; ctx.schedule(); });
}

/** Older hits, appended. */
export async function moreHits(ctx: Ctx, id: string) {
  const h = cache.get(id);
  if (!h?.next || h.busy) return;
  h.busy = true;
  try {
    const r = await api(`/v1/rules/${encodeURIComponent(id)}/hits?limit=50&cursor=${encodeURIComponent(h.next)}`);
    h.hits = [...(h.hits ?? []), ...r.hits]; h.next = r.next_cursor;
  } catch (e) { h.error = e instanceof ApiError ? e.message : "The service did not answer."; }
  h.busy = false; ctx.schedule();
}

export function refreshHunt(ctx: Ctx, id: string) { loadHunt(ctx, id, true); }

const base = (p: string) => String(p ?? "").split(/[\\/]/).pop() ?? "";

export function huntPanel(id: string, canRun: boolean): string {
  const h = cache.get(id);
  const e = esc(id);
  const run = `<div class="actions"><button class="btn" type="button" data-retro="${e}" ${canRun ? "" : "disabled"}>Run a retrohunt now</button></div>`;
  if (!h || (!h.retro && !h.error)) return `<h3 class="sub">Retrohunt</h3><p class="dim">Reading the retrohunt from the service.</p>${run}`;
  if (h.error && !h.retro) return `<h3 class="sub">Retrohunt</h3><p class="result bad" role="status">${esc(h.error)}</p>${run}`;
  const r = h.retro;
  const l = r.latest;
  const runs: any[] = r.runs ?? [];
  const facts = l ? `<dl class="facts wide">
      <dt>Latest</dt><dd>${esc(l.status)}${l.finished_at ? `, ${agoEl(l.finished_at)}` : ""}${l.trigger ? `, ${esc(l.trigger)}` : ""}${l.requested_by ? ` by ${esc(personOf(l.requested_by))}` : ""}</dd>
      <dt>Scanned</dt><dd class="mono">${fmt(l.events_scanned ?? 0)} events${l.through_seq != null ? ` up to entry ${fmt(l.through_seq)}` : ""}</dd>
      <dt>Hits</dt><dd class="mono">${fmt(l.hits?.total ?? 0)}: ${fmt(l.hits?.by_disposition?.self ?? 0)} on normal activity, ${fmt(l.hits?.by_disposition?.known ?? 0)} known, ${fmt(l.hits?.by_disposition?.foreign ?? 0)} foreign</dd>
      ${l.blocks_promotion ? `<dt>Promotion</dt><dd><b>Blocked.</b> Hits on normal activity are over the limit of ${fmt(r.max_self_hits ?? 0)}.</dd>` : ""}
    </dl>` : `<p class="dim">No retrohunt has run for this rule.</p>`;
  const past = runs.length ? `<table class="grid"><thead><tr><th>Status</th><th>Trigger</th><th>Finished</th><th>Scanned</th><th>Hits</th></tr></thead><tbody>${runs.map((x) => `<tr><td>${esc(x.status)}</td><td>${esc(x.trigger ?? "")}</td><td>${x.finished_at ? agoEl(x.finished_at) : ""}</td><td class="num">${fmt(x.events_scanned ?? 0)}</td><td class="num">${fmt(x.hits?.total ?? 0)}</td></tr>`).join("")}</tbody></table>` : "";
  const by = Object.entries(h.byRing ?? {}).map(([k, n]) => `${fmt(n as number)} ${esc(k)}`).join(", ");
  const hits = h.hits?.length ? `<table class="grid"><thead><tr><th>When</th><th>Ring</th><th>Host</th><th>Program</th><th>Event</th></tr></thead><tbody>${h.hits.map((x) => `<tr><td>${agoEl(x.ts)}</td><td>${esc(x.ring)}</td><td class="mono">${esc(x.host ?? "")}</td><td class="mono" title="${esc(x.image ?? "")}">${esc(base(x.image ?? ""))}</td><td class="mono">${esc(x.event_id)}</td></tr>`).join("")}</tbody></table>${h.next ? `<div class="actions"><button class="btn" type="button" data-hits-more="${e}">Older hits</button></div>` : ""}` : empty("This rule has recorded no hits.");
  return `<h3 class="sub">Retrohunt</h3><p class="note">Runs the rule over every stored event now and writes the result to the ledger. It never alerts. Scope: Sysmon process creation.</p>
    ${facts}${run}${past}
    <h3 class="sub">Stored hits</h3><p class="note"><span class="mono">${fmt(h.total ?? 0)}</span> recorded${by ? ` (${by})` : ""}${h.lastHit ? `, last ${agoEl(h.lastHit)}` : ""}.</p>${hits}${h.error ? `<p class="result bad" role="status">${esc(h.error)}</p>` : ""}`;
}
