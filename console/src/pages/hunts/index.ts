/**
 * Search and hunts. Search: field filters, a time range, a results table, top values (click to filter), counts over time, saved
 * searches, and "Open immune response" for the events you pick. Hunts: saved queries and Sigma rules run on a schedule over new
 * events, their runs and their findings. Both tabs read /v1/search*, /v1/searches and /v1/hunts*. The search covers stored
 * Sysmon process-creation events only. A hunt that scanned less than it should is marked partial, never shown as a clean run.
 */
import { api, ApiError, useResource, type Resource } from "../../api.ts";
import { type Page, esc, fmt, head, once, setHTML, tabs, when } from "../ui.ts";
import type { NavSpec } from "../registry.ts";
import { badge, bulkBar, emptyState, resourceState, table } from "../kit/index.ts";

interface Ev { seq: number; id: string; received_at: string; utc_time: string | null; disposition: string; response_id: string | null; host: string | null; user: string | null; image: string | null; parent: string | null; command: string | null }
interface Result {
  events: Ev[]; next_cursor: string | null; matched: number | null; scanned: number; truncated: boolean; partial_reason: string | null; from: string; to: string;
  plan: { mode: string; reason: string }; took_ms: number; newest_event_at: string | null;
  aggs: { top: Record<string, { value: string; count: number }[]>; missing: Record<string, number>; time: { bucket: string; count: number }[] | null };
}
interface Saved { id: string; name: string; owner: string; shared: boolean; query: Record<string, unknown> }
interface Hunt { id: string; name: string; kind: string; body: string; every_s: number; enabled: boolean; notify: boolean; created_by: string; last_run_at: string | null; findings_new: number; last_run: { id: string; scanned: number; matched: number; partial: boolean; error: string | null } | null }
interface Run { id: string; started: string; scanned: number; matched: number; partial: boolean; partial_reason: string | null; error: string | null; from_seq: number; through_seq: number }
interface Finding { id: string; hunt_id: string; hunt_name: string | null; run_id: string; event_ids: string[]; matched: number; ts: string; status: string; response_id: string | null }

const FIELDS: [string, string][] = [["host", "Host"], ["user", "User"], ["image", "Image"], ["parent", "Parent image"], ["command", "Command line"], ["text", "Any text"]];
const RANGES: [string, string, number, string][] = [["1h", "Last hour", 3_600_000, "5m"], ["24h", "Last 24 hours", 86_400_000, "1h"], ["7d", "Last 7 days", 7 * 86_400_000, "1d"], ["30d", "Last 30 days", 30 * 86_400_000, "1d"]];
const S = {
  result: null as Result | null, error: "" as string, busy: false, rows: [] as Ev[], cursor: null as string | null, picked: new Set<string>(), said: "", refused: false,
  saved: null as Resource<{ searches: Saved[] }> | null, hunts: null as Resource<{ hunts: Hunt[] }> | null, runs: null as Resource<{ runs: Run[] }> | null, runsFor: "",
  findings: null as Resource<{ findings: Finding[] }> | null, dry: null as null | { scanned: number; matched: number; partial: boolean; error: string | null; sample_event_ids: string[] }, hsaid: "", hrefused: false,
};
const route = () => (location.hash.replace(/^#\/?/, "").split(/[/?]/)[0] ?? "") === "hunts" ? "hunts" : "search";
const say = (e: unknown) => (e instanceof ApiError ? e.message : "The service did not answer. Nothing changed.");
const val = (root: ParentNode, name: string) => (root.querySelector<HTMLInputElement | HTMLSelectElement | HTMLTextAreaElement>(`[name="${name}"]`)?.value ?? "").trim();

function params(root: ParentNode): URLSearchParams {
  const q = new URLSearchParams();
  const exact: string[] = [];
  for (const [k] of FIELDS) {
    const v = val(root, `f-${k}`);
    if (v) { q.set(k, v); if (k !== "text" && root.querySelector<HTMLInputElement>("[name=f-exact]")?.checked) exact.push(k); }
  }
  if (exact.length) q.set("exact", exact.join(","));
  const r = RANGES.find((x) => x[0] === val(root, "f-range")) ?? RANGES[1]!;
  q.set("from", new Date(Date.now() - r[2]).toISOString());
  q.set("to", new Date().toISOString());
  q.set("aggs", `top:host:10,top:image:10,top:user:10,time:${r[3]}`);
  q.set("limit", "50");
  return q;
}
function queryOf(root: ParentNode): Record<string, unknown> {
  const o: Record<string, unknown> = {};
  const exact: string[] = [];
  for (const [k] of FIELDS) {
    const v = val(root, `f-${k}`);
    if (v) { o[k] = v; if (k !== "text" && root.querySelector<HTMLInputElement>("[name=f-exact]")?.checked) exact.push(k); }
  }
  if (exact.length) o.exact = exact;
  return o;
}

export const page: Page = {
  id: "hunts",
  title: "Search and hunts",
  enter(ctx) {
    for (const r of [S.saved, S.hunts, S.runs, S.findings]) r?.stop();
    S.saved = useResource("/v1/searches", { onChange: ctx.schedule });
    S.hunts = useResource("/v1/hunts", { every: 15_000, onChange: ctx.schedule });
    S.findings = useResource("/v1/hunts/findings?limit=100", { every: 15_000, onChange: ctx.schedule });
    S.runs = null; S.runsFor = "";
  },
  render(root, ctx) {
    const tab = route();
    once(root, `${head("Search and hunts")}<div id="h-tabs"></div><div id="h-body"></div>`);
    const me = ctx.S.people.find((p: any) => p.id === ctx.actor);
    const can = /^(analyst|approver|admin)$/.test(me?.role ?? "");
    setHTML("#h-tabs", tabs("#/", [["search", "Search"], ["hunts", "Hunts"]], tab).replace('href="#/"', 'href="#/search"').replace(/href="#\/\?tab=hunts"/, 'href="#/hunts"'), root);
    if (!root.dataset.bound) {
      root.dataset.bound = "1";
      bind(root, ctx);
    }
    if (tab === "search") renderSearch(root, can); else renderHunts(root, ctx, can);
  },
};

function renderSearch(root: HTMLElement, can: boolean) {
  const r = S.result;
  const sel = (n: string, o: [string, string][]) => `<select name="${n}" aria-label="${n}">${o.map(([v, l]) => `<option value="${v}">${esc(l)}</option>`).join("")}</select>`;
  const form = `<form class="form" id="s-form" aria-label="Search events">
    ${FIELDS.map(([k, l]) => `<label>${esc(l)}<input name="f-${k}" autocomplete="off" maxlength="300" placeholder="${k === "text" ? "word in image or command line" : ""}" /></label>`).join("")}
    <label>Time range${sel("f-range", RANGES.map((x) => [x[0], x[1]]))}</label>
    <label><span>Exact match</span><input type="checkbox" name="f-exact" value="1" /></label>
    <div class="actions"><button class="btn gold" type="submit" ${S.busy ? "disabled" : ""}>${S.busy ? "Searching" : "Search"}</button></div>
    <p class="note">A field matches as a case-insensitive substring of 3 or more characters, or exactly when Exact match is ticked. Searches Sysmon process-creation events stored by this service. Image, parent, command line and any text use the trigram index as a prefilter; every result is confirmed against the stored event.</p></form>`;
  setHTML("#h-body", `<div id="s-form-w">${form}</div><div id="s-say"></div><div id="s-res"></div><div id="s-saved"></div>`, root);
  const say = (id: string, h: string) => setHTML(id, h, root);
  say("#s-say", S.error ? `<p class="voice refused" role="status">${esc(S.error)}</p>` : "");
  if (!r) { say("#s-res", S.busy ? "" : emptyState("Pick filters and search. The default range is the last 24 hours.")); }
  else {
    const rows = S.rows;
    const meta = `<p class="note">${r.matched === null ? `At least ${fmt(rows.length)} matches` : `${fmt(r.matched)} matches`} among ${fmt(r.scanned)} rows scanned in ${fmt(r.took_ms)} ms, ${esc(when(r.from))} to ${esc(when(r.to))}. Plan: ${esc(r.plan.mode)}. ${esc(r.plan.reason)}${r.truncated ? ` <b>Partial: ${esc(r.partial_reason ?? "a limit stopped the search")}</b>` : ""}</p>`;
    const top = (f: string, l: string) => { const t = r.aggs.top[f] ?? []; return `<div><h3>${esc(l)}</h3>${t.length ? `<ul>${t.map((x) => `<li><button class="btn" type="button" data-top="${esc(f)}" data-v="${esc(x.value)}" title="Filter on this value">${esc(x.value.length > 40 ? x.value.slice(0, 40) + "..." : x.value)}</button> <span class="num">${fmt(x.count)}</span></li>`).join("")}</ul>` : `<p class="dim">None</p>`}</div>`; };
    const max = Math.max(1, ...(r.aggs.time ?? []).map((b) => b.count));
    const time = r.aggs.time?.length ? table(r.aggs.time, [
      { key: "b", label: "Bucket start", cls: "mono", cell: (b) => esc(when(b.bucket)) },
      { key: "n", label: "Events", cls: "num", cell: (b) => fmt(b.count) },
      { key: "bar", label: "", cls: "mono", cell: (b) => esc("#".repeat(Math.max(1, Math.round((b.count / max) * 30)))) },
    ]) : `<p class="dim">No events in this range.</p>`;
    const grid = rows.length ? table(rows, [
      { key: "pick", label: "", cell: (e) => `<input type="checkbox" data-pick="${esc(e.id)}" aria-label="Select event" ${S.picked.has(e.id) ? "checked" : ""} />` },
      { key: "t", label: "Stored", cls: "mono", cell: (e) => esc(when(e.received_at)) },
      { key: "h", label: "Host", cell: (e) => (e.host ? `<button class="btn" type="button" data-top="host" data-v="${esc(e.host)}" title="Pivot on this host">${esc(e.host)}</button>` : "") },
      { key: "u", label: "User", cell: (e) => esc(e.user ?? "") },
      { key: "i", label: "Image", cls: "clip", attrs: (e) => ` title="${esc(e.image ?? "")}"`, cell: (e) => esc(e.image ?? "") },
      { key: "p", label: "Parent", cls: "clip", attrs: (e) => ` title="${esc(e.parent ?? "")}"`, cell: (e) => esc(e.parent ?? "") },
      { key: "c", label: "Command line", cls: "clip mono", attrs: (e) => ` title="${esc(e.command ?? "")}"`, cell: (e) => esc(e.command ?? "") },
      { key: "d", label: "Disposition", cell: (e) => badge(e.disposition === "foreign" ? "foreign" : "", e.disposition) },
      { key: "r", label: "Response", cls: "mono", cell: (e) => (e.response_id ? `<a href="#/incidents/${esc(e.response_id)}">${esc(e.response_id.slice(0, 10))}</a>` : "") },
    ]) : emptyState(r.newest_event_at ? `No events match in this range; the newest stored event is at ${when(r.newest_event_at)}.` : "No events are stored yet.");
    say("#s-res", `${meta}${grid}${r.next_cursor ? `<p><button class="btn" type="button" data-more ${S.busy ? "disabled" : ""}>Load more</button></p>` : ""}
      ${bulkBar({ title: "Open an immune response.", body: "The events you tick become one incident, the same as handing them in from Events.", picked: S.picked.size, label: (n) => `Open response for ${n} event${n === 1 ? "" : "s"}`, idleLabel: "Tick events to open a response", attr: "data-incident", ...(can ? {} : { cannot: "Needs an analyst or above." }), said: S.said ? esc(S.said) : "", saidRefused: S.refused, reasonName: "inc-reason", reasonPlaceholder: "What you saw in this search" })}
      <section class="block"><h2>Top values</h2><div class="form">${top("host", "Host")}${top("image", "Image")}${top("user", "User")}</div></section>
      <section class="block"><h2>Events over time</h2>${time}</section>`);
  }
  setHTML("#s-saved", resourceState(S.saved?.get() ?? { state: "loading" as const }, "saved searches", (d) => `<section class="block"><h2>Saved searches</h2>
    ${can ? `<div class="form"><label>Name<input name="sv-name" maxlength="80" autocomplete="off" /></label><label><span>Shared with everyone</span><input type="checkbox" name="sv-shared" /></label><div class="actions"><button class="btn" type="button" data-save>Save this search</button></div></div>` : ""}
    ${d.searches.length ? table(d.searches, [
      { key: "n", label: "Name", cell: (s) => esc(s.name) },
      { key: "o", label: "Owner", cell: (s) => `${esc(s.owner)}${s.shared ? " " + badge("", "shared") : ""}` },
      { key: "q", label: "Filters", cls: "mono", cell: (s) => esc(Object.entries(s.query).map(([k, v]) => `${k}=${Array.isArray(v) ? v.join("+") : v}`).join(" ")) },
      { key: "a", label: "", cell: (s) => `<button class="btn" type="button" data-run-saved="${esc(s.id)}">Run</button>${can ? ` <button class="btn" type="button" data-del-saved="${esc(s.id)}">Delete</button>` : ""}` },
    ]) : `<p class="dim">No saved search yet.</p>`}</section>`), root);
}

function renderHunts(root: HTMLElement, ctx: any, can: boolean) {
  const hunts = S.hunts?.get() ?? { state: "loading" as const };
  const runsFor = ctx.query.get("hunt") ?? "";
  if (runsFor && S.runsFor !== runsFor) { S.runs?.stop(); S.runsFor = runsFor; S.runs = useResource(`/v1/hunts/${encodeURIComponent(runsFor)}/runs`, { onChange: ctx.schedule }); }
  const list = resourceState(hunts, "hunts", (d) => d.hunts.length ? table(d.hunts, [
    { key: "n", label: "Hunt", cell: (h) => `<a href="#/hunts?hunt=${esc(h.id)}">${esc(h.name)}</a><br><span class="faint">${esc(h.kind === "sigma" ? "Sigma rule" : "Saved query")} by ${esc(h.created_by)}</span>` },
    { key: "s", label: "Schedule", cell: (h) => `${h.enabled ? badge("enforce", "On") : badge("retired", "Off")} every ${esc(h.every_s >= 3600 ? `${Math.round(h.every_s / 360) / 10} h` : `${Math.round(h.every_s / 6) / 10} min`)}` },
    { key: "l", label: "Last run", cell: (h) => (h.last_run ? `${esc(when(h.last_run_at ?? ""))}<br><span class="dim">${fmt(h.last_run.scanned)} scanned, ${fmt(h.last_run.matched)} matched</span>${h.last_run.partial ? " " + badge("canary", "Partial") : ""}${h.last_run.error ? " " + badge("foreign", "Error") : ""}` : `<span class="faint">Not run yet</span>`) },
    { key: "f", label: "New findings", cls: "num", cell: (h) => fmt(h.findings_new) },
    { key: "a", label: "", cell: (h) => can ? `<button class="btn" type="button" data-hdry="${esc(h.id)}">Run now (dry)</button> <button class="btn" type="button" data-htoggle="${esc(h.id)}" data-on="${h.enabled ? "1" : ""}">${h.enabled ? "Disable" : "Enable"}</button> <button class="btn" type="button" data-hdel="${esc(h.id)}">Delete</button>` : "" },
  ]) : emptyState("No hunt yet. A hunt runs a saved query or a Sigma rule over each new batch of events."));
  const editor = can ? `<section class="block"><h2>New hunt</h2><form class="form" id="h-form">
      <label>Name<input name="h-name" maxlength="80" autocomplete="off" /></label>
      <label>Kind<select name="h-kind"><option value="query">Saved query (field filters as JSON)</option><option value="sigma">Sigma rule (YAML)</option></select></label>
      <label>Every (seconds, at least 300)<input name="h-every" value="900" inputmode="numeric" /></label>
      <label><span>Notify by webhook on a finding</span><input type="checkbox" name="h-notify" /></label>
      <label><span>Also scan stored history first</span><input type="checkbox" name="h-backfill" /></label>
      <label class="wide">Body<textarea name="h-body" rows="6" placeholder='{"image": "rare.exe"}  or a Sigma rule'></textarea></label>
      <div class="actions"><button class="btn" type="button" data-hdraft>Dry run</button> <button class="btn gold" type="submit">Create hunt</button></div></form>
      <p class="note">A hunt checks only events stored after it was created (or all history, if ticked). A body that does not compile is refused here. Query hunts take the same fields as Search: host, user, image, parent, command, text, and exact (a list of fields to match exactly).</p></section>`
    : `<p class="note">Creating and scheduling hunts needs an analyst or above. You can read everything here.</p>`;
  const dry = S.dry ? `<p class="voice ${S.dry.error ? "refused" : ""}" role="status">Dry run (nothing was saved): ${S.dry.error ? esc(S.dry.error) : `${fmt(S.dry.matched)} matches in ${fmt(S.dry.scanned)} events${S.dry.partial ? ", partial" : ""}${S.dry.sample_event_ids.length ? `. Examples: ${esc(S.dry.sample_event_ids.slice(0, 5).join(", "))}` : ""}`}</p>` : "";
  const runs = runsFor ? resourceState(S.runs?.get() ?? { state: "loading" as const }, "runs", (d) => `<section class="block"><h2>Runs of ${esc(runsFor)}</h2>${d.runs.length ? table(d.runs, [
    { key: "s", label: "Started", cls: "mono", cell: (x) => esc(when(x.started)) },
    { key: "r", label: "Events checked", cls: "mono", cell: (x) => `${fmt(x.from_seq)} to ${fmt(x.through_seq)}` },
    { key: "c", label: "Scanned", cls: "num", cell: (x) => fmt(x.scanned) }, { key: "m", label: "Matched", cls: "num", cell: (x) => fmt(x.matched) },
    { key: "p", label: "State", cell: (x) => (x.error ? `${badge("foreign", "Error")} ${esc(x.error)}` : x.partial ? `${badge("canary", "Partial")} ${esc(x.partial_reason ?? "")}` : badge("enforce", "Complete")) },
  ]) : `<p class="dim">No run yet.</p>`}</section>`) : "";
  const findings = resourceState(S.findings?.get() ?? { state: "loading" as const }, "findings", (d) => `<section class="block"><h2>Findings</h2>${d.findings.length ? table(d.findings, [
    { key: "t", label: "Found", cls: "mono", cell: (f) => esc(when(f.ts)) },
    { key: "h", label: "Hunt", cell: (f) => esc(f.hunt_name ?? f.hunt_id) },
    { key: "m", label: "Matched", cls: "num", cell: (f) => `${fmt(f.matched)} <span class="faint">(${fmt(f.event_ids.length)} ids kept)</span>` },
    { key: "e", label: "Events", cls: "clip mono", attrs: (f) => ` title="${esc(f.event_ids.join(" "))}"`, cell: (f) => esc(f.event_ids.slice(0, 3).join(", ")) },
    { key: "s", label: "Status", cell: (f) => `${esc(f.status)}${f.response_id ? ` <a href="#/incidents/${esc(f.response_id)}">${esc(f.response_id.slice(0, 10))}</a>` : ""}` },
    { key: "a", label: "", cell: (f) => can && f.status !== "promoted" ? `<button class="btn" type="button" data-fpromote="${esc(f.id)}">Open response</button> ${f.status === "new" ? `<button class="btn" type="button" data-ftri="${esc(f.id)}" data-st="triaged">Triaged</button> ` : ""}<button class="btn" type="button" data-ftri="${esc(f.id)}" data-st="dismissed">Dismiss</button>` : "" },
  ]) : emptyState("No finding yet.")}</section>`);
  setHTML("#h-body", `<section class="block"><h2>Scheduled hunts</h2>${list}</section>${S.hsaid ? `<p class="voice ${S.hrefused ? "refused" : ""}" role="status">${esc(S.hsaid)}</p>` : ""}${dry}${runs}${findings}${editor}`, root);
}

function bind(root: HTMLElement, ctx: any) {
  const done = (msg: string, refused: boolean, hunts = false) => { if (hunts) { S.hsaid = msg; S.hrefused = refused; } else { S.said = msg; S.refused = refused; } ctx.schedule(); };
  const run = async (q: URLSearchParams, more: boolean) => {
    S.busy = true; S.error = ""; ctx.schedule();
    try {
      if (more && S.cursor) q.set("cursor", S.cursor);
      const r = await api<Result>(`/v1/search?${q.toString()}`, { as: ctx.actor });
      S.result = r; S.cursor = r.next_cursor; S.rows = more ? [...S.rows, ...r.events] : r.events; if (!more) S.picked.clear();
    } catch (e) { S.error = say(e); } finally { S.busy = false; ctx.schedule(); }
  };
  const fill = (k: string, v: string) => { const el = root.querySelector<HTMLInputElement>(`[name="f-${k}"]`); if (el) el.value = v; const ex = root.querySelector<HTMLInputElement>("[name=f-exact]"); if (ex && k !== "text") ex.checked = true; };
  root.addEventListener("submit", (e) => {
    const f = e.target as HTMLFormElement;
    e.preventDefault();
    if (f.id === "s-form") void run(params(root), false);
    if (f.id === "h-form") void hcreate();
  });
  const hbody = () => ({ kind: val(root, "h-kind"), body: val(root, "h-body") });
  const hcreate = async () => {
    try {
      const h = await api("/v1/hunts", { as: ctx.actor, method: "POST", body: { name: val(root, "h-name"), ...hbody(), every_s: Number(val(root, "h-every")), notify: !!root.querySelector<HTMLInputElement>("[name=h-notify]")?.checked, backfill: !!root.querySelector<HTMLInputElement>("[name=h-backfill]")?.checked } });
      done(`Hunt ${h.name} created. It checks events stored from now on.`, false, true); S.hunts?.refresh();
    } catch (e) { done(say(e), true, true); }
  };
  root.addEventListener("change", (e) => {
    const t = e.target as HTMLInputElement;
    if (t.dataset.pick) { if (t.checked) S.picked.add(t.dataset.pick); else S.picked.delete(t.dataset.pick); ctx.schedule(); }
  });
  root.addEventListener("click", (e) => {
    const b = (e.target as Element).closest<HTMLElement>("button");
    if (!b || (b as HTMLButtonElement).disabled) return;
    const d = b.dataset;
    if (d.top) { fill(d.top, d.v ?? ""); void run(params(root), false); return; }
    if (d.more !== undefined) { void run(params(root), true); return; }
    if (d.incident !== undefined) {
      api("/v1/search/incident", { as: ctx.actor, method: "POST", body: { event_ids: [...S.picked], reason: val(root, "inc-reason") || "Opened from search" } })
        .then((r) => done(`Immune response ${r.response_id ?? ""} started for ${r.events} events. Follow it under Incidents.`, false)).catch((err) => done(say(err), true));
      return;
    }
    if (d.save !== undefined) {
      api("/v1/searches", { as: ctx.actor, method: "POST", body: { name: val(root, "sv-name"), shared: !!root.querySelector<HTMLInputElement>("[name=sv-shared]")?.checked, query: queryOf(root) } })
        .then(() => { S.error = ""; S.saved?.refresh(); }).catch((err) => { S.error = say(err); ctx.schedule(); });
      return;
    }
    if (d.runSaved) {
      const s = S.saved?.get();
      const q = s?.state === "ready" ? s.data.searches.find((x) => x.id === d.runSaved) : undefined;
      if (q) { for (const [k] of FIELDS) fill(k, ""); const ex = root.querySelector<HTMLInputElement>("[name=f-exact]"); if (ex) ex.checked = false; for (const [k, v] of Object.entries(q.query)) if (typeof v === "string") fill(k, v); if (ex) ex.checked = Array.isArray(q.query.exact) && q.query.exact.length > 0; void run(params(root), false); }
      return;
    }
    if (d.delSaved) { api(`/v1/searches/${encodeURIComponent(d.delSaved)}`, { as: ctx.actor, method: "DELETE" }).then(() => S.saved?.refresh()).catch((err) => { S.error = say(err); ctx.schedule(); }); return; }
    if (d.hdry) { api(`/v1/hunts/${encodeURIComponent(d.hdry)}/run`, { as: ctx.actor, method: "POST" }).then((r) => { S.dry = r; ctx.schedule(); }).catch((err) => done(say(err), true, true)); return; }
    if (d.hdraft !== undefined) { api("/v1/hunts/dry-run", { as: ctx.actor, method: "POST", body: hbody() }).then((r) => { S.dry = r; S.hsaid = ""; ctx.schedule(); }).catch((err) => done(say(err), true, true)); return; }
    if (d.htoggle) { api(`/v1/hunts/${encodeURIComponent(d.htoggle)}`, { as: ctx.actor, method: "PATCH", body: { enabled: !d.on } }).then(() => S.hunts?.refresh()).catch((err) => done(say(err), true, true)); return; }
    if (d.hdel) { api(`/v1/hunts/${encodeURIComponent(d.hdel)}`, { as: ctx.actor, method: "DELETE" }).then(() => { S.hunts?.refresh(); S.findings?.refresh(); }).catch((err) => done(say(err), true, true)); return; }
    if (d.ftri) { api(`/v1/hunts/findings/${encodeURIComponent(d.ftri)}`, { as: ctx.actor, method: "PATCH", body: { status: d.st } }).then(() => S.findings?.refresh()).catch((err) => done(say(err), true, true)); return; }
    if (d.fpromote) {
      api("/v1/search/incident", { as: ctx.actor, method: "POST", body: { finding_id: d.fpromote, reason: "Opened from a hunt finding" } })
        .then((r) => { done(`Immune response ${r.response_id ?? ""} started from the finding.`, false, true); S.findings?.refresh(); }).catch((err) => done(say(err), true, true));
    }
  });
}

export const routes = ["search", "hunts"];
export const nav: NavSpec = { group: "Investigate", label: "Search and hunts", order: 10, roles: ["viewer", "analyst", "approver", "admin"] };
export const feature = "hunts";
