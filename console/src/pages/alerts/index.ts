/**
 * Alerts: the deduplicated queue, by priority then age. Filters, a table with the reason each alert ranks where it does (hover the
 * priority bar), bulk actions, and a drawer per alert (events, certificate summary, notes, history, "Start an immune response",
 * "Suppress..." with its impact preview). Everything is read and changed through /v1/alerts/*; the page draws what the service says.
 */
import { api, ApiError, useResource, type Resource } from "../../api.ts";
import { type Page, ago, esc, fmt, head, once, setHTML, when } from "../ui.ts";
import { badge, bindFilterBar, bulkBar, emptyState, filterBar, openDrawer, resourceState, table } from "../kit/index.ts";
import type { NavSpec } from "../registry.ts";

interface Factors { urgency: number; evidence: number; ring: number; recurrence: number; criticality: number; terms: Record<"urgency" | "evidence" | "ring" | "recurrence", number>; weights: Record<"urgency" | "evidence" | "ring" | "recurrence", number> }
interface Alert {
  id: string; kind: string; rule_id: string; rule_title: string | null; rule_ring: string | null; host: string | null; ring: string; status: string; verdict: string | null;
  assignee: string | null; severity: string; urgency: string; severity_basis: string; urgency_basis: string; confidence: number; confidence_basis: string; priority: number; priority_factors: Factors; hit_count: number; first_seen: string; last_seen: string;
  sla: { first_touch_due: string; resolve_due: string; state: string }; response_id: string | null; recurrence_of: string | null; suppression_id: string | null;
}
interface Counts { open: number; untriaged: number; untriaged_high: number; oldest_untriaged_high: string | null; suppressed: number; breached: number }
interface ListBody { alerts: Alert[]; counts: Counts; next_cursor: string | null }
interface Detail {
  alert: Alert;
  rule: { id: string; title: string | null; ring: string | null; certificate_verified: boolean | null; certificate_check: string | null; confidence: number; confidence_basis: string; level: string | null; severity_override: { level: string; reason: string; set_by: string } | null; gate_pass: boolean | null; holdout_upper95: number | null; recall: number | null };
  events: { id: string; utc_time: string; host: string | null; image: string; commandline: string; parentimage: string; user: string; disposition: string }[];
  similar: { id: string; rule_id: string; host: string | null; status: string; priority: number }[];
  notes: { id: string; author: string; body: string; created_at: string }[];
  history: { ts: string; actor: string; field: string; from: string | null; to: string | null }[];
}
interface Person { person: string; display: string; role: string }

const STATUS_LABEL: Record<string, string> = { new: "New", acknowledged: "Acknowledged", investigating: "Investigating", resolved: "Resolved", suppressed: "Suppressed" };
const sevKind = (s: string) => (s === "critical" ? "foreign" : s === "high" ? "canary" : s === "medium" ? "shadow" : "");
const slaKind = (s: string) => (s === "breached" ? "foreign" : s === "due_soon" ? "canary" : s === "met" ? "enforce" : "");
const slaText = (s: string) => ({ ok: "On time", due_soon: "Due soon", breached: "Breached", met: "Met" } as Record<string, string>)[s] ?? s;

let list: Resource<ListBody> | null = null;
let listPath = "";
let people: Person[] = [];
let peopleAt = 0;
let lastCounts: Counts | null = null;
const picked = new Set<string>();
const T = { said: "", refused: false, openId: "" };

const pathOf = (q: URLSearchParams, actor: string) => {
  const p = new URLSearchParams();
  for (const k of ["status", "urgency", "severity", "ring", "q", "sort"]) if (q.get(k)) p.set(k, q.get(k)!);
  if (q.get("age")) p.set("min_age_minutes", q.get("age")!);
  const who = q.get("assignee");
  if (who) p.set("assignee", who === "me" ? actor : who);
  p.set("limit", "200");
  return `/v1/alerts?${p.toString()}`;
};
const said = (e: unknown) => (e instanceof ApiError ? e.message : "The service did not answer. Nothing changed.");
const pts = (n: number) => (n * 100).toFixed(1);
const factorsTitle = (a: Alert) => {
  const f = a.priority_factors, t = f.terms;
  return `Priority ${a.priority}: urgency ${a.urgency} (+${pts(t.urgency)}), evidence ${f.evidence} (+${pts(t.evidence)}), ring weight ${f.ring} (+${pts(t.ring)}), recurrence ${f.recurrence ? "yes" : "no"} (+${pts(t.recurrence)})`;
};
const bar = (a: Alert) => `<span title="${esc(factorsTitle(a))}"><span class="num">${a.priority}</span> <span aria-hidden="true" style="display:inline-block;width:${Math.max(2, a.priority * 0.6)}px;height:6px;background:currentColor;opacity:.55;vertical-align:middle"></span></span>`;

export const page: Page = {
  id: "alerts",
  title: "Alerts",
  enter(ctx) {
    list?.stop(); list = null; listPath = "";
    if (Date.now() - peopleAt > 30_000) {
      peopleAt = Date.now();
      api("/v1/alerts/people").then((r) => { people = r.people ?? []; ctx.schedule(); }).catch(() => { people = []; });
    }
  },
  render(root, ctx) {
    const me = ctx.S.people.find((p: any) => p.id === ctx.actor);
    const canAct = !!me && ["analyst", "approver", "admin"].includes(me.role);
    const path = pathOf(ctx.query, ctx.actor);
    if (!list || path !== listPath) { list?.stop(); listPath = path; list = useResource<ListBody>(path, { every: 5000, onChange: () => { const r = list?.get(); if (r?.state === "ready") lastCounts = r.data.counts; ctx.schedule(); } }); }
    once(root, `${head("Alerts")}<p class="note" id="al-sum"></p><div id="al-f"></div><div id="al-say"></div><div id="al-bulk"></div><div id="al-t"></div>`);
    const r = list.get();
    const d = r.state === "ready" ? r.data : null;
    if (d) {
      const c = d.counts;
      setHTML("#al-sum", `${esc(`${fmt(c.open)} open, ${fmt(c.untriaged)} untriaged.`)} ${c.untriaged_high ? esc(`${fmt(c.untriaged_high)} at high or critical urgency untriaged, the oldest ${ago(c.oldest_untriaged_high ?? "")}.`) : ""} ${c.breached ? esc(`${fmt(c.breached)} past their SLA.`) : ""} ${c.suppressed ? esc(`${fmt(c.suppressed)} suppressed and hidden (filter by Suppressed to see them).`) : ""}`, root);
    }
    const opt = (xs: string[]): [string, string][] => xs.map((x) => [x, STATUS_LABEL[x] ?? x[0]!.toUpperCase() + x.slice(1)]);
    setHTML("#al-f", filterBar("al-form", [
      { key: "status", label: "Status", any: "Open alerts", options: opt(["new", "acknowledged", "investigating", "resolved", "suppressed"]) },
      { key: "urgency", label: "Urgency", options: opt(["critical", "high", "medium", "low"]) },
      { key: "severity", label: "Severity", options: opt(["critical", "high", "medium", "low"]) },
      { key: "assignee", label: "Owner", options: [["me", "Mine"], ["unassigned", "Unassigned"], ...people.map((p): [string, string] => [p.person, p.person])] },
      { key: "ring", label: "Ring", options: opt(["enforce", "canary"]) },
      { key: "age", label: "Age", any: "Any age", options: [["60", "Older than 1 h"], ["240", "Older than 4 h"], ["1440", "Older than 1 d"]] },
      { key: "sort", label: "Sort", any: "Priority, then age", options: [["age", "Oldest first"], ["last_seen", "Latest activity"]] },
    ], ctx.query, `<input name="q" type="search" aria-label="Search" placeholder="Rule, host or owner" value="${esc(ctx.query.get("q") ?? "")}">`), root);
    bindFilterBar(root.querySelector<HTMLFormElement>("#al-form")!);

    for (const id of [...picked]) if (d && !d.alerts.some((a) => a.id === id)) picked.delete(id);
    setHTML("#al-say", T.said ? `<p class="voice${T.refused ? " refused" : ""}" role="status">${esc(T.said)}</p>` : "", root);
    const cannot = canAct ? undefined : `${me?.label ?? "This person"} can read the queue. Acting on alerts is an analyst's. Ask an analyst or an admin.`;
    setHTML("#al-bulk", d && d.alerts.length ? `${bulkBar({ title: "Act on several alerts.", body: "Pick rows, then one action. All of them change or none do, and each is its own ledger entry.", picked: picked.size, on: picked.size > 0, attr: "data-bulk-status=acknowledged", label: (n) => `Acknowledge ${n} ${n === 1 ? "alert" : "alerts"}`, idleLabel: "Pick alerts to act on", ...(cannot ? { cannot } : {}), reasonName: "al-note", reasonLabel: "Note or reason, recorded on each alert", reasonPlaceholder: "Needed to suppress or add a note" })}
      <div class="actions" style="margin:8px 0 16px"><button class="btn" type="button" data-select-all>Pick all shown</button> <button class="btn" type="button" data-clear${picked.size ? "" : " disabled"}>Clear</button>
      ${["investigating:Investigating", "resolved:true_positive:Resolve as real", "resolved:false_positive:Resolve as false positive"].map((x) => { const [s, a, b] = x.split(":"); return `<button class="btn" type="button" data-bulk-status="${s}${b ? `:${a}` : ""}"${picked.size && canAct ? "" : " disabled"}>${esc(b ?? a!)}</button>`; }).join(" ")}
      <button class="btn" type="button" data-bulk-assign${picked.size && canAct ? "" : " disabled"}>Assign to me</button> <button class="btn" type="button" data-bulk-suppress${picked.size && canAct ? "" : " disabled"}>Suppress</button> <button class="btn" type="button" data-bulk-note${picked.size && canAct ? "" : " disabled"}>Add the note</button></div>` : "", root);

    setHTML("#al-t", resourceState(r, "alerts", (b) => (b.alerts.length ? table(b.alerts, [
      { key: "pick", label: "", cell: (a) => `<input type="checkbox" data-pick="${esc(a.id)}" aria-label="Pick ${esc(a.id)}"${picked.has(a.id) ? " checked" : ""}>` },
      { key: "p", label: "Priority", cell: bar },
      { key: "u", label: "Urgency", attrs: (a) => ` title="${esc(a.urgency_basis)}"`, cell: (a) => badge(sevKind(a.urgency), a.urgency) },
      { key: "s", label: "Severity", attrs: (a) => ` title="${esc(a.severity_basis)}"`, cell: (a) => badge(sevKind(a.severity), a.severity) },
      { key: "ev", label: "Evidence", attrs: (a) => ` title="${esc(a.confidence_basis)}"`, cell: (a) => `<span class="num">${a.confidence.toFixed(2)}</span> <span class="faint">${esc(a.confidence_basis)}</span>` },
      { key: "st", label: "Status", cell: (a) => `${esc(STATUS_LABEL[a.status] ?? a.status)}${a.verdict ? ` <span class="faint">${esc(a.verdict.replace("_", " "))}</span>` : ""}` },
      { key: "r", label: "Rule", cell: (a) => `${esc(a.rule_title ?? a.rule_id)} ${badge(a.ring, a.ring)}${a.recurrence_of ? ` <span class="faint" title="Follows ${esc(a.recurrence_of)}, closed earlier">again</span>` : ""}` },
      { key: "h", label: "Host", cls: "mono", cell: (a) => (a.host ? esc(a.host) : `<span class="faint">none</span>`) },
      { key: "c", label: "Hits", cls: "num", cell: (a) => fmt(a.hit_count) },
      { key: "a", label: "Age", attrs: (a) => ` title="${esc(when(a.first_seen))}"`, cell: (a) => esc(ago(a.first_seen)) },
      { key: "o", label: "Owner", cell: (a) => (a.assignee ? esc(a.assignee) : `<span class="faint">Unassigned</span>`) },
      { key: "l", label: "SLA", attrs: (a) => ` title="First touch by ${esc(when(a.sla.first_touch_due))}, resolve by ${esc(when(a.sla.resolve_due))}"`, cell: (a) => badge(slaKind(a.sla.state), slaText(a.sla.state)) },
    ], { go: (a) => `#/alerts/${a.id}` }) : emptyState(ctx.query.get("status") || ctx.query.get("q") || ctx.query.get("severity") || ctx.query.get("urgency") ? "No alert matches these filters." : "No open alerts. Rules in shadow do not alert; see Detections."))), root);

    const wantId = ctx.args[0] ?? "";
    if (wantId && T.openId !== wantId) { T.openId = wantId; void openAlert(wantId, ctx, canAct, me?.role ?? "viewer"); }
    if (!wantId) T.openId = "";

    if (!root.dataset.bound) {
      root.dataset.bound = "1";
      const act = (p: Promise<any>, ok: (v: any) => string) => p.then((v) => { T.said = ok(v); T.refused = false; picked.clear(); list?.refresh(); }).catch((e) => { T.said = said(e); T.refused = true; }).finally(() => ctx.schedule());
      root.addEventListener("change", (e) => {
        const t = e.target as HTMLInputElement;
        if (t.dataset.pick) { if (t.checked) picked.add(t.dataset.pick); else picked.delete(t.dataset.pick); ctx.schedule(); }
      });
      root.addEventListener("click", (e) => {
        const t = e.target as HTMLElement;
        const btn = t.closest<HTMLElement>("button");
        if (!btn) return;
        const note = () => (root.querySelector<HTMLTextAreaElement>("[name=al-note]")?.value ?? "").trim();
        const ids = [...picked];
        if (btn.hasAttribute("data-select-all")) { for (const a of list?.get().state === "ready" ? (list.get() as any).data.alerts as Alert[] : []) picked.add(a.id); ctx.schedule(); return; }
        if (btn.hasAttribute("data-clear")) { picked.clear(); ctx.schedule(); return; }
        const bs = btn.getAttribute("data-bulk-status");
        if (bs) { const [status, verdict] = bs.split(":"); void act(api("/v1/alerts/bulk", { method: "POST", body: { ids, op: "status", value: status, ...(verdict ? { verdict } : {}) } }), (v) => `${fmt(v.changed)} alerts set to ${status}.`); return; }
        if (btn.hasAttribute("data-bulk-assign")) { void act(api("/v1/alerts/bulk", { method: "POST", body: { ids, op: "assign", value: ctx.actor } }), (v) => `${fmt(v.changed)} alerts assigned to you.`); return; }
        if (btn.hasAttribute("data-bulk-suppress")) { void act(api("/v1/alerts/bulk", { method: "POST", body: { ids, op: "suppress", value: note() } }), (v) => `${fmt(v.changed)} alerts suppressed.`); return; }
        if (btn.hasAttribute("data-bulk-note")) { void act(api("/v1/alerts/bulk", { method: "POST", body: { ids, op: "note", value: note() } }), (v) => `A note was added to ${fmt(v.changed)} alerts.`); }
      });
    }
  },
};

/** The alert drawer: fetches the detail, draws it, and redraws it after each action so it never shows a stale state. */
async function openAlert(id: string, ctx: Parameters<Page["render"]>[1], canAct: boolean, role: string): Promise<void> {
  let d: Detail;
  try { d = await api<Detail>(`/v1/alerts/${encodeURIComponent(id)}`); } catch (e) { T.said = said(e); T.refused = true; ctx.schedule(); return; }
  const opener = document.querySelector<HTMLElement>(`[data-go="#/alerts/${CSS.escape(id)}"]`) ?? document.body;
  const dr = openDrawer(`<div id="al-d"></div>`, opener, { closeLabel: "Close the alert" });
  const sheet = dr.root;
  const close = sheet.querySelector<HTMLButtonElement>(".close")!;
  close.addEventListener("click", () => { if (location.hash.startsWith("#/alerts/")) history.replaceState(null, "", "#/alerts"); T.openId = ""; });
  let msg = ""; let refused = false;
  const paint = () => {
    const a = d.alert, r = d.rule;
    const dis = canAct ? "" : " disabled";
    const next: [string, string][] = [["acknowledged", "Acknowledge"], ["investigating", "Investigate"]];
    sheet.querySelector("#al-d")!.innerHTML = `
      <h2>${esc(r.title ?? r.id)}</h2>
      <p>${badge(sevKind(a.urgency), `${a.urgency} urgency`)} ${badge(sevKind(a.severity), `${a.severity} severity`)} ${badge(a.ring, a.ring)} ${esc(STATUS_LABEL[a.status] ?? a.status)} on <span class="mono">${esc(a.host ?? "no host")}</span>, ${fmt(a.hit_count)} ${a.hit_count === 1 ? "hit" : "hits"}, first seen ${esc(when(a.first_seen))}.</p>
      ${msg ? `<p class="voice${refused ? " refused" : ""}" role="status">${esc(msg)}</p>` : ""}
      ${!canAct ? `<p class="note">You are a ${esc(role)}. You can read this alert. Changing it is an analyst's.</p>` : ""}
      <h3 class="sub">Why this priority</h3>
      <p><b>Severity ${esc(a.severity)}.</b> ${esc(a.severity_basis)}. Severity is what the rule says, so it does not change with the host.</p>
      <p><b>Urgency ${esc(a.urgency)}.</b> ${esc(a.urgency_basis)}.</p>
      <p><b>Evidence ${a.confidence.toFixed(2)}.</b> ${esc(r.confidence_basis)}${r.holdout_upper95 !== null ? `; the rule's false-positive rate on benign holdout is below ${(r.holdout_upper95 * 100).toFixed(3)}% with 95% confidence` : ""}${r.recall !== null ? `, and it caught ${(r.recall * 100).toFixed(0)}% of fresh variants` : ""}. Evidence is how sure we are that the rule is right, not how bad the behaviour is.</p>
      ${r.severity_override ? `<p class="note">The rule's own level is ${esc(r.level ?? "not set")}. An approver set severity ${esc(r.severity_override.level)}: ${esc(r.severity_override.reason)} (${esc(r.severity_override.set_by)}).</p>` : ""}
      ${table([
        { t: "Urgency", v: a.urgency, f: a.priority_factors.urgency, w: a.priority_factors.weights.urgency, p: a.priority_factors.terms.urgency },
        { t: "Evidence", v: a.confidence.toFixed(2), f: a.priority_factors.evidence, w: a.priority_factors.weights.evidence, p: a.priority_factors.terms.evidence },
        { t: "Ring", v: a.ring, f: a.priority_factors.ring, w: a.priority_factors.weights.ring, p: a.priority_factors.terms.ring },
        { t: "Recurrence", v: a.recurrence_of ? "yes" : "no", f: a.priority_factors.recurrence, w: a.priority_factors.weights.recurrence, p: a.priority_factors.terms.recurrence },
      ], [
        { key: "t", label: "Priority term", cell: (x) => esc(x.t) }, { key: "v", label: "Value", cell: (x) => esc(String(x.v)) },
        { key: "f", label: "Score 0 to 1", cls: "num", cell: (x) => String(x.f) }, { key: "w", label: "Weight", cls: "num", cell: (x) => String(x.w) },
        { key: "p", label: "Points", cls: "num", cell: (x) => pts(x.p) },
      ])}
      <p class="note">Priority ${a.priority} is the sum of the points, rounded. The weights are this product's choice; the full table is at /v1/alerts/model.</p>
      <p class="note">Certificate ${r.certificate_verified === null ? "state unknown" : r.certificate_verified ? "verifies" : `does not verify (${esc(r.certificate_check ?? "")})`}. <a href="#/detections/${esc(r.id)}">Open the rule</a>. SLA: ${esc(slaText(a.sla.state))}, first touch by ${esc(when(a.sla.first_touch_due))}, resolve by ${esc(when(a.sla.resolve_due))}.</p>
      <div class="actions">${next.map(([s, l]) => `<button class="btn" type="button" data-set="${s}"${dis}${a.status === s || a.status === "resolved" ? " disabled" : ""}>${l}</button>`).join(" ")}
        <button class="btn" type="button" data-resolve="true_positive"${dis}${a.status === "resolved" ? " disabled" : ""}>Resolve: real</button> <button class="btn" type="button" data-resolve="false_positive"${dis}${a.status === "resolved" ? " disabled" : ""}>Resolve: false positive</button>
        <button class="btn" type="button" data-assign-me${dis}${a.assignee === ctx.actor || a.status === "resolved" ? " disabled" : ""}>Assign to me</button></div>
      <div class="actions" style="margin-top:8px">${a.response_id ? `<a class="btn" href="#/incidents/${esc(a.response_id)}">Open the immune response</a>` : `<button class="btn gold" type="button" data-incident${dis}>Start an immune response</button>`}
        <button class="btn" type="button" data-suppress${dis}>Suppress...</button></div>
      <h3 class="sub">Events (${fmt(d.events.length)} stored)</h3>
      ${d.events.length ? table(d.events, [
        { key: "t", label: "Time", cell: (e) => esc(e.utc_time) },
        { key: "i", label: "Image", cls: "mono", cell: (e) => esc(e.image) },
        { key: "c", label: "Command line", cls: "mono clip", attrs: (e) => ` title="${esc(e.commandline)}"`, cell: (e) => esc(e.commandline) },
        { key: "u", label: "User", cell: (e) => esc(e.user) },
      ]) : `<p class="dim">No stored events are linked to this alert.</p>`}
      ${d.similar.length ? `<h3 class="sub">Other open alerts on this rule or host</h3><p>${d.similar.map((s) => `<a href="#/alerts/${esc(s.id)}">${esc(s.host ?? s.rule_id)} (priority ${s.priority})</a>`).join(", ")}</p>` : ""}
      <h3 class="sub">Notes</h3>
      ${d.notes.map((n) => `<p><b>${esc(n.author)}</b> <span class="faint">${esc(when(n.created_at))}</span><br>${esc(n.body)}</p>`).join("") || `<p class="dim">No notes yet.</p>`}
      <form class="form" id="al-nf"><label class="wide">Add a note<textarea name="body" rows="2" maxlength="2000"></textarea></label><div class="actions"><button class="btn" type="submit"${dis}>Add note</button></div></form>
      <h3 class="sub">History</h3>
      ${d.history.length ? table(d.history, [
        { key: "t", label: "When", cell: (h) => esc(when(h.ts)) }, { key: "a", label: "Who", cell: (h) => esc(h.actor) },
        { key: "f", label: "Change", cell: (h) => `${esc(h.field)}: ${esc(h.from ?? "none")} to ${esc(h.to ?? "none")}` },
      ], { cls: "entries" }) : ""}`;
  };
  const reload = async () => { try { d = await api<Detail>(`/v1/alerts/${encodeURIComponent(id)}`); } catch { /* keep the last */ } paint(); list?.refresh(); ctx.schedule(); };
  const run = (p: Promise<unknown>, ok: string) => p.then(() => { msg = ok; refused = false; return reload(); }).catch((e) => { msg = said(e); refused = true; paint(); });
  paint();
  const art = sheet.querySelector<HTMLElement>("article")!;
  art.addEventListener("click", (e) => {
    const b = (e.target as HTMLElement).closest<HTMLElement>("button");
    if (!b) return;
    const patch = (body: object, ok: string) => run(api(`/v1/alerts/${encodeURIComponent(id)}`, { method: "PATCH", body }), ok);
    if (b.dataset.set) void patch({ status: b.dataset.set }, `Set to ${b.dataset.set}.`);
    else if (b.dataset.resolve) void patch({ status: "resolved", verdict: b.dataset.resolve }, `Resolved as ${b.dataset.resolve!.replace("_", " ")}. The verdict is recorded against the rule.`);
    else if (b.hasAttribute("data-assign-me")) void patch({ assignee: ctx.actor }, "Assigned to you.");
    else if (b.hasAttribute("data-incident")) void run(api(`/v1/alerts/${encodeURIComponent(id)}/incident`, { method: "POST", body: { reason: `Started from alert ${id}` } }), "An immune response was started from this alert's events.");
    else if (b.hasAttribute("data-suppress")) suppressDialog(d, b, ctx, role);
  });
  art.addEventListener("submit", (e) => {
    e.preventDefault();
    const ta = (e.target as HTMLFormElement).elements.namedItem("body") as HTMLTextAreaElement;
    if (!ta.value.trim()) return;
    void run(api(`/v1/alerts/${encodeURIComponent(id)}/notes`, { method: "POST", body: { body: ta.value.trim() } }), "Note added.");
  });
}

/** Suppression dialog: nothing can be saved until the preview has run for exactly this scope, and the counts are on screen. */
function suppressDialog(d: Detail, opener: HTMLElement, ctx: Parameters<Page["render"]>[1], role: string): void {
  const a = d.alert;
  const canSave = role === "approver" || role === "admin";
  const dr = openDrawer(`<div id="sp-d"><h2>Suppress a pattern</h2>
    <p class="note">A suppression hides detections, so it expires (at most 90 days) and cannot be saved before you see what it would have hidden.${canSave ? "" : " Previews are an analyst's; saving is an approver's."}</p>
    <form class="form" id="sp-f" autocomplete="off">
      <label>Rule<input name="rule_id" value="${esc(a.rule_id)}"></label>
      <label>Host pattern<input name="host_glob" value="${esc(a.host ?? "")}" placeholder="web-* (leave empty for any host)"></label>
      <label>Command line contains<input name="cmd" placeholder="Optional, exact text"></label>
      <label>Lasts<select name="days"><option value="1">1 day</option><option value="7" selected>7 days</option><option value="30">30 days</option><option value="90">90 days</option></select></label>
      <label>Name<input name="name" value="Suppress ${esc(a.host ?? a.rule_id)}" maxlength="120"></label>
      <label class="wide">Reason, recorded in the signed ledger<textarea name="reason" rows="2" maxlength="500"></textarea></label>
      <div class="actions"><button class="btn" type="button" data-preview>Preview what it would hide</button> <button class="btn gold" type="button" data-save disabled>Save the suppression</button></div>
    </form><div id="sp-out"></div></div>`, opener, { closeLabel: "Close the dialog", cls: "report" });
  const root = dr.root;
  const form = root.querySelector<HTMLFormElement>("#sp-f")!;
  const out = root.querySelector<HTMLElement>("#sp-out")!;
  const save = root.querySelector<HTMLButtonElement>("[data-save]")!;
  let previewId = ""; let scopeKey = "";
  const scope = () => {
    const v = (n: string) => (form.elements.namedItem(n) as HTMLInputElement).value.trim();
    const s: Record<string, unknown> = {};
    if (v("rule_id")) s.rule_id = v("rule_id");
    if (v("host_glob")) s.host_glob = v("host_glob");
    if (v("cmd")) s.conditions = [{ field: "commandline", op: "contains", value: v("cmd") }];
    return s;
  };
  form.addEventListener("input", () => { if (JSON.stringify(scope()) !== scopeKey) { previewId = ""; save.disabled = true; } });
  root.addEventListener("click", (e) => {
    const b = (e.target as HTMLElement).closest<HTMLElement>("button");
    if (!b) return;
    if (b.hasAttribute("data-preview")) {
      out.innerHTML = `<p class="dim">Scanning stored history. This can take a moment.</p>`;
      const s = scope();
      api("/v1/alerts/suppressions/preview", { method: "POST", body: { scope: s } }).then((r) => {
        previewId = r.preview_id; scopeKey = JSON.stringify(s); save.disabled = !canSave;
        const x = r.result;
        out.innerHTML = `<p><b>${fmt(x.past_alerts_hidden)}</b> of ${fmt(x.past_alerts_total)} open alerts would be hidden. <b>${fmt(x.events_matched)}</b> stored events matched, scanned through event ${fmt(x.scanned_through_seq)}; ${fmt(x.coverage.skipped)} skipped.</p>
          ${x.by_rule.length ? table(x.by_rule, [{ key: "r", label: "Rule", cell: (y: any) => esc(y.rule_id) }, { key: "e", label: "Events", cls: "num", cell: (y: any) => fmt(y.events) }, { key: "a", label: "Alerts", cls: "num", cell: (y: any) => fmt(y.alerts) }]) : ""}
          ${x.by_host.length ? table(x.by_host, [{ key: "h", label: "Host", cls: "mono", cell: (y: any) => esc(y.host) }, { key: "e", label: "Events", cls: "num", cell: (y: any) => fmt(y.events) }, { key: "a", label: "Alerts", cls: "num", cell: (y: any) => fmt(y.alerts) }]) : ""}
          ${x.samples.length ? `<p class="note">Examples: ${x.samples.map((y: any) => `<span class="mono">${esc(y.commandline)}</span>`).join("; ")}</p>` : ""}
          ${canSave ? `<p class="note">The preview is good for 10 minutes. Change the scope and it must be run again.</p>` : `<p class="note">An approver saves it from here.</p>`}`;
      }).catch((err) => { previewId = ""; save.disabled = true; out.innerHTML = `<p class="voice refused" role="status">${esc(said(err))}</p>`; });
    }
    if (b.hasAttribute("data-save") && previewId) {
      const v = (n: string) => (form.elements.namedItem(n) as HTMLInputElement).value.trim();
      api("/v1/alerts/suppressions", { method: "POST", body: { name: v("name"), scope: scope(), expires_at: new Date(Date.now() + Number(v("days")) * 86_400_000 - 60_000).toISOString(), reason: v("reason"), preview_id: previewId } })
        .then((r) => { out.innerHTML = `<p class="voice" role="status">Saved. ${fmt(r.hidden_now)} open alerts were hidden (the preview said ${fmt(r.previewed_hidden)}). It ends ${esc(when(r.suppression.expires_at))}.</p>`; save.disabled = true; list?.refresh(); ctx.schedule(); })
        .catch((err) => { out.innerHTML = `<p class="voice refused" role="status">${esc(said(err))}</p>`; });
    }
  });
}

export const routes = ["alerts"];
export const nav: NavSpec = { group: "Work", label: "Alerts", order: 2, roles: ["viewer", "analyst", "approver", "admin"], badge: () => lastCounts?.untriaged_high || null };
export const feature = "alerts";
