/**
 * Cases: the list (with saved views) and one case page (Summary, Tasks, Comments, Timeline, Linked, Outcome, History). The page draws
 * what /v1/cases/* says and changes nothing itself; the history is read back from the ledger entries each change wrote.
 * Built from the kit and the console's existing classes only.
 */
import { api, ApiError, useResource, type Resource } from "../../api.ts";
import { type Page, ago, esc, fmt, head, once, setHTML, tabs, when } from "../ui.ts";
import { badge, bindFilterBar, emptyState, filterBar, resourceState, table } from "../kit/index.ts";
import type { NavSpec } from "../registry.ts";

interface Row { id: string; number: number; title: string; status: string; priority: string; owner: string | null; outcome: string | null; due_at: string | null; updated_at: string; handoff_to: string | null; overdue: boolean; open_tasks: number; links: number }
interface ListBody { cases: Row[]; counts: { open: number; handoffs: number; overdue: number; unassigned: number }; next_cursor: string | null }
interface Case extends Row { created_by: string; lessons: string | null; rule_to_improve: string | null; waived_tasks: string | null; created_at: string; closed_at: string | null; handoff_from: string | null; handoff_note: string | null; handoff_at: string | null }
interface Detail {
  case: Case;
  links: { id: string; kind: string; ref: string; label: string; href: string | null; api: string | null; added_by: string; added_at: string }[];
  rules: { id: string; exists: boolean; title: string | null; ring: string | null; certificate_verified: boolean; certificate_check: string | null }[];
  tasks: { id: string; title: string; assignee: string | null; due_at: string | null; status: string; done_at: string | null }[];
  comments: { id: string; author: string; body: string; supersedes: string | null; superseded: boolean; created_at: string }[];
  timeline: { ts: string; source: string; kind: string; title: string; detail: string | null; href: string | null }[];
  activity: { seq: number; time: string; kind: string; actor: string; person: string | null; detail: Record<string, unknown> }[];
  nudge: string | null;
}
interface Person { person: string; display: string; role: string }

const STATUSES: [string, string][] = [["open", "Open"], ["investigating", "Investigating"], ["contained", "Contained"], ["resolved", "Resolved"], ["closed", "Closed"]];
const PRIORITIES: [string, string][] = [["critical", "Critical"], ["high", "High"], ["medium", "Medium"], ["low", "Low"]];
const OUTCOMES: [string, string][] = [["true_positive", "True positive"], ["benign", "Benign"], ["false_positive", "False positive"], ["undetermined", "Undetermined"]];
const label = (xs: [string, string][], v: string) => xs.find((x) => x[0] === v)?.[1] ?? v;
const prioKind = (p: string) => (p === "critical" ? "foreign" : p === "high" ? "canary" : p === "medium" ? "shadow" : "");
const statusKind = (s: string) => (s === "closed" || s === "resolved" ? "enforce" : s === "contained" ? "shadow" : s === "investigating" ? "canary" : "");
const SOURCES: [string, string][] = [["alert", "Alerts"], ["event", "Events"], ["rule", "Rules"], ["response", "Immune responses"], ["hunt", "Hunts"], ["task", "Tasks"], ["comment", "Comments"], ["entity", "Entities"], ["case", "Case"]];

let list: Resource<ListBody> | null = null; let listPath = "";
let detail: Resource<Detail> | null = null; let detailId = "";
let people: Person[] = []; let peopleAt = 0;
const T = { said: "", refused: false, src: "" };

const said = (e: unknown) => (e instanceof ApiError ? e.message : "The service did not answer. Nothing changed.");
const enc = encodeURIComponent;
const opts = (xs: [string, string][], cur?: string | null) => xs.map(([v, l]) => `<option value="${esc(v)}"${cur === v ? " selected" : ""}>${esc(l)}</option>`).join("");
const peopleOpts = (cur?: string | null, blank = "Nobody") => `<option value="">${esc(blank)}</option>${people.map((p) => `<option value="${esc(p.person)}"${cur === p.person ? " selected" : ""}>${esc(p.person)}</option>`).join("")}`;
const personField = (name: string, cur: string | null, blank: string) => (people.length ? `<select name="${name}">${peopleOpts(cur, blank)}</select>` : `<input name="${name}" value="${esc(cur ?? "")}" maxlength="64" placeholder="${esc(blank)}">`);

const listPathOf = (q: URLSearchParams, actor: string) => {
  const p = new URLSearchParams();
  for (const k of ["status", "priority", "outcome", "q"]) if (q.get(k)) p.set(k, q.get(k)!);
  const view = q.get("tab");
  if (view === "mine") p.set("owner", actor);
  else if (view === "unassigned") p.set("owner", "unassigned");
  else if (view === "handoffs") p.set("handoff_to", actor);
  else if (view === "overdue") p.set("overdue", "true");
  if (!p.get("status") && !view && !q.get("q")) { /* all cases, open first */ }
  p.set("limit", "200");
  return `/v1/cases?${p.toString()}`;
};

export const page: Page = {
  id: "cases",
  title: "Cases",
  enter(ctx) {
    list?.stop(); list = null; listPath = "";
    detail?.stop(); detail = null; detailId = "";
    T.said = "";
    if (Date.now() - peopleAt > 30_000) {
      peopleAt = Date.now();
      api("/v1/cases/people").then((r) => { people = r.people ?? []; ctx.schedule(); }).catch(() => { people = []; });
    }
  },
  render(root, ctx) {
    const me = ctx.S.people.find((p: any) => p.id === ctx.actor);
    const role: string = me?.role ?? "viewer";
    const canAct = ["analyst", "approver", "admin"].includes(role);
    once(root, `<div id="cs-list"></div><div id="cs-case" hidden></div>`);
    const id = ctx.args[0] ?? "";
    root.querySelector<HTMLElement>("#cs-list")!.hidden = !!id;
    root.querySelector<HTMLElement>("#cs-case")!.hidden = !id;
    if (id) { list?.stop(); list = null; listPath = ""; renderCase(root, ctx, id, canAct, role); } else { detail?.stop(); detail = null; detailId = ""; renderList(root, ctx, canAct); }
    if (!root.dataset.bound) { root.dataset.bound = "1"; bind(root, ctx); }
  },
};

function renderList(root: HTMLElement, ctx: Parameters<Page["render"]>[1], canAct: boolean): void {
  const path = listPathOf(ctx.query, ctx.actor);
  if (!list || path !== listPath) { list?.stop(); listPath = path; list = useResource<ListBody>(path, { every: 5000, onChange: () => ctx.schedule() }); }
  const r = list.get();
  const c = r.state === "ready" ? r.data.counts : null;
  const view = ctx.query.get("tab") ?? "";
  setHTML("#cs-list", `${head("Cases")}
    <p class="note">${c ? esc(`${fmt(c.open)} open, ${fmt(c.unassigned)} without an owner, ${fmt(c.handoffs)} waiting on a hand-off answer${c.overdue ? `, ${fmt(c.overdue)} overdue` : ""}.`) : "Reading cases from the service."}</p>
    ${tabs("#/cases", [["", "All"], ["mine", "Mine"], ["unassigned", "Unassigned"], ["handoffs", "Handoffs for me"], ["overdue", "Overdue"]], view)}
    ${filterBar("cs-form", [{ key: "status", label: "Status", options: STATUSES }, { key: "priority", label: "Priority", options: PRIORITIES }, { key: "outcome", label: "Outcome", options: OUTCOMES }], ctx.query, `<input name="q" type="search" aria-label="Search" placeholder="Title, owner or number" value="${esc(ctx.query.get("q") ?? "")}">`)}
    <p id="cs-say" class="voice${T.refused ? " refused" : ""}" role="status"${T.said ? "" : " hidden"}>${esc(T.said)}</p>
    ${resourceState(r, "cases", (b) => (b.cases.length ? table(b.cases, [
      { key: "n", label: "Case", cls: "num", cell: (x) => `#${x.number}` },
      { key: "t", label: "Title", cell: (x) => esc(x.title) },
      { key: "s", label: "Status", cell: (x) => `${badge(statusKind(x.status), label(STATUSES, x.status))}${x.outcome ? ` <span class="faint">${esc(label(OUTCOMES, x.outcome))}</span>` : ""}` },
      { key: "p", label: "Priority", cell: (x) => badge(prioKind(x.priority), x.priority) },
      { key: "o", label: "Owner", cell: (x) => `${x.owner ? esc(x.owner) : `<span class="faint">Unassigned</span>`}${x.handoff_to ? ` <span class="faint">to ${esc(x.handoff_to)}?</span>` : ""}` },
      { key: "d", label: "Due", attrs: (x) => (x.due_at ? ` title="${esc(when(x.due_at))}"` : ""), cell: (x) => (x.due_at ? `${esc(x.due_at.slice(0, 10))}${x.overdue ? ` ${badge("foreign", "Overdue")}` : ""}` : `<span class="faint">none</span>`) },
      { key: "k", label: "Tasks", cls: "num", cell: (x) => fmt(x.open_tasks) },
      { key: "l", label: "Links", cls: "num", cell: (x) => fmt(x.links) },
      { key: "u", label: "Updated", attrs: (x) => ` title="${esc(when(x.updated_at))}"`, cell: (x) => esc(ago(x.updated_at)) },
    ], { go: (x) => `#/cases/${x.id}` }) : emptyState("No cases. Create one from an alert, a hunt or an incident.")))}
    <h3 class="sub">New case</h3>
    <form class="form" id="cs-new" autocomplete="off">
      <label>From<select name="kind"><option value="alert_ids">Alert</option><option value="response_id">Immune response (incident)</option><option value="hunt_finding_id">Hunt finding</option><option value="event_ids">Event</option></select></label>
      <label>Its id<input name="ref" maxlength="64" placeholder="al_..., a response id, a finding id or an event id"></label>
      <label>Title<input name="title" maxlength="200"></label>
      <label>Priority<select name="priority"><option value="">From the source</option>${opts(PRIORITIES)}</select></label>
      <div class="actions"><button class="btn gold" type="submit"${canAct ? "" : " disabled"}>Create the case</button></div>
      ${canAct ? "" : `<p class="note">You can read cases. Creating and working them is an analyst's.</p>`}
    </form>`, root);
  bindFilterBar(root.querySelector<HTMLFormElement>("#cs-form")!);
}

function renderCase(root: HTMLElement, ctx: Parameters<Page["render"]>[1], id: string, canAct: boolean, role: string): void {
  if (!detail || detailId !== id) { detail?.stop(); detailId = id; detail = useResource<Detail>(`/v1/cases/${enc(id)}`, { every: 5000, onChange: () => ctx.schedule() }); }
  const r = detail.get();
  const back = `<p><a href="#/cases">All cases</a></p>`;
  if (r.state !== "ready") { setHTML("#cs-case", `${back}${resourceState(r, "the case", () => "")}`, root); return; }
  const d = r.data, c = d.case;
  const dis = canAct ? "" : " disabled";
  const closed = c.status === "closed";
  const mine = c.owner === ctx.actor;
  const admin = role === "admin";
  const openTasks = d.tasks.filter((t) => t.status === "open");
  const shown = d.timeline.filter((x) => !T.src || x.source === T.src);
  setHTML("#cs-case", `${back}${head(`#${c.number} ${c.title}`)}
    <p>${badge(statusKind(c.status), label(STATUSES, c.status))} ${badge(prioKind(c.priority), c.priority)} Owner: <b>${c.owner ? esc(c.owner) : "nobody"}</b>${c.due_at ? `, due ${esc(c.due_at.slice(0, 10))}${c.overdue ? ` ${badge("foreign", "Overdue")}` : ""}` : ""}. Opened ${esc(when(c.created_at))} by ${esc(c.created_by)}.</p>
    <p id="cs-say" class="voice${T.refused ? " refused" : ""}" role="status"${T.said ? "" : " hidden"}>${esc(T.said)}</p>
    ${!canAct ? `<p class="note">You are a ${esc(role)}. You can read this case. Working it is an analyst's.</p>` : ""}
    ${c.handoff_to ? `<div class="empty"><p><b>Hand-off to ${esc(c.handoff_to)}</b>, from ${esc(c.handoff_from ?? "")} ${esc(ago(c.handoff_at ?? ""))}: ${esc(c.handoff_note ?? "")}. The owner changes only when ${esc(c.handoff_to)} accepts.</p>
      ${c.handoff_to === ctx.actor ? `<div class="actions"><button class="btn gold" type="button" data-answer="accept">Accept the case</button> <button class="btn" type="button" data-answer="decline">Decline</button></div>` : ""}</div>` : ""}
    ${d.nudge ? `<p class="note">${esc(d.nudge)} ${d.rules.filter((x) => x.exists && x.ring === "shadow").map((x) => `<a href="#/detections/${esc(x.id)}">Open ${esc(x.title ?? x.id)}</a>`).join(", ")}</p>` : ""}

    <h3 class="sub">Summary</h3>
    ${closed ? `<p><b>Closed as ${esc(label(OUTCOMES, c.outcome ?? ""))}</b> ${esc(when(c.closed_at ?? ""))}.</p><p>${esc(c.lessons ?? "")}</p>
      ${c.rule_to_improve ? `<p>Rule to improve: <a href="#/detections/${esc(c.rule_to_improve)}">${esc(c.rule_to_improve)}</a></p>` : ""}${c.waived_tasks ? `<p class="note">Closed with tasks waived: ${esc(c.waived_tasks)}</p>` : ""}` : ""}
    ${d.rules.length ? table(d.rules, [
      { key: "r", label: "Linked rule", cell: (x) => (x.exists ? `<a href="#/detections/${esc(x.id)}">${esc(x.title ?? x.id)}</a>` : `${esc(x.id)} <span class="faint">no longer exists</span>`) },
      { key: "g", label: "Ring", cell: (x) => (x.ring ? badge(x.ring, x.ring) : "") },
      { key: "c", label: "Certificate", cell: (x) => (x.exists ? (x.certificate_verified ? "Verifies" : `Does not verify (${esc(x.certificate_check ?? "")})`) : "") },
    ]) : `<p class="dim">No rule is linked yet. Link one under Linked.</p>`}
    <form class="form" id="cs-edit" autocomplete="off">
      <label>Status<select name="status"${dis}>${opts(STATUSES.filter((s) => s[0] !== "closed"), closed ? "" : c.status)}</select></label>
      <label>Priority<select name="priority"${dis}>${opts(PRIORITIES, c.priority)}</select></label>
      <label>Due<input name="due_at" type="date" value="${esc(c.due_at?.slice(0, 10) ?? "")}"${dis}></label>
      ${admin || (!c.owner && canAct) ? `<label>Owner${personField("owner", c.owner, "Nobody")}</label>` : ""}
      <div class="actions"><button class="btn" type="submit"${dis}>${closed ? "Reopen with these values" : "Save"}</button>
      ${!c.owner && canAct ? `<button class="btn" type="button" data-claim>Take this case</button>` : ""}</div>
      ${!admin && c.owner && !mine ? `<p class="note">Only an admin can take a case from ${esc(c.owner)}. Ask ${esc(c.owner)} for a hand-off.</p>` : ""}
    </form>
    ${!closed && !c.handoff_to && canAct && (mine || admin) ? `<form class="form" id="cs-hand" autocomplete="off"><label>Hand off to${personField("to", null, "Choose a person")}</label><label class="wide">Note for them<textarea name="note" rows="2" maxlength="1000"></textarea></label><div class="actions"><button class="btn" type="submit">Hand off</button></div></form>` : ""}

    <h3 class="sub">Tasks (${fmt(openTasks.length)} open)</h3>
    ${d.tasks.length ? table(d.tasks, [
      { key: "d", label: "", cell: (t) => `<input type="checkbox" data-task="${esc(t.id)}" aria-label="Done: ${esc(t.title)}"${t.status === "done" ? " checked" : ""}${dis}${closed ? " disabled" : ""}>` },
      { key: "t", label: "Task", cell: (t) => (t.status === "done" ? `<s>${esc(t.title)}</s>` : esc(t.title)) },
      { key: "a", label: "Assignee", cell: (t) => (t.assignee ? esc(t.assignee) : `<span class="faint">Unassigned</span>`) },
      { key: "u", label: "Due", cell: (t) => (t.due_at ? esc(t.due_at.slice(0, 10)) : `<span class="faint">none</span>`) },
    ]) : `<p class="dim">No tasks yet.</p>`}
    ${closed ? "" : `<form class="form" id="cs-task" autocomplete="off"><label>New task<input name="title" maxlength="300"></label><label>Assignee${personField("assignee", null, "Unassigned")}</label><label>Due<input name="due_at" type="date"></label><div class="actions"><button class="btn" type="submit"${dis}>Add the task</button></div></form>`}

    <h3 class="sub">Timeline</h3>
    <form class="filters" id="cs-tlf" aria-label="Timeline filter"><select name="src" aria-label="Source"><option value="">Every source</option>${opts(SOURCES, T.src)}</select></form>
    ${shown.length ? table(shown, [
      { key: "t", label: "When", attrs: (x) => ` title="${esc(x.ts)}"`, cell: (x) => esc(when(x.ts)) },
      { key: "s", label: "Source", cell: (x) => esc(x.source) },
      { key: "w", label: "What", cell: (x) => `${x.href ? `<a href="${esc(x.href)}">${esc(x.title)}</a>` : esc(x.title)}${x.detail ? `<br><span class="faint">${esc(x.detail)}</span>` : ""}` },
    ], { cls: "entries" }) : `<p class="dim">Nothing from that source.</p>`}

    <h3 class="sub">Linked</h3>
    ${d.links.length ? table(d.links, [
      { key: "k", label: "Kind", cell: (x) => esc(x.kind.replace("_", " ")) },
      { key: "r", label: "Item", cell: (x) => `${x.href ? `<a href="${esc(x.href)}">${esc(x.label)}</a>` : esc(x.label)}${x.kind === "entity" && x.href ? ` <a class="faint" href="${esc(x.href)}">timeline</a>` : ""}` },
      { key: "b", label: "Added by", cell: (x) => esc(x.added_by) },
      { key: "x", label: "", cell: (x) => (closed ? "" : `<button class="btn" type="button" data-unlink="${esc(x.id)}"${dis}>Remove</button>`) },
    ]) : `<p class="dim">Nothing is linked.</p>`}
    ${closed ? "" : `<form class="form" id="cs-link" autocomplete="off"><label>Link<select name="kind"><option value="alert">Alert</option><option value="rule">Rule</option><option value="response">Immune response</option><option value="entity">Host or user (host:name, user:name)</option><option value="event">Event</option><option value="hunt_finding">Hunt finding</option><option value="response_action">Response action (id:step)</option></select></label><label>Reference<input name="ref" maxlength="200"></label><div class="actions"><button class="btn" type="submit"${dis}>Add the link</button></div></form>`}

    <h3 class="sub">Comments</h3>
    ${d.comments.filter((m) => !m.superseded).map((m) => `<p><b>${esc(m.author)}</b> <span class="faint">${esc(when(m.created_at))}${m.supersedes ? " (replaces an earlier comment)" : ""}</span><br>${esc(m.body)}</p>`).join("") || `<p class="dim">No comments yet.</p>`}
    <form class="form" id="cs-comment"><label class="wide">Add a comment<textarea name="body" rows="2" maxlength="4000"></textarea></label><div class="actions"><button class="btn" type="submit"${dis}>Comment</button></div></form>

    ${closed ? "" : `<h3 class="sub">Close the case</h3>
    <form class="form" id="cs-close" autocomplete="off">
      <label>Outcome<select name="outcome"><option value="">Choose</option>${opts(OUTCOMES)}</select></label>
      <label>Rule to improve<select name="rule"><option value="">None</option>${d.rules.filter((x) => x.exists).map((x) => `<option value="${esc(x.id)}">${esc(x.title ?? x.id)}</option>`).join("")}</select></label>
      <label class="wide">Lessons (at least 20 characters)<textarea name="lessons" rows="3" maxlength="4000"></textarea></label>
      ${openTasks.length ? `<label class="wide">${fmt(openTasks.length)} tasks are still open. To close anyway, give a reason<input name="waive" maxlength="500"></label>` : ""}
      <div class="actions"><button class="btn gold" type="submit"${dis}>Close the case</button></div>
    </form>`}

    <h3 class="sub">History</h3>
    ${d.activity.length ? table(d.activity, [
      { key: "t", label: "When", cell: (a) => esc(when(a.time)) },
      { key: "w", label: "Who", cell: (a) => esc(a.person ?? a.actor) },
      { key: "k", label: "Change", cell: (a) => esc(describe(a)) },
    ], { cls: "entries" }) : ""}`, root);
  const f = root.querySelector<HTMLFormElement>("#cs-edit");
  if (f && !closed) { const sel = f.elements.namedItem("status") as HTMLSelectElement | null; if (sel && !sel.value) sel.value = c.status; }
}

function describe(a: Detail["activity"][number]): string {
  const k = a.kind.replace("cases.", "");
  const d = a.detail as Record<string, unknown>;
  const ch = Array.isArray(d.changes) ? (d.changes as { field: string; from: unknown; to: unknown }[]).filter((x) => !["lessons", "waived_tasks"].includes(x.field)).map((x) => `${x.field} ${x.from ?? "none"} to ${x.to ?? "none"}`).join("; ") : "";
  switch (k) {
    case "created": return `Opened the case${d.reason ? `: ${d.reason}` : ""}`;
    case "updated": return `Changed ${ch}`;
    case "closed": return `Closed the case (${ch})`;
    case "reopened": return `Reopened the case (${ch})`;
    case "link_added": return `Linked ${String(d.kind).replace("_", " ")} ${d.ref}`;
    case "link_removed": return `Removed the link to ${String(d.kind).replace("_", " ")} ${d.ref}`;
    case "task_created": return `Added the task "${d.title}"${d.assignee ? ` for ${d.assignee}` : ""}`;
    case "task_updated": return `Changed the task "${d.title}": ${ch}`;
    case "comment": return d.supersedes ? "Replaced a comment" : "Commented";
    case "handoff_requested": return `Handed off to ${d.to}: ${d.note}`;
    case "handoff_accepted": return `${d.to} accepted the hand-off from ${d.from}`;
    case "handoff_declined": return `${d.to} declined the hand-off${d.note ? `: ${d.note}` : ""}`;
    default: return k;
  }
}

function bind(root: HTMLElement, ctx: Parameters<Page["render"]>[1]): void {
  const done = (ok: string) => { T.said = ok; T.refused = false; detail?.refresh(); list?.refresh(); };
  const fail = (e: unknown) => { T.said = said(e); T.refused = true; };
  const act = (p: Promise<unknown>, ok: string) => p.then(() => done(ok)).catch(fail).finally(() => ctx.schedule());
  const caseId = () => ctx.args[0] ?? "";
  const val = (f: HTMLFormElement, n: string) => ((f.elements.namedItem(n) as HTMLInputElement | null)?.value ?? "").trim();
  const base = () => `/v1/cases/${enc(caseId())}`;
  root.addEventListener("change", (e) => {
    const t = e.target as HTMLInputElement;
    if (t.dataset.task) void act(api(`${base()}/tasks/${enc(t.dataset.task)}`, { method: "PATCH", body: { status: t.checked ? "done" : "open" } }), t.checked ? "Task marked done." : "Task reopened.");
    if (t.name === "src" && t.closest("#cs-tlf")) { T.src = t.value; ctx.schedule(); }
  });
  root.addEventListener("click", (e) => {
    const b = (e.target as HTMLElement).closest<HTMLElement>("button");
    if (!b) return;
    if (b.dataset.answer) void act(api(`${base()}/handoff/${b.dataset.answer}`, { method: "POST", body: {} }), b.dataset.answer === "accept" ? "You now own this case." : "Hand-off declined.");
    else if (b.dataset.unlink) void act(api(`${base()}/links/${enc(b.dataset.unlink)}`, { method: "DELETE" }), "Link removed.");
    else if (b.hasAttribute("data-claim")) void act(api(base(), { method: "PATCH", body: { owner: ctx.actor } }), "You now own this case.");
  });
  root.addEventListener("submit", (e) => {
    e.preventDefault();
    const f = e.target as HTMLFormElement;
    const post = (path: string, body: object, ok: string, method = "POST") => act(api(path, { method, body }), ok);
    if (f.id === "cs-new") {
      const kind = val(f, "kind"), ref = val(f, "ref"), title = val(f, "title"), priority = val(f, "priority");
      const source = kind === "event_ids" || kind === "alert_ids" ? { [kind]: [ref] } : { [kind]: ref };
      void api("/v1/cases", { method: "POST", body: { title, ...(priority ? { priority } : {}), source } }).then((r) => { T.said = ""; ctx.go(`#/cases/${r.id}`); }).catch((er) => { fail(er); ctx.schedule(); });
    } else if (f.id === "cs-edit") {
      const body: Record<string, unknown> = {};
      const c = (detail?.get() as { data?: Detail }).data?.case;
      const st = val(f, "status"); if (st && (st !== c?.status || c?.status === "closed")) body.status = st;
      const pr = val(f, "priority"); if (pr && pr !== c?.priority) body.priority = pr;
      const due = val(f, "due_at"); if (due !== (c?.due_at?.slice(0, 10) ?? "")) body.due_at = due || null;
      if (f.elements.namedItem("owner")) { const o = val(f, "owner"); if (o !== (c?.owner ?? "")) body.owner = o || null; }
      if (!Object.keys(body).length) { T.said = "Nothing changed."; T.refused = false; ctx.schedule(); return; }
      void post(base(), body, "Saved.", "PATCH");
    } else if (f.id === "cs-hand") void post(`${base()}/handoff`, { to: val(f, "to"), note: val(f, "note") }, "Hand-off sent. The owner changes when they accept.");
    else if (f.id === "cs-task") { const due = val(f, "due_at"), a = val(f, "assignee"); void post(`${base()}/tasks`, { title: val(f, "title"), ...(a ? { assignee: a } : {}), ...(due ? { due_at: due } : {}) }, "Task added."); f.reset(); }
    else if (f.id === "cs-link") { void post(`${base()}/links`, { kind: val(f, "kind"), ref: val(f, "ref") }, "Linked."); f.reset(); }
    else if (f.id === "cs-comment") { if (!val(f, "body")) return; void post(`${base()}/comments`, { body: val(f, "body") }, "Comment added."); f.reset(); }
    else if (f.id === "cs-close") {
      const rule = val(f, "rule"), waive = val(f, "waive");
      void post(base(), { status: "closed", outcome: val(f, "outcome") || undefined, lessons: val(f, "lessons"), ...(rule ? { rule_to_improve: rule } : {}), ...(waive ? { waive_tasks: true, waive_reason: waive } : {}) }, "Case closed.");
    }
  });
}

export const routes = ["cases"];
export const nav: NavSpec = { group: "Work", label: "Cases", order: 3, roles: ["viewer", "analyst", "approver", "admin"] };
export const feature = "cases";
