/**
 * Entities. A searchable list of hosts and users (derived from stored Sysmon process-creation events) with an explainable risk
 * score, and one entity view with Summary, Timeline, Process trees, Alerts and Rules sections. Reads /v1/entities*. Everything
 * is read only. The scope is Sysmon process creation: an entity with no such event is not listed.
 */
import { api, ApiError, useResource, type Resource } from "../../api.ts";
import { type Page, esc, fmt, head, once, setHTML, tabs, when } from "../ui.ts";
import type { NavSpec } from "../registry.ts";
import { badge, emptyState, errorState, resourceState, table } from "../kit/index.ts";

interface Row { kind: string; name: string; first_seen: string; last_seen: string; events_total: number; risk: number; open_alerts: number }
interface Factor { key: string; label: string; contribution: number; inputs: Record<string, unknown> }
interface Detail {
  entity: { kind: string; name: string; first_seen: string; last_seen: string; events_total: number };
  volume_by_day: { day: string; events: number }[]; fleet_size: number;
  rare_processes: { image: string; events: number; first_seen: string; last_seen: string; entities_with_image: number }[];
  alerts: { open: number; closed: number; items: { id: string; rule_id: string; rule_title: string | null; status: string; urgency: string; severity: string; priority: number; ring: string; hit_count: number; first_seen: string; last_seen: string }[] };
  rules_hit: { rule_id: string; title: string | null; ring: string; hits: number; last_hit: string }[];
  cases: { case_id: string; alert_id: string }[];
  risk: { score: number; model_version: string; formula: string; factors: Factor[] };
}
interface Item { ts: string; type: string; id: string; title: string; host: string | null; user: string | null; image: string | null; command: string | null; status: string | null; urgency: string | null; severity: string | null; rule_id: string | null; ref: string | null; count: number | null }
interface Node { id: string; ts: string; image: string; command: string; user: string; rules: { rule_id: string; ring: string }[]; children: Node[] }
interface Tree { mode: string; note: string | null; events_considered: number; nodes: number; truncated: boolean; roots: Node[]; edges: { parent: string; image: string; count: number }[] }

const S = {
  list: null as Resource<{ entities: Row[]; total: number; next_cursor: string | null }> | null, listKey: "",
  detail: null as Resource<Detail> | null, tree: null as Resource<Tree> | null, key: "",
  tl: { key: "", items: [] as Item[], cursor: null as string | null, busy: false, error: "", capped: false, loaded: false },
};
const say = (e: unknown) => (e instanceof ApiError ? e.message : "The service did not answer.");
const link = (kind: string, name: string, tab = "") => `#/entities/${kind}/${encodeURIComponent(name)}${tab ? `?tab=${tab}` : ""}`;
const ENC = encodeURIComponent;

function loadTimeline(kind: string, name: string, more: boolean, schedule: () => void) {
  const k = `${kind}/${name}`;
  if (S.tl.busy) return;
  if (!more) S.tl = { key: k, items: [], cursor: null, busy: true, error: "", capped: false, loaded: false }; else S.tl.busy = true;
  schedule();
  api(`/v1/entities/${kind}/${ENC(name)}/timeline?limit=100${more && S.tl.cursor ? `&cursor=${ENC(S.tl.cursor)}` : ""}`)
    .then((r: { items: Item[]; next_cursor: string | null; capped: boolean }) => { if (S.tl.key !== k) return; S.tl.items = more ? [...S.tl.items, ...r.items] : r.items; S.tl.cursor = r.next_cursor; S.tl.capped = r.capped; S.tl.loaded = true; })
    .catch((e) => { if (S.tl.key === k) S.tl.error = say(e); })
    .finally(() => { if (S.tl.key === k) { S.tl.busy = false; schedule(); } });
}

function treeHtml(n: Node): string {
  const hit = n.rules.length ? ` ${n.rules.map((r) => badge(r.ring === "enforce" ? "enforce" : "canary", `rule ${r.rule_id.slice(0, 12)}`)).join(" ")}` : "";
  const label = `${esc(n.image.split(/[\\/]/).pop() ?? n.image)} <span class="faint">${esc(when(n.ts))}</span>${hit}`;
  const body = `<p class="mono">${esc(n.command || "(no command line)")}</p><p class="dim">${esc(n.image)}${n.user ? ` as ${esc(n.user)}` : ""}</p>`;
  return `<li><details${n.rules.length ? " open" : ""}><summary>${label}</summary>${body}${n.children.length ? `<ul>${n.children.map(treeHtml).join("")}</ul>` : ""}</details></li>`;
}

function renderList(root: HTMLElement, ctx: any) {
  const kind = ctx.query.get("kind") === "user" ? "user" : "host";
  const q = ctx.query.get("q") ?? ""; const sort = ctx.query.get("sort") ?? "risk";
  const key = `${kind}|${q}|${sort}`;
  if (S.listKey !== key) { S.list?.stop(); S.listKey = key; S.list = useResource(`/v1/entities?kind=${kind}&sort=${ENC(sort)}&limit=200${q ? `&q=${ENC(q)}` : ""}`, { every: 20_000, onChange: ctx.schedule }); }
  setHTML("#e-filters", `<form class="filters" id="e-form" aria-label="Find entities">
    <select name="kind" aria-label="Kind"><option value="host"${kind === "host" ? " selected" : ""}>Hosts</option><option value="user"${kind === "user" ? " selected" : ""}>Users</option></select>
    <select name="sort" aria-label="Sort"><option value="risk"${sort === "risk" ? " selected" : ""}>Highest risk</option><option value="last_seen"${sort === "last_seen" ? " selected" : ""}>Last seen</option><option value="volume"${sort === "volume" ? " selected" : ""}>Most events</option></select>
    <input name="q" type="search" value="${esc(q)}" placeholder="Search by name" aria-label="Search by name" maxlength="100" autocomplete="off" /></form>`, root);
  const form = root.querySelector<HTMLFormElement>("#e-form");
  if (form && !form.dataset.bound) {
    form.dataset.bound = "1";
    form.addEventListener("submit", (e) => e.preventDefault());
    let timer = 0;
    const push = () => { const p = new URLSearchParams(); for (const el of Array.from(form.elements) as HTMLInputElement[]) if (el.name && el.value) p.set(el.name, el.value); location.hash = `#/entities?${p.toString()}`; };
    form.addEventListener("change", push);
    form.addEventListener("input", (e) => { if ((e.target as HTMLInputElement).name === "q") { clearTimeout(timer); timer = window.setTimeout(push, 350); } });
  }
  setHTML("#e-body", resourceState(S.list?.get() ?? { state: "loading" as const }, "entities", (d) => d.entities.length
    ? `<p class="note">${fmt(d.total)} ${kind}s seen in stored Sysmon process-creation events${d.total > d.entities.length ? `; showing ${fmt(d.entities.length)}` : ""}. Risk is 0 to 100 and every term is shown on the entity's page.</p>${table(d.entities, [
      { key: "n", label: kind === "host" ? "Host" : "User", cell: (r) => `<a href="${link(r.kind, r.name)}">${esc(r.name)}</a>` },
      { key: "r", label: "Risk", cls: "num", cell: (r) => `${fmt(Math.round(r.risk))}` },
      { key: "a", label: "Open alerts", cls: "num", cell: (r) => fmt(r.open_alerts) },
      { key: "e", label: "Events", cls: "num", cell: (r) => fmt(r.events_total) },
      { key: "f", label: "First seen", cls: "mono", cell: (r) => esc(when(r.first_seen)) },
      { key: "l", label: "Last seen", cls: "mono", cell: (r) => esc(when(r.last_seen)) },
    ], { go: (r) => link(r.kind, r.name) })}`
    : emptyState(q ? "No entity matches this search." : "No events from any host or user in the retained range.")), root);
}

function renderEntity(root: HTMLElement, ctx: any, kind: string, name: string) {
  const key = `${kind}/${name}`;
  if (S.key !== key) {
    S.detail?.stop(); S.tree?.stop(); S.key = key;
    S.detail = useResource(`/v1/entities/${kind}/${ENC(name)}`, { every: 20_000, onChange: ctx.schedule });
    S.tree = useResource(`/v1/entities/${kind}/${ENC(name)}/tree`, { onChange: ctx.schedule });
    S.tl = { key: "", items: [], cursor: null, busy: false, error: "", capped: false, loaded: false };
  }
  const tab = ctx.query.get("tab") ?? "summary";
  setHTML("#e-tabs", tabs(link(kind, name).split("?")[0]!, [["summary", "Summary"], ["timeline", "Timeline"], ["trees", "Process trees"], ["alerts", "Alerts"], ["rules", "Rules"]], tab), root);
  if (tab === "timeline") {
    if (S.tl.key !== key && !S.tl.busy) loadTimeline(kind, name, false, ctx.schedule);
    const t = S.tl;
    setHTML("#e-body", `<p class="note"><a href="#/entities?kind=${kind}">All ${kind}s</a></p>${t.error ? errorState(t.error) : !t.loaded ? `<p class="dim">Reading the timeline from the service.</p>` : t.items.length ? `<p class="note">Newest first: events, alerts, hunt findings and responses.${t.capped ? " Capped: older hunt findings may be missing." : ""}</p>${table(t.items, [
      { key: "t", label: "Time", cls: "mono", cell: (i) => esc(when(i.ts)) },
      { key: "k", label: "Kind", cell: (i) => badge(i.type === "alert" ? "foreign" : i.type === "event" ? "" : "canary", i.type.replace("_", " ")) },
      { key: "d", label: "What", cell: (i) => `${esc(i.title)}${i.urgency ? ` <span title="Urgency">${badge("", i.urgency)}</span>` : ""}${i.severity ? ` <span class="faint" title="Severity, the rule's own level">${esc(`severity ${i.severity}`)}</span>` : ""}${i.status ? ` <span class="faint">${esc(i.status)}</span>` : ""}${i.type === "response" && i.ref ? ` <a href="#/incidents/${esc(i.ref)}">${esc(i.ref.slice(0, 10))}</a>` : ""}` },
      { key: "c", label: "Command line", cls: "clip mono", attrs: (i) => ` title="${esc(i.command ?? "")}"`, cell: (i) => esc(i.command ?? "") },
    ])}${t.cursor ? `<p><button class="btn" type="button" data-more ${t.busy ? "disabled" : ""}>Load more</button></p>` : ""}` : emptyState("No events from this entity in the retained range.")}`, root);
    return;
  }
  if (tab === "trees") {
    setHTML("#e-body", resourceState(S.tree?.get() ?? { state: "loading" as const }, "process trees", (d) => d.mode === "empty" ? emptyState(d.note ?? "No events.")
      : d.mode === "approximate" ? `<p class="voice refused" role="status">${esc(d.note ?? "")}</p>${table(d.edges, [{ key: "p", label: "Parent image", cls: "clip mono", cell: (e) => esc(e.parent || "(unknown)") }, { key: "i", label: "Image", cls: "clip mono", cell: (e) => esc(e.image) }, { key: "c", label: "Times", cls: "num", cell: (e) => fmt(e.count) }])}`
      : `<p class="note">Process trees from the newest ${fmt(d.events_considered)} events, built from process GUIDs${d.truncated ? "; truncated at the depth or size limit" : ""}. A rule badge marks the process an enforced or shadow rule matched. Open a process for its command line.</p><ul>${d.roots.map(treeHtml).join("")}</ul>`), root);
    return;
  }
  setHTML("#e-body", resourceState(S.detail?.get() ?? { state: "loading" as const }, `${kind}`, (d) => {
    if (tab === "alerts") {
      return `<p class="note">${fmt(d.alerts.open)} open, ${fmt(d.alerts.closed)} closed. Read only: triage happens in the alert queue.</p>${d.alerts.items.length ? table(d.alerts.items, [
        { key: "r", label: "Rule", cell: (a) => esc(a.rule_title ?? a.rule_id) }, { key: "u", label: "Urgency", cell: (a) => badge("", a.urgency) }, { key: "s", label: "Severity", cell: (a) => badge("", a.severity) },
        { key: "p", label: "Priority", cls: "num", cell: (a) => fmt(a.priority) }, { key: "st", label: "Status", cell: (a) => esc(a.status) },
        { key: "f", label: "First seen", cls: "mono", cell: (a) => esc(when(a.first_seen)) }, { key: "l", label: "Last seen", cls: "mono", cell: (a) => esc(when(a.last_seen)) },
      ], { go: () => "#/alerts" }) : emptyState("No alert for this entity.")}`;
    }
    if (tab === "rules") {
      return d.rules_hit.length ? table(d.rules_hit, [
        { key: "r", label: "Rule", cell: (r) => `<a href="#/detections/${esc(r.rule_id)}">${esc(r.title ?? r.rule_id)}</a>` }, { key: "g", label: "Ring", cell: (r) => badge(r.ring, r.ring) },
        { key: "h", label: "Hits here", cls: "num", cell: (r) => fmt(r.hits) }, { key: "l", label: "Last hit", cls: "mono", cell: (r) => esc(when(r.last_hit)) },
      ]) : emptyState("No rule has matched this entity.");
    }
    const maxV = Math.max(1, ...d.volume_by_day.map((x) => x.events));
    return `<p class="note"><a href="#/entities?kind=${kind}">All ${kind}s</a> | first seen ${esc(when(d.entity.first_seen))}, last seen ${esc(when(d.entity.last_seen))}, ${fmt(d.entity.events_total)} events</p>
      <section class="block"><h2>Risk ${fmt(Math.round(d.risk.score))} of 100</h2>${table(d.risk.factors, [
        { key: "l", label: "Factor", cell: (f) => esc(f.label) },
        { key: "c", label: "Points", cls: "num", cell: (f) => (f.contribution > 0 ? "+" : "") + f.contribution.toFixed(2) },
        { key: "i", label: "Inputs", cls: "mono", cell: (f) => esc(Object.entries(f.inputs).map(([k, v]) => `${k}=${Array.isArray(v) ? v.join("/") : v}`).join(" ")) },
      ])}<p class="note">${esc(d.risk.formula)} Model version ${esc(d.risk.model_version)}.</p></section>
      <section class="block"><h2>Cases</h2>${d.cases.length ? `<ul>${d.cases.map((c) => `<li><a href="#/cases/${esc(c.case_id)}">${esc(c.case_id)}</a> <span class="faint">from alert ${esc(c.alert_id)}</span></li>`).join("")}</ul>` : `<p class="dim">No case links to this entity's alerts.</p>`}</section>
      <section class="block"><h2>Rare processes</h2>${d.rare_processes.length ? table(d.rare_processes, [
        { key: "i", label: "Image", cls: "clip mono", attrs: (r) => ` title="${esc(r.image)}"`, cell: (r) => esc(r.image) }, { key: "e", label: "Times here", cls: "num", cell: (r) => fmt(r.events) },
        { key: "w", label: `Seen on (of ${fmt(d.fleet_size)})`, cls: "num", cell: (r) => fmt(r.entities_with_image) }, { key: "f", label: "First seen", cls: "mono", cell: (r) => esc(when(r.first_seen)) },
      ]) : `<p class="dim">None. Rare means seen on at most 1% of the fleet (fleet of at least 3) and fewer than 5 times here. Fleet: ${fmt(d.fleet_size)}.</p>`}</section>
      <section class="block"><h2>Event volume by day</h2>${d.volume_by_day.length ? table(d.volume_by_day, [
        { key: "d", label: "Day", cls: "mono", cell: (v) => esc(v.day) }, { key: "n", label: "Events", cls: "num", cell: (v) => fmt(v.events) },
        { key: "b", label: "", cls: "mono", cell: (v) => esc("#".repeat(Math.max(1, Math.round((v.events / maxV) * 30)))) },
      ]) : emptyState("No events from this entity in the retained range.")}</section>`;
  }), root);
}

export const page: Page = {
  id: "entities",
  title: "Entities",
  enter() { S.list?.stop(); S.detail?.stop(); S.tree?.stop(); S.listKey = ""; S.key = ""; },
  render(root, ctx) {
    once(root, `${head("Entities")}<div id="e-filters"></div><div id="e-tabs"></div><div id="e-body"></div>`);
    if (!root.dataset.bound) {
      root.dataset.bound = "1";
      root.addEventListener("click", (e) => {
        const b = (e.target as Element).closest<HTMLElement>("button[data-more]");
        const [kind, ...rest] = (S.key || "/").split("/");
        if (b && kind) loadTimeline(kind, rest.join("/"), true, ctx.schedule);
      });
    }
    const [kind, name] = ctx.args;
    const detail = (kind === "host" || kind === "user") && !!name;
    root.querySelector<HTMLElement>("#e-filters")!.hidden = detail;
    root.querySelector<HTMLElement>("#e-tabs")!.hidden = !detail;
    if (detail) { setHTML("#e-filters", "", root); renderEntity(root, ctx, kind!, name!); } else { setHTML("#e-tabs", "", root); renderList(root, ctx); }
  },
};

export const routes = ["entities"];
export const nav: NavSpec = { group: "Investigate", label: "Entities", order: 12, roles: ["viewer", "analyst", "approver", "admin"] };
export const feature = "entities";
