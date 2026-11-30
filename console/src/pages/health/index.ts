/**
 * Health: whether sensors are sending and rules are evaluating. Read from GET /v1/health/*. Two tabs (Sources, Rules), the
 * state counts first, then a table with filters. States are words with the existing status dot, never colour alone.
 * Built from the kit and existing classes only.
 */
import { api, ApiError, useResource, type Resource } from "../../api.ts";
import type { Page } from "../ui.ts";
import { once, setHTML, head, tabs, fmt, ago, when, secs, count } from "../ui.ts";
import { badge, bindFilterBar, emptyState, esc, filterBar, resourceState, table } from "../kit/index.ts";
import type { NavSpec } from "../registry.ts";

interface Source { key_ref: string; label: string; state: string; since: string; reason: string | null; who_acts: string | null; last_seen_at: string | null; idle_s: number | null; rate_5m: number; rate_1h: number; lag_p50_s: number | null; lag_p95_s: number | null; rejects_24h: number; parse_errors_24h: number; reject_pct: number | null }
interface Rule { rule_id: string; title: string | null; ring: string; paused: boolean; state: string; since: string; reason: string | null; who_acts: string | null; evals_24h: number; errors_24h: number; timeouts_24h: number; hits_24h: number; hit_rate: number | null; last_hit_at: string | null; open_gaps: number; gap_events: number }
interface Gap { id: string; from_seq: number; to_seq: number; events: number; reason: string; opened_at: string; closed: boolean; rerun_hits: number | null; rerun_at: string | null }
interface Alert { id: string; kind: string; subject: string; reason: string; opened_at: string; acked_by: string | null }

let sources: Resource<{ counts: Record<string, number>; sources: Source[] }> | null = null;
let rules: Resource<{ counts: Record<string, number>; rules: Rule[] }> | null = null;
let alerts: Resource<{ open: number; alerts: Alert[] }> | null = null;
let detail: { id: string; res: Resource<{ rule: Rule; gaps: Gap[] }> } | null = null;
let notice = "";

const STATES = ["healthy", "degraded", "silent", "failed", "new"];
const stateTag = (s: string, word = s) => badge(s === "healthy" ? "healthy" : "", word[0]!.toUpperCase() + word.slice(1));
const rate = (n: number) => `${n < 10 ? n.toFixed(1) : Math.round(n)}/min`;
const fig = (n: number, label: string, what: string) => `<div class="fig"><span class="fig-n num">${fmt(n)}</span><span class="fig-l">${esc(label)}</span><span class="fig-w">${esc(what)}</span></div>`;

export const page: Page = {
  id: "health",
  title: "Health",
  enter(ctx) {
    sources?.stop(); rules?.stop(); alerts?.stop(); detail?.res.stop();
    detail = null;
    sources = useResource("/v1/health/sources?limit=200", { every: 10_000, as: ctx.actor, onChange: ctx.schedule });
    rules = useResource("/v1/health/rules?limit=200", { every: 10_000, as: ctx.actor, onChange: ctx.schedule });
    alerts = useResource("/v1/health/alerts?limit=50", { every: 10_000, as: ctx.actor, onChange: ctx.schedule });
  },
  render(root, ctx) {
    once(root, `${head("Health")}<div id="h-tabs"></div><div id="h-alerts"></div><div id="h-note"></div><div id="h-body"></div>`);
    if (!root.dataset.bound) {
      root.dataset.bound = "1";
      root.addEventListener("click", (e) => {
        const b = (e.target as HTMLElement).closest<HTMLButtonElement>("button[data-rerun]");
        if (!b) return;
        const [rule, from, to] = b.dataset.rerun!.split("|");
        b.disabled = true;
        api(`/v1/health/rules/${encodeURIComponent(rule!)}/rerun-gap`, { method: "POST", body: { from_seq: Number(from), to_seq: Number(to) }, as: ctx.actor })
          .then((r: { hits: number; events_scanned: number }) => { notice = `Re-ran over events ${from} to ${to}: ${count(r.hits, "hit")} in ${fmt(r.events_scanned)} events. Nothing was stored as a hit.`; detail?.res.refresh(); })
          .catch((err) => { notice = err instanceof ApiError ? `Not re-run. ${err.message}` : "Not re-run. The service did not answer."; })
          .finally(() => { b.disabled = false; ctx.schedule(); });
      });
    }
    const tab = ctx.query.get("tab") === "rules" ? "rules" : "sources";
    setHTML("#h-tabs", tabs("#/health", [["sources", "Sources"], ["rules", "Rules"]], tab), root);
    if (!sources || !rules || !alerts) return;
    const a = alerts.get();
    setHTML("#h-alerts", a.state === "ready" && a.data.open > 0
      ? `<p class="note"><strong>${count(a.data.open, "open health alert")}.</strong> ${a.data.alerts.filter((x) => !x.acked_by).slice(0, 3).map((x) => esc(`${x.kind.replace(/_/g, " ")}: ${x.subject}`)).join("; ")}${a.data.alerts.filter((x) => !x.acked_by).length > 3 ? "; more" : ""}. Health alerts are about the pipeline, not security findings.</p>` : "", root);
    setHTML("#h-note", notice ? `<p class="note" role="status">${esc(notice)}</p>` : "", root);
    if (tab === "sources") drawSources(root, ctx.query); else drawRules(root, ctx);
  },
};

function drawSources(root: HTMLElement, query: URLSearchParams): void {
  setHTML("#h-body", resourceState(sources!.get(), "sensor health", (d) => {
    if (!d.sources.length) return emptyState("No sensors have sent events.");
    const st = query.get("state"), q = (query.get("q") ?? "").toLowerCase();
    const rows = d.sources.filter((s) => (!st || s.state === st) && (!q || s.label.toLowerCase().includes(q) || s.key_ref.includes(q)));
    const c = d.counts;
    return `<div class="figs">${fig(c.healthy ?? 0, "Healthy", "Sending within three times their usual gap.")}${fig(c.degraded ?? 0, "Degraded", "Late, lagging or being rejected.")}${fig(c.silent ?? 0, "Silent", "No event past the silent limit.")}${fig(c.failed ?? 0, "Failed", "Only rejected requests, repeatedly.")}</div>
      ${filterBar("h-filters", [{ key: "state", label: "State", options: STATES.map((s) => [s, s[0]!.toUpperCase() + s.slice(1)] as [string, string]) }], query, `<input type="search" name="q" value="${esc(query.get("q") ?? "")}" placeholder="Find a sensor" aria-label="Find a sensor" />`)}
      ${rows.length ? table(rows, [
        { key: "label", label: "Sensor", cell: (s) => `${esc(s.label)}<br><span class="mono faint">${esc(s.key_ref)}</span>`, sort: (a, b) => a.label.localeCompare(b.label) },
        { key: "state", label: "State", cell: (s) => stateTag(s.state), sort: (a, b) => STATES.indexOf(b.state) - STATES.indexOf(a.state) },
        { key: "since", label: "Since", cell: (s) => esc(when(s.since)) },
        { key: "last", label: "Last seen", cell: (s) => (s.last_seen_at ? `<span title="${esc(s.last_seen_at)}">${esc(ago(s.last_seen_at))}</span>` : `<span class="faint">None yet</span>`) },
        { key: "rate", label: "Rate 5 min / 1 h", cls: "num", cell: (s) => `${rate(s.rate_5m)} / ${rate(s.rate_1h)}`, sort: (a, b) => a.rate_5m - b.rate_5m },
        { key: "lag", label: "Lag p50 / p95", cls: "num", cell: (s) => (s.lag_p95_s === null ? `<span class="faint">No data</span>` : `${secs(s.lag_p50_s ?? 0)} / ${secs(s.lag_p95_s)}`) },
        { key: "rej", label: "Rejects 24 h", cls: "num", cell: (s) => `${fmt(s.rejects_24h)}${s.parse_errors_24h ? ` (${fmt(s.parse_errors_24h)} parse)` : ""}`, sort: (a, b) => a.rejects_24h - b.rejects_24h },
        { key: "why", label: "Why, and who acts", cell: (s) => (s.reason ? `${esc(s.reason)}${s.who_acts ? `<br><span class="faint">${esc(s.who_acts)} acts</span>` : ""}` : `<span class="faint">Nothing to do</span>`) },
      ], { base: "#/health", sort: query.get("sort"), keep: query }) : emptyState("No sensor matches these filters.")}
      <p class="note">Lag is receipt time minus the event's own time. Rejects are counted from the moment the service started, not from before.</p>`;
  }), root);
  const f = root.querySelector<HTMLFormElement>("#h-filters");
  if (f) bindFilterBar(f);
}

function drawRules(root: HTMLElement, ctx: { query: URLSearchParams; actor: any; schedule(): void }): void {
  const query = ctx.query;
  const open = query.get("rule");
  if (open && detail?.id !== open) { detail?.res.stop(); detail = { id: open, res: useResource(`/v1/health/rules/${encodeURIComponent(open)}`, { every: 10_000, as: ctx.actor, onChange: ctx.schedule }) }; }
  if (!open && detail) { detail.res.stop(); detail = null; }
  setHTML("#h-body", resourceState(rules!.get(), "rule health", (d) => {
    if (!d.rules.length) return emptyState("No rules are live yet. Rules appear after an incident starts an immune response.");
    const st = query.get("state"), ring = query.get("ring"), q = (query.get("q") ?? "").toLowerCase();
    const rows = d.rules.filter((r) => (!st || r.state === st) && (!ring || r.ring === ring) && (!q || r.rule_id.includes(q) || (r.title ?? "").toLowerCase().includes(q)));
    const c = d.counts;
    const link = (id: string) => (open === id ? "#/health?tab=rules" : `#/health?tab=rules&rule=${encodeURIComponent(id)}`);
    const expanded = (r: Rule) => {
      if (open !== r.rule_id) return "";
      const body = detail ? resourceState(detail.res.get(), "this rule", (x) => (x.gaps.length ? table(x.gaps, [
        { key: "range", label: "Events (seq)", cls: "mono", cell: (g) => `${g.from_seq} to ${g.to_seq}` },
        { key: "n", label: "Events", cls: "num", cell: (g) => fmt(g.events) },
        { key: "why", label: "Not evaluated because", cell: (g) => esc(g.reason) },
        { key: "at", label: "Opened", cell: (g) => esc(when(g.opened_at)) },
        { key: "st", label: "State", cell: (g) => badge(g.closed ? "healthy" : "", g.closed ? "Closed" : "Open") },
        { key: "re", label: "Re-run", cell: (g) => `<button class="btn" type="button" data-rerun="${esc(`${r.rule_id}|${g.from_seq}|${g.to_seq}`)}">Re-run over gap</button>${g.rerun_at ? `<br><span class="faint">Last: ${count(g.rerun_hits ?? 0, "hit")}, ${esc(ago(g.rerun_at))}</span>` : ""}` },
      ], { cls: "entries" }) : `<p class="dim">No evaluation gap recorded for this rule.</p>`)) : "";
      return `<div class="hosts">${body}</div>`;
    };
    return `<div class="figs">${fig(c.healthy ?? 0, "Healthy", "Evaluating, no errors over the limit.")}${fig(c.degraded ?? 0, "Degraded", "Erroring or has an evaluation gap.")}${fig(c.failed ?? 0, "Quarantined", "Held: text, certificate and state disagree.")}</div>
      ${filterBar("h-filters", [{ key: "state", label: "State", options: [["healthy", "Healthy"], ["degraded", "Degraded"], ["failed", "Quarantined"]] }, { key: "ring", label: "Ring", options: [["shadow", "Shadow"], ["canary", "Canary"], ["enforce", "Enforce"]] }], query, `<input type="search" name="q" value="${esc(query.get("q") ?? "")}" placeholder="Find a rule" aria-label="Find a rule" />`)}
      ${rows.length ? `<table class="grid"><thead><tr><th>Rule</th><th>Ring</th><th>State</th><th>Evaluations 24 h</th><th>Errors / timeouts</th><th>Hit rate</th><th>Last hit</th><th>Gaps</th><th>Why</th></tr></thead><tbody>${rows.map((r) => `
        <tr class="link" data-go="${link(r.rule_id)}"><td><a href="${link(r.rule_id)}" aria-expanded="${open === r.rule_id}">${esc(r.title ?? r.rule_id)}</a><br><span class="mono faint">${esc(r.rule_id)}</span></td>
        <td>${badge(r.ring, r.ring)}${r.paused ? ` ${badge("", "Paused")}` : ""}</td><td>${stateTag(r.state, r.state === "failed" ? "quarantined" : r.state)}</td>
        <td class="num">${fmt(r.evals_24h)}</td><td class="num">${fmt(r.errors_24h)} / ${fmt(r.timeouts_24h)}</td>
        <td class="num">${r.hit_rate === null ? `<span class="faint">No evaluations</span>` : `${(r.hit_rate * 100).toFixed(2)}%`}</td>
        <td>${r.last_hit_at ? `<span title="${esc(r.last_hit_at)}">${esc(ago(r.last_hit_at))}</span>` : `<span class="faint">Never</span>`}</td>
        <td class="num">${fmt(r.open_gaps)}${r.gap_events ? ` (${fmt(r.gap_events)} events)` : ""}</td>
        <td>${r.reason ? `${esc(r.reason)}${r.who_acts ? `<br><span class="faint">${esc(r.who_acts)} acts</span>` : ""}` : `<span class="faint">Nothing to do</span>`}</td></tr>
        ${open === r.rule_id ? `<tr><td colspan="9">${expanded(r)}</td></tr>` : ""}`).join("")}</tbody></table>` : emptyState("No rule matches these filters.")}
      <p class="note">An evaluation is an event that arrived while the rule was live; the service keeps no separate per-rule counter. Errors and timeouts appear once the core reports them. Scope: Sysmon process creation.</p>`;
  }), root);
  const f = root.querySelector<HTMLFormElement>("#h-filters");
  if (f) bindFilterBar(f);
}

export const routes = ["health"];
export const nav: NavSpec = { group: "Operate", label: "Health", order: 3, roles: ["viewer", "analyst", "approver", "admin"] };
export const feature = "health";
