/**
 * Correlation: Sigma correlation rules (event_count, value_count, temporal, temporal_ordered) that look across base-rule hits. The
 * rule list, an editor that checks the rule as you type, the tested-on-history report, the shadow firings, and the activate flow
 * (draft, shadow, active; two different people activate). Correlation rules are authored, not bred: they carry no engine certificate,
 * and every place that would show one says so and shows the history report instead.
 */
import { api, ApiError, useResource, type Resource } from "../../api.ts";
import { type Page, esc, fmt, head, once, setHTML, when } from "../ui.ts";
import type { NavSpec } from "../registry.ts";
import { badge, emptyState, resourceState, stepUp, table } from "../kit/index.ts";

interface Rule {
  id: string; name: string | null; title: string; type: string; status: string; paused: boolean; rules: string[]; base_ids: string[]; group_by: string[]; timespan_s: number;
  condition: { op: string; value: number }[] | null; value_field: string | null; created_by: string; created_at: string; shadow_at: string | null; shadow_by: string | null; active_at: string | null; active_by: string | null;
  certificate: string; tested: { status: string; finished_at: string | null; current: boolean; complete: boolean | null; fires: number | null; error: string | null } | null;
  firings: { shadow: number; active: number; last_at: string | null }; live: Record<string, any> | null;
  yaml?: string; report?: Report | null; approvals?: { id: string; approver: string; status: string; expires_at: string }[]; history?: { ts: string; action: string; from_status: string | null; to_status: string | null; actor: string; reason: string | null }[];
}
interface Report {
  statement: string; fires: number; fires_per_day: number; first_fire: string | null; last_fire: string | null; groups_fired: number; complete: boolean; incomplete_reason: string | null; finished_at: string; through_seq: number;
  history: { events: number; oldest: string | null; newest: string | null }; semantics: { window: string; edge_trigger: string; time: string };
  groups: { group: Record<string, string>; fires: number; first: string; last: string }[];
  base_rules: { ref: string; rule_id: string; title: string | null; ring: string | null; hits: number; truncated: boolean; certificate_verified: boolean | null; certificate_check: string | null }[];
  coverage: { late: number; duplicate: number; skippedNoGroup: number; skippedNoValue: number; evictedHits: number; evictedGroups: number; degraded: boolean }; bounds: { max_hits_per_group: number; max_groups: number };
}
interface Hit { id: string; rule_id: string; title: string | null; mode: string; group: Record<string, string>; ts: string; count: number; event_ids: string[]; events: { id: string; host: string | null; user: string | null; image: string | null; command: string | null }[] }
interface Check { ok: boolean; problems: { path: string; message: string }[]; summary: { title: string; type: string; rules: string[]; base_ids: string[]; group_by: string[]; timespan_s: number } | null }

const SAMPLE = `title: Five failed logins on one host in ten minutes
name: many_failed_logins
level: high
correlation:
  type: event_count
  rules:
    - failed_login          # a base rule's id or name
  group-by:
    - host
  timespan: 10m
  condition:
    gte: 5
`;
const S = {
  list: null as Resource<{ rules: Rule[] }> | null, hits: null as Resource<{ hits: Hit[] }> | null, one: null as Resource<Rule> | null, oneId: "",
  check: null as Check | null, checkFor: "", checking: false, said: "", refused: false, timer: 0 as unknown as ReturnType<typeof setTimeout>,
};
const say = (e: unknown) => (e instanceof ApiError ? e.message : "The service did not answer. Nothing changed.");
const val = (root: ParentNode, name: string) => (root.querySelector<HTMLInputElement | HTMLTextAreaElement>(`[name="${name}"]`)?.value ?? "");
const b64 = (s: string) => { let t = ""; for (const b of new TextEncoder().encode(s)) t += String.fromCharCode(b); return btoa(t).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, ""); };
const span = (s: number) => (s % 86400 === 0 ? `${s / 86400} d` : s % 3600 === 0 ? `${s / 3600} h` : s % 60 === 0 ? `${s / 60} min` : `${s} s`);
const cond = (r: Rule) => (r.condition ?? []).map((c) => `${c.op} ${c.value}`).join(" and ") + (r.value_field ? ` of distinct ${r.value_field}` : "");
const ringKind = (s: string) => (s === "active" ? "enforce" : s === "shadow" ? "shadow" : s === "retired" ? "retired" : "canary");

export const page: Page = {
  id: "correlation",
  title: "Correlation",
  enter(ctx) {
    for (const r of [S.list, S.hits, S.one]) r?.stop();
    S.list = useResource("/v1/correlations?limit=200", { every: 10_000, onChange: ctx.schedule });
    S.hits = useResource("/v1/correlations/hits?mode=shadow&limit=50", { every: 10_000, onChange: ctx.schedule });
    S.one = null; S.oneId = "";
  },
  render(root, ctx) {
    once(root, `${head("Correlation")}<div id="c-intro"></div><div id="c-list"></div><div id="c-say"></div><div id="c-one"></div><div id="c-edit"></div><div id="c-shadow"></div>`);
    const me = ctx.S.people.find((p: any) => p.id === ctx.actor);
    const role: string = me?.role ?? "viewer";
    const can = /^(analyst|approver|admin)$/.test(role), approver = /^(approver|admin)$/.test(role);
    const sel = ctx.args[0] ?? "";
    if (sel && S.oneId !== sel) { S.one?.stop(); S.oneId = sel; S.one = useResource(`/v1/correlations/${encodeURIComponent(sel)}`, { every: 8_000, onChange: ctx.schedule }); }
    if (!sel && S.one) { S.one.stop(); S.one = null; S.oneId = ""; }
    if (!root.dataset.bound) { root.dataset.bound = "1"; bind(root, ctx); }

    setHTML("#c-intro", `<p class="note">A correlation rule joins base-rule hits: a count over a window, distinct values, or a sequence. It is <strong>authored, not bred</strong>: it has no engine certificate. Before it leaves draft it is tested on all stored history, and that report is what you review. The engine's scope is Sysmon process creation; a correlation sees only hits of rules over those events.</p>`, root);
    setHTML("#c-list", resourceState(S.list?.get() ?? { state: "loading" as const }, "correlation rules", (d) => d.rules.length ? `<section class="block"><h2>Rules</h2>${table(d.rules, [
      { key: "t", label: "Rule", cell: (r) => `<a href="#/correlation/${esc(r.id)}">${esc(r.title)}</a><br><span class="faint mono">${esc(r.id)}</span>` },
      { key: "y", label: "Type", cell: (r) => `${esc(r.type)}<br><span class="faint">${esc(cond(r))} within ${esc(span(r.timespan_s))} by ${esc(r.group_by.join(", "))}</span>` },
      { key: "s", label: "State", cell: (r) => `${badge(ringKind(r.status), r.status)}${r.paused ? " " + badge("canary", "paused") : ""}` },
      { key: "h", label: "History test", cell: (r) => (r.tested ? (r.tested.status === "done" ? `${r.tested.current ? "" : badge("canary", "out of date") + " "}${fmt(r.tested.fires ?? 0)} ${r.tested.fires === 1 ? "firing" : "firings"}${r.tested.complete === false ? " " + badge("foreign", "incomplete") : ""}` : esc(r.tested.status)) : `<span class="dim">not tested</span>`) },
      { key: "f", label: "Firings", cls: "num", cell: (r) => `${fmt(r.firings.shadow)} shadow, ${fmt(r.firings.active)} active${r.firings.last_at ? `<br><span class="faint">last ${esc(when(r.firings.last_at))}</span>` : ""}` },
    ])}</section>` : `<section class="block"><h2>Rules</h2>${emptyState("No correlation rules. Import a Sigma correlation or write one.")}</section>`), root);
    setHTML("#c-say", S.said ? `<p class="voice ${S.refused ? "refused" : ""}" role="status">${esc(S.said)}</p>` : "", root);
    setHTML("#c-one", sel ? resourceState(S.one?.get() ?? { state: "loading" as const }, "the rule", (r) => detail(r, can, approver)) : "", root);

    setHTML("#c-edit", can ? `<section class="block"><h2>${sel ? "Write another rule" : "New rule"}</h2><form class="form" id="c-form">
      <label class="wide">Sigma correlation rule (YAML)<textarea name="c-yaml" rows="14" spellcheck="false" autocomplete="off" aria-describedby="c-verdict">${esc(SAMPLE)}</textarea></label>
      <div class="actions"><button class="btn gold" type="submit" ${S.check?.ok ? "" : "disabled"}>Save as draft</button></div></form>
      <div id="c-verdict" role="status" aria-live="polite">${verdict()}</div>
      <p class="note">Checked as you type, against the Sigma correlation specification: event_count, value_count, temporal and temporal_ordered, group-by and timespan (s, m, h, d). Base rules are named by id or name and must already be in the library. Aliases, value_sum, value_avg, value_percentile and chains of correlations are refused with the reason. Rules longer than about 8 KB are checked when saved.</p></section>`
      : `<p class="note">Writing correlation rules needs an analyst or above. You can read everything here.</p>`, root);
    const sh = S.hits?.get() ?? { state: "loading" as const };
    setHTML("#c-shadow", resourceState(sh, "shadow firings", (d) => `<section class="block"><h2>Shadow firings</h2>${d.hits.length ? table(d.hits, [
      { key: "t", label: "When", cls: "mono", cell: (h) => esc(when(h.ts)) },
      { key: "r", label: "Rule", cell: (h) => `<a href="#/correlation/${esc(h.rule_id)}">${esc(h.title ?? h.rule_id)}</a>` },
      { key: "g", label: "Group", cls: "mono", cell: (h) => esc(Object.entries(h.group).map(([k, v]) => `${k}=${v}`).join(" ")) },
      { key: "c", label: "Counted", cls: "num", cell: (h) => fmt(h.count) },
      { key: "e", label: "Events that composed it", cls: "clip mono", attrs: (h) => ` title="${esc(h.events.map((e) => e.command ?? e.id).join("\n"))}"`, cell: (h) => esc(h.events.slice(0, 3).map((e) => e.command ?? e.id).join(" | ")) },
    ]) : emptyState("No shadow firing yet. A rule in shadow lists here what it would have alerted on; it raises no alert.")}</section>`), root);
  },
};

function verdict(): string {
  const c = S.check;
  if (S.checking && !c) return `<p class="dim">Checking.</p>`;
  if (!c) return `<p class="dim">Type or paste a rule.</p>`;
  if (c.ok && c.summary) return `<p class="voice">Valid. ${esc(c.summary.type)} over ${esc(c.summary.base_ids.length === 1 ? "1 base rule" : `${c.summary.base_ids.length} base rules`)}, grouped by ${esc(c.summary.group_by.join(", "))}, window ${esc(span(c.summary.timespan_s))}.</p>`;
  return `<ul class="voice refused">${c.problems.slice(0, 8).map((p) => `<li>${p.path ? `<span class="mono">${esc(p.path)}</span> ` : ""}${esc(p.message)}</li>`).join("")}</ul>`;
}

function detail(r: Rule, can: boolean, approver: boolean): string {
  const rep = r.report;
  const next = r.status === "draft"
    ? `<button class="btn" type="button" data-ctest="${esc(r.id)}" ${can ? "" : "disabled"}>Test on history</button> <button class="btn gold" type="button" data-cpromote="shadow" data-id="${esc(r.id)}" ${can && rep?.complete ? "" : "disabled"}>Move to shadow</button>`
    : r.status === "shadow"
      ? `<button class="btn" type="button" data-ctest="${esc(r.id)}" ${can ? "" : "disabled"}>Test on history again</button> <button class="btn" type="button" data-capprove="${esc(r.id)}" ${approver ? "" : "disabled"}>Approve activation</button> <button class="btn gold" type="button" data-cpromote="active" data-id="${esc(r.id)}" ${approver ? "" : "disabled"}>Activate</button> <button class="btn" type="button" data-crollback="${esc(r.id)}" ${can ? "" : "disabled"}>Back to draft</button>`
      : r.status === "active" ? `<button class="btn" type="button" data-crollback="${esc(r.id)}" ${can ? "" : "disabled"}>Back to shadow</button>` : "";
  const extra = r.status === "shadow" || r.status === "active" ? ` <button class="btn" type="button" data-cpause="${esc(r.id)}" data-on="${r.paused ? "1" : ""}" ${can ? "" : "disabled"}>${r.paused ? "Resume" : "Pause"}</button>` : "";
  const retire = r.status !== "retired" ? ` <button class="btn" type="button" data-cretire="${esc(r.id)}" ${can ? "" : "disabled"}>Retire</button>` : "";
  const apps = (r.approvals ?? []).filter((a) => a.status === "issued");
  const hint = r.status === "shadow" ? `<p class="note">Activation takes two different people. ${apps.length ? `Approved by ${esc(apps.map((a) => a.approver).join(", "))}; a different approver activates.` : "No approval yet: an approver who did not put this rule in shadow approves first, then a different approver activates. Each confirms with a passkey."} ${r.shadow_by ? `Moved to shadow by ${esc(r.shadow_by)}.` : ""}</p>` : "";
  const live = r.live ? `<p class="note">Live window state: ${fmt(r.live.groups)} groups, ${fmt(r.live.hits_held)} hits held (bounds ${fmt(r.live.bounds.max_hits_per_group)} per group, ${fmt(r.live.bounds.max_groups)} groups). Dropped: ${fmt(r.live.evictedHits)} hits at the bound, ${fmt(r.live.evictedGroups)} groups, ${fmt(r.live.late)} late.</p>` : "";
  return `<section class="block"><h2>${esc(r.title)} ${badge(ringKind(r.status), r.status)}${r.paused ? " " + badge("canary", "paused") : ""}</h2>
    <p class="note"><strong>Authored, not bred.</strong> ${esc(r.certificate)} Window: sliding, both edges inclusive; one firing per episode.</p>
    <p>${esc(r.type)}: ${esc(cond(r))} within ${esc(span(r.timespan_s))}, per ${esc(r.group_by.join(", "))}, over ${esc(r.rules.join(", "))}. Saved by ${esc(r.created_by)} ${esc(when(r.created_at))}.</p>
    <div class="actions">${next}${extra}${retire}</div>${hint}${live}
    <h3>Tested on history</h3>${rep ? report(rep, r.tested?.current === false) : r.tested?.error ? `<p class="voice refused">The last test failed: ${esc(r.tested.error)}</p>` : r.tested ? `<p class="dim">The test is ${esc(r.tested.status)}.</p>` : emptyState("Not tested yet. Run the history test: it reads every stored event through each base rule and shows how often this rule would have fired.")}
    <h3>History</h3>${r.history?.length ? table(r.history, [
      { key: "t", label: "When", cls: "mono", cell: (h) => esc(when(h.ts)) }, { key: "a", label: "Action", cell: (h) => esc(h.action) },
      { key: "s", label: "State", cell: (h) => esc(`${h.from_status ?? ""} to ${h.to_status ?? ""}`) }, { key: "w", label: "By", cell: (h) => esc(h.actor) }, { key: "r", label: "Reason", cell: (h) => esc(h.reason ?? "") },
    ]) : `<p class="dim">No change yet.</p>`}
    <details><summary>Rule text</summary><pre class="mono">${esc(r.yaml ?? "")}</pre></details></section>`;
}

function report(rep: Report, stale: boolean): string {
  const c = rep.coverage;
  return `${stale ? `<p class="voice refused">This report is for an earlier text of the rule.</p>` : ""}
    <p class="note">${esc(rep.statement)}</p>
    ${rep.complete ? "" : `<p class="voice refused">Not complete: ${esc(rep.incomplete_reason ?? "")}</p>`}
    <p>${fmt(rep.fires)} firings over ${fmt(rep.history.events)} stored events (${esc(rep.history.oldest ? when(rep.history.oldest) : "")} to ${esc(rep.history.newest ? when(rep.history.newest) : "")}), about ${esc(String(rep.fires_per_day))} a day, in ${fmt(rep.groups_fired)} groups${rep.first_fire ? `, first ${esc(when(rep.first_fire))}, last ${esc(rep.last_fire ? when(rep.last_fire) : "")}` : ""}. Tested ${esc(when(rep.finished_at))}.</p>
    ${c.degraded ? `<p class="voice refused">Coverage reduced: ${fmt(c.evictedHits)} hits dropped at the per-group bound, ${fmt(c.evictedGroups)} groups dropped at the group bound, ${fmt(c.late)} late hits. A firing may be missing; none is invented.</p>` : ""}
    <p class="note">Skipped without a group value: ${fmt(c.skippedNoGroup)}; without the counted field: ${fmt(c.skippedNoValue)}; duplicates: ${fmt(c.duplicate)}.</p>
    ${table(rep.base_rules, [
      { key: "r", label: "Base rule", cell: (b) => `${esc(b.title ?? b.ref)}<br><span class="faint mono">${esc(b.rule_id)}</span>` }, { key: "g", label: "Ring", cell: (b) => esc(b.ring ?? "") },
      { key: "h", label: "Hits in history", cls: "num", cell: (b) => `${fmt(b.hits)}${b.truncated ? " " + badge("foreign", "truncated") : ""}` },
      { key: "c", label: "Its own certificate", cell: (b) => (b.certificate_verified === null ? `<span class="dim">unknown</span>` : b.certificate_verified ? badge("enforce", "verified") : `${badge("foreign", "not verified")} <span class="faint">${esc(b.certificate_check ?? "")}</span>`) },
    ])}
    ${rep.groups.length ? table(rep.groups, [
      { key: "g", label: "Group that would have fired", cls: "mono", cell: (g) => esc(Object.entries(g.group).map(([k, v]) => `${k}=${v}`).join(" ")) }, { key: "n", label: "Firings", cls: "num", cell: (g) => fmt(g.fires) },
      { key: "f", label: "First", cls: "mono", cell: (g) => esc(when(g.first)) }, { key: "l", label: "Last", cls: "mono", cell: (g) => esc(when(g.last)) },
    ]) : `<p class="dim">It would not have fired on any stored history.</p>`}`;
}

function bind(root: HTMLElement, ctx: any) {
  const done = (m: string, refused: boolean) => { S.said = m; S.refused = refused; S.one?.refresh(); S.list?.refresh(); S.hits?.refresh(); ctx.schedule(); };
  const post = (path: string, body: unknown, ok: string, headers?: Record<string, string>) =>
    api(path, { as: ctx.actor, method: "POST", body, ...(headers ? { headers } : {}) }).then(() => done(ok, false)).catch((e) => done(say(e), true));
  const reason = (what: string) => window.prompt(`Reason for ${what} (recorded in the audit log):`)?.trim() ?? "";
  const confirmed = async (action: string, id: string) => { const s = await stepUp({ action, target: id }); if ("refused" in s) { done(s.refused, true); return null; } return s.headers; };
  const recheck = () => {
    clearTimeout(S.timer);
    const y = val(root, "c-yaml");
    S.checking = true;
    S.timer = setTimeout(async () => {
      try {
        if (!y.trim()) { S.check = null; return; }
        if (y.length > 6000) { S.check = { ok: true, problems: [], summary: null }; S.said = ""; return; }
        S.check = await api<Check>(`/v1/correlations/validate?y=${b64(y)}`, { as: ctx.actor }); S.checkFor = y;
      } catch (e) { S.check = { ok: false, problems: [{ path: "", message: say(e) }], summary: null }; } finally { S.checking = false; setHTML("#c-verdict", verdict(), root); const btn = root.querySelector<HTMLButtonElement>("#c-form [type=submit]"); if (btn) btn.disabled = !S.check?.ok; }
    }, 400);
  };
  root.addEventListener("input", (e) => { if ((e.target as HTMLElement).getAttribute("name") === "c-yaml") recheck(); });
  root.addEventListener("submit", (e) => {
    e.preventDefault();
    if ((e.target as HTMLElement).id !== "c-form") return;
    api("/v1/correlations", { as: ctx.actor, method: "POST", body: { yaml: val(root, "c-yaml") } })
      .then((r: Rule) => { done(`Saved as draft ${r.id}. Test it on history next.`, false); ctx.go(`#/correlation/${r.id}`); }).catch((err) => done(say(err), true));
  });
  root.addEventListener("click", (e) => {
    const b = (e.target as Element).closest<HTMLElement>("button");
    if (!b || (b as HTMLButtonElement).disabled) return;
    const d = b.dataset;
    if (d.ctest) { post(`/v1/correlations/${encodeURIComponent(d.ctest)}/test`, {}, "The history test is queued. It reads all stored events; the report appears here when it finishes."); return; }
    if (d.cpromote) {
      const id = d.id!, target = d.cpromote;
      const why = reason(target === "active" ? "activating this rule" : "moving this rule to shadow");
      if (why.length < 3) return;
      void (async () => {
        const h = target === "active" ? await confirmed("correlation.activate", id) : {};
        if (h) await post(`/v1/correlations/${encodeURIComponent(id)}/promote`, { target, reason: why }, target === "active" ? "The rule is active: its firings now become alerts." : "The rule is in shadow: its firings are listed, no alert is raised.", h);
      })();
      return;
    }
    if (d.capprove) {
      const why = reason("approving activation");
      if (why.length < 3) return;
      void (async () => { const h = await confirmed("correlation.approve", d.capprove!); if (h) await post(`/v1/correlations/${encodeURIComponent(d.capprove!)}/approvals`, { reason: why }, "Approved. A different approver can now activate the rule.", h); })();
      return;
    }
    if (d.crollback) { const why = reason("rolling back"); if (why.length >= 3) void post(`/v1/correlations/${encodeURIComponent(d.crollback)}/rollback`, { reason: why }, "Rolled back one step."); return; }
    if (d.cpause) { const why = reason(d.on ? "resuming" : "pausing"); if (why.length >= 3) void post(`/v1/correlations/${encodeURIComponent(d.cpause)}/pause`, { paused: !d.on, reason: why }, d.on ? "Resumed. It reads the hits it missed." : "Paused. Nothing is lost: it reads the missed hits on resume."); return; }
    if (d.cretire) { const why = reason("retiring (final)"); if (why.length >= 3) void post(`/v1/correlations/${encodeURIComponent(d.cretire)}/retire`, { reason: why }, "Retired."); }
  });
  recheck();
}

export const routes = ["correlation"];
export const nav: NavSpec = { group: "Detect", label: "Correlation", order: 20, roles: ["viewer", "analyst", "approver", "admin"] };
export const feature = "correlation";
