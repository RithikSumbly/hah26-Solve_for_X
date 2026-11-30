/**
 * Intel: a threat report's behaviours as covered, brittle or a gap, and "Import to shadow" for each rule the engine bred
 * (GET /v1/intel/runs, GET /v1/intel/runs/:id, POST /v1/intel/import). The events behind a run are simulated from the report text,
 * not telemetry. An import verifies the certificate first and puts the rule in shadow only.
 */
import { api, ApiError, useResource, type Resource } from "../../api.ts";
import { type Page, esc, fmt, head, once, setHTML, tag } from "../ui.ts";
import type { NavSpec } from "../registry.ts";
import { emptyState, resourceState, table } from "../kit/index.ts";

interface Run { id: string; report_url: string | null; generated_at: string | null; tdos: number; covered: number; brittle: number; gaps: number; rules_bred: number; shadow: number; reject: number }
interface Bred { rule_id: string | null; verdict: string; reasons: string[]; signed: boolean; importable: boolean; imported: boolean; service_rule_id: string | null; holdout_events: number | null; holdout_hits: number | null }
interface Opp { id: string; title: string; exe: string; techniques: string[]; priority: string; class: "covered" | "brittle" | "gap"; events: number; events_caught: number; covered_by: { rule_id: string; title: string }[]; bred: Bred[] }
interface Detail { id: string; report_url: string | null; generated_at: string | null; summary: Record<string, number>; opportunities: Opp[] }

let runs: Resource<{ runs: Run[] }> | null = null;
let detail: Resource<Detail> | null = null;
let detailId = "";
const T = { said: "", refused: false, busy: "" };
const classTag = (c: string) => tag(c === "covered" ? "enforce" : c === "brittle" ? "canary" : "foreign", c === "covered" ? "Covered" : c === "brittle" ? "Brittle" : "Gap");

export const page: Page = {
  id: "intel",
  title: "Intel",
  enter(ctx) {
    runs?.stop(); detail?.stop(); detail = null; detailId = "";
    runs = useResource<{ runs: Run[] }>("/v1/intel/runs", { onChange: ctx.schedule });
  },
  render(root, ctx) {
    once(root, `${head("Intel")}<div id="i-runs"></div><div id="i-say"></div><div id="i-run"></div>`);
    const me = ctx.S.people.find((p: any) => p.id === ctx.actor);
    const can = /^(analyst|approver|admin)$/.test(me?.role ?? "");
    const r = runs?.get() ?? { state: "loading" as const };
    const pick = ctx.query.get("run") ?? (r.state === "ready" ? r.data.runs[0]?.id ?? "" : "");
    setHTML("#i-runs", resourceState(r, "intel runs", (d) => d.runs.length
      ? `<p class="note">Each run reads one threat report, simulates the events its commands would produce, and checks them against the installed ruleset. Each event is simulated from the report text, so every match is a simulated match.</p>${table(d.runs, [
        { key: "id", label: "Report", cls: "mono", cell: (x) => `<a href="#/intel?run=${encodeURIComponent(x.id)}"${x.id === pick ? ' aria-current="true"' : ""}>${esc(x.id)}</a>` },
        { key: "tdos", label: "Behaviours", cls: "num", cell: (x) => fmt(x.tdos) },
        { key: "covered", label: "Covered", cls: "num", cell: (x) => fmt(x.covered) }, { key: "brittle", label: "Brittle", cls: "num", cell: (x) => fmt(x.brittle) }, { key: "gaps", label: "Gaps", cls: "num", cell: (x) => fmt(x.gaps) },
        { key: "bred", label: "Rules bred", cls: "num", cell: (x) => `${fmt(x.rules_bred)} (${fmt(x.shadow)} shadow, ${fmt(x.reject)} rejected)` },
      ])}`
      : emptyState("No intel run yet. An operator runs the engine's intel command on a report, or an analyst posts the report text to POST /v1/intel/run.")), root);
    if (pick && detailId !== pick) { detail?.stop(); detailId = pick; detail = useResource<Detail>(`/v1/intel/runs/${encodeURIComponent(pick)}`, { onChange: ctx.schedule }); }
    setHTML("#i-say", T.said ? `<p class="voice ${T.refused ? "refused" : ""}" role="status">${esc(T.said)}</p>` : "", root);
    if (!pick) { setHTML("#i-run", "", root); }
    else setHTML("#i-run", resourceState(detail?.get() ?? { state: "loading" as const }, "the run", (d) => `<section class="block"><h2>${esc(d.id)}</h2>
      <p class="note">${d.report_url ? `Report: <span class="mono">${esc(d.report_url)}</span>. ` : ""}${fmt(d.summary["tdos"] ?? 0)} behaviours: ${fmt(d.summary["covered"] ?? 0)} covered, ${fmt(d.summary["brittle"] ?? 0)} brittle, ${fmt(d.summary["gaps"] ?? 0)} gaps. Brittle means existing rules catch some of the simulated variants and miss others; a gap means they catch none.</p>
      ${d.opportunities.length ? table(d.opportunities, [
        { key: "class", label: "Coverage", cell: (o) => classTag(o.class) },
        { key: "title", label: "Behaviour", cell: (o) => `${esc(o.title)}<br><span class="faint mono">${esc(o.techniques.join(" "))}</span>` },
        { key: "events", label: "Caught", cls: "num", cell: (o) => `${fmt(o.events_caught)} of ${fmt(o.events)}` },
        { key: "by", label: "Covered by", cell: (o) => (o.covered_by.length ? o.covered_by.map((c) => esc(c.title)).join("<br>") : `<span class="faint">No rule</span>`) },
        { key: "bred", label: "Bred rule", cell: (o) => (o.bred.length ? o.bred.map((b) => `<div>${b.rule_id ? `<span class="mono">${esc(b.rule_id.slice(0, 8))}</span> ` : ""}${tag(b.verdict === "shadow" ? "canary" : "retired", b.verdict === "shadow" ? "Releasable to shadow" : "Rejected")}${b.holdout_events != null ? ` <span class="dim">${fmt(b.holdout_hits ?? 0)} false hits on ${fmt(b.holdout_events)} normal events</span>` : ""}<br>${b.imported ? `<span class="dim">In shadow as <a href="#/detections/${esc(b.service_rule_id ?? "")}">${esc(b.service_rule_id ?? "")}</a></span>` : b.importable ? `<button class="btn" type="button" data-import="${esc(b.rule_id ?? "")}" data-run="${esc(d.id)}" ${!can || T.busy ? "disabled" : ""}>${T.busy === b.rule_id ? "Importing" : "Import to shadow"}</button>${!can ? `<span class="hold-hint"> Needs an analyst or above.</span>` : ""}` : `<span class="dim">${esc(b.reasons[0] ?? "Not importable.")}</span>`}</div>`).join("") : `<span class="faint">None</span>`) },
      ]) : emptyState("This run found no behaviour.")}</section>`), root);
    if (!root.dataset.importBound) {
      root.dataset.importBound = "1";
      root.addEventListener("click", (e) => {
        const b = (e.target as Element).closest<HTMLButtonElement>("button[data-import]");
        if (!b || b.disabled || T.busy) return;
        const rule_id = b.dataset.import!;
        T.busy = rule_id; T.said = ""; ctx.schedule();
        api<{ rule_id: string; provenance: string }>("/v1/intel/import", { as: ctx.actor, method: "POST", body: { run: b.dataset.run, rule_id } })
          .then((v) => { T.said = `Imported as ${v.rule_id}, in shadow (alerting off). Provenance recorded: ${v.provenance}.`; T.refused = false; detail?.refresh(); })
          .catch((err) => { T.said = err instanceof ApiError ? err.message : "The service did not answer. Nothing was imported."; T.refused = true; })
          .finally(() => { T.busy = ""; ctx.schedule(); });
      });
    }
  },
};
export const routes = ["intel"];
export const nav: NavSpec = { group: "Detect", label: "Intel", order: 42, roles: ["viewer", "analyst", "approver", "admin"] };
export const feature = "intelimport";
