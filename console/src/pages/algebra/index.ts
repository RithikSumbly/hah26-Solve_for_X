/**
 * Rule coverage: "Already covered by <rule>" or "New coverage", with the example event (GET /v1/rules/:id/algebra).
 * `#/algebra` lists the rules; `#/algebra/<rule id>` shows one. The relation to the installed SigmaHQ ruleset is decided by the
 * engine's rule algebra and every example event was run through the engine's compiled rules.
 */
import { useResource, type Resource } from "../../api.ts";
import { type Page, esc, head, once, setHTML, tag } from "../ui.ts";
import type { NavSpec } from "../registry.ts";
import { badge, emptyState, resourceState, table } from "../kit/index.ts";

interface Witness { fields: { field: string; value: string | number }[]; engine_checked: boolean }
interface Ref { id: string; title: string }
interface Pair { rule: Ref; relation: string; candidate_only: Witness | null; rule_only: Witness | null; both: Witness | null }
interface Algebra {
  rule_id: string; rule_sha256: string; cached: boolean; verdict: "covered" | "new" | "undecided"; covered_by: Ref[]; compared: number;
  counts: Record<string, number>; coverage: { status: string; witness: Witness | null; reason: string | null };
  subsumed_by: Pair[]; equivalent: Pair[]; subsumes: Pair[]; overlaps: Pair[];
  narrowings: { rule: Ref; exclusion: string; size: number; related: string; benign_witness: Witness | null; removes_overlap: boolean; narrowed_condition: string }[];
  faults: number; ms: number; scope: string;
}

let res: Resource<Algebra> | null = null;
let resId = "";
const show = (w: Witness | null) => (w ? `<pre class="yaml">${esc(w.fields.length ? w.fields.map((f) => `${f.field} = ${JSON.stringify(f.value)}`).join("\n") : "(every field absent)")}</pre>` : "");

export const page: Page = {
  id: "algebra",
  title: "Rule overlap",
  enter() { res?.stop(); res = null; resId = ""; },
  render(root, ctx) {
    once(root, `${head("Rule overlap")}<div id="a-body"></div>`);
    const id = ctx.args[0] ?? "";
    if (!id) {
      res?.stop(); res = null; resId = "";
      const rules: any[] = (ctx.S.rules ?? []).filter((r: any) => !r.retired);
      setHTML("#a-body", rules.length
        ? `<p class="note">Choose a rule to see whether the installed SigmaHQ ruleset already covers it.</p>${table(rules, [
          { key: "title", label: "Rule", cell: (r) => esc(r.title ?? r.id) },
          { key: "id", label: "Id", cls: "mono", cell: (r) => esc(r.id) },
          { key: "ring", label: "Ring", cell: (r) => badge("", String(r.ring ?? "shadow")) },
        ], { go: (r) => `#/algebra/${encodeURIComponent(r.id)}` })}`
        : emptyState("No rules yet. A rule appears here when a response releases it to shadow."), root);
      return;
    }
    if (resId !== id) { res?.stop(); resId = id; res = useResource<Algebra>(`/v1/rules/${encodeURIComponent(id)}/algebra`, { onChange: ctx.schedule }); }
    const r = res?.get() ?? { state: "loading" as const };
    setHTML("#a-body", `<p class="note"><a href="#/algebra">All rules</a> / <a href="#/detections/${esc(id)}">Rule ${esc(id)}</a></p>` + resourceState(r, "the rule's relation to the ruleset (the first answer for a rule can take a few seconds)", (d) => {
      const headline = d.verdict === "covered" ? `Already covered by ${d.covered_by.map((c) => esc(c.title)).join(" and ")}` : d.verdict === "new" ? "New coverage" : "Undecided";
      const pairRows = (label: string, rows: Pair[]) => (rows.length ? `<h3 class="sub">${esc(label)}</h3>${table(rows, [{ key: "rule", label: "SigmaHQ rule", cell: (p) => esc(p.rule.title) }, { key: "id", label: "Id", cls: "mono", cell: (p) => esc(p.rule.id) }])}` : "");
      return `<section class="block"><h2>${tag(d.verdict === "new" ? "enforce" : d.verdict === "covered" ? "canary" : "retired", d.verdict === "new" ? "New" : d.verdict === "covered" ? "Covered" : "Undecided")} ${headline}</h2>
        ${d.verdict === "new" ? `<p>This rule fires on an event no rule of the installed set fires on. Example event:</p>${show(d.coverage.witness)}<p class="note">Fields not listed are absent. The engine ran every compiled rule on this event: this rule fires, none of the ${d.compared} others does.</p>`
          : d.verdict === "covered" ? `<p>Every event this rule fires on is also fired on by ${d.covered_by.length > 1 ? "the union of these rules" : "this rule"}: ${d.covered_by.map((c) => `<span class="mono">${esc(c.id)}</span>`).join(", ")}. Shipping it adds an alert for something already alerted.</p>`
          : `<p>${esc(d.coverage.reason ?? "The solver could not decide.")}</p>`}
        <dl class="facts wide"><dt>Compared with</dt><dd>${d.compared} rules of the installed ruleset (${esc(d.scope)})</dd>
          <dt>Relations</dt><dd>${d.counts["subsumedBy"]} inside, ${d.counts["equivalent"]} equivalent, ${d.counts["subsumes"]} wider, ${d.counts["overlaps"]} overlapping, ${d.counts["disjoint"]} disjoint, ${d.counts["undecided"]} undecided</dd>
          <dt>Engine checks that disagreed</dt><dd>${d.faults}${d.faults ? " (do not rely on this answer)" : ""}</dd>
          <dt>Cache</dt><dd>${d.cached ? "From the cache for this rule text and ruleset" : `Computed in ${d.ms} ms`}</dd></dl></section>
        ${pairRows("Equivalent rules", d.equivalent)}${pairRows("Rules that contain it", d.subsumed_by)}${pairRows("Rules it contains", d.subsumes)}${pairRows(`Overlapping rules${d.counts["overlaps"]! > d.overlaps.length ? ` (first ${d.overlaps.length} of ${d.counts["overlaps"]})` : ""}`, d.overlaps)}
        ${d.narrowings.length ? `<h3 class="sub">Narrowings the SigmaHQ authors already make</h3>${table(d.narrowings, [
          { key: "rule", label: "From rule", cell: (n) => esc(n.rule.title) }, { key: "ex", label: "Exclusion", cls: "mono", cell: (n) => esc(n.exclusion) },
          { key: "cond", label: "Condition to ship", cls: "mono", cell: (n) => esc(n.narrowed_condition) },
        ])}<p class="note">Each exclusion removes events the SigmaHQ authors treat as benign and still leaves the rule firing somewhere (decided by the solver).</p>` : ""}`;
    }), root);
  },
};
export const routes = ["algebra"];
export const nav: NavSpec = { group: "Detect", label: "Overlap", order: 41, roles: ["viewer", "analyst", "approver", "admin"] };
export const feature = "algebra";
