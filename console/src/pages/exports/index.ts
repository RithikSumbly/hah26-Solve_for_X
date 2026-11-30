/**
 * Export: one rule as Splunk, Defender XDR, Sentinel and Elastic queries, each with its round-trip parity status
 * (GET /v1/rules/:id/export). `#/exports` lists the rules; `#/exports/<rule id>` shows one. The rule page's own Export tab
 * still offers Sigma and ADS downloads. Parity is the harness's offline evaluation: no vendor product ran.
 */
import { useResource, type Resource } from "../../api.ts";
import { type Page, esc, head, once, setHTML, tag } from "../ui.ts";
import type { NavSpec } from "../registry.ts";
import { badge, emptyState, resourceState, table } from "../kit/index.ts";

interface Parity { status: string; source: string; engine_hits: number | null; query_hits: number | null; events: number | null; reason: string | null }
interface Target { target: string; language: string; status: string; query: string | null; sha256: string | null; reason: string | null; parity: Parity }
interface Export { rule_id: string; rule_sha256: string; cached: boolean; parity_source: string; versions: { package: string; version: string }[]; targets: Target[] }

const NAMES: Record<string, string> = { splunk_spl: "Splunk (SPL)", kql_xdr: "Microsoft Defender XDR (KQL)", kql_sentinel_asim: "Microsoft Sentinel ASIM (KQL)", es_lucene: "Elastic (Lucene)", es_esql: "Elastic (ES|QL)", es_eql: "Elastic (EQL)" };
const PARITY_WORDS: Record<string, string> = {
  identical: "Identical to the engine", identical_zero: "Identical, no hits", identical_if_normalised: "Identical if the index normalises as assumed",
  differs: "Differs from the engine", not_expressible: "Cannot be expressed", not_checked: "Not checked",
};
const parityKind = (s: string) => (s === "identical" ? "enforce" : s === "identical_zero" || s === "identical_if_normalised" ? "canary" : s === "differs" ? "foreign" : "retired");
const SOURCE: Record<string, string> = { "parity.json": "the lab corpus (harness/export/out/parity.json)", stored_events: "the events this service stored", none: "no events" };

let res: Resource<Export> | null = null;
let resId = "";
const T = { said: "" };

export const page: Page = {
  id: "exports",
  title: "Export",
  enter() { res?.stop(); res = null; resId = ""; },
  render(root, ctx) {
    once(root, `${head("Export")}<div id="x-body"></div>`);
    const id = ctx.args[0] ?? "";
    if (!id) {
      res?.stop(); res = null; resId = "";
      const rules: any[] = (ctx.S.rules ?? []).filter((r: any) => !r.retired);
      setHTML("#x-body", rules.length
        ? `<p class="note">Choose a rule. Its certificate must verify before the service exports it.</p>${table(rules, [
          { key: "title", label: "Rule", cell: (r) => esc(r.title ?? r.id) },
          { key: "id", label: "Id", cls: "mono", cell: (r) => esc(r.id) },
          { key: "ring", label: "Ring", cell: (r) => badge(String(r.ring ?? "shadow") === "enforce" ? "enforce" : String(r.ring) === "canary" ? "canary" : "", String(r.ring ?? "shadow")) },
        ], { go: (r) => `#/exports/${encodeURIComponent(r.id)}` })}`
        : emptyState("No rules yet. A rule appears here when a response releases it to shadow."), root);
      return;
    }
    if (resId !== id) { res?.stop(); resId = id; res = useResource<Export>(`/v1/rules/${encodeURIComponent(id)}/export`, { onChange: ctx.schedule }); }
    const r = res?.get() ?? { state: "loading" as const };
    setHTML("#x-body", `<p class="note"><a href="#/exports">All rules</a> / <a href="#/detections/${esc(id)}">Rule ${esc(id)}</a></p>` + resourceState(r, "the exported queries (the first export of a rule runs the harness and can take a few seconds)", (d) => {
      const src = SOURCE[d.parity_source] ?? d.parity_source;
      return `<dl class="facts wide"><dt>Rule text (sha256)</dt><dd class="mono">${esc(d.rule_sha256)}</dd>
        <dt>Parity computed on</dt><dd>${esc(src)}</dd>
        <dt>Backends</dt><dd class="mono">${esc(d.versions.map((v) => `${v.package} ${v.version}`).join(", "))}</dd>
        <dt>Cache</dt><dd>${d.cached ? "From the cache for this sha256" : "Just exported"}</dd></dl>
        ${d.targets.map((t) => `<section class="block"><h2>${esc(NAMES[t.target] ?? t.target)}</h2>
          <p>${tag(t.status === "exported" ? "enforce" : "retired", t.status === "exported" ? "Exported" : "Not expressible")} ${tag(parityKind(t.parity.status), PARITY_WORDS[t.parity.status] ?? t.parity.status)}${t.parity.engine_hits != null ? ` <span class="dim">engine ${t.parity.engine_hits} hit${t.parity.engine_hits === 1 ? "" : "s"}, query ${t.parity.query_hits ?? "none"} on ${t.parity.events ?? 0} events</span>` : ""}</p>
          ${t.query ? `<pre class="yaml">${esc(t.query)}</pre><p class="note mono">sha256 ${esc(t.sha256 ?? "")}</p><div class="actions" style="margin-top:0"><button class="btn" type="button" data-copy="${esc(t.target)}">Copy query</button></div>` : `<p class="dim">${esc(t.reason ?? "")}</p>`}
          ${t.parity.reason ? `<p class="note">${esc(t.parity.reason)}</p>` : ""}</section>`).join("")}
        <p class="note">Parity means the harness parsed each query back and evaluated it offline on the events named above, then compared the hit ids with the engine's. No Splunk, Defender, Sentinel or Elastic product ran. Scope: Sysmon process creation (event ID 1).</p>
        ${T.said ? `<p class="voice" role="status">${esc(T.said)}</p>` : ""}`;
    }), root);
    if (!root.dataset.copyBound) {
      root.dataset.copyBound = "1";
      root.addEventListener("click", (e) => {
        const b = (e.target as Element).closest<HTMLButtonElement>("button[data-copy]");
        if (!b) return;
        const d = res?.get();
        const q = d?.state === "ready" ? d.data.targets.find((t) => t.target === b.dataset.copy)?.query : null;
        if (!q) return;
        navigator.clipboard?.writeText(q).then(() => { T.said = "Query copied."; ctx.schedule(); }, () => { T.said = "The browser refused the copy. Select the query and copy it by hand."; ctx.schedule(); });
      });
    }
  },
};
export const routes = ["exports"];
export const nav: NavSpec = { group: "Detect", label: "Export", order: 40, roles: ["viewer", "analyst", "approver", "admin"] };
export const feature = "exports";
