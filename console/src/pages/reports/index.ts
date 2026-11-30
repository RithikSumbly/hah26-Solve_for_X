/**
 * Reports: SOC figures over a chosen period, the base-rate bound at this service's real event volume, and evidence-linked export.
 * Read from GET /v1/reports/kpis; Generate stores a report (a ledger entry) and gives its printable page and one CSV per table.
 * Built from the kit and existing classes only; no chart library. A cell that has a source is a link to it on the service.
 */
import { api, ApiError, useResource, type Resource } from "../../api.ts";
import type { Page } from "../ui.ts";
import { once, setHTML, head, fmt, secs } from "../ui.ts";
import { bindFilterBar, emptyState, esc, filterBar, resourceState, table, type Column } from "../kit/index.ts";
import type { NavSpec } from "../registry.ts";

type CellValue = string | number | null;
type Cell = CellValue | { v: CellValue; href: string };
interface Tbl { id: string; title: string; method: string; source: string; columns: string[]; rows: Cell[][]; unavailable?: string }
interface Volume { events: number; days: number; mean_per_day: number | null; peak_day: string | null; peak_per_day: number | null }
interface Report { period: { from: string; to: string }; generated_at: string; generated_by: string; scope: string; volume: Volume; tables: Tbl[] }
interface Stored { id: string; period_from: string; period_to: string; generated_by: string; generated_at: string; sha256: string; ledger_seq: number }

let kpis: { key: string; res: Resource<Report> } | null = null;
let stored: Resource<{ reports: Stored[] }> | null = null;
let notice = "";
let busy = false;

const PRESETS: [string, string][] = [["7", "Last 7 days"], ["30", "Last 30 days"], ["90", "Last 90 days"], ["365", "Last 12 months"]];
const DAY = 86_400_000;

/** The period the query asks for: explicit dates win over a preset; default is the last 7 days. */
function periodOf(q: URLSearchParams): { from: string; to: string; qs: string } {
  const from = q.get("from"), to = q.get("to");
  if (from || to) {
    const p = new URLSearchParams();
    if (from) p.set("from", from);
    if (to) p.set("to", to);
    return { from: from ?? "", to: to ?? "", qs: p.toString() };
  }
  const days = Number(q.get("days") ?? "7");
  // The end is the next whole minute, so the period (and the request it keys) stays the same across renders within a
  // minute. With millisecond precision every render made a new request, whose answer made a new render: a request loop.
  const end = new Date(Math.floor(Date.now() / 60_000) * 60_000 + 60_000);
  const p = new URLSearchParams({ from: new Date(end.getTime() - (PRESETS.some(([d]) => Number(d) === days) ? days : 7) * DAY).toISOString(), to: end.toISOString() });
  return { from: p.get("from")!, to: p.get("to")!, qs: p.toString() };
}

const val = (c: Cell): CellValue => (c !== null && typeof c === "object" ? c.v : c);
const label = (c: string) => c.replace(/_/g, " ");

function show(v: CellValue, col: string): string {
  if (v === null || v === "") return "";
  if (typeof v === "number") {
    if (/(^|_)s$/.test(col) || /median_s|p90_s|seconds|waited_median_s/.test(col)) return `${esc(secs(v))} <span class="dim">(${esc(fmt(v))} s)</span>`;
    if (/rate|upper95/.test(col)) return esc(String(Math.round(v * 1e6) / 1e6));
    if (/per_day/.test(col)) return esc(v < 10 ? v.toPrecision(3) : fmt(Math.round(v * 10) / 10));
    return esc(Number.isInteger(v) ? fmt(v) : String(v));
  }
  return esc(v);
}
function cellHtml(c: Cell, col: string): string {
  const v = val(c);
  const text = show(v, col);
  return c !== null && typeof c === "object" && /^\/v1\//.test(c.href) ? `<a href="${esc(c.href)}" target="_blank" rel="noopener">${text || esc(String(v ?? ""))}</a>` : text;
}

function drawTable(t: Tbl): string {
  const head = `<h2 id="r-${esc(t.id)}">${esc(t.title)}</h2>`;
  if (t.unavailable) return `${head}${emptyState(`Not in this report: ${t.unavailable}`)}`;
  const cols: Column<Cell[]>[] = t.columns.map((c, i) => ({
    key: c, label: label(c), cell: (r) => cellHtml(r[i] ?? null, c),
    ...(t.rows.some((r) => typeof val(r[i] ?? null) === "number") ? { cls: "num" } : {}),
  }));
  return `${head}<p class="note">${esc(t.method)}</p>${t.rows.length ? table(t.rows, cols) : emptyState("No rows in this period.")}`;
}

function drawKpis(d: Report): string {
  const vol = d.volume;
  const first = (id: string) => d.tables.find((t) => t.id === id);
  const timing = first("incident_timing");
  const enforce = timing && !timing.unavailable ? timing.rows[1] : null;
  const intro = `<p class="note">${esc(d.scope)}</p>
    <p class="note">Stored events in the period: <strong>${fmt(vol.events)}</strong>${vol.mean_per_day !== null ? ` (${fmt(Math.round(vol.mean_per_day))} per day on average${vol.peak_day ? `; busiest day ${esc(vol.peak_day)}, ${fmt(vol.peak_per_day ?? 0)}` : ""})` : ". With no events there is no base-rate projection."}</p>
    ${enforce && val(enforce[3]!) === 0 ? `<p class="note">No incident reached enforce in this period (n=0), so there is no time-to-enforce figure; incidents not yet enforced are counted, not averaged in.</p>` : ""}`;
  const bound = `<p class="note"><strong>Upper bound from lab data, not a forecast.</strong> The base-rate table multiplies each rule's certificate holdout bound by this service's measured volume.</p>`;
  return intro + d.tables.map((t) => (t.id === "base_rate" ? bound : "") + drawTable(t)).join("");
}

function drawStored(list: Stored[], tables: Tbl[]): string {
  if (!list.length) return emptyState("No report has been generated yet. Generate one to get a printable page and CSV files that carry a sha256 and a ledger entry.");
  const cols: Column<Stored>[] = [
    { key: "id", label: "Report", cls: "mono", cell: (r) => esc(r.id) },
    { key: "period", label: "Period", cell: (r) => `${esc(r.period_from.slice(0, 10))} to ${esc(r.period_to.slice(0, 10))}` },
    { key: "by", label: "Generated by", cell: (r) => `${esc(r.generated_by)} <span class="dim">${esc(r.generated_at.replace("T", " ").slice(0, 16))} UTC</span>` },
    { key: "sha", label: "sha256", cls: "mono", cell: (r) => esc(r.sha256.slice(0, 16)) },
    { key: "led", label: "Ledger", cls: "mono", cell: (r) => `<a href="/v1/ledger?from=${Math.max(0, r.ledger_seq - 1)}&limit=1" target="_blank" rel="noopener">${r.ledger_seq}</a>` },
    { key: "out", label: "Export", cell: (r) => `<a class="btn" href="/v1/reports/${esc(r.id)}/html" target="_blank" rel="noopener">Printable page</a> ${r.id === list[0]!.id ? csvLinks(r.id, tables) : ""}` },
  ];
  return table(list, cols);
}
const csvLinks = (id: string, tables: Tbl[]) => tables.filter((t) => !t.unavailable).map((t) => `<a href="/v1/reports/${esc(id)}/csv?table=${esc(t.id)}" download>${esc(t.id.replace(/_/g, " "))}.csv</a>`).join(" · ");

export const page: Page = {
  id: "reports",
  title: "Reports",
  enter(ctx) {
    kpis?.res.stop(); stored?.stop();
    kpis = null; notice = "";
    stored = useResource("/v1/reports?limit=20", { every: 30_000, as: ctx.actor, onChange: ctx.schedule });
  },
  render(root, ctx) {
    once(root, `${head("Reports", `<button class="btn" type="button" id="r-gen">Generate report</button>`)}<div id="r-f"></div><div id="r-n"></div><div id="r-k"></div><h2>Stored reports</h2><div id="r-s"></div>`);
    const p = periodOf(ctx.query);
    if (!kpis || kpis.key !== p.qs) {
      kpis?.res.stop();
      kpis = { key: p.qs, res: useResource(`/v1/reports/kpis?${p.qs}`, { every: 60_000, as: ctx.actor, onChange: ctx.schedule }) };
    }
    if (!root.dataset.bound) {
      root.dataset.bound = "1";
      root.addEventListener("click", (e) => {
        const b = (e.target as HTMLElement).closest<HTMLButtonElement>("#r-gen");
        if (!b || busy) return;
        busy = true; b.disabled = true;
        const per = periodOf(ctx.query);
        api("/v1/reports", { method: "POST", body: { from: per.from.length === 10 || per.from.includes("T") ? per.from : undefined, to: per.to || undefined }, as: ctx.actor })
          .then((r: Stored) => { notice = `Generated ${r.id}: sha256 ${r.sha256.slice(0, 16)}, recorded in ledger entry ${r.ledger_seq}.`; stored?.refresh(); })
          .catch((err) => { notice = err instanceof ApiError ? `Not generated. ${err.message}` : "Not generated. The service did not answer."; })
          .finally(() => { busy = false; b.disabled = false; ctx.schedule(); });
      });
    }
    const days = ctx.query.get("days") ?? (ctx.query.get("from") || ctx.query.get("to") ? "" : "7");
    setHTML("#r-f", filterBar("r-form", [{ key: "days", label: "Period", any: "Custom dates", options: PRESETS.map(([v, l]): [string, string] => [v, l]) }], new URLSearchParams(days ? { days } : {}),
      `<input type="date" name="from" aria-label="From (UTC)" value="${esc(ctx.query.get("from") ?? "")}"><input type="date" name="to" aria-label="To (UTC, end exclusive)" value="${esc(ctx.query.get("to") ?? "")}">`), root);
    bindFilterBar(root.querySelector<HTMLFormElement>("#r-form")!);
    setHTML("#r-n", notice ? `<p class="note" role="status">${esc(notice)}</p>` : "", root);
    const k = kpis.res.get();
    setHTML("#r-k", resourceState(k, "the figures", drawKpis), root);
    const s = stored!.get();
    setHTML("#r-s", resourceState(s, "stored reports", (d) => drawStored(d.reports, k.state === "ready" ? k.data.tables : [])), root);
  },
};
export const routes = ["reports"];
export const nav: NavSpec = { group: "Operate", label: "Reports", order: 50, roles: ["viewer", "analyst", "approver", "admin"] };
export const feature = "reports";
