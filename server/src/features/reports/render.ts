/**
 * CSV (one per table) and the printable HTML (one self-contained page). Neither loads anything: no script, no external request, no
 * font file. Every cell that has a source links to it by a path on the service's own origin; the id is also printed, so a paper copy
 * still names its evidence.
 */
import fs from "node:fs";
import path from "node:path";
import { val, type Cell, type ReportData, type Table } from "./model.ts";

/** One CSV cell (RFC 4180). A leading = + - @ tab or CR is prefixed with ' so a spreadsheet never runs it as a formula. */
export function csvCell(v: unknown): string {
  let s = v === null || v === undefined ? "" : String(v);
  if (/^[=+\-@\t\r]/.test(s)) s = `'${s}`;
  return /[",\n\r]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
}

/** The table as CSV. A column whose cells carry links gets a companion `<column>_link` column holding the path of the source. */
export function tableCsv(t: Table): string {
  const linked = t.columns.map((_, i) => t.rows.some((r) => { const c = r[i]; return c !== null && typeof c === "object" && "href" in c; }));
  const head = t.columns.flatMap((c, i) => (linked[i] ? [c, `${c}_link`] : [c]));
  const line = (cells: unknown[]) => cells.map(csvCell).join(",");
  const body = t.rows.map((r) => line(t.columns.flatMap((_, i) => { const c: Cell = r[i] ?? null; return linked[i] ? [val(c), c !== null && typeof c === "object" ? c.href : ""] : [val(c)]; })));
  return [line(head), ...body].join("\r\n") + "\r\n";
}

export const esc = (s: unknown) => String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]!);

/** Only a path on this service is ever linked: a value that is not one is printed, never made a link. */
const SAFE_HREF = /^\/v1\/[A-Za-z0-9_./:?=&%,-]*$/;

const FALLBACK_CSS = `
:root{color-scheme:light}
body{font:14px/1.5 system-ui,-apple-system,"Segoe UI",sans-serif;color:#14181f;background:#fff;margin:0;padding:24px;max-width:1100px}
h1{font-size:22px;margin:0 0 4px}h2{font-size:16px;margin:28px 0 4px}p{margin:4px 0}
.dim{color:#5b6472}.mono{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:12px}
table.grid{border-collapse:collapse;width:100%;margin:8px 0}
table.grid th,table.grid td{border-bottom:1px solid #d9dde3;padding:5px 8px;text-align:left;vertical-align:top}
table.grid th{font-size:12px;text-transform:none;color:#5b6472}
a{color:#0b5cad}
`;
const PRINT_CSS = `
.rpt-meta{border:1px solid #d9dde3;padding:8px 12px;margin:12px 0}
.rpt-note{color:#5b6472;font-size:12px;max-width:80ch}
.rpt-unavail{border:1px dashed #9aa3b0;padding:8px 12px}
.rpt-bound{border-left:4px solid #b45309;padding:6px 12px;background:#fff7ed;margin:8px 0}
td.num{text-align:right;font-variant-numeric:tabular-nums}
@media print{body{padding:0;max-width:none}a{color:inherit;text-decoration:none}h2{break-after:avoid}table{break-inside:auto}tr{break-inside:avoid}}
`;

/** The console's own stylesheet, made self-contained: font-face blocks, imports and every url() are removed. Null when there is none. */
export function inlineConsoleCss(consoleDir: string | null): string | null {
  if (!consoleDir) return null;
  try {
    const assets = path.join(consoleDir, "assets");
    const f = fs.readdirSync(assets).filter((n) => /^main-.*\.css$/.test(n)).sort()[0];
    if (!f) return null;
    let css = fs.readFileSync(path.join(assets, f), "utf8");
    if (css.length > 400_000) return null;
    css = css.replace(/@import[^;]*;/gi, "").replace(/@font-face\s*\{[^}]*\}/gi, "").replace(/url\([^)]*\)/gi, "none");
    // Anything that still looks like an address means the sheet is not safe to inline: fall back to the plain one.
    if (/https?:|\/\/[a-z]|@import/i.test(css)) return null;
    return css.replace(/<\/style/gi, "<\\/style");
  } catch { return null; }
}

const fmtCell = (v: unknown, col: string): string => {
  if (v === null || v === undefined || v === "") return "";
  if (typeof v === "number") {
    if (/_s$|seconds|median|p90/.test(col) && Number.isFinite(v)) return String(v);
    return Number.isInteger(v) ? v.toLocaleString("en-GB") : String(Math.round(v * 1e6) / 1e6);
  }
  return String(v);
};

function cellHtml(c: Cell, col: string): string {
  const v = val(c);
  const text = esc(fmtCell(v, col));
  if (c !== null && typeof c === "object" && SAFE_HREF.test(c.href)) return `<a href="${esc(c.href)}">${text}</a>`;
  return text;
}

function tableHtml(t: Table): string {
  const head = `<h2 id="${esc(t.id)}">${esc(t.title)}</h2>`;
  if (t.unavailable) return `${head}<p class="rpt-unavail">Not in this report: ${esc(t.unavailable)}</p>`;
  const body = t.rows.length
    ? `<table class="grid"><thead><tr>${t.columns.map((c) => `<th>${esc(c.replace(/_/g, " "))}</th>`).join("")}</tr></thead><tbody>${t.rows.map((r) => `<tr>${t.columns.map((c, i) => { const cell: Cell = r[i] ?? null; return `<td${typeof val(cell) === "number" ? ' class="num"' : ""}>${cellHtml(cell, c)}</td>`; }).join("")}</tr>`).join("")}</tbody></table>`
    : `<p class="dim">No rows in this period.</p>`;
  return `${head}<p class="rpt-note">${esc(t.method)}</p>${body}<p class="rpt-note">Source: ${esc(t.source)}</p>`;
}

export interface HtmlOpts { id: string; sha256: string; ledgerSeq: number; css: string | null }

/** The whole report as one HTML page: styles inline, no script, nothing fetched. */
export function reportHtml(d: ReportData, o: HtmlOpts): string {
  const css = (o.css ?? FALLBACK_CSS) + PRINT_CSS;
  const head = d.ledger_head;
  const entry = (seq: number) => `/v1/ledger?from=${Math.max(0, seq - 1)}&limit=1`;
  const meta: [string, string, string?][] = [
    ["Period", `${d.period.from} to ${d.period.to} (UTC, end exclusive)`],
    ["Generated", `${d.generated_at} by ${d.generated_by}`],
    ["Report", `${o.id}, sha256 ${o.sha256}`],
    ["Recorded in the ledger", `entry ${o.ledgerSeq} (reports.generated)`, entry(o.ledgerSeq)],
    ["Ledger head when generated", head ? `entry ${head.seq}, hash ${head.hash}` : "empty", head ? entry(head.seq) : undefined],
  ];
  const vol = d.volume;
  return `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Mithridate report ${esc(d.period.from.slice(0, 10))} to ${esc(d.period.to.slice(0, 10))}</title><style>${css}</style></head><body>
<h1>Mithridate: SOC report</h1>
<p class="dim">${esc(d.scope)}</p>
<div class="rpt-meta">${meta.map(([k, v, h]) => `<p><strong>${esc(k)}:</strong> <span class="mono">${h ? `<a href="${esc(h)}">${esc(v)}</a>` : esc(v)}</span></p>`).join("")}
<p><strong>Stored events in the period:</strong> <span class="mono">${esc(vol.events.toLocaleString("en-GB"))}</span>${vol.mean_per_day !== null ? ` (${esc(Math.round(vol.mean_per_day).toLocaleString("en-GB"))} per day on average${vol.peak_day ? `; busiest day ${esc(vol.peak_day)}, ${esc((vol.peak_per_day ?? 0).toLocaleString("en-GB"))}` : ""})` : ""}</p></div>
<p class="rpt-bound">Base-rate figures are upper bounds from lab data, not forecasts. They come from each rule's certificate holdout result and this service's measured event volume.</p>
${d.tables.map(tableHtml).join("\n")}
<p class="rpt-note">Links are paths on the service that produced this report; each opens the rule, certificate, transparency proof, case or ledger entry behind a number. Generating this report is itself a ledger entry.</p>
</body></html>
`;
}
