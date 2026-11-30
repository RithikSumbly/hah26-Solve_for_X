import { esc } from "./text.ts";

/** One CSV cell: quoted when it holds a comma, quote, or line break; a leading = + - @ is prefixed so a spreadsheet never runs it as a formula. */
export function csvCell(v: unknown): string {
  let s = String(v ?? "");
  if (/^[=+\-@\t\r]/.test(s)) s = `'${s}`;
  return /[",\n\r]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
}
export const toCsv = (head: string[], rows: unknown[][]): string => [head, ...rows].map((r) => r.map(csvCell).join(",")).join("\n") + "\n";

/** A button that downloads the rows as CSV. The page's click handler reads `data-csv` and calls `download` (ui.ts). */
export const csvLink = (name: string, label = "Download CSV") => `<button class="btn" type="button" data-csv="${esc(name)}">${esc(label)}</button>`;
