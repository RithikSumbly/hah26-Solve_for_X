/** The report model: a list of tables, each cell a value or a value with the link to its source. Pure; CSV, HTML and the console all read it. */
export type CellValue = string | number | null;
export type Cell = CellValue | { v: CellValue; href: string };
export interface Table {
  id: string;
  title: string;
  /** One line: how the figures are computed. */
  method: string;
  /** What the rows come from (a route or a table), so a reader can find them. */
  source: string;
  columns: string[];
  rows: Cell[][];
  /** Set when the feature behind this table is not running; there are no rows and nothing is invented. */
  unavailable?: string;
}
export interface Volume { events: number; days: number; mean_per_day: number | null; peak_day: string | null; peak_per_day: number | null }
export interface ReportData {
  schema: "mithridate.report/1";
  period: { from: string; to: string };
  generated_at: string;
  generated_by: string;
  ledger_head: { seq: number; hash: string } | null;
  scope: string;
  volume: Volume;
  tables: Table[];
}
export const val = (c: Cell): CellValue => (c !== null && typeof c === "object" ? c.v : c);
export const link = (v: CellValue, href: string): Cell => ({ v, href });
export const SCOPE = "The engine reads Sysmon process-creation events (event id 1) only. Every figure here is about that scope; nothing in this report speaks for other event types.";
