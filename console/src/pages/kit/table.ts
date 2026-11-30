/**
 * A data table in the console's existing markup (`<table class="grid">` or `class="entries"`). Columns say how to draw a cell;
 * a column with `sort` gets a header link that sets `?sort=<key>` (or `-<key>` for descending) in the hash route's query, so a
 * sorted view survives a reload. A row with `go` opens that route when it is clicked (the delegate in ui.ts handles `data-go`).
 */
import { esc } from "./text.ts";

export interface Column<R> {
  key: string;
  label: string;
  /** Inner HTML of the cell. Escape what you interpolate (`esc`). */
  cell(row: R): string;
  /** Extra attributes on the `<td>`, for example ` title="..."`. */
  attrs?(row: R): string;
  /** `num`, `mono`, `clip`, `dim`: becomes the cell's class. */
  cls?: string;
  /** Comparator for the column; its presence makes the header sortable. */
  sort?(a: R, b: R): number;
}

export interface TableOpts<R> {
  /** `grid` (default) or `entries`: the two table styles the console has. */
  cls?: "grid" | "entries";
  /** Opens this hash route when the row is clicked. */
  go?(row: R): string | null;
  /** Current sort, from the route's query (`?sort=ts` or `?sort=-ts`). */
  sort?: string | null;
  /** The route the header links point at, without a query (`#/alerts`). Needed for sortable columns. */
  base?: string;
  /** Query parameters to keep on the sort links (`status=open`). */
  keep?: URLSearchParams;
}

export function sortRows<R>(rows: R[], cols: Column<R>[], sort: string | null | undefined): R[] {
  if (!sort) return rows;
  const desc = sort.startsWith("-");
  const col = cols.find((c) => c.key === sort.replace(/^-/, ""));
  if (!col?.sort) return rows;
  const out = [...rows].sort(col.sort);
  return desc ? out.reverse() : out;
}

export function table<R>(rows: R[], cols: Column<R>[], o: TableOpts<R> = {}): string {
  const shown = sortRows(rows, cols, o.sort);
  const cur = (o.sort ?? "").replace(/^-/, "");
  const head = cols.map((c) => {
    if (!c.sort || !o.base) return `<th>${esc(c.label)}</th>`;
    const next = o.sort === c.key ? `-${c.key}` : c.key;
    const q = new URLSearchParams(o.keep ?? undefined);
    q.set("sort", next);
    return `<th${cur === c.key ? ` aria-sort="${o.sort!.startsWith("-") ? "descending" : "ascending"}"` : ""}><a href="${esc(o.base)}?${esc(q.toString())}" data-sort="${esc(c.key)}">${esc(c.label)}</a></th>`;
  }).join("");
  const body = shown.map((r) => {
    const go = o.go?.(r);
    return `<tr${go ? ` class="link" data-go="${esc(go)}"` : ""}>${cols.map((c) => `<td${c.cls ? ` class="${c.cls}"` : ""}${c.attrs?.(r) ?? ""}>${c.cell(r)}</td>`).join("")}</tr>`;
  }).join("");
  return `<table class="${o.cls ?? "grid"}"><thead><tr>${head}</tr></thead><tbody>${body}</tbody></table>`;
}
