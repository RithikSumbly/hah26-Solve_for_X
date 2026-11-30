/**
 * Filters backed by the route's query string, so `#/alerts?status=open` survives a reload and the back button. The markup is
 * the console's own `.filters` form. `filterBar` draws it; `bindFilterBar` writes a change back into the hash once per build.
 */
import { esc } from "./text.ts";

export interface Filter {
  key: string;
  label: string;
  options: [value: string, label: string][];
  /** The first option's text, for "no filter" (default `Any <label>`). */
  any?: string;
}

export function filterBar(id: string, filters: Filter[], query: URLSearchParams, extra = ""): string {
  return `<form class="filters" id="${esc(id)}" aria-label="Filters">${filters.map((f) =>
    `<select name="${esc(f.key)}" aria-label="${esc(f.label)}"><option value="">${esc(f.any ?? `Any ${f.label.toLowerCase()}`)}</option>${f.options.map(([v, l]) => `<option value="${esc(v)}"${query.get(f.key) === v ? " selected" : ""}>${esc(l)}</option>`).join("")}</select>`).join("")}${extra}</form>`;
}

/** Call once after the form is in the page: a change rewrites the hash's query (the route's other parts are kept). */
export function bindFilterBar(form: HTMLFormElement): void {
  if (form.dataset.bound) return;
  form.dataset.bound = "1";
  form.addEventListener("submit", (e) => e.preventDefault());
  form.addEventListener("change", () => {
    const [path = "", qs = ""] = location.hash.split("?");
    const q = new URLSearchParams(qs);
    for (const el of Array.from(form.elements) as HTMLSelectElement[]) {
      if (!el.name) continue;
      if (el.value) q.set(el.name, el.value); else q.delete(el.name);
    }
    const s = q.toString();
    location.hash = s ? `${path}?${s}` : path;
  });
}
