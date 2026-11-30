/**
 * The template for a console page. Copy this folder to `pages/<name>/`, rename `example`, and fill it in. The page appears in the
 * sidebar for the roles in `nav.roles` when the server feature named in `feature` is active. This folder is registered only
 * when VITE_PAGES_EXAMPLE=1, and it uses only the kit (pages/kit), so it adds no markup or class of its own.
 */
import { api, ApiError } from "../../api.ts";
import type { Page } from "../ui.ts";
import { once, setHTML, head } from "../ui.ts";
import { esc, badge, bindFilterBar, emptyState, errorState, filterBar, loadingState, refusedState, table } from "../kit/index.ts";
import type { NavSpec } from "../registry.ts";

const state: { notes: { id: string; body: string; created_at: string }[] | null; error: ApiError | null; at: number } = { notes: null, error: null, at: 0 };

export const page: Page = {
  id: "example",
  title: "Example",
  render(root, ctx) {
    once(root, `${head("Example")}<div id="x-f"></div><div id="x-t"></div>`);
    if (Date.now() - state.at > 5000) {
      state.at = Date.now();
      api("/v1/example/notes", { as: ctx.actor }).then((r) => { state.notes = r.notes ?? []; state.error = null; ctx.schedule(); }).catch((e) => { state.error = e instanceof ApiError ? e : new ApiError(0, "error", "The service did not answer."); ctx.schedule(); });
    }
    setHTML("#x-f", filterBar("x-form", [{ key: "q", label: "Length", options: [["short", "Short"], ["long", "Long"]] }], ctx.query), root);
    bindFilterBar(root.querySelector<HTMLFormElement>("#x-form")!);
    const rows = (state.notes ?? []).filter((n) => !ctx.query.get("q") || (ctx.query.get("q") === "long") === n.body.length > 40);
    setHTML("#x-t", state.error ? (state.error.status ? refusedState(state.error) : errorState(state.error.message)) : !state.notes ? loadingState("notes") : !rows.length ? emptyState("No note yet.") : table(rows, [
      { key: "id", label: "Note", cls: "mono", cell: (n) => n.id },
      { key: "body", label: "Text", cell: (n) => `${badge("", n.body.length > 40 ? "long" : "short")} ${esc(n.body)}` },
      { key: "at", label: "Added", cell: (n) => n.created_at, sort: (a, b) => (a.created_at < b.created_at ? -1 : 1) },
    ], { base: "#/example", sort: ctx.query.get("sort"), keep: ctx.query }), root);
  },
};
export const routes = ["example"];
export const nav: NavSpec = { group: "Work", label: "Example", order: 99, roles: ["viewer", "analyst", "approver", "admin"] };
export const feature = "example";
