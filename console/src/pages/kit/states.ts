/**
 * The four states of any block of data, in one voice: say what happened, and who can fix it. Nothing here invents a number.
 * Markup is what the pages already used (`.empty` with the drop, and a dim paragraph).
 */
import { esc } from "./text.ts";

export const NOT_YET = "Not available from this service yet.";

export function emptyState(text: string): string {
  return `<div class="empty"><span class="drop" aria-hidden="true"></span><p>${esc(text)}</p></div>`;
}
/** "Reading sensors from the service." */
export const loadingState = (what: string) => `<p class="dim">Reading ${esc(what)} from the service.</p>`;
/** The service did not answer, or answered with something unreadable. */
export const errorState = (text: string) => `<p class="dim">${esc(text)}</p>`;
/** A 403 or 409 in the service's own words (who may do it is in the message). A 404 means the feature is not on this service. */
export const refusedState = (e: { status?: number; message?: string } | null | undefined) =>
  emptyState(e?.status === 404 ? NOT_YET : `The service refused: ${e?.message ?? "no reason given"}`);

/** The right block for a `useResource` state: loading, the service's refusal, an error, or `draw(data)`. */
export function resourceState<T>(r: { state: string; data?: T; error?: { status?: number; message?: string } }, what: string, draw: (data: T) => string): string {
  if (r.state === "ready") return draw(r.data as T);
  if (r.state === "refused") return refusedState(r.error);
  if (r.state === "error") return errorState(r.error?.message ?? "The service did not answer.");
  return loadingState(what);
}
