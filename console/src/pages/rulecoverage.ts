/**
 * The rule page's links into the rule features: "Already covered by <rule>" or "New coverage" (GET /v1/rules/:id/algebra, shown only
 * while the algebra feature is active), the SIEM queries (#/exports/<id>) and the log proof (the transparency feature's "Verify proof"
 * sheet, opened by the data-tlog button). Each section appears only while its server feature is active.
 */
import { api, ApiError } from "../api.ts";
import { type Ctx, esc, tag } from "./ui.ts";

interface Cov { verdict?: string; covered_by?: { id: string; title: string }[]; error?: string; busy: boolean; at: number }
const cache = new Map<string, Cov>();

export const featureOn = (S: any, name: string): boolean => {
  const f = S?.status?.features as { name: string; state: string }[] | undefined;
  return !!f?.some((x) => x.name === name && x.state === "active");
};

/** Reads the verdict once per rule (the first answer can take a few seconds; the service caches it by rule text and ruleset). */
export function loadCoverage(ctx: Ctx, id: string) {
  if (!featureOn(ctx.S, "algebra")) return;
  const c = cache.get(id) ?? { busy: false, at: 0 };
  cache.set(id, c);
  if (c.busy || c.verdict || (c.error && Date.now() - c.at < 30_000)) return;
  c.busy = true;
  api(`/v1/rules/${encodeURIComponent(id)}/algebra`).then((d) => { c.verdict = d.verdict; c.covered_by = d.covered_by ?? []; c.error = undefined; })
    .catch((e) => { c.error = e instanceof ApiError ? e.message : "The service did not answer."; c.at = Date.now(); })
    .finally(() => { c.busy = false; ctx.schedule(); });
}

/** The one-line answer, linked to the full comparison. */
export function coverageLine(S: any, id: string): string {
  if (!featureOn(S, "algebra")) return "";
  const c = cache.get(id);
  const link = `<a href="#/algebra/${encodeURIComponent(id)}">Compare with the ruleset</a>`;
  if (!c || c.busy || (!c.verdict && !c.error)) return `<p class="dim">Comparing with the installed ruleset. ${link}</p>`;
  if (c.error) return `<p class="dim">${esc(c.error)} ${link}</p>`;
  if (c.verdict === "covered") return `<p>${tag("canary", "Covered")} Already covered by ${(c.covered_by ?? []).map((x) => esc(x.title)).join(" and ")}. ${link}</p>`;
  if (c.verdict === "new") return `<p>${tag("enforce", "New")} New coverage: it fires on an event no installed rule fires on. ${link}</p>`;
  return `<p>${tag("retired", "Undecided")} The solver could not decide. ${link}</p>`;
}

/** SIEM queries and the log proof, as links and one action; absent features leave no placeholder. */
export function exportLinks(S: any, id: string): string {
  const e = esc(id), u = encodeURIComponent(id);
  const q = featureOn(S, "exports")
    ? `<h3 class="sub">Queries for your SIEM</h3><p>Splunk, Elastic, Sentinel and Defender queries for this rule, with the parity check against its events. <a href="#/exports/${u}">Open the queries</a></p>` : "";
  const t = featureOn(S, "transparency")
    ? `<h3 class="sub">Transparency proof</h3><div class="actions" style="margin-top:0"><button class="btn" type="button" data-tlog="verify" data-rule="${e}">Verify proof</button></div><p class="note">Checks in this browser that this rule's certificate is in the cosigned log, against keys pinned on <a href="#/log">Log checkpoints</a>.</p>` : "";
  return q + t;
}
