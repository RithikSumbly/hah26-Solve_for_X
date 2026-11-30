/**
 * Integrations: what the service sends out and takes in. The webhook's state comes from the service's settings and
 * status; the delivery history and the test delivery come from the webhooks feature (GET /v1/webhooks/deliveries and
 * POST /v1/webhooks/test); SIEM exports and transparency proofs are marked as coming until the service returns them.
 */
import { api, ApiError, useResource, type Resource } from "../api.ts";
import { type Page, esc, fmt, once, setHTML, empty, ago, agoEl, when } from "./ui.ts";
import { badge, resourceState, table } from "./kit/index.ts";

interface Delivery { id: string; kind: string; created_at: string; attempts: number; state: string; last_status: number | null; next_attempt_at: string | null }
interface Deliveries { deliveries: Delivery[]; enabled: boolean; next_cursor: string | null }
let res: Resource<Deliveries> | null = null;
/** The last answer to "Send a test delivery", in the service's words. */
const T = { said: "", refused: false, busy: false };
const stateTag = (s: string) => badge(s === "delivered" ? "enforce" : s === "failed" ? "foreign" : s === "dropped" ? "retired" : "canary", s);

/** The kinds the service enqueues for a webhook, grouped, as written in server/src/service.ts. */
const KINDS: [string, string[]][] = [
  ["Rules", ["rule.created", "rule.promoted", "rule.hit", "rule.pinned", "rule.unpinned", "rule.paused", "rule.resumed", "rule.rolled_back", "rule.retired"]],
  ["People", ["approval.issued", "response.reported", "response.failed"]],
  ["Integrity", ["integrity.mismatch", "integrity.restored", "ledger.checkpoint", "injection.found", "analysis.held", "ingest.repaired"]],
  ["Service", ["storage.warning", "storage.full", "events.deferred", "events.backlog", "events.requeued", "webhooks.test"]],
];

export const integrations: Page = {
  id: "integrations",
  title: "Integrations",
  enter(ctx) {
    res?.stop();
    res = useResource<Deliveries>("/v1/webhooks/deliveries?limit=50", { every: 4000, onChange: ctx.schedule });
  },
  render(root, ctx) {
    const S = ctx.S;
    once(root, `<header class="page-head"><h1 id="n-h">Integrations</h1></header>
      <section class="block"><h2>Alerts out: webhook</h2><div id="n-hook"></div></section>
      <section class="block"><h2>Delivery history</h2><div id="n-test"></div><div id="n-del"></div></section>
      <section class="block"><h2>Rules out: SIEM exports and transparency proofs</h2><div id="n-siem"></div></section>
      <section class="block"><h2>Data in</h2><div id="n-in"></div></section>`);
    const w = S.settings && !S.settings.unavailable ? S.settings.webhook : null;
    const st = S.status?.webhook;
    const on = w ? !!w.enabled : st != null && st !== "off";
    const h = root.querySelector<HTMLElement>("#n-h")!;
    const title = !S.status && !S.settings ? "Integrations" : on ? "Webhook on." : "Signed webhooks for alerts.";
    if (h.textContent !== title) h.textContent = title;
    setHTML("#n-hook", `<dl class="facts wide">
      <dt>State</dt><dd>${on ? "On" : document.getElementById("sandbox-banner") ? "Off here: the public sandbox makes no outbound calls" : "Off"}${st && st !== "off" ? `, ${esc(typeof st === "string" ? st : JSON.stringify(st))}` : ""}</dd>
      ${w ? `<dt>Delivery</dt><dd class="mono">${fmt(w.concurrency ?? 0)} at a time, up to ${fmt(w.max_attempts ?? 0)} attempts, at most ${fmt(w.max_pending ?? 0)} pending</dd>` : ""}
      <dt>Address and secret</dt><dd>Never shown. Set them in the service's environment.</dd></dl>
      <p class="note">When on, each event below is queued in the same transaction that caused it, so a delivery is never lost to a crash. Each body is signed with the webhook secret.</p>
      <div class="kinds">${KINDS.map(([g, ks]) => `<div><h3 class="sub">${esc(g)}</h3><ul class="mono">${ks.map((k) => `<li>${esc(k)}</li>`).join("")}</ul></div>`).join("")}</div>`, root);
    const me = S.people.find((p: any) => p.id === ctx.actor);
    const canTest = /^(analyst|approver|admin)$/.test(me?.role ?? "");
    const r = res?.get() ?? { state: "loading" as const };
    const enabled = r.state === "ready" ? r.data.enabled : on;
    const why = !canTest ? `${me?.label ?? "This person"} is ${/^[aeiou]/i.test(me?.role ?? "") ? "an" : "a"} ${me?.role ?? "viewer"}. Sending a test delivery needs an analyst or above.` : !enabled ? `${document.getElementById("sandbox-banner") ? "The public sandbox makes no outbound calls, so test deliveries are off here." : "Delivery starts once a webhook address and secret are set in the service environment."}` : "";
    setHTML("#n-test", `<div class="actions"><button class="btn" type="button" data-test-hook ${why || T.busy ? "disabled" : ""}${why ? ' aria-describedby="n-test-hint"' : ""}>${T.busy ? "Sending" : "Send a test delivery"}</button>${why ? `<p class="hold-hint" id="n-test-hint">${esc(why)}</p>` : ""}</div>${T.said ? `<p class="voice ${T.refused ? "refused" : ""}" role="status">${esc(T.said)}</p>` : ""}`, root);
    setHTML("#n-del", resourceState(r, "deliveries", (d) => d.deliveries.length
      ? table(d.deliveries, [
        { key: "id", label: "Delivery", cls: "mono", cell: (x) => esc(x.id) },
        { key: "kind", label: "Kind", cls: "mono", cell: (x) => esc(x.kind) },
        { key: "state", label: "State", cell: (x) => stateTag(x.state) },
        { key: "attempts", label: "Attempts", cls: "num", cell: (x) => fmt(x.attempts) },
        { key: "last", label: "Last answer", cls: "num", cell: (x) => (x.last_status == null ? `<span class="faint">None yet</span>` : fmt(x.last_status)) },
        { key: "next", label: "Next attempt", attrs: (x) => (x.next_attempt_at ? ` title="${esc(x.next_attempt_at)}"` : ""), cell: (x) => (x.next_attempt_at ? `<span data-until="${esc(x.next_attempt_at)}"></span>` : `<span class="faint">None</span>`) },
        { key: "created", label: "Queued", attrs: (x) => ` title="${esc(when(x.created_at))}"`, cell: (x) => agoEl(x.created_at) },
      ]) + `<p class="note">${fmt(d.deliveries.length)} newest deliveries. Bodies, the address and the secret are never listed. A delivery the receiver keeps refusing stays pending and is retried with growing delays until the service marks it failed.${d.next_cursor ? " Older ones exist." : ""}</p>`
      : empty(d.enabled ? "Nothing has been queued yet. A delivery is queued when a rule changes, an approval is issued, or an integrity check fires." : "Nothing queued. No webhook is configured.")), root);
    if (!root.dataset.testBound) {
      root.dataset.testBound = "1";
      root.addEventListener("click", (e) => {
        const b = (e.target as Element).closest<HTMLButtonElement>("button[data-test-hook]");
        if (!b || b.disabled) return;
        T.busy = true; T.said = ""; ctx.schedule();
        api<{ delivery_id: string }>("/v1/webhooks/test", { as: ctx.actor, method: "POST", body: { reason: "Sent from the console" } })
          .then((v) => { T.said = `Test delivery ${v.delivery_id} queued as ${ctx.S.people.find((p: any) => p.id === ctx.actor)?.label ?? ctx.actor}. It appears below once the service has tried it.`; T.refused = false; res?.refresh(); })
          .catch((err) => { T.said = err instanceof ApiError ? err.message : "The service did not answer. Nothing was sent."; T.refused = true; })
          .finally(() => { T.busy = false; ctx.schedule(); });
      });
    }
    setHTML("#n-siem", `<ul class="rows plain"><li><div><b>Sigma</b><span class="dim"> Every rule exports as Sigma YAML and as an ADS write-up, from its page, today.</span></div><a class="btn" href="#/detections">Open Detections</a></li></ul>
      ${empty("Not available from this service yet.")}<p class="note">Splunk, Elastic and Sentinel queries converted from a rule would be <span class="mono">GET /v1/rules/{id}/export?target=splunk|elastic|sentinel</span> returning <span class="mono">{ target, query, rule_sha256 }</span>. The inclusion proof and signed checkpoint of a certificate in a transparency log would be <span class="mono">GET /v1/certificates/{id}/proof</span> returning <span class="mono">{ leaf_index, tree_size, audit_path, checkpoint }</span>. Neither is wired into this service yet.</p>`, root);
    const sen = S.sensors && !S.sensors.unavailable ? S.sensors : null;
    setHTML("#n-in", `<p>Events arrive from sensor keys, each with its own key and its own host list. ${sen ? `<a href="#/sensors">${fmt(sen.active ?? 0)} of ${fmt(sen.total ?? 0)} sensor keys are active.</a>` : `<a href="#/sensors">Open Sensors.</a>`}</p>`, root);
  },
};
