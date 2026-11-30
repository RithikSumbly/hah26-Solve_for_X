/** Sensors: every sensor key, what it has sent and from which hosts. Read from GET /v1/sensors. */
import { type Page, esc, fmt, count, once, setHTML, empty, ago, when, tag, NOT_YET } from "./ui.ts";
import { table } from "./kit/table.ts";

/** Silent: an active sensor key with no event received in this many minutes. The console's rule, stated on the page. */
export const SILENT_MIN = 15;
const stateOf = (s: any): string => (s.revoked_at ? "revoked" : !s.active ? "expired" : !s.last_seen_at || Date.now() - Date.parse(s.last_seen_at) > SILENT_MIN * 60_000 ? "silent" : "healthy");

export const sensors: Page = {
  id: "sensors",
  title: "Sensors",
  render(root, ctx) {
    const d = ctx.S.sensors;
    once(root, `<header class="page-head"><h1 id="s-h">Sensors</h1></header><div id="s-body"></div>`);
    const h = root.querySelector<HTMLElement>("#s-h")!;
    if (!d) { setHTML("#s-body", `<p class="dim">Reading sensors from the service.</p>`, root); return; }
    if (d.unavailable) { setHTML("#s-body", empty(d.status === 404 ? NOT_YET : `The service refused: ${d.message}`), root); return; }
    const list = (d.sensors ?? []) as any[];
    if (!list.length) { setHTML("#s-body", empty("No sensor keys exist yet. Create one with the service's keys command."), root); return; }
    const silent = list.filter((s) => stateOf(s) === "silent");
    const t = silent.length ? `${count(silent.length, "sensor")} ${silent.length === 1 ? "has" : "have"} gone silent.` : `${count(list.filter((s) => stateOf(s) === "healthy").length, "sensor")} sending.`;
    if (h.textContent !== t) h.textContent = t;
    const open = ctx.query.get("sensor");
    setHTML("#s-body", `<div class="figs">
      <div class="fig"><span class="fig-n num">${fmt(d.total ?? list.length)}</span><span class="fig-l">Sensor keys</span><span class="fig-w">${fmt(d.active ?? 0)} active.</span></div>
      <div class="fig"><span class="fig-n num">${fmt(list.reduce((a, s) => a + Number(s.events_ingested ?? 0), 0))}</span><span class="fig-l">Events ingested</span><span class="fig-w">Across every sensor key.</span></div>
      <div class="fig"><span class="fig-n num">${fmt(new Set(list.flatMap((s) => ((s.hosts ?? []) as any[]).map((h) => String(h.host)))).size)}${list.some((s) => Number(s.hosts_seen ?? 0) > (s.hosts ?? []).length) ? "+" : ""}</span><span class="fig-l">Hosts seen</span><span class="fig-w">Distinct hosts in each key's recent events, a host two sensors report counted once.</span></div></div>
      <table class="grid"><thead><tr><th>Sensor</th><th>Key</th><th>State</th><th>Events</th><th>Hosts</th><th>Last event</th><th>Last request</th><th>Created</th></tr></thead><tbody>${list.map((s) => `
        <tr class="link" data-go="${open === s.ref ? "#/sensors" : `#/sensors?sensor=${esc(s.ref)}`}"><td><a href="${open === s.ref ? "#/sensors" : `#/sensors?sensor=${esc(s.ref)}`}" data-sensor="${esc(s.ref)}" aria-expanded="${open === s.ref}">${esc(s.label)}</a></td><td class="mono">${esc(s.ref)}</td>
        <td>${tag(stateOf(s) === "healthy" ? "enforce" : "", stateOf(s))}</td>
        <td class="num">${fmt(s.events_ingested ?? 0)}</td><td class="num">${fmt(s.hosts_seen ?? 0)}</td>
        <td title="${esc(s.last_seen_at ?? "")}">${s.last_seen_at ? esc(ago(s.last_seen_at)) : `<span class="faint">None yet</span>`}</td>
        <td title="${esc(s.last_used_at ?? "")}">${s.last_used_at ? esc(ago(s.last_used_at)) : `<span class="faint">Not recorded</span>`}</td>
        <td>${esc(when(s.created_at))}</td></tr>
        ${open === s.ref ? `<tr><td colspan="8"><div class="hosts">${(s.hosts ?? []).length ? table(s.hosts as any[], [
            { key: "host", label: "Host", cls: "mono", cell: (h) => esc(h.host) },
            { key: "events", label: "Events", cls: "num", cell: (h) => fmt(h.events) },
            { key: "last", label: "Last event", cell: (h) => esc(ago(h.last_seen_at)) },
          ])+`
          <p class="note">From this key's newest ${fmt(s.hosts_window_events ?? 0)} events.</p>` : `<p class="dim">${count(0, "host")} seen in this key's events.</p>`}</div></td></tr>` : ""}`).join("")}</tbody></table>
        <p class="note">Healthy means an event arrived in the last ${SILENT_MIN} min. The last event is shown apart from the last request, because a sensor can keep calling while sending nothing. The ${SILENT_MIN} min limit is this console's rule; the service reports times, not a state. Read ${esc(ago(d.generated_at))}.</p>`, root);
  },
};
