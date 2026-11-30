/**
 * Events: what the sensors sent, newest first, with how each was judged. Events are telemetry, not a queue: the
 * queue is Incidents. An analyst can pick events here and hand them in as an incident. Findings (injection,
 * analysis, ingest, integrity) are the second tab.
 */
import { api, ApiError, type PersonId } from "../api.ts";
import { type Ctx, type Page, esc, fmt, count, once, setHTML, head, tabs, empty, ago, dispWord, eventOf, basename, tag, personOf } from "./ui.ts";

const TABS: [string, string][] = [["events", "Events"], ["findings", "Findings"]];
const E = { disp: "", host: "", image: "", text: "", since: "", rows: [] as any[], older: [] as any[], more: false, busy: false, at: 0, error: "", picked: new Set<string>(), said: "", saidRefused: false };

async function load(ctx: Ctx, more = false) {
  if (E.busy) return;
  E.busy = true;
  try {
    const before = more ? (E.older[E.older.length - 1] ?? E.rows[E.rows.length - 1])?.cursor : 0;
    const qs = new URLSearchParams({ limit: "50" });
    if (E.disp) qs.set("disposition", E.disp);
    if (E.host) qs.set("host", E.host);
    if (E.image) qs.set("image", E.image);
    if (E.text) qs.set("text", E.text);
    if (E.since) qs.set("since", new Date(Date.now() - Number(E.since) * 1000).toISOString());
    if (before) qs.set("before", String(before));
    const r = await api(`/v1/events?${qs}`);
    const evs = (r.events ?? []) as any[];
    if (more) E.older.push(...evs); else { E.rows = evs; if (!E.older.length) E.more = evs.length === 50; }
    if (more) E.more = evs.length === 50;
    E.error = "";
  } catch (e) { E.error = e instanceof ApiError ? e.message : "The service did not answer."; }
  E.busy = false; E.at = Date.now();
  ctx.schedule();
}

function eventsTab(root: HTMLElement, ctx: Ctx) {
  const S = ctx.S;
  const me = S.people.find((p: any) => p.id === ctx.actor);
  const canReport = /^(analyst|approver|admin)$/.test(me?.role ?? "");
  const built = once(root.querySelector<HTMLElement>("#e-body")!, `<div id="e-report"></div>
    <form class="filters" id="e-f" aria-label="Filter events">
      <select name="disp" aria-label="Disposition"><option value="">Any disposition</option><option value="self">Self</option><option value="known">Known</option><option value="novel">Foreign</option><option value="novel_deferred">Foreign, waiting</option><option value="quarantined">Held</option></select>
      <input name="host" type="search" placeholder="Host" aria-label="Host contains" autocomplete="off" />
      <input name="image" type="search" placeholder="Program" aria-label="Program contains" autocomplete="off" />
      <input name="q" type="search" placeholder="Anything in the event, such as a command line" aria-label="Event contains" autocomplete="off" />
      <select name="since" aria-label="Time"><option value="">Any time</option><option value="3600">Last hour</option><option value="86400">Last 24 hours</option><option value="604800">Last 7 days</option></select>
      <span class="faint" id="e-n"></span></form>
    <div id="e-t"></div>`);
  const f = root.querySelector<HTMLFormElement>("#e-f")!;
  if (built) {
    const el = (n: string) => f.elements.namedItem(n) as HTMLInputElement | HTMLSelectElement;
    el("disp").value = E.disp; el("host").value = E.host; el("image").value = E.image; el("q").value = E.text; el("since").value = E.since;
    let timer = 0;
    // The service does the filtering (disposition, host, program, text, time); typing waits a moment so it is asked once, not per key.
    const apply = () => {
      const next = { disp: el("disp").value, host: el("host").value.trim(), image: el("image").value.trim(), text: el("q").value.trim(), since: el("since").value };
      if (next.disp === E.disp && next.host === E.host && next.image === E.image && next.text === E.text && next.since === E.since) return;
      Object.assign(E, next); E.rows = []; E.older = []; E.more = false; E.at = 0; void load(ctx);
    };
    f.addEventListener("input", () => { clearTimeout(timer); timer = window.setTimeout(apply, 300); ctx.schedule(); });
    f.addEventListener("submit", (e) => e.preventDefault());
  }
  if (Date.now() - E.at > 3000 && !E.busy) void load(ctx);
  const all = [...E.rows, ...E.older];
  const rows = all;
  setHTML("#e-n", `${count(rows.length, "event")} shown, ${fmt(S.summary?.events?.total ?? S.eventCursor ?? 0)} analysed in all`, root);
  const reporting = ctx.query.get("report") === "1";
  setHTML("#e-report", `<div class="reportbar ${reporting ? "on" : ""}"><div><b>Report an incident.</b> Pick the events a rule should be bred against, give the reason, and hand them in. The engine breeds, tests and releases a rule to shadow; nothing alerts and a person decides each next step.</div>
    <div class="form"><label class="wide">Reason, recorded in the signed ledger<textarea name="report-reason" rows="2" placeholder="What you saw that no rule caught"></textarea></label></div>
    <div class="actions"><button class="btn gold" type="button" data-report ${canReport && E.picked.size ? "" : "disabled"} ${canReport ? "" : 'aria-describedby="rp-hint"'}>${E.picked.size ? `Hand in ${fmt(E.picked.size)} event${E.picked.size === 1 ? "" : "s"} as ${esc(me?.label ?? S.actor)}` : "Pick events below to hand in"}</button>${canReport ? "" : `<p class="hold-hint" id="rp-hint">${esc(me?.label ?? "This person")} is ${/^[aeiou]/i.test(me?.role ?? "") ? "an" : "a"} ${esc(me?.role ?? "viewer")}. Handing in an incident needs an analyst or above.</p>`}</div>
    ${E.said ? `<p class="voice ${E.saidRefused ? "refused" : ""}" role="status">${E.said}</p>` : ""}</div>`, root);
  setHTML("#e-t", E.error ? `<p class="dim">${esc(E.error)}</p>` : !all.length ? (E.busy || !E.at ? `<p class="dim">Reading events.</p>` : empty("No event matches. Events arrive when a sensor sends them.")) : `<table class="grid"><thead><tr>${canReport ? `<th><span class="sr">Pick</span></th>` : ""}<th>Event</th><th>Received</th><th>Disposition</th><th>Program</th><th>Host</th><th>Command line</th><th>Response</th></tr></thead><tbody>${rows.map((e) => {
    const x = eventOf(e.id, ctx)?.event ?? {};
    return `<tr>${canReport ? `<td><input type="checkbox" name="pick" value="${esc(e.id)}" data-pick="${esc(e.id)}" aria-label="Pick event ${esc(e.id)}" ${E.picked.has(e.id) ? "checked" : ""} /></td>` : ""}<td class="mono">${esc(e.id)}</td><td title="${esc(e.received_at)}">${esc(ago(e.received_at))}</td><td>${tag(e.disposition === "novel" || e.disposition === "novel_deferred" ? "foreign" : "", dispWord(e.disposition))}</td><td class="mono">${esc(basename(x.Image ?? ""))}</td><td class="mono">${esc(x.Computer ?? "")}</td><td class="mono clip" title="${esc(x.CommandLine ?? "")}">${esc(x.CommandLine ?? "")}</td><td>${e.response_id ? `<a class="mono" href="#/incidents/${esc(e.response_id)}">${esc(e.response_id)}</a>` : `<span class="faint">None</span>`}</td></tr>`;
  }).join("")}</tbody></table>${E.more ? `<div class="actions"><button class="btn" type="button" data-older>Show older events</button></div>` : ""}<p class="note">The service filters by disposition, host, program, text and time (text, host and program match the newest 50,000 events, case-insensitively).</p>`, root);
}

function findingsTab(root: HTMLElement, ctx: Ctx) {
  const S = ctx.S;
  once(root.querySelector<HTMLElement>("#e-body")!, `<form class="filters" id="f-f"><select name="kind" aria-label="Kind"><option value="">Any kind</option></select><span class="faint" id="f-n"></span></form><div id="f-t"></div>`);
  const f = root.querySelector<HTMLFormElement>("#f-f")!;
  const all: any[] = [...(S.findings ?? [])].reverse();
  const sel = f.elements.namedItem("kind") as HTMLSelectElement;
  const kinds = [...new Set(all.map((x) => String(x.kind)))].sort();
  const h = `<option value="">Any kind</option>${kinds.map((k) => `<option value="${esc(k)}">${esc(k)}</option>`).join("")}`;
  if (sel.dataset.opts !== h) { const keep = sel.value; sel.dataset.opts = h; sel.innerHTML = h; sel.value = keep; f.addEventListener("input", () => ctx.schedule()); }
  const rows = all.filter((x) => !sel.value || x.kind === sel.value).slice(0, 100);
  setHTML("#f-n", `${count(rows.length, "finding")}`, root);
  setHTML("#f-t", rows.length ? `<table class="entries"><thead><tr><th>Time</th><th>Kind</th><th>Pattern</th><th>Where</th><th>Detail</th></tr></thead><tbody>${rows.map((x) => `<tr><td class="mono" title="${esc(x.ts)}">${esc(ago(x.ts))}</td><td>${esc(x.kind)}</td><td class="mono">${esc(x.pattern ?? "")}</td><td class="mono">${esc(x.rule_id ?? x.event_id ?? x.response_id ?? "")}</td><td class="dim small">${esc(typeof x.detail === "string" ? x.detail : x.excerpt ?? (x.detail ? JSON.stringify(x.detail).slice(0, 220) : ""))}</td></tr>`).join("")}</tbody></table>`
    : `<p class="quiet">No findings. No injection attempts, no events over budget, no cut or repaired fields.</p>`, root);
}

document.addEventListener("click", (e) => {
  const t = e.target as HTMLElement;
  const S = (window as any).__mithridate?.S;
  if (!S) return;
  const pick = t.closest<HTMLInputElement>("input[data-pick]");
  if (pick) { if (pick.checked) E.picked.add(pick.dataset.pick!); else E.picked.delete(pick.dataset.pick!); (window as any).__mithridate.schedule(); return; }
  if (t.closest("[data-older]")) { void load({ schedule: (window as any).__mithridate.schedule } as Ctx, true); return; }
  const rp = t.closest<HTMLButtonElement>("button[data-report]");
  if (rp) {
    const reason = document.querySelector<HTMLTextAreaElement>('[name="report-reason"]')?.value.trim() ?? "";
    const me = S.people.find((p: any) => p.id === S.actor);
    const schedule = (window as any).__mithridate.schedule as () => void;
    rp.disabled = true;
    api("/v1/responses", { as: S.actor as PersonId, method: "POST", body: { event_ids: [...E.picked], reason } }).then((v) => {
      E.picked.clear();
      location.hash = `#/incidents/${encodeURIComponent(v.response_id ?? v.id)}`;
    }).catch((err) => {
      E.said = esc(err instanceof ApiError ? `Refused for ${me?.label ?? personOf(S.actor)}. ${err.message}` : "The service did not answer. Nothing was handed in."); E.saidRefused = true;
    }).finally(() => { rp.disabled = false; schedule(); });
  }
});

export const events: Page = {
  id: "events",
  title: "Events",
  enter() { E.said = ""; E.at = 0; },
  render(root, ctx) {
    const S = ctx.S;
    const t = ctx.query.get("tab") === "findings" ? "findings" : "events";
    if (root.dataset.tab !== t) { root.dataset.tab = t; root.innerHTML = `<header class="page-head"><h1 id="e-h"></h1></header>${tabs("#/events", TABS, t)}<div id="e-body"></div>`; }
    const sd = S.summary?.events?.by_disposition;
    const fo = sd ? Number(sd.novel ?? 0) + Number(sd.novel_deferred ?? 0) : null;
    const title = t === "findings" ? (S.findings?.length ? `${count(S.findings.length, "finding")}.` : "No findings.") : sd ? `${fmt(S.summary.events.total)} events. ${fmt(fo!)} foreign.` : "Events";
    const h = root.querySelector<HTMLElement>("#e-h")!;
    if (h.textContent !== title) h.textContent = title;
    if (t === "events") eventsTab(root, ctx); else findingsTab(root, ctx);
    void head;
  },
};
