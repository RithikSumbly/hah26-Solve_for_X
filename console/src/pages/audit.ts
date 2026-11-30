/**
 * Audit: the signed, hash-chained ledger, its checkpoints, and integrity (what is held and why). The ledger cannot
 * be switched off. Kind, actor, target and time are filters of the service (GET /v1/ledger); with none set the page shows the newest entries.
 */
import { api, ApiError } from "../api.ts";
import { type Ctx, type Page, esc, fmt, count, once, setHTML, head, tabs, empty, when, ago, short, personOf, cap } from "./ui.ts";
import { integrityItems } from "./shared.ts";
import { behaviourOf } from "./shared.ts";
import { table } from "./kit/table.ts";

const time = (iso: string) => (iso ? new Date(iso).toLocaleTimeString("en-GB", { hour12: false }) : "");
const sentence = (s: string) => { const t = cap(String(s ?? "").trim()); return /[.!?]$/.test(t) ? t : `${t}.`; };

/** A ledger entry as one line, from what the entry records. Returns escaped HTML. */
export function ledgerSentence(e: any): string {
  const d = e.data ?? {};
  const who = esc(personOf(d.actor ?? "service"));
  const tgt = d.target ? ` <span class="mono">${esc(d.target)}</span>` : "";
  switch (e.kind) {
    case "rule.promote": return `${who} moved${tgt} to ${esc(d.to ?? "a new ring")}`;
    case "rule.created": return `${who} created${tgt}`;
    case "response.reported": return `${who} handed in an incident`;
    case "response.open": return `${who} opened a response`;
    case "response.complete": return `Response complete, ${esc(d.verdict ?? "")}`;
    case "retrohunt.complete": return `Retrohunt complete${tgt}`;
    default: return `${who} <span class="dim">${esc(e.kind)}</span>${tgt}`;
  }
}

/** Kinds that change what is allowed to run, or who has decided: the filter an auditor starts with. */
const SECURITY = /^(rule\.(promote|rollback|restore|pin|pause|retire)|approval\.|ledger\.|integrity\.|service\.(migration|break))/;

const TABS: [string, string][] = [["ledger", "Ledger"], ["checkpoints", "Checkpoints"], ["integrity", "Integrity"], ["searches", "Searches run"]];
let checkpoints: { list?: any; error?: string; at: number } = { at: 0 };

function loadCheckpoints(ctx: Ctx) {
  if (Date.now() - checkpoints.at < 4000) return;
  checkpoints.at = Date.now();
  api("/v1/ledger/checkpoints").then((v) => { checkpoints = { list: v, at: Date.now() }; ctx.schedule(); })
    .catch((e) => { checkpoints = { error: e instanceof ApiError ? e.message : "The service did not answer.", at: Date.now() }; ctx.schedule(); });
}

/** Searches run (the hunts feature's record: who, when, the query's hash, the counts). Admins and people tagged auditor; others are told so. */
let searchLog: { list?: any[]; error?: string; refused?: boolean; at: number; person: string } = { at: 0, person: "" };
function loadSearchLog(ctx: Ctx, person: string) {
  if (searchLog.person === person && Date.now() - searchLog.at < 4000) return;
  searchLog.at = Date.now(); searchLog.person = person;
  api(`/v1/search/log?limit=100${person ? `&person=${encodeURIComponent(person)}` : ""}`)
    .then((v) => { searchLog = { list: v.searches ?? [], at: Date.now(), person }; ctx.schedule(); })
    .catch((e) => { searchLog = { error: e instanceof ApiError ? e.message : "The service did not answer.", refused: e instanceof ApiError && e.status === 403, at: Date.now(), person }; ctx.schedule(); });
}

function searchesTab(root: HTMLElement, ctx: Ctx) {
  once(root.querySelector<HTMLElement>("#a-body")!, `<p>Every search made on the Hunts page is recorded here: who searched, when, a hash of the query (the query itself is not kept, so the same query can be recognised but not read), the time range searched and the counts. Kept 90 days.</p>
    <form class="filters" id="s-f" aria-label="Filter the searches"><input name="person" type="search" placeholder="Person (exact)" aria-label="Person" autocomplete="off" /><span class="faint" id="s-n"></span></form><div id="s-t"></div>`);
  const f = root.querySelector<HTMLFormElement>("#s-f")!;
  if (!f.dataset.bound) { f.dataset.bound = "1"; f.addEventListener("input", () => ctx.schedule()); f.addEventListener("submit", (e) => e.preventDefault()); }
  const person = (f.elements.namedItem("person") as HTMLInputElement).value.trim();
  loadSearchLog(ctx, person);
  const c = searchLog;
  if (c.error) { setHTML("#s-t", `<p class="dim">${esc(c.error)}</p>`, root); setHTML("#s-n", "", root); return; }
  if (!c.list) { setHTML("#s-t", `<p class="dim">Reading the searches.</p>`, root); return; }
  setHTML("#s-n", count(c.list.length, "search", "searches"), root);
  setHTML("#s-t", c.list.length ? table(c.list, [
    { key: "at", label: "When", attrs: (x: any) => ` title="${esc(x.at)}"`, cell: (x: any) => esc(when(x.at)) },
    { key: "person", label: "Who", cell: (x: any) => esc(personOf(x.person)) },
    { key: "query_hash", label: "Query hash", cls: "mono", cell: (x: any) => esc(short(x.query_hash, 16)) },
    { key: "range", label: "Range searched", cls: "mono", cell: (x: any) => `${esc(x.from.slice(0, 16))} to ${esc(x.to.slice(0, 16))}` },
    { key: "scanned", label: "Scanned", cls: "mono", cell: (x: any) => fmt(x.scanned) },
    { key: "matched", label: "Matched", cls: "mono", cell: (x: any) => (x.matched === null ? "n/a" : fmt(x.matched)) },
  ], { cls: "entries" }) : empty(person ? "No search by that person." : "No search has been run yet."), root);
}

function headline(S: any) {
  const L = S.status?.ledger;
  const v = S.verify;
  const chainOk = v ? v.ok : L?.chain?.ok !== false;
  const firstBad = v && !v.ok ? v.first_bad : L?.chain?.first_bad;
  return !L ? "Reading the ledger." : chainOk ? `${fmt(L.entries)} entries. Chain intact.` : `Broken at entry ${firstBad}.`;
}

function verifyBlock(S: any): string {
  const v = S.verify;
  const result = S.verifyError ? `<p class="result bad" role="status">${esc(S.verifyError)}</p>`
    : v ? `<p class="result ${v.ok ? "" : "bad"}" role="status">${v.ok ? "Verified." : "Does not verify."} ${esc(sentence(v.reason))}</p><p class="mono dim" style="margin-top:8px">checked ${esc(time(v.checked_at))} · ${fmt(v.signed ?? 0)} signed · checkpoints ${v.checkpoints?.ok ? "verified" : "not verified"} (${fmt(v.checkpoints?.count ?? 0)}) · head ${esc(v.head?.seq ?? "")} ${esc(short(v.head?.hash ?? "", 16))}</p>`
    : `<p class="result faint" role="status">Not verified in this session yet.</p>`;
  return `<div class="verify-row"><button class="link" data-act="verify" style="min-height:48px;padding:12px 24px">Verify the whole chain now</button><span class="note">Recomputes every hash and checks every signature and checkpoint from the database.</span></div>${result}`;
}

/** The ledger as the service filters it (kind, actor, target and since are exact matches in the service); keyed by the filter, newest 200 matches. */
const LF = { key: "", entries: [] as any[], matched: 0, busy: false, error: "", at: 0 };
function loadFiltered(ctx: Ctx, key: string, qs: string) {
  if (LF.busy || (LF.key === key && Date.now() - LF.at < 5000)) return;
  LF.busy = true; LF.key = key; LF.at = Date.now(); LF.error = "";
  api(`/v1/ledger?${qs}&limit=1`).then((c) => api(`/v1/ledger?${qs}&from=${Math.max(0, Number(c.matched ?? 0) - 200)}&limit=200`))
    .then((r) => { LF.entries = r.entries ?? []; LF.matched = Number(r.matched ?? LF.entries.length); })
    .catch((e) => { LF.error = e instanceof ApiError ? e.message : "The service did not answer."; LF.entries = []; LF.matched = 0; })
    .finally(() => { LF.busy = false; ctx.schedule(); });
}

function ledgerTab(root: HTMLElement, ctx: Ctx) {
  const S = ctx.S;
  const L = S.status?.ledger;
  const entries: any[] = S.ledger?.entries ?? [];
  const built = once(root.querySelector<HTMLElement>("#a-body")!, `<div id="l-chain"></div><div id="l-verify"></div>
    <form class="filters" id="l-f" aria-label="Filter the ledger">
      <select name="kind" aria-label="Kind"></select><select name="actor" aria-label="Actor"></select>
      <input name="target" type="search" placeholder="Target, such as a rule id (exact)" aria-label="Target" autocomplete="off" />
      <select name="since" aria-label="Time"><option value="">Any time</option><option value="3600">Last hour</option><option value="86400">Last 24 hours</option></select>
      <label class="check"><input type="checkbox" name="sec" value="1" /> Security actions only</label>
      <span class="faint" id="l-n"></span></form>
    <div id="l-t"></div>`);
  const f = root.querySelector<HTMLFormElement>("#l-f")!;
  if (built) { f.addEventListener("input", () => ctx.schedule()); f.addEventListener("submit", (e) => e.preventDefault()); }
  const bad = S.verify && !S.verify.ok ? S.verify.first_bad : L?.chain?.first_bad ?? -1;
  const tail = entries.slice(-14);
  setHTML("#l-chain", `<div class="chain" aria-label="The last entries of the chain">${tail.map((e) => `<span class="${e.seq === L?.head?.seq ? "head" : ""} ${e.seq === bad ? "bad" : ""}"><b title="entry ${e.seq}: ${esc(e.hash)}">${e.seq} ${esc(short(e.hash, 8))}</b></span>`).join("")}</div>
    <p class="mono dim" style="margin:0 0 6px">head ${esc(L?.head?.seq ?? "")} ${esc(short(L?.head?.hash ?? "", 24))} · ${fmt(L?.unsigned_entries ?? 0)} unsigned</p>`, root);
  setHTML("#l-verify", verifyBlock(S), root);
  const sel = (name: string, label: string, vals: string[]) => {
    const el = f.elements.namedItem(name) as HTMLSelectElement;
    const h = `<option value="">${label}</option>${[...new Set(vals.filter(Boolean))].sort().map((v) => `<option value="${esc(v)}">${esc(v)}</option>`).join("")}`;
    if (el.dataset.opts !== h) { const keep = el.value; el.dataset.opts = h; el.innerHTML = h; el.value = keep; }
  };
  sel("kind", "Any kind", entries.map((e) => e.kind));
  sel("actor", "Any actor", entries.map((e) => String(e.data?.actor ?? "")));
  const v = (k: string) => (f.elements.namedItem(k) as HTMLInputElement).value;
  const sec = (f.elements.namedItem("sec") as HTMLInputElement).checked;
  // kind, actor, target and since are the service's filters; "security actions only" is the console's own grouping, applied to what came back.
  const params = new URLSearchParams();
  if (v("kind")) params.set("kind", v("kind"));
  if (v("actor")) params.set("actor", v("actor"));
  if (v("target").trim()) params.set("target", v("target").trim());
  if (v("since")) params.set("since", new Date(Date.now() - Number(v("since")) * 1000).toISOString().slice(0, 16) + ":00.000Z");
  const server = params.toString() !== "";
  if (server) loadFiltered(ctx, params.toString(), params.toString()); else LF.key = "";
  const source: any[] = server ? LF.entries : entries;
  const rows = [...source].reverse().filter((e) => !sec || SECURITY.test(e.kind));
  const shown = rows.slice(0, 150);
  setHTML("#l-n", server ? `${count(shown.length, "entry", "entries")} shown of ${fmt(LF.matched)} matching` : `${count(shown.length, "entry", "entries")} shown of ${fmt(entries.length)} read`, root);
  setHTML("#l-t", LF.error && server ? `<p class="dim">${esc(LF.error)}</p>` : server && LF.busy && !LF.entries.length ? `<p class="dim">Asking the service.</p>` : !source.length ? (server ? `<p class="quiet">No entry matches those filters.</p>` : `<p class="dim">Reading the ledger.</p>`) : `<table class="entries"><thead><tr><th>Entry</th><th>Time</th><th>What</th><th>Kind</th><th>Actor</th><th>Target</th><th>Hash</th></tr></thead><tbody>${shown.map((e) => {
    const open = e.seq === S.openEntry;
    const actor = String(e.data?.actor ?? "");
    const type = actor.includes(":") ? actor.split(":")[0] : actor;
    return `<tr class="${open ? "open" : ""}"><td class="mono">${e.seq}</td><td class="mono" title="${esc(e.time)}">${esc(time(e.time))}</td><td>${ledgerSentence(e)}</td><td><button data-entry="${e.seq}" aria-expanded="${open}">${esc(e.kind)}</button></td><td class="mono"><span class="chip">${esc(type)}</span> ${esc(personOf(actor))}</td><td class="mono">${esc(e.data?.target ?? "")}</td><td class="mono">${esc(short(e.hash, 12))}</td></tr>${open ? `<tr class="open"><td></td><td colspan="6"><pre>${esc(JSON.stringify(e, null, 2))}</pre></td></tr>` : ""}`;
  }).join("")}</tbody></table>${server ? `<p class="note">${rows.length > shown.length ? `The newest ${fmt(shown.length)} of ${fmt(rows.length)} entries returned. ` : ""}Kind, actor, target and time are filtered by the service over the whole ledger; target and actor match exactly.</p>` : `<p class="note">${rows.length > shown.length ? `The newest 150 of ${fmt(rows.length)} entries read. ` : ""}Pick a filter and the service searches the whole ledger, not only the newest ${fmt(entries.length)} entries shown here.</p>`}`, root);
}

function checkpointsTab(root: HTMLElement, ctx: Ctx) {
  const S = ctx.S;
  loadCheckpoints(ctx);
  once(root.querySelector<HTMLElement>("#a-body")!, `<div id="c-body"></div>`);
  const c = checkpoints;
  if (c.error) { setHTML("#c-body", `<p class="dim">${esc(c.error)}</p>`, root); return; }
  if (!c.list) { setHTML("#c-body", `<p class="dim">Reading checkpoints.</p>`, root); return; }
  const me = S.people.find((p: any) => p.id === ctx.actor);
  const list: any[] = c.list.checkpoints ?? [];
  const can = me?.role === "admin";
  setHTML("#c-body", `<p>The service countersigns the ledger head every ${(S.settings?.ledger?.checkpoint_every ? fmt(S.settings.ledger.checkpoint_every) : "few")} entries and can sign one on request. A checkpoint is the head's hash with a signature, so a ledger rewritten from the start cannot reproduce it.</p>
    <p class="mono dim">key ${esc(c.list.key_id)} · public key ${esc(c.list.public_key_hex)}</p>
    <div class="actions"><button class="btn" data-act="checkpoint" ${can ? "" : 'disabled aria-describedby="cp-hint"'}>Sign a checkpoint now</button>${can ? "" : `<span class="hold-hint" id="cp-hint">Signing a checkpoint needs an admin, and ${esc(me?.label ?? "this person")} is ${me ? `${/^[aeiou]/i.test(me.role) ? "an" : "a"} ${esc(me.role)}` : "not signed in"}.</span>`}</div>
    <p class="say-line" id="cp-say" role="status"></p>
    ${list.length ? table(list as any[], [
      { key: "seq", label: "Up to entry", cls: "mono", cell: (x) => String(x.seq) },
      { key: "time", label: "Signed", attrs: (x) => ` title="${esc(x.time)}"`, cell: (x) => esc(when(x.time)) },
      { key: "hash", label: "Head hash", cls: "mono", cell: (x) => esc(short(x.hash, 24)) },
      { key: "sig", label: "Signature", cls: "mono", cell: (x) => esc(short(x.signature, 24)) },
    ], { cls: "entries" }) : empty("No checkpoint is signed yet.")}`, root);
}

function integrityTab(root: HTMLElement, ctx: Ctx) {
  const S = ctx.S;
  once(root.querySelector<HTMLElement>("#a-body")!, `<div id="i-held"></div><div id="i-rules"></div><div id="i-find"></div>`);
  const items = integrityItems(S, time, (r) => behaviourOf(r));
  setHTML("#i-held", items.length ? `<h2 class="sub">${esc(count(items.length, "item"))} held</h2><ul class="held">${items.map((i) => `<li><div class="say">${esc(i.say)}</div><div class="what">${esc(i.what)}</div></li>`).join("")}</ul>`
    : `<p class="quiet">Nothing held. Every rule's state matches the ledger, every certificate covers its rule, and the chain verifies.</p>`, root);
  setHTML("#i-rules", `<h2 class="sub">Each rule against the ledger</h2>${S.rules.length ? `<table class="entries"><thead><tr><th>Rule</th><th>State</th><th>Certificate</th><th>Why</th></tr></thead><tbody>${S.rules.map((r: any) => `<tr><td><a href="#/detections/${esc(r.id)}">${esc(behaviourOf(r))}</a><br><span class="mono faint">${esc(r.id)}</span></td><td>${r.integrity && r.integrity !== "ok" ? "Out of step" : "Matches the ledger"}</td><td>${r.certificate_verified ? "Verifies" : "Does not verify"}</td><td class="dim">${esc(r.integrity_reason ?? r.certificate_check ?? "")}</td></tr>`).join("")}</tbody></table>` : `<p class="dim">No rule yet.</p>`}`, root);
  const fs = [...(S.findings ?? [])].slice(-60).reverse();
  setHTML("#i-find", `<h2 class="sub">Findings, newest first</h2>${fs.length ? `<table class="entries"><thead><tr><th>Time</th><th>Kind</th><th>Pattern</th><th>Where</th><th>Detail</th></tr></thead><tbody>${fs.map((f: any) => `<tr><td class="mono">${esc(time(f.ts))}</td><td>${esc(f.kind)}</td><td class="mono">${esc(f.pattern ?? "")}</td><td class="mono">${esc(f.rule_id ?? f.event_id ?? f.response_id ?? "")}</td><td class="dim" style="font-size:13.5px">${esc(typeof f.detail === "string" ? f.detail : f.excerpt ?? (f.detail ? JSON.stringify(f.detail).slice(0, 220) : ""))}</td></tr>`).join("")}</tbody></table>`
    : `<p class="quiet">No findings. No injection attempts, no events over budget, no cut or repaired fields.</p>`}`, root);
}

document.addEventListener("click", (e) => {
  const b = (e.target as HTMLElement).closest<HTMLButtonElement>("button[data-act='checkpoint']");
  if (!b) return;
  const S = (window as any).__mithridate?.S;
  b.disabled = true;
  api("/v1/ledger/checkpoints", { as: S.actor, method: "POST", body: {} })
    .then((v) => { checkpoints.at = 0; const el = document.getElementById("cp-say"); if (el) el.textContent = `Signed a checkpoint at entry ${v.checkpoint?.seq ?? ""}. Recorded in the ledger.`; })
    .catch((err) => { const el = document.getElementById("cp-say"); if (el) el.textContent = err instanceof ApiError ? err.message : "The service did not answer."; })
    .finally(() => { b.disabled = false; });
});

export const audit: Page = {
  id: "audit",
  title: "Audit",
  enter(ctx) { ctx.loadLedger(); ctx.verifyNow(); checkpoints.at = 0; },
  render(root, ctx) {
    const tab = ctx.query.get("tab") ?? "ledger";
    const t = TABS.some(([k]) => k === tab) ? tab : "ledger";
    const key = `${t}`;
    if (root.dataset.tab !== key) { root.dataset.tab = key; root.dataset.built = ""; root.innerHTML = `<header class="page-head"><h1 id="a-h"></h1></header>${tabs("#/audit", TABS, t)}<div id="a-body"></div>`; }
    const h = root.querySelector<HTMLElement>("#a-h")!;
    const title = t === "ledger" ? headline(ctx.S) : t === "checkpoints" ? "Signed checkpoints." : t === "searches" ? "Searches run." : `${integrityItems(ctx.S, time, (r) => behaviourOf(r)).length ? "Something is held." : "Nothing held."}`;
    if (h.textContent !== title) h.textContent = title;
    if (t === "ledger") ledgerTab(root, ctx); else if (t === "checkpoints") checkpointsTab(root, ctx); else if (t === "searches") searchesTab(root, ctx); else integrityTab(root, ctx);
    void head;
    void ago;
  },
};
