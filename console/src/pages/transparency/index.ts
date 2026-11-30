/**
 * Log checkpoints: the latest cosigned checkpoint of the transparency log and the consistency history between checkpoints, and a
 * "Verify proof" action on each rule page. Everything is checked in the browser by the transparency package's verifier against keys
 * the viewer pinned; the service's own statement of its keys is shown but never trusted. Built from the kit and existing classes only.
 */
import { api, ApiError, useResource, type Resource } from "../../api.ts";
import type { Page } from "../ui.ts";
import { once, setHTML, head, fmt, short, when } from "../ui.ts";
import { badge, emptyState, errorState, esc, loadingState, openDrawer, refusedState, resourceState, table } from "../kit/index.ts";
import type { NavSpec } from "../registry.ts";
import { verifyCheckpointNote, verifyConsistency, verifyProof, type PinnedKeys, type VerifyReport } from "./verifier.ts";

interface Latest { origin: string; size: number; root: string; note: string; cosigned: boolean; witness_configured: boolean; warning?: string | null; keys: { log: string; witnesses: string[]; attestation: string; certificate: string | null } }
interface Row { size: number; root: string; cosigned: boolean; created_at: string; note: string }

const STORE = "mithridate.tlog.pinned-keys";
let memory: PinnedKeys | null = null;
/** The keys this browser pinned. Held in this browser only; the service never sees or supplies them as trusted. */
export function pinnedKeys(): PinnedKeys | null {
  try { const s = localStorage.getItem(STORE); if (s) return JSON.parse(s) as PinnedKeys; } catch { /* private window: fall back to memory */ }
  return memory;
}
function pin(k: PinnedKeys | null): void {
  memory = k;
  try { if (k) localStorage.setItem(STORE, JSON.stringify(k)); else localStorage.removeItem(STORE); } catch { /* memory only */ }
  consistency.clear();
}

const consistency = new Map<string, "pending" | VerifyReport>();
let latest: Resource<Latest> | null = null;
let history: Resource<{ checkpoints: Row[]; next_cursor: string | null }> | null = null;
let notice = "";

const checklist = (r: VerifyReport) => table(r.checks, [
  { key: "name", label: "Check", cell: (c) => esc(c.name) },
  { key: "ok", label: "Result", cell: (c) => badge(c.ok ? "enforce" : "foreign", c.ok ? "pass" : "fail") },
  { key: "detail", label: "Why", cell: (c) => esc(c.detail) },
], { cls: "entries" });

function pairs(rows: Row[]): { older: Row; newer: Row }[] {
  const asc = [...rows].sort((a, b) => a.size - b.size);
  return asc.slice(1).map((newer, i) => ({ older: asc[i]!, newer }));
}

function checkPair(ctx: { actor: any; schedule(): void }, from: number, to: number, keys: PinnedKeys): void {
  const k = `${from}-${to}`;
  if (consistency.has(k)) return;
  consistency.set(k, "pending");
  api(`/v1/log/consistency?from=${from}&to=${to}`, { as: ctx.actor })
    .then((r) => consistency.set(k, verifyConsistency(r, keys)))
    .catch((e) => consistency.set(k, { ok: false, checks: [{ name: "consistency proof", ok: false, detail: e instanceof ApiError ? e.message : "The service did not answer." }] }))
    .finally(() => ctx.schedule());
}

function keysForm(l: Latest | null, p: PinnedKeys | null): string {
  const f = (name: string, label: string, v: string) => `<label class="wide">${esc(label)}<input name="${name}" value="${esc(v)}" autocomplete="off" spellcheck="false" class="mono" /></label>`;
  return `<h2 class="sub">Keys you trust</h2>
    <p class="note">The browser checks every signature against these, never against what the service says its keys are. Get them from your operator out of band (<span class="mono">cli.ts info</span> and <span class="mono">witness init</span> print them). Stored in this browser only.</p>
    <form id="t-keys" class="form">${f("log", "Log verifier key", p?.log ?? "")}${f("witness", "Witness verifier key (leave empty if no witness runs)", p?.witnesses[0] ?? "")}${f("attestation", "Attestation public key (hex)", p?.attestation ?? "")}${f("certificate", "Certificate public key (hex, optional)", p?.certificate ?? "")}</form>
    <div class="actions"><button class="btn gold" type="button" data-tlog="pin">Pin these keys</button>${p ? `<button class="btn" type="button" data-tlog="unpin">Forget them</button>` : ""}
      <button class="btn" type="button" data-tlog="tofu" ${l ? "" : "disabled"}>Pin what the service shows now (trust on first use)</button></div>
    <p class="note" id="t-say" role="status">${esc(notice)}</p>`;
}

export const page: Page = {
  id: "log",
  title: "Log checkpoints",
  enter(ctx) {
    consistency.clear();
    latest?.stop(); history?.stop();
    latest = useResource<Latest>("/v1/log/checkpoint", { every: 10_000, as: ctx.actor, onChange: ctx.schedule });
    history = useResource("/v1/log/checkpoints?limit=50", { every: 10_000, as: ctx.actor, onChange: ctx.schedule });
  },
  render(root, ctx) {
    once(root, `${head("Log checkpoints")}<div id="t-latest"></div><div id="t-keys-box"></div><div id="t-hist"></div>`);
    if (!latest || !history) return;
    const pinned = pinnedKeys();
    const l = latest.get();
    const lr = l.state === "ready" ? l.data : null;
    setHTML("#t-latest", resourceState(l, "the latest checkpoint", (c) => {
      const v = pinned ? verifyCheckpointNote(c.note, pinned) : null;
      return `<h2 class="sub">Latest cosigned checkpoint</h2>
        <p>${badge(c.cosigned ? "enforce" : "canary", c.cosigned ? "cosigned by the witness" : c.witness_configured ? "not cosigned" : "no witness configured")}
          <span class="mono">${fmt(c.size)} entries</span> · <span class="mono dim">root ${esc(short(c.root, 24))}</span> · <span class="mono dim">${esc(c.origin)}</span></p>
        <p class="mono dim" style="white-space:pre-wrap;overflow-wrap:anywhere">${esc(c.note)}</p>
        ${c.witness_configured ? "" : `<p class="result bad" role="status">No witness: truncation is not detected.</p><p class="note">${esc(c.warning ?? "Nothing remembers what this log published, so entries cut off its end are not noticed. Run a witness and set the witness URL and key.")}</p>`}
        ${v ? `${checklist(v)}<p class="note">Checked in this browser against the keys you pinned.</p>` : `<p class="note">Pin the log and witness keys below to check this checkpoint in the browser.</p>`}`;
    }), root);
    setHTML("#t-keys-box", keysForm(lr, pinned), root);
    const h = history.get();
    setHTML("#t-hist", `<h2 class="sub">Consistency history</h2>` + resourceState(h, "checkpoints", (d) => {
      if (!d.checkpoints.length) return emptyState("No checkpoint is published yet. One appears when a certificate is issued.");
      const ps = pairs(d.checkpoints);
      if (pinned) for (const p of ps.slice(-20)) checkPair(ctx, p.older.size, p.newer.size, pinned);
      const against = new Map(ps.map((p) => [p.newer.size, p.older.size]));
      return table(d.checkpoints, [
        { key: "size", label: "Entries", cls: "num", cell: (r) => fmt(r.size) },
        { key: "root", label: "Root", cls: "mono", cell: (r) => esc(short(r.root, 24)) },
        { key: "cos", label: "Cosigned", cell: (r) => badge(r.cosigned ? "enforce" : "canary", r.cosigned ? "yes" : "no") },
        { key: "at", label: "Published", attrs: (r) => ` title="${esc(r.created_at)}"`, cell: (r) => esc(when(r.created_at)) },
        { key: "cons", label: "Extends the previous one", cell: (r) => {
          const from = against.get(r.size);
          if (from === undefined) return `<span class="dim">first checkpoint</span>`;
          if (!pinned) return `<span class="dim">pin the log key to check</span>`;
          const c = consistency.get(`${from}-${r.size}`);
          if (!c || c === "pending") return `<span class="dim">checking</span>`;
          return `${badge(c.ok ? "enforce" : "foreign", c.ok ? "consistent" : "inconsistent")} <span class="dim">${esc(c.checks.find((x) => !x.ok)?.detail ?? c.checks[c.checks.length - 1]?.detail ?? "")}</span>`;
        } },
      ], { cls: "entries" }) + `<p class="note">Each row is checked in your browser: both checkpoints verify under the log key you pinned, and the consistency proof shows the newer log only added entries.</p>`;
    }), root);
  },
};

document.addEventListener("click", (e) => {
  const b = (e.target as HTMLElement).closest<HTMLElement>("[data-tlog]");
  if (!b) return;
  const S = (window as any).__mithridate?.S;
  const schedule = (window as any).__mithridate?.schedule as (() => void) | undefined;
  const act = b.dataset.tlog;
  if (act === "pin") {
    const f = document.getElementById("t-keys") as HTMLFormElement | null;
    const v = (n: string) => (f?.elements.namedItem(n) as HTMLInputElement | null)?.value.trim() ?? "";
    if (!v("log") || !v("attestation")) { notice = "Not pinned. The log verifier key and the attestation public key are both needed."; schedule?.(); return; }
    pin({ log: v("log"), witnesses: v("witness") ? [v("witness")] : [], attestation: v("attestation").toLowerCase(), ...(v("certificate") ? { certificate: v("certificate").toLowerCase() } : {}) });
    notice = "Pinned in this browser.";
    schedule?.();
  } else if (act === "unpin") { pin(null); notice = "Forgotten. Nothing is trusted until you pin keys again."; schedule?.(); }
  else if (act === "tofu") {
    const l = latest?.get();
    if (l?.state !== "ready") return;
    const k = l.data.keys;
    pin({ log: k.log, witnesses: k.witnesses.slice(0, 1), attestation: k.attestation, ...(k.certificate ? { certificate: k.certificate } : {}), origin: l.data.origin });
    notice = "Pinned from the service's own answer. A forged service would hand out its own keys the same way: compare them with your operator's.";
    schedule?.();
  } else if (act === "verify") openVerify(b.dataset.rule!, b, S?.actor);
});

/** The "Verify proof" sheet: fetch the proof, check it in the browser against pinned keys, show pass or fail with each reason. */
export function openVerify(ruleId: string, opener: HTMLElement, actor: any): void {
  const sheet = openDrawer(`<h2 id="sheet-title">Verify proof</h2><p class="mono dim">${esc(ruleId)}</p><div id="tv-body">${loadingState("the proof")}</div>`, opener);
  const body = sheet.root.querySelector<HTMLElement>("#tv-body")!;
  const pinned = pinnedKeys();
  api(`/v1/log/proof/${encodeURIComponent(ruleId)}`, { as: actor }).then((r) => {
    if (!pinned) { body.innerHTML = `<p class="result bad" role="status">Not checked.</p><p class="note">No keys are pinned in this browser, and a proof means nothing against keys the service names itself. Pin the log, witness and attestation keys on the <a href="#/log">Log checkpoints</a> page, then verify again.</p>`; return; }
    const rep = verifyProof(r, pinned);
    const first = rep.checks.find((c) => !c.ok);
    body.innerHTML = `<p class="result ${rep.ok ? "" : "bad"}" role="status">${rep.ok ? "Verified." : "Does not verify."} ${esc(rep.ok ? `Entry ${r.index} of ${fmt(r.size)} is in the cosigned log.` : first?.detail ?? "")}</p>${checklist(rep)}
      <p class="note">Checked in this browser with the transparency package's verifier, against the keys you pinned. The service's own key list was not used.</p>`;
  }).catch((e) => {
    const err = e instanceof ApiError ? e : new ApiError(0, "error", "The service did not answer.");
    body.innerHTML = err.status ? refusedState(err) : errorState(err.message);
  });
}

// The rule page (rule.ts) draws the "Verify proof" button (data-tlog="verify") itself; the click handler above opens the sheet.

export const routes = ["log"];
export const nav: NavSpec = { group: "Operate", label: "Log checkpoints", order: 40, roles: ["viewer", "analyst", "approver", "admin"] };
export const feature = "transparency";
