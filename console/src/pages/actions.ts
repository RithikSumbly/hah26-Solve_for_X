/**
 * What a person does to a rule: move it to canary, hold to approve enforce, pause, pin, roll back, restore, hunt.
 * Every action is the service's own call as the person chosen now; a refusal is shown in the service's words. The
 * rule page and the approvals inbox share this code, so the two-person rule reads the same in both.
 */
import { api, ApiError, type PersonId } from "../api.ts";
import { personOf } from "./ui.ts";
import { stepUp } from "./kit/confirmStepUp.ts";

const aRole = (role: string) => `${/^[aeiou]/i.test(role) ? "an" : "a"} ${role}`;
const reduced = matchMedia("(prefers-reduced-motion: reduce)").matches;

/** The service's role refusal ("This needs approver, the key is analyst") said about the person, not the key. */
export function peopleRefusal(e: unknown, who: string, act: "approve" | "promote" | "operate"): string {
  if (!(e instanceof ApiError)) return "The service did not answer. Nothing changed.";
  const m = /needs (\w+), the key is (\w+)/.exec(e.message);
  if (e.status !== 403 || !m) return act === "operate" ? `Refused for ${who}. ${e.message}` : e.message;
  if (act === "approve") return `${who} is ${aRole(m[2]!)}. Approving enforce needs an approver, and a different person from the one who promoted it.`;
  if (act === "promote") return `${who} is ${aRole(m[2]!)}. Moving a rule to canary needs ${aRole(m[1]!)} or above.`;
  return `Refused for ${who}. ${e.message}`;
}

const who = (S: any) => S.people.find((p: any) => p.id === S.actor)?.label ?? S.actor;

/** The rule, its history and its approvals, read from the service and kept for the pages that show it. */
export async function loadDetail(S: any, id: string, schedule: () => void) {
  try {
    const [d, a] = await Promise.all([api(`/v1/rules/${encodeURIComponent(id)}`), api(`/v1/rules/${encodeURIComponent(id)}/approvals`)]);
    S.details.set(id, { rule: d.rule ?? d, approvals: a.approvals ?? [], at: Date.now() });
  } catch (e) {
    S.details.set(id, { error: e instanceof ApiError ? e.message : "The service did not answer.", at: Date.now() });
  }
  schedule();
}

/** Promotions recorded in the ledger carry the shadow evidence the service counted at that moment. */
export async function loadPromotes(S: any, schedule: () => void) {
  try {
    const total = S.status?.ledger?.entries ?? 0;
    const page = await api(`/v1/ledger?from=${Math.max(0, total - 400)}&limit=400`);
    S.ledgerPromotes = (page.entries ?? []).filter((e: any) => e.kind === "rule.promote");
  } catch { /* the next poll reads it */ }
  schedule();
}

/** The person the service holds to the two-person rule (canary_by): whoever last promoted the rule into canary. */
export function promoterOf(history: any[] | undefined): { actor: string; ts: string } | null {
  const row = [...(history ?? [])].reverse().find((h) => h.action === "promote" && h.to_ring === "canary");
  return row ? { actor: personOf(row.actor), ts: row.ts } : null;
}

/** Why the acting person cannot approve now, said before anyone holds; empty when they can. */
export function cannotApprove(S: any, history: any[] | undefined): string {
  const actor = S.people.find((p: any) => p.id === S.actor);
  const promoter = promoterOf(history)?.actor ?? "";
  const go = S.demo ? "Switch to" : "Sign in as";
  if (!actor) return `${go} an approver to approve enforce.`;
  if (!/^(approver|admin)$/.test(actor.role)) return `${actor.label} is ${aRole(actor.role)}. ${go} an approver to approve enforce.`;
  if (promoter && promoter === actor.label) return `${actor.label} promoted this rule to canary. ${go} a different approver to approve enforce.`;
  return "";
}

export function say(S: any, rule: string, text: string, refused: boolean, schedule: () => void) {
  S.voice = { text, refused, rule, n: (S.voice?.n ?? 0) + 1 };
  schedule();
  setTimeout(() => document.querySelector<HTMLElement>(`.voice[data-rule="${CSS.escape(rule)}"]:not([hidden])`)?.scrollIntoView({ block: "center", behavior: reduced ? "auto" : "smooth" }), 80);
}

async function afterChange(S: any, id: string, schedule: () => void) {
  try { const v = await api("/v1/rules"); S.rules = v.rules ?? S.rules; } catch { /* the next poll reads it */ }
  await Promise.all([loadDetail(S, id, schedule), loadPromotes(S, schedule)]);
  window.dispatchEvent(new CustomEvent("mithridate:rule-changed"));
}

export async function promoteCanary(S: any, id: string, reason: string, schedule: () => void) {
  const name = who(S);
  try {
    await api(`/v1/rules/${encodeURIComponent(id)}/promote`, { as: S.actor as PersonId, method: "POST", body: { target: "canary", ...(reason ? { reason } : {}) } });
    say(S, id, `In canary. Promoted by ${name}. A different person approves enforce.`, false, schedule);
  } catch (e) { say(S, id, peopleRefusal(e, name, "promote"), true, schedule); }
  await afterChange(S, id, schedule);
}

export async function approveEnforce(S: any, id: string, reason: string, ticket: string, schedule: () => void) {
  const name = who(S);
  try {
    // One fresh passkey confirmation, bound to this rule and its text, covers issuing the approval and presenting it.
    const su = await stepUp({ action: "approval.issue", target: id, bind: S.rules.find((r: any) => r.id === id)?.rule_sha256 ?? "" });
    if ("refused" in su) { say(S, id, su.refused, true, schedule); await afterChange(S, id, schedule); return; }
    const out = await api(`/v1/rules/${encodeURIComponent(id)}/approvals`, { as: S.actor as PersonId, method: "POST", body: { reason, ticket }, headers: su.headers });
    say(S, id, `Approved by ${name}. Presenting it.`, false, schedule);
    await api(`/v1/rules/${encodeURIComponent(id)}/promote`, { as: S.actor as PersonId, method: "POST", body: { approval: out.approval }, headers: su.headers });
    say(S, id, `In enforce. Approved and presented by ${name}, who confirmed with ${S.demo ? "the demo's confirmation" : "a passkey"} just now.`, false, schedule);
  } catch (e) { say(S, id, peopleRefusal(e, name, "approve"), true, schedule); }
  await afterChange(S, id, schedule);
}

export async function operate(S: any, id: string, kind: string, reason: string, schedule: () => void) {
  const r = S.rules.find((x: any) => x.id === id);
  const body: Record<string, unknown> = {};
  if (reason) body.reason = reason;
  let path = kind;
  if (kind === "pause") body.paused = !r?.paused;
  else if (kind === "pin") body.pinned = !r?.pinned;
  const name = who(S);
  let out: any = null;
  try {
    let headers: Record<string, string> = {};
    if (kind === "restore") {
      const su = await stepUp({ action: "rule.restore", target: id, bind: r?.rule_sha256 ?? "" });
      if ("refused" in su) { say(S, id, su.refused, true, schedule); await afterChange(S, id, schedule); return; }
      headers = su.headers;
    }
    out = await api(`/v1/rules/${encodeURIComponent(id)}/${path}`, { as: S.actor as PersonId, method: "POST", body, headers });
  }
  catch (e) { say(S, id, peopleRefusal(e, name, "operate"), true, schedule); }
  if (out) {
    // Said from the service's answer: from shadow a rollback retires the rule.
    const did = kind === "pause" ? (body.paused ? "Paused" : "Resumed") : kind === "pin" ? (body.pinned ? "Pinned" : "Unpinned")
      : kind === "rollback" ? (out.retired ? "Retired" : `Rolled back to ${out.ring ?? "the previous ring"}`) : "Restored to shadow";
    say(S, id, `${did} by ${name}. Recorded in the signed ledger.`, false, schedule);
  }
  await afterChange(S, id, schedule);
}

/** Runs the retrohunt over every stored event and waits for it; the service allows one open run per rule. */
export async function retrohunt(S: any, id: string, schedule: () => void) {
  const name = who(S);
  try {
    await api(`/v1/rules/${encodeURIComponent(id)}/retrohunt`, { as: S.actor as PersonId, method: "POST", body: { wait: true } });
    say(S, id, `Retrohunt run by ${name} over every stored event. Recorded in the signed ledger.`, false, schedule);
  } catch (e) { say(S, id, peopleRefusal(e, name, "operate"), true, schedule); }
  await afterChange(S, id, schedule);
}

/**
 * Hold to approve, for every control marked data-hold: 1.4 s with a pointer, or with Enter or Space held. A screen
 * reader's activate (VoiceOver, NVDA, TalkBack) sends a lone click with no pointer or key behind it and cannot
 * hold; that activation is itself the deliberate act, so it approves. Under reduced motion a plain press approves.
 * Delegated from the document, so a redrawn page keeps working.
 */
export function installHold(S: any, schedule: () => void) {
  const HOLD = 1400;
  interface St { start: number; raf: number; timer: number; active: boolean; lastKey: number }
  const states = new WeakMap<HTMLButtonElement, St>();
  const st = (b: HTMLButtonElement) => { let s = states.get(b); if (!s) { s = { start: 0, raf: 0, timer: 0, active: false, lastKey: 0 }; states.set(b, s); } return s; };
  const find = (e: Event) => (e.target instanceof Element ? e.target.closest<HTMLButtonElement>("button[data-hold]") : null);
  const fill = (b: HTMLButtonElement) => b.querySelector<HTMLElement>(".fill")!;
  const fire = (b: HTMLButtonElement) => {
    if (b.disabled || b.classList.contains("done")) return;
    b.classList.add("done"); fill(b).style.transform = "scaleX(1)";
    const id = b.dataset.rule!;
    const val = (n: string) => document.querySelector<HTMLInputElement | HTMLTextAreaElement>(`[name="${n}-${CSS.escape(id)}"]`)?.value.trim() ?? "";
    b.disabled = true;
    void approveEnforce(S, id, val("reason-enforce"), val("ticket"), schedule);
  };
  const reset = (b: HTMLButtonElement) => {
    const s = st(b);
    if (!s.active) return;
    s.active = false; cancelAnimationFrame(s.raf); clearTimeout(s.timer);
    b.classList.remove("holding");
    fill(b).style.transition = "transform 0.5s cubic-bezier(0.22,1,0.36,1)"; fill(b).style.transform = "scaleX(0)";
  };
  const down = (b: HTMLButtonElement) => {
    const s = st(b);
    if (b.disabled || s.active || b.classList.contains("done")) return;
    if (reduced) { fire(b); return; }
    s.active = true; s.start = performance.now();
    fill(b).style.transition = "none"; b.classList.add("holding");
    const step = () => {
      if (!s.active) return;
      const p = Math.min(1, (performance.now() - s.start) / HOLD);
      fill(b).style.transform = `scaleX(${p})`;
      if (p >= 1) { s.active = false; b.classList.remove("holding"); fire(b); return; }
      s.raf = requestAnimationFrame(step);
    };
    s.raf = requestAnimationFrame(step);
    // A page in the background gets no animation frames; the hold is still the hold, so a timer completes it.
    s.timer = window.setTimeout(() => { if (s.active) { s.active = false; cancelAnimationFrame(s.raf); b.classList.remove("holding"); fire(b); } }, HOLD + 30);
  };
  document.addEventListener("pointerdown", (e) => { const b = find(e); if (!b) return; e.preventDefault(); try { b.setPointerCapture((e as PointerEvent).pointerId); } catch { /* synthetic pointer */ } down(b); });
  for (const t of ["pointerup", "pointercancel", "lostpointercapture"]) document.addEventListener(t, (e) => { const b = find(e); if (b) reset(b); });
  document.addEventListener("keydown", (e) => { const b = find(e); if (!b || (e.key !== " " && e.key !== "Enter")) return; e.preventDefault(); st(b).lastKey = performance.now(); if (!e.repeat) down(b); });
  document.addEventListener("keyup", (e) => { const b = find(e); if (!b || (e.key !== " " && e.key !== "Enter")) return; e.preventDefault(); st(b).lastKey = performance.now(); reset(b); });
  document.addEventListener("focusout", (e) => { const b = find(e); if (b) reset(b); });
  document.addEventListener("click", (e) => {
    const b = find(e); if (!b) return;
    e.preventDefault();
    if ((e as MouseEvent).detail === 0 && !st(b).active && performance.now() - st(b).lastKey > 1500) fire(b);
  });
}

export { holdButton } from "./kit/confirmStepUp.ts";

/** The line a person's last action on this rule produced, in the service's words. */
export function voiceLine(S: any, rule: string): string {
  const v = S.voice;
  if (!v || v.rule !== rule || !v.text) return "";
  return `<p class="voice ${v.refused ? "refused" : ""}" data-rule="${rule}" data-n="${v.n}" role="status">${String(v.text).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]!)}</p>`;
}
