/**
 * Who is using the console. People sign in with a passkey (WebAuthn) and the browser then holds only the session cookie it cannot
 * read; the page keeps the CSRF token in memory. This module draws the sign-in page (outside the shell), redeems an invite, shows the
 * demo banner and the person switch when the service is in demo mode, draws the signed-in bar, and installs the step-up prompt that
 * stands before every approval. Built from the console's own classes; layout details are inline so styles.css is untouched.
 */
import { api, ApiError, confirmTenant, getTenant, isPlatform, onUnauthorized, setCsrf, setPlatform, setTenant, type Person } from "./api.ts";
import { setStepUpProvider, type StepUpRequest } from "./pages/kit/index.ts";
import { createPasskey, getPasskey, passkeyFailure, passkeysAvailable } from "./webauthn.ts";

export interface Me {
  person: string; role: string; kind: string; display: string; tags: string[]; csrf: string | null; demo: boolean; enforcing: boolean;
  /** Platform mode only: the tenant this person belongs to. */
  tenant?: string;
  session: { id: string; method: string; created_at: string; idle_expires_at: string; abs_expires_at: string } | null;
  /** Shown once, at the first sign-in after it was made: a recovery was issued for this person. */
  notice?: { kind: string; issued_by: string; issued_at: string } | null;
}
export interface AuthConfig {
  passkeys: boolean; rp_id: string | null; origin: string | null; https: boolean; demo: boolean; demo_people: { person: string; role: string; display: string }[];
  enforcing: boolean; session_idle_s: number; session_absolute_s: number; step_up_ttl_s: number;
}

const esc = (s: unknown) => String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]!);
const aRole = (r: string) => `${/^[aeiou]/i.test(r) ? "an" : "a"} ${r}`;
export let config: AuthConfig | null = null;
export let me: Me | null = null;

/** The ticket from `#/invite?ticket=...`, read once and removed from the address and the history at once. In platform mode the link also names the tenant. */
function takeInviteTicket(): string | null {
  const m = /^#\/?invite\?(.*)$/.exec(location.hash);
  if (!m) return null;
  const q = new URLSearchParams(m[1]);
  const t = q.get("ticket");
  if (isPlatform() && q.get("tenant")) setTenant(q.get("tenant")!);
  history.replaceState(null, "", location.pathname + location.search + "#/");
  return t;
}

function shell(html: string, id = "auth"): HTMLElement {
  document.getElementById(id)?.remove();
  const el = document.createElement("div");
  el.className = "sheet";
  el.id = id;
  el.setAttribute("role", "dialog");
  el.setAttribute("aria-modal", "true");
  el.setAttribute("aria-labelledby", `${id}-h`);
  el.innerHTML = `<div class="report" style="width:min(500px,100%);padding:36px 36px 32px;align-self:center;margin:auto">${html}</div>`;
  document.body.appendChild(el);
  return el;
}

/**
 * Resolves with the signed-in person. Draws the sign-in page until a passkey (or, in demo mode, a switch) gives a session. An invite
 * in the address opens straight on registering a passkey.
 */
export async function establish(): Promise<Me> {
  let tries = 0;
  // Platform mode: the address serves several tenants. The platform answers this one question without a tenant; a single-tenant service answers 404.
  try {
    const r = await fetch("/v1/platform/mode", { credentials: "same-origin" });
    if (r.ok && (await r.json())?.platform === true) setPlatform(true);
  } catch { /* single tenant, or the service is down: the config call below says which */ }
  const ticket = takeInviteTicket();
  for (;;) {
    // Without a tenant named yet there is no config to read: the sign-in page asks for the tenant first.
    if (isPlatform() && !getTenant()) { config = { passkeys: true, rp_id: null, origin: null, https: location.protocol === "https:", demo: false, demo_people: [], enforcing: true, session_idle_s: 0, session_absolute_s: 0, step_up_ttl_s: 120 }; break; }
    try { config = await api<AuthConfig>("/v1/auth/config"); break; }
    catch {
      const el = shell(`<h2>Mithridate console</h2><p class="verdict-line" id="auth-h">The service did not answer.</p><p class="note">Nothing was changed. Check that the service is running, then try again.</p><div class="actions"><button class="btn gold" type="button" data-retry>Try again</button></div>`);
      await new Promise<void>((r) => el.querySelector("[data-retry]")!.addEventListener("click", () => r(), { once: true }));
      if (++tries > 100) throw new Error("service unreachable");
    }
  }
  if (!ticket && !(isPlatform() && !getTenant())) {
    try {
      const got = await api<Me>("/v1/me");
      if (got.kind === "session" && got.csrf) { setCsrf(got.csrf); return finish(got); }
    } catch (e) { void e; /* not signed in: the page below */ }
  }
  await signInPage(config!, ticket, "");
  const got = await api<Me>("/v1/me");
  if (got.csrf) setCsrf(got.csrf);
  return finish(got);
}

/** A recovery was issued for this person: said with when and by whom, until they acknowledge it. */
function showNotice(n: NonNullable<Me["notice"]>): void {
  if (n.kind !== "recovery_issued") return;
  const when = new Date(n.issued_at);
  const at = Number.isNaN(when.getTime()) ? n.issued_at : when.toLocaleString();
  const el = shell(`<h2 id="auth-notice-h">A recovery was issued for your account</h2><p class="verdict-line">${esc(n.issued_by)} issued it on ${esc(at)}.</p><p class="note">A recovery lets someone set a new passkey on your account. If this was not you, tell an admin now. This notice stays until you acknowledge it.</p><div class="actions"><button class="btn gold" type="button" data-ok>Understood</button></div>`, "auth-notice");
  el.querySelector("[data-ok]")!.addEventListener("click", () => { el.remove(); void api("/v1/me/notice/ack", { method: "POST" }).catch(() => undefined); }, { once: true });
}

function finish(got: Me): Me {
  me = got;
  if (got.notice) showNotice(got.notice);
  confirmTenant(got.tenant);
  onUnauthorized(() => { void signInPage(config!, null, "Your session ended. Sign in to continue.").then(() => location.reload()); });
  setStepUpProvider(stepUpPrompt);
  return got;
}

/** The people the console offers: in demo mode the seeded roster, otherwise the one person signed in. */
export function roster(m: Me): Person[] {
  if (m.demo && config?.demo_people.length) return config.demo_people.map((p) => ({ id: p.person, label: p.person, role: p.role }));
  return [{ id: m.person, label: m.person, role: m.role }];
}

async function signInPage(cfg: AuthConfig, ticket: string | null, notice: string): Promise<void> {
  const automation = /(^|[?&])automation(&|$)/.test(location.search) || /[?&]automation(&|$)/.test(location.hash);
  const demo = cfg.demo;
  const el = shell(`
    <h2>Mithridate console</h2>
    <p class="verdict-line" id="auth-h">${ticket ? "Create your passkey." : demo ? "Pick a person." : "Sign in."}</p>
    ${demo && !document.getElementById("sandbox-banner") ? `<p class="note" style="color:var(--gold-hi)"><b>Demo mode: pick a person to work as them.</b> Each person has a real session, and the service enforces the two-person rule between them.</p>` : ""}
    <p class="voice${notice ? " refused" : ""}" id="auth-say" role="status" aria-live="polite" style="font-size:16px">${notice ? esc(notice) : ticket ? "Your admin sent you an invite. Confirm with your fingerprint, face or device PIN to make a passkey for this console." : demo ? "" : cfg.passkeys ? "Use the passkey on this device. The console never holds a key, and nothing you type here is a password." : ""}</p>
    ${!cfg.passkeys && !demo ? `<p class="note">Passkeys are not set up on this service. An operator sets MITHRIDATE_RP_ID and MITHRIDATE_RP_ORIGIN to the address you open the console at.</p>` : ""}
    ${!passkeysAvailable() && !demo ? `<p class="note">This browser does not offer passkeys here. Open the console in a current browser, at the address the service names (${esc(cfg.origin ?? "https")}).</p>` : ""}
    ${isPlatform() ? `<label class="form" style="display:block;margin-top:16px"><span class="note">Tenant</span><input id="auth-tenant" name="tenant" autocomplete="organization" spellcheck="false" maxlength="32" value="${esc(getTenant())}" placeholder="Your organisation's tenant id" style="width:100%"></label>` : ""}
    <div class="actions" id="auth-actions" style="margin-top:20px">
      ${demo ? cfg.demo_people.map((p) => `<button class="btn" type="button" data-demo="${esc(p.person)}"><span>${esc(p.person)}</span> <span class="tag"><i></i>${esc(p.role)}</span></button>`).join("") : ""}
      ${ticket ? `<button class="btn gold" type="button" data-redeem>Create a passkey</button>` : !demo && cfg.passkeys ? `<button class="btn gold" type="button" data-signin>Sign in with a passkey</button>` : ""}
    </div>
    ${!demo && !ticket ? `<form class="form" id="auth-invite" style="margin-top:22px;display:none" autocomplete="off"><label>Invite ticket<input name="ticket" type="password" autocomplete="off" spellcheck="false" placeholder="Paste the ticket your admin sent"></label><div class="actions"><button class="btn" type="submit">Use the invite</button></div></form><p class="note"><a href="#/" data-show-invite>I have an invite</a></p>` : ""}
    ${automation ? `<form class="form" id="auth-pw" style="margin-top:22px" autocomplete="off"><p class="note">Automation accounts only. A password session can read and hand in incidents. It can never approve.</p><label>Account<input name="person" autocomplete="username"></label><label>Password<input name="password" type="password" autocomplete="current-password"></label><div class="actions"><button class="btn" type="submit">Sign in</button></div></form>` : ""}
  `);
  const say = (t: string, bad = false) => { const n = el.querySelector<HTMLElement>("#auth-say")!; n.textContent = t; n.classList.toggle("refused", bad); };
  const busy = (on: boolean) => { for (const b of el.querySelectorAll<HTMLButtonElement>("button")) b.disabled = on; };
  let redeemTicket = ticket;
  // An invite link opened in a tab that already shows this page changes only the fragment: load again so the ticket is read.
  window.addEventListener("hashchange", () => { if (/^#\/?invite\?/.test(location.hash)) location.reload(); });
  return new Promise<void>((resolve) => {
    const done = (r: { csrf: string }) => { setCsrf(r.csrf); el.remove(); resolve(); };
    const guard = async (f: () => Promise<{ csrf: string }>, wait: string) => {
      if (isPlatform()) {
        const t = (el.querySelector<HTMLInputElement>("#auth-tenant")?.value ?? "").trim().toLowerCase();
        if (!/^[a-z][a-z0-9-]{1,31}$/.test(t)) { say("Enter your tenant id: 2 to 32 characters, lower-case letters, digits and dashes.", true); return; }
        if (t !== getTenant()) setTenant(t);
      }
      busy(true); say(wait);
      try { done(await f()); } catch (e) { say(e instanceof ApiError ? e.message : passkeyFailure(e), true); busy(false); }
    };
    const redeem = (t: string) => guard(async () => {
      const o = await api<{ challenge_id: string; options: any }>("/v1/auth/redeem/options", { method: "POST", body: { ticket: t } });
      const attestation = await createPasskey(o.options);
      return api("/v1/auth/redeem", { method: "POST", body: { ticket: t, challenge_id: o.challenge_id, attestation } });
    }, "Waiting for your passkey prompt.");
    el.addEventListener("click", (e) => {
      const t = e.target as HTMLElement;
      if (t.closest("[data-signin]")) {
        void guard(async () => {
          const o = await api<{ challenge_id: string; options: any }>("/v1/auth/options");
          const assertion = await getPasskey(o.options);
          return api("/v1/auth/verify", { method: "POST", body: { challenge_id: o.challenge_id, assertion } });
        }, "Waiting for your passkey prompt.");
      }
      const d = t.closest<HTMLElement>("[data-demo]");
      if (d) void guard(() => api("/v1/auth/demo", { method: "POST", body: { person: d.dataset.demo } }), "Switching.");
      if (t.closest("[data-redeem]") && redeemTicket) void redeem(redeemTicket);
      if (t.closest("[data-show-invite]")) { e.preventDefault(); el.querySelector<HTMLElement>("#auth-invite")!.style.display = "block"; el.querySelector<HTMLInputElement>("#auth-invite input")?.focus(); }
    });
    el.querySelector("#auth-invite")?.addEventListener("submit", (e) => {
      e.preventDefault();
      const v = String(new FormData(e.target as HTMLFormElement).get("ticket") ?? "").trim();
      if (v) { redeemTicket = v; void redeem(v); }
    });
    el.querySelector("#auth-pw")?.addEventListener("submit", (e) => {
      e.preventDefault();
      const f = new FormData(e.target as HTMLFormElement);
      void guard(() => api("/v1/auth/password", { method: "POST", body: { person: String(f.get("person") ?? ""), password: String(f.get("password") ?? "") } }), "Signing in.");
    });
    if (ticket) el.querySelector<HTMLElement>("[data-redeem]")?.focus();
    else el.querySelector<HTMLElement>("[data-signin],[data-demo]")?.focus();
  });
}

/** The demo banner, and the bar's person control: a switch in demo mode, "Signed in as" with sign out otherwise. */
export function mountIdentityBar(m: Me, onSwitch: () => void): void {
  // The environment chip says what this console is open on: the public sandbox when its notice is on the page, otherwise the address it was opened at.
  const chip = document.getElementById("env");
  if (chip) {
    const loop = /^(localhost|127\.\d+\.\d+\.\d+|\[?::1\]?)$/.test(location.hostname);
    if (document.getElementById("sandbox-banner")) { chip.textContent = "Public sandbox"; chip.title = "This console is open on the public sandbox: made-up data, fresh every few hours"; }
    else if (loop) { chip.textContent = m.demo ? "Demo, loopback" : "Local"; chip.title = "This console is open on this machine"; }
    else { chip.textContent = m.demo ? "Demo" : "Live"; chip.title = `This console is open at ${location.host}`; }
  }
  // The public sandbox notice already says people act as the demo people, so the separate demo line is shown only without it.
  if (m.demo && !document.getElementById("demo-banner") && !document.getElementById("sandbox-banner")) {
    const b = document.createElement("div");
    b.id = "demo-banner";
    b.setAttribute("role", "status");
    b.style.cssText = "position:relative;z-index:2;padding:9px 40px;font:500 13px/1.3 var(--sans);color:var(--gold-hi);background:rgba(232,176,75,0.12);border-bottom:1px solid var(--gold);text-align:center";
    b.textContent = "Demo mode: pick a person to work as them";
    document.body.prepend(b);
  }
  const label = document.querySelector<HTMLElement>(".actor");
  if (!label) return;
  if (m.demo) {
    const sel = document.getElementById("actor") as HTMLSelectElement;
    sel.innerHTML = roster(m).map((p) => `<option value="${esc(p.id)}">${esc(p.label)} (${esc(p.role)})</option>`).join("");
    sel.value = m.person;
    sel.addEventListener("change", () => {
      sel.disabled = true;
      api<{ csrf: string }>("/v1/auth/demo", { method: "POST", body: { person: sel.value } })
        .then((r) => { setCsrf(r.csrf); onSwitch(); })
        .catch((e) => { sel.disabled = false; sel.value = m.person; alert(e instanceof ApiError ? e.message : "The service did not answer."); });
    });
    return;
  }
  label.outerHTML = `<div class="actor" id="who"><span>Signed in as</span> <b title="${esc(m.display || m.person)}">${esc(m.person)}</b> <span class="tag"><i></i>${esc(m.role)}</span>${isPlatform() && m.tenant ? ` <span class="tag" title="The tenant this console is showing"><i></i>tenant ${esc(m.tenant)}</span>` : ""} <a href="#/account">Account</a> <button class="btn" type="button" id="signout" style="min-height:34px;padding:4px 12px">Sign out</button></div>`;
  document.getElementById("signout")!.addEventListener("click", () => {
    void api("/v1/auth/logout", { method: "POST" }).catch(() => undefined).finally(() => { history.replaceState(null, "", location.pathname + "#/"); location.reload(); });
  });
}

/** What the confirmation says for each thing it can stand before, in the words the approver sees. */
const WHAT: Record<string, string> = {
  "approval.issue": "approve moving this rule to enforce",
  "rule.enforce": "move this rule to enforce",
  "rule.restore": "restore this rule",
  "library.severity": "change the alert severity of this rule",
  "correlation.approve": "approve activating this correlation rule",
  "correlation.activate": "activate this correlation rule",
  "passkey.add": "add a passkey to your account",
  "passkey.remove": "remove a passkey from your account",
  "admin.people": "change who can sign in",
};

/**
 * The step-up prompt. Asks the service for a challenge bound to this action, this rule and the rule's sha256, has the browser
 * collect a fresh passkey assertion (fingerprint, face or PIN), and returns the single-use token the action sends as x-stepup.
 * Approving also covers presenting the approval for the same rule, so the person confirms once. In demo mode there is no browser
 * prompt, and the dialog says so.
 */
async function stepUpPrompt(r: StepUpRequest): Promise<{ headers: Record<string, string> } | { refused: string }> {
  const el = shell(`<h2>Confirm it is you</h2><p class="verdict-line" id="stepup-h" style="font-size:28px">Confirm to ${esc(WHAT[r.action] ?? r.action)}.</p><p class="voice" id="stepup-say" role="status" aria-live="polite" style="font-size:16px">${config?.demo ? "Demo mode: no passkey prompt. The service still binds this confirmation to this rule." : "Waiting for your passkey: use your fingerprint, face or device PIN."}</p><p class="note">Valid for ${Math.round((config?.step_up_ttl_s ?? 120) / 60)} minutes, for this rule only, and works once.</p>`, "stepup");
  const say = (t: string) => { el.querySelector<HTMLElement>("#stepup-say")!.textContent = t; };
  try {
    const o = await api<{ challenge_id: string; mode: string; options: any }>("/v1/auth/stepup/options", {
      method: "POST", body: { action: r.action, ...(r.action === "approval.issue" ? { also: ["rule.enforce"] } : {}), target: r.target, ...(r.bind ? { bind_sha256: r.bind } : {}) },
    });
    const body = o.mode === "demo" ? { challenge_id: o.challenge_id, demo: true } : { challenge_id: o.challenge_id, assertion: await getPasskey(o.options) };
    const v = await api<{ stepup_token: string; expires_in: number }>("/v1/auth/stepup/verify", { method: "POST", body });
    say(`Confirmed for ${Math.round(v.expires_in / 60)} minutes, for this one thing only.`);
    await new Promise((res) => setTimeout(res, 650));
    el.remove();
    return { headers: { "x-stepup": v.stepup_token } };
  } catch (e) {
    el.remove();
    return { refused: e instanceof ApiError ? e.message : passkeyFailure(e) };
  }
}

export { aRole };
