/**
 * People and access. Who may do what (the role matrix), and for an admin: every person who signs in, their passkeys and sessions,
 * invite, recovery, role, disable, sign out, and every sign-in attempt. Read and changed through /v1/admin/*; nothing here is a key.
 */
import { api, ApiError, useResource, type Resource } from "../../api.ts";
import { type Page, esc, fmt, once, setHTML, ago, when } from "../ui.ts";
import { badge, emptyState, resourceState, stepUp, table } from "../kit/index.ts";
import type { NavSpec } from "../registry.ts";

const ROLES = ["viewer", "analyst", "approver", "admin"];
const MATRIX: [string, string][] = [
  ["Read events, incidents, rules, certificates and the ledger", "viewer"],
  ["Hand in an incident", "analyst"],
  ["Move a rule to canary", "analyst"],
  ["Pin at any ring, pause or roll back below enforce, retire from shadow, run a retrohunt", "analyst"],
  ["List approvals, and approve enforce for a rule someone else promoted (with a passkey confirmation)", "approver"],
  ["Pause or roll back in enforce, and restore a retired rule (with a passkey confirmation)", "approver"],
  ["Add and disable people, read every sign-in, sign people out (each change with a passkey confirmation; recovering an approver or admin takes a second person)", "admin"],
];
interface Person { person: string; display: string; role: string; tags: string[]; status: string; automation: boolean; passkeys: number; sessions: number; last_signin: string | null; created_at: string }
interface Signin { id: string; ts: string; person: string | null; method: string; outcome: string; ip: string; reason: string }
let people: Resource<{ people: Person[] }> | null = null;
let signins: Resource<{ signins: Signin[] }> | null = null;
let filter = "";
const T = { said: "", refused: false, ticket: null as null | { person: string; link: string; expires_at: string } };

export const page: Page = {
  id: "people",
  title: "People and access",
  enter(ctx) {
    people?.stop(); signins?.stop();
    people = useResource("/v1/admin/people", { every: 5000, onChange: ctx.schedule });
    signins = useResource(`/v1/admin/signins?limit=50${filter}`, { every: 5000, onChange: ctx.schedule });
  },
  render(root, ctx) {
    const me = ctx.S.people.find((p: any) => p.id === ctx.actor);
    once(root, `<header class="page-head"><h1 id="p-h">People and access</h1></header><div id="p-matrix"></div><div id="p-say"></div><div id="p-body"></div>`);
    const r = people?.get() ?? { state: "loading" as const };
    const list = r.state === "ready" ? r.data.people : [];
    setHTML("#p-matrix", `<section class="block"><h2>Who may do what</h2><table class="matrix"><thead><tr><th>Action</th>${ROLES.map((x) => `<th>${x[0]!.toUpperCase() + x.slice(1)} <span class="faint num">${r.state === "ready" ? fmt(list.filter((p) => p.role === x).length) : ""}</span></th>`).join("")}</tr></thead><tbody>${MATRIX.map(([what, floor]) => `<tr><td>${esc(what)}</td>${ROLES.map((x) => `<td>${ROLES.indexOf(x) >= ROLES.indexOf(floor) ? `<i class="yes" role="img" aria-label="Yes"></i>` : `<span class="sr">No</span>`}</td>`).join("")}</tr>`).join("")}</tbody></table>
      <p class="note">The two-person rule holds at every role: the person who moved a rule to canary can never approve it, and the service refuses it even if the console did not. An API key cannot approve at all, and an automation account can never hold approver or admin.</p></section>`, root);
    const h = root.querySelector<HTMLElement>("#p-h")!;
    if (r.state === "ready") { const t = `${fmt(list.length)} ${list.length === 1 ? "person signs" : "people sign"} in to this console.`; if (h.textContent !== t) h.textContent = t; }
    setHTML("#p-say", `${T.said ? `<p class="voice${T.refused ? " refused" : ""}" role="status">${esc(T.said)}</p>` : ""}${T.ticket ? `<section class="block"><h2>Invite for ${esc(T.ticket.person)}</h2><p class="note">Shown once. Single use, valid until ${esc(when(T.ticket.expires_at))}. Hand it over yourself; the ticket is in the address fragment, so no server log holds it.</p><p class="mono" style="word-break:break-all;margin:10px 0">${esc(T.ticket.link)}</p><div class="actions"><button class="btn" type="button" data-copy>Copy the link</button> <button class="btn" type="button" data-done>I have handed it over</button></div></section>` : ""}`, root);
    if (r.state === "refused" || (me && me.role !== "admin")) {
      setHTML("#p-body", `<section class="block"><h2>People</h2>${emptyState(`${me?.label ?? "This person"} is ${/^[aeiou]/i.test(me?.role ?? "") ? "an" : "a"} ${me?.role ?? "viewer"}. Adding people, roles and sign-ins are an admin's. Ask an admin.`)}</section>`, root);
      return;
    }
    const s = signins?.get() ?? { state: "loading" as const };
    setHTML("#p-body", `<section class="block"><h2>People</h2>${resourceState(r, "people", (d) => table(d.people, [
      { key: "p", label: "Person", cell: (p) => `${esc(p.person)}${p.person === me?.id ? ` <span class="faint">you</span>` : ""}${p.automation ? ` ${badge("", "automation")}` : ""}` },
      { key: "r", label: "Role", cell: (p) => `<select data-role="${esc(p.person)}" aria-label="Role of ${esc(p.person)}">${ROLES.filter((x) => !p.automation || x === "viewer" || x === "analyst").map((x) => `<option value="${x}"${x === p.role ? " selected" : ""}>${x}</option>`).join("")}</select>` },
      { key: "s", label: "State", cell: (p) => badge(p.status === "active" ? "enforce" : p.status === "invited" ? "canary" : "retired", p.status) },
      { key: "k", label: "Passkeys", cls: "num", cell: (p) => fmt(p.passkeys) },
      { key: "n", label: "Sessions", cls: "num", cell: (p) => fmt(p.sessions) },
      { key: "l", label: "Last sign-in", attrs: (p) => ` title="${esc(p.last_signin ?? "")}"`, cell: (p) => (p.last_signin ? esc(ago(p.last_signin)) : `<span class="faint">Never</span>`) },
      { key: "a", label: "", cell: (p) => `${p.automation ? "" : `<button class="btn" type="button" data-invite="${esc(p.person)}">Invite</button> <button class="btn" type="button" data-recover="${esc(p.person)}">Recovery</button> ${p.role === "approver" || p.role === "admin" ? `<button class="btn" type="button" data-confirm="${esc(p.person)}" title="Confirm another admin's request to recover this person">Confirm recovery</button> ` : ""}`}<button class="btn" type="button" data-signout="${esc(p.person)}"${p.sessions ? "" : " disabled"}>Sign out</button> <button class="btn" type="button" data-${p.status === "disabled" ? "enable" : "disable"}="${esc(p.person)}"${p.person === me?.id ? " disabled" : ""}>${p.status === "disabled" ? "Enable" : "Disable"}</button>` },
    ]))}
      <form class="form" id="p-add" style="margin-top:22px;max-width:640px" autocomplete="off"><h3 class="sub">Add a person</h3><label>Person<input name="person" placeholder="alice@example.com" required></label><label>Role<select name="role">${ROLES.map((x) => `<option value="${x}"${x === "analyst" ? " selected" : ""}>${x}</option>`).join("")}</select></label><div class="actions"><button class="btn gold" type="submit">Add and show the invite</button></div></form></section>
      <section class="block"><h2>Sign-ins</h2><form class="filters" id="p-f"><select name="outcome" aria-label="Outcome"><option value="">Any outcome</option><option value="ok"${filter.includes("ok") ? " selected" : ""}>Signed in</option><option value="failed"${filter.includes("failed") ? " selected" : ""}>Refused</option></select></form>
      ${resourceState(s, "sign-ins", (d) => (d.signins.length ? table(d.signins, [
        { key: "t", label: "When", attrs: (x) => ` title="${esc(x.ts)}"`, cell: (x) => esc(when(x.ts)) },
        { key: "p", label: "Person", cell: (x) => (x.person ? esc(x.person) : `<span class="faint">Unknown</span>`) },
        { key: "m", label: "Method", cls: "mono", cell: (x) => esc(x.method) },
        { key: "o", label: "Outcome", cell: (x) => badge(x.outcome === "ok" ? "enforce" : "foreign", x.outcome === "ok" ? "signed in" : "refused") },
        { key: "i", label: "Address", cls: "mono", cell: (x) => esc(x.ip) },
        { key: "r", label: "Why", cell: (x) => esc(x.reason) },
      ]) : emptyState("No sign-in matches.")))}</section>`, root);
    if (!root.dataset.bound) {
      root.dataset.bound = "1";
      const act = (p: Promise<any>, ok: (v: any) => string) => p.then((v) => { T.said = ok(v); T.refused = false; people?.refresh(); signins?.refresh(); }).catch((e) => { T.said = e instanceof ApiError ? e.message : "The service did not answer. Nothing changed."; T.refused = true; }).finally(() => ctx.schedule());
      const enc = encodeURIComponent;
      /** Every change to people asks for a fresh passkey confirmation bound to the person it concerns (action admin.people). */
      const confirmed = async (target: string, run: (headers: Record<string, string>) => Promise<any>, ok: (v: any) => string): Promise<void> => {
        const su = await stepUp({ action: "admin.people", target });
        if ("refused" in su) { T.said = su.refused; T.refused = true; ctx.schedule(); return; }
        await act(run(su.headers), ok);
      };
      root.addEventListener("click", (e) => {
        const t = e.target as HTMLElement;
        const b = (k: string) => t.closest<HTMLElement>(`[data-${k}]`)?.dataset[k];
        const inv = b("invite"), rec = b("recover"), conf = b("confirm"), out = b("signout"), dis = b("disable"), en = b("enable");
        const show = (kind: string, person: string) => confirmed(person, (headers) => api(`/v1/admin/people/${enc(person)}/${kind}`, { method: "POST", body: {}, headers }), (v) => {
          // A recovery of an approver or admin is two people: the first call is a request, a second person confirms it, the first collects the ticket.
          if (v.status === "pending") return `Recovery of ${person} is requested. A second admin or approver confirms it (Confirm recovery on their row), then ask again here to collect the ticket.`;
          T.ticket = { person, link: v.link, expires_at: v.expires_at };
          return `A ${kind} was issued for ${person}.`;
        });
        if (inv) void show("invite", inv);
        if (rec) void show("recovery", rec);
        if (conf) void confirmed(conf, (headers) => api(`/v1/admin/people/${enc(conf)}/recovery/confirm`, { method: "POST", body: {}, headers }), () => `You confirmed the recovery of ${conf}. The admin who asked for it collects the ticket.`);
        if (out) void confirmed(out, (headers) => api("/v1/admin/sessions/revoke-all", { method: "POST", body: { person: out }, headers }), (v) => `${out} was signed out of ${fmt(v.revoked)} session${v.revoked === 1 ? "" : "s"}.`);
        if (dis) void confirmed(dis, (headers) => api(`/v1/admin/people/${enc(dis)}`, { method: "PATCH", body: { status: "disabled" }, headers }), () => `${dis} is disabled and signed out.`);
        if (en) void confirmed(en, (headers) => api(`/v1/admin/people/${enc(en)}`, { method: "PATCH", body: { status: "active" }, headers }), () => `${en} is enabled.`);
        if (t.closest("[data-copy]") && T.ticket) void navigator.clipboard?.writeText(T.ticket.link);
        if (t.closest("[data-done]")) { T.ticket = null; ctx.schedule(); }
      });
      root.addEventListener("change", (e) => {
        const t = e.target as HTMLSelectElement;
        if (t.dataset.role) void confirmed(t.dataset.role, (headers) => api(`/v1/admin/people/${enc(t.dataset.role!)}`, { method: "PATCH", body: { role: t.value }, headers }), (v) => `${t.dataset.role} is now ${v.role}, and was signed out so it takes effect.`);
        if (t.name === "outcome" && t.closest("#p-f")) { filter = t.value ? `&outcome=${t.value}` : ""; signins?.stop(); signins = useResource(`/v1/admin/signins?limit=50${filter}`, { every: 5000, onChange: ctx.schedule }); }
      });
      root.addEventListener("submit", (e) => {
        const f = e.target as HTMLFormElement;
        if (f.id !== "p-add") return;
        e.preventDefault();
        const d = new FormData(f);
        const person = String(d.get("person") ?? "").trim();
        void confirmed(person.normalize("NFKC").toLowerCase(), (headers) => api("/v1/admin/people", { method: "POST", body: { person, role: String(d.get("role")) }, headers }), (v) => { T.ticket = { person: v.person, link: v.invite.link, expires_at: v.invite.expires_at }; f.reset(); return `${v.person} was added.`; });
      });
    }
  },
};
export const routes = ["people"];
export const nav: NavSpec | null = null;
export const feature = "identity";
