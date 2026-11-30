/** My account: my open sessions (the current one marked), sign out everywhere, and my passkeys. */
import { api, ApiError, useResource, type Resource } from "../../api.ts";
import { createPasskey, passkeyFailure } from "../../webauthn.ts";
import { type Page, esc, fmt, once, setHTML, ago, when } from "../ui.ts";
import { badge, emptyState, resourceState, stepUp, table } from "../kit/index.ts";
import type { NavSpec } from "../registry.ts";

interface Sess { id: string; method: string; created_at: string; last_seen_at: string; idle_expires_at: string; abs_expires_at: string; ip: string; ua: string; current: boolean }
interface Key { id: string; label: string; created_at: string; last_used_at: string | null }
let sess: Resource<{ sessions: Sess[] }> | null = null;
let keys: Resource<{ passkeys: Key[] }> | null = null;
const T = { said: "", refused: false };

export const page: Page = {
  id: "account",
  title: "My account",
  enter(ctx) {
    sess?.stop(); keys?.stop();
    sess = useResource("/v1/me/sessions", { every: 5000, onChange: ctx.schedule });
    keys = useResource("/v1/me/passkeys", { every: 8000, onChange: ctx.schedule });
  },
  render(root, ctx) {
    once(root, `<header class="page-head"><h1 id="a-h">My account</h1></header><div id="a-say"></div><section class="block"><h2>My sessions</h2><div id="a-sess"></div></section><section class="block"><h2>My passkeys</h2><div id="a-keys"></div></section>`);
    const me = ctx.S.people.find((p: any) => p.id === ctx.actor);
    const h = root.querySelector<HTMLElement>("#a-h")!;
    const t = me ? `${me.label}, ${/^[aeiou]/i.test(me.role) ? "an" : "a"} ${me.role}.` : "My account";
    if (h.textContent !== t) h.textContent = t;
    setHTML("#a-say", T.said ? `<p class="voice${T.refused ? " refused" : ""}" role="status">${esc(T.said)}</p>` : "", root);
    const s = sess?.get() ?? { state: "loading" as const };
    setHTML("#a-sess", resourceState(s, "sessions", (d) => table(d.sessions, [
      { key: "w", label: "Session", cell: (x) => `${x.current ? badge("enforce", "this one") : ""} <span class="mono">${esc(x.id)}</span>` },
      { key: "m", label: "Signed in with", cell: (x) => esc(x.method === "demo" ? "demo switch" : x.method) },
      { key: "c", label: "Started", attrs: (x) => ` title="${esc(when(x.created_at))}"`, cell: (x) => esc(ago(x.created_at)) },
      { key: "l", label: "Last used", cell: (x) => esc(ago(x.last_seen_at)) },
      { key: "e", label: "Ends", attrs: (x) => ` title="idle ${esc(x.idle_expires_at)}, at most ${esc(x.abs_expires_at)}"`, cell: (x) => `<span data-until="${esc(x.idle_expires_at)}"></span>` },
      { key: "i", label: "From", cls: "mono", cell: (x) => `${esc(x.ip)} <span class="faint">${esc(x.ua.slice(0, 40))}</span>` },
      { key: "a", label: "", cell: (x) => `<button class="btn" type="button" data-end="${esc(x.id)}">${x.current ? "Sign out" : "End"}</button>` },
    ]) + `<div class="actions"><button class="btn gold" type="button" data-all>Sign out everywhere</button></div><p class="note">${fmt(d.sessions.length)} open. A session ends after 30 minutes without use, and at most 12 hours after it started.</p>`), root);
    const k = keys?.get() ?? { state: "loading" as const };
    const demo = !!ctx.S.demo;
    setHTML("#a-keys", resourceState(k, "passkeys", (d) => (d.passkeys.length ? table(d.passkeys, [
      { key: "l", label: "Passkey", cell: (x) => esc(x.label || x.id) },
      { key: "c", label: "Added", cell: (x) => esc(when(x.created_at)) },
      { key: "u", label: "Last used", cell: (x) => (x.last_used_at ? esc(ago(x.last_used_at)) : `<span class="faint">Not yet</span>`) },
      { key: "r", label: "", cell: (x) => `<button class="btn" type="button" data-rm="${esc(x.id)}"${d.passkeys.length < 2 ? ' disabled title="Your only passkey. Add another first."' : ""}>Remove</button>` },
    ]) : emptyState(demo ? "Demo mode: this person has no passkey." : "No passkey."))
      + (demo ? "" : `<div class="actions"><button class="btn gold" type="button" data-add>Add a passkey</button></div><p class="note">Adding one asks you to confirm with a passkey you already have.</p>`)), root);
    if (!root.dataset.bound) {
      root.dataset.bound = "1";
      const act = (p: Promise<any>, ok: string, then?: () => void) => p.then(() => { T.said = ok; T.refused = false; sess?.refresh(); keys?.refresh(); then?.(); }).catch((e) => { T.said = e instanceof ApiError ? e.message : passkeyFailure(e); T.refused = true; }).finally(() => ctx.schedule());
      const currentId = () => { const g = sess?.get(); return g && g.state === "ready" ? g.data.sessions.find((x) => x.current)?.id : undefined; };
      const out = () => { history.replaceState(null, "", location.pathname + "#/"); location.reload(); };
      root.addEventListener("click", (e) => {
        const t2 = e.target as HTMLElement;
        const end = t2.closest<HTMLElement>("[data-end]")?.dataset.end;
        const rm = t2.closest<HTMLElement>("[data-rm]")?.dataset.rm;
        if (end) void act(api(`/v1/me/sessions/${encodeURIComponent(end)}`, { method: "DELETE" }), "That session ended.", end === currentId() ? out : undefined);
        if (t2.closest("[data-all]")) void act(api("/v1/me/sessions/revoke-all", { method: "POST", body: {} }), "Signed out everywhere.", out);
        if (rm) {
          // Removing a passkey asks for a fresh confirmation bound to that passkey, so a stolen session cannot do it quietly.
          void (async () => {
            const su = await stepUp({ action: "passkey.remove", target: rm });
            if ("refused" in su) { T.said = su.refused; T.refused = true; ctx.schedule(); return; }
            await act(api(`/v1/me/passkeys/${encodeURIComponent(rm)}`, { method: "DELETE", headers: su.headers }), "That passkey was removed.");
          })();
        }
        if (t2.closest("[data-add]")) {
          void (async () => {
            try {
              const su = await stepUp({ action: "passkey.add", target: ctx.actor });
              if ("refused" in su) { T.said = su.refused; T.refused = true; ctx.schedule(); return; }
              const o = await api("/v1/me/passkeys/options", { method: "POST", body: {}, headers: su.headers });
              const attestation = await createPasskey(o.options);
              await api("/v1/me/passkeys/verify", { method: "POST", body: { challenge_id: o.challenge_id, attestation } });
              T.said = "Passkey added."; T.refused = false; keys?.refresh();
            } catch (err) { T.said = err instanceof ApiError ? err.message : passkeyFailure(err); T.refused = true; }
            ctx.schedule();
          })();
        }
      });
    }
  },
};
export const routes = ["account"];
export const nav: NavSpec = { group: "Admin", label: "My account", order: 9, roles: ["viewer", "analyst", "approver", "admin"] };
export const feature = "identity";
