/**
 * F1 Identity and access. People sign in with passkeys (WebAuthn) and act through sessions; machines keep API keys.
 * A fresh passkey assertion (step-up) stands before every approval, enforce and restore, so the two-person rule binds to
 * two authenticated people. See notes/DASHBOARD_SPEC.md section 3 and deploy/demo/README.md.
 */
import fs from "node:fs";
import { ServiceError, defineFeature } from "../runtime.ts";
import { adminRoutes } from "./admin-routes.ts";
import { authRoutes } from "./auth-routes.ts";
import { demoRoutes } from "./demo-routes.ts";
import { csrfOf as csrfOfCookie, isRole, nowIso, normalizePerson, PERSON } from "./lib.ts";
import { meRoutes } from "./me-routes.ts";
import { T, makeIdentity, type Ctx } from "./state.ts";

export default defineFeature({
  name: "identity",
  version: "1.0.0",
  requires: [],
  ledgerKinds: [
    "identity.signin", "identity.signin_failed", "identity.logout", "identity.session_revoked", "identity.passkey_added", "identity.passkey_removed",
    "identity.person_created", "identity.person_updated", "identity.person_disabled", "identity.invite_issued", "identity.invite_redeemed", "identity.recovery_issued", "identity.invite_opened", "identity.recovery_requested", "identity.recovery_confirmed",
    "identity.stepup_requested", "identity.stepup_issued", "identity.stepup_consumed", "identity.password_changed", "identity.demo_switch", "identity.demo_replay", "identity.passkey_backup_state_changed", "identity.notice_acknowledged",
  ],
  securityKinds: [
    "identity.signin", "identity.session_revoked", "identity.passkey_added", "identity.passkey_removed", "identity.person_created", "identity.person_updated", "identity.person_disabled",
    "identity.invite_issued", "identity.invite_redeemed", "identity.recovery_requested", "identity.recovery_confirmed", "identity.recovery_issued", "identity.stepup_issued", "identity.stepup_consumed", "identity.password_changed", "identity.demo_switch",
  ],
  migrations: "migrations",
  routePrefixes: ["/v1/auth", "/v1/me", "/v1/admin", "/v1/demo"],
  config: {
    demo: { type: "bool", default: false },
    demoPeople: { type: "list", default: [] },
    bootstrap: { type: "list", default: [] },
    bootstrapTicketFile: { type: "string", default: null },
    requireSessions: { type: "bool", default: false },
    extraOrigins: { type: "list", default: [] },
    demoSensorKeyFile: { type: "string", default: null },
  },
  register(ctx: Ctx) {
    const I = makeIdentity(ctx);
    ctx.auth.registerProvider(I.provider);

    // CSRF: a request that carries a session cookie and no API key must come from the console's own origin and carry x-csrf.
    // The public sign-in routes have no session yet: they check the Origin only (a cross-site page cannot sign someone in).
    ctx.auth.addUnsafeMethodCheck((req) => {
      if (I.byKey(req)) return; // authenticated by an API key (decided by the authentication result, not by the header's spelling)
      const origin = req.headers.origin;
      const tok = I.cookieOf(req);
      const publicRoute = !(req.routeOptions.config as { role?: string } | undefined)?.role;
      if (publicRoute) {
        if (origin && !I.origins.includes(String(origin))) throw new ServiceError(403, "csrf", "Refused. This request came from another site.");
        return;
      }
      if (!tok) return; // no cookie: the credential layer answers 401
      if (!origin || !I.origins.includes(String(origin))) throw new ServiceError(403, "csrf", "Refused. A change made with a session must come from the console's own page (same origin).");
      const sent = String(req.headers["x-csrf"] ?? "");
      if (!sent || !I.safeEqual(sent, csrfOfCookie(tok))) throw new ServiceError(403, "csrf", "Refused. The change did not carry the session's CSRF token. Reload the console and try again.");
    });

    // Step-up: approval issue, enforce and restore need a signed-in person who just confirmed with a passkey.
    ctx.auth.setStepUpPolicy((action, p, { ruleId, req }) => {
      if (p.kind === "key") {
        if (!I.enforcing()) return { ok: true };
        return { ok: false, status: 403, code: "step_up_required", message: `Refused. An API key cannot ${action === "approval.issue" ? "approve" : action === "rule.enforce" ? "move a rule to enforce" : action === "rule.restore" ? "restore a rule" : action === "library.severity" ? "change a rule's severity" : action === "automation.resume" ? "turn the playbook kill switch off" : action.startsWith("automation.") ? "approve a containment or release" : "confirm this"}: that takes a signed-in person who confirms with a passkey. Sign in to the console.` };
      }
      const r = I.consumeStepUp(req, p, action, ruleId);
      return r.ok ? { ok: true, evidence: { stepup_nonce: r.nonce, credential: "session" } } : r;
    });

    // An approval a person issued stands while that person is still active and still an approver.
    ctx.auth.setApproverCheck((ref, person) => {
      if (!ref.startsWith("ses_")) return null;
      const who = person ? I.person(person) : null;
      if (!who || who.status !== "active" || who.automation || (who.role !== "approver" && who.role !== "admin")) {
        return { ok: false, message: "The person who issued this approval is no longer an active approver. Its approvals are not accepted; an approver issues a new one." };
      }
      return { ok: true };
    });

    // Ceremonies in flight and spent tickets do not pile up.
    ctx.jobs.every("tidy", 300, () => {
      const cut = new Date(Date.now() - 3600_000).toISOString();
      ctx.db.prepare("DELETE FROM identity_challenges WHERE tenant_id=? AND expires_at<?").run(T, cut);
    });

    authRoutes(I);
    meRoutes(I);
    adminRoutes(I);
    demoRoutes(I);
    seedPeople(ctx, I);
  },
  api(ctx: Ctx) {
    return { name: ctx.name };
  },
});

/** "alice@soc.example:analyst,bob@soc.example:approver" */
function parseSpecs(list: string[]): { person: string; role: string }[] {
  return list.map((s) => {
    const i = s.lastIndexOf(":");
    return { person: normalizePerson(i > 0 ? s.slice(0, i) : s), role: i > 0 ? s.slice(i + 1).trim() : "viewer" };
  });
}

/**
 * First-run people, from the operator's environment. Demo people (demo mode only) are active at once and can be switched to.
 * Bootstrap people start invited and get an invite ticket, written to a 0600 file the operator reads (never to a log).
 */
function seedPeople(ctx: Ctx, I: ReturnType<typeof makeIdentity>): void {
  const demo = I.demoOn ? parseSpecs(ctx.cfg.demoPeople) : [];
  const boot = parseSpecs(ctx.cfg.bootstrap);
  if (!demo.length && !boot.length) return;
  const lines: string[] = [];
  ctx.store.tx(() => {
    for (const [list, isDemo] of [[demo, true], [boot, false]] as const) {
      for (const s of list) {
        if (!PERSON.test(s.person) || !isRole(s.role)) throw new Error(`Identity seed: ${s.person}:${s.role} is not a person and a role (viewer, analyst, approver, admin).`);
        if (I.person(s.person)) continue;
        ctx.db.prepare("INSERT INTO identity_people (tenant_id, person, display, role, tags, status, automation, demo, created_by, created_at) VALUES (?,?,?,?,?,?,?,?,?,?)").run(T, s.person, "", s.role, "[]", isDemo ? "active" : "invited", 0, isDemo ? 1 : 0, "bootstrap", nowIso());
        ctx.record("identity", "identity.person_created", s.person, { role: s.role, automation: false, demo: isDemo, via: "bootstrap" });
        if (!isDemo) {
          const t = I.issueTicket(s.person, "invite", "bootstrap");
          ctx.record("identity", "identity.invite_issued", s.person, { expires_at: t.expires_at, via: "bootstrap" });
          lines.push(`${s.person}\t${t.ticket}`);
        }
      }
    }
  });
  if (lines.length && ctx.cfg.bootstrapTicketFile) {
    fs.writeFileSync(ctx.cfg.bootstrapTicketFile, lines.join("\n") + "\n", { mode: 0o600 });
    fs.chmodSync(ctx.cfg.bootstrapTicketFile, 0o600); // the mode above applies only to a file that did not exist
  }
}
