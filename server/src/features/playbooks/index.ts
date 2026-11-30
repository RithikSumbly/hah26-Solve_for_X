/**
 * F10 Guarded automation: playbooks. A playbook is ordered steps (enrich, notify, contain, release). A person starts one from an alert
 * or a case, never automatically. enrich and notify need the analyst role. contain and release go to the MOCK EDR (a local stand-in,
 * see server/tools/mock-edr and the feature README.md) and only after two different approvers, each through ctx.auth.stepUp bound to the run and the host.
 * Every step is read back; a failed read-back stops the run and a rollback is offered, which needs the same two approvals.
 * A dry run writes one ledger entry and nothing else. See notes/DASHBOARD_SPEC.md section 12.
 */
import { randomBytes } from "node:crypto";
import { ServiceError, defineFeature, type FeatureContext, type FastifyRequest, type Principal } from "../runtime.ts";
import { EdrError, KILL_SWITCH_TARGET, MOCK_NOTE, POLICY, STEPUP_ACTION, TARGET_SYSTEM, edrCall, isDestructive, planStep, sha, stepUpTarget, validHost, validateSteps, type PlannedStep, type Step } from "./lib.ts";

const nowIso = () => new Date().toISOString();
const newId = (p: string) => `${p}_${randomBytes(6).toString("hex")}`;
const who = (p: Principal) => p.person ?? p.label;
const refuse = (status: number, code: string, message: string) => new ServiceError(status, code, message);
const obj = (properties: Record<string, unknown>, required = Object.keys(properties)) => ({ type: "object", additionalProperties: false, required, properties }) as const;
const anyObj = { type: "object", additionalProperties: true } as const;
const nstr = { type: ["string", "null"] } as const;
const pbParams = obj({ id: { type: "string", pattern: "^pb_[0-9a-f]{12}$" } });
const runParams = obj({ id: { type: "string", pattern: "^run_[0-9a-f]{12}$" } });
const SOURCE = { alert_id: { type: "string", minLength: 1, maxLength: 64 }, case_id: { type: "string", minLength: 1, maxLength: 64 }, host: { type: "string", minLength: 1, maxLength: 128 } };
const stepSchema = { type: "object", additionalProperties: true, required: ["type"], properties: { type: { type: "string" } } } as const;

interface PbRow { id: string; name: string; description: string; steps: string; owner: string; enabled: number; version: number; sha256: string; created_at: string; updated_at: string }
interface RunRow {
  id: string; playbook_id: string; playbook_name: string; playbook_version: number; playbook_sha256: string; source_kind: string; source_ref: string; host: string; reason: string;
  status: string; requested_by: string; error: string | null; rollback_status: string | null; rollback_by: string | null; rollback_reason: string | null; rollback_expires_at: string | null;
  created_at: string; updated_at: string; finished_at: string | null;
}
interface StepRow { n: number; type: string; spec: string; status: string; request: string | null; response: string | null; verification: string | null; rollback: string | null; expires_at: string | null; started: string | null; finished: string | null }
interface ApprovalRow { n: number; scope: string; person: string; decision: string; reason: string | null; at: string }

const parse = (s: string | null): unknown => { if (s === null) return null; try { return JSON.parse(s); } catch { return null; } };

export default defineFeature({
  name: "playbooks",
  version: "1.0.0",
  requires: [],
  ledgerKinds: [
    "playbooks.playbook_saved", "playbooks.dry_run", "playbooks.run_started", "playbooks.run_finished", "playbooks.run_failed", "playbooks.run_rejected", "playbooks.step_done",
    "playbooks.approval_requested", "playbooks.approval_given", "playbooks.approval_rejected",
    "playbooks.action_executing", "playbooks.action_executed", "playbooks.action_verified", "playbooks.action_unverified", "playbooks.action_failed",
    "playbooks.rollback_requested", "playbooks.rollback_finished", "playbooks.rollback_failed",
    "playbooks.run_cancelled", "playbooks.kill_switch_on", "playbooks.kill_switch_off",
  ],
  securityKinds: [
    "playbooks.playbook_saved", "playbooks.approval_given", "playbooks.approval_rejected", "playbooks.action_executing", "playbooks.action_executed", "playbooks.action_verified",
    "playbooks.action_unverified", "playbooks.action_failed", "playbooks.rollback_requested", "playbooks.rollback_finished", "playbooks.rollback_failed",
    "playbooks.kill_switch_on", "playbooks.kill_switch_off",
  ],
  migrations: "migrations",
  routePrefixes: ["/v1/playbooks", "/v1/playbook-runs"],
  config: {
    edrUrl: { type: "string", default: null },
    approvalTtlS: { type: "int", default: 900, min: 30, max: 86_400 },
    edrTimeoutMs: { type: "int", default: 5000, min: 200, max: 60_000 },
  },
  register(ctx: FeatureContext<{ edrUrl: string | null; approvalTtlS: number; edrTimeoutMs: number }>) {
    const T = (req: FastifyRequest) => ctx.tenant(req);
    const all = <R>(sql: string, ...a: unknown[]) => ctx.db.prepare(sql).all(...(a as never[])) as R[];
    const one = <R>(sql: string, ...a: unknown[]) => ctx.db.prepare(sql).get(...(a as never[])) as R | undefined;
    const safe = <R>(f: () => R, d: R): R => { try { return f(); } catch { return d; } };

    // ---- Overview tiles: runs waiting for an approver, and the kill switch (attention while it is on)
    ctx.overview.tile({
      id: "runs_waiting", title: "Playbook runs waiting", role: "viewer",
      read(tenant) {
        const n = Number((one<{ c: number }>("SELECT COUNT(*) c FROM playbooks_run WHERE tenant_id=? AND status='awaiting_approval'", tenant))?.c ?? 0);
        return { value: n, unit: "runs", state: n > 0 ? "attention" : "ok", detail: n ? "Each waits for a person to approve the next containment or release step." : "No run waits for approval.", href: "#/playbooks" };
      },
    });
    ctx.overview.tile({
      id: "kill_switch", title: "Playbook kill switch", role: "viewer",
      read(tenant) {
        const r = one<{ active: number; reason: string }>("SELECT active, reason FROM playbooks_switch WHERE tenant_id=?", tenant);
        const on = !!r?.active;
        return { value: on ? "On" : "Off", state: on ? "attention" : "ok", detail: on ? `No containment or release runs. Reason given: ${r!.reason}` : "Containment and release steps may run once approved.", href: "#/playbooks" };
      },
    });
    const busy = new Set<string>();

    // ---- reading -----------------------------------------------------------------------------------------------------------
    const pbOut = (r: PbRow) => ({ id: r.id, name: r.name, description: r.description, steps: parse(r.steps) as Step[], owner: r.owner, enabled: !!r.enabled, version: r.version, sha256: r.sha256, created_at: r.created_at, updated_at: r.updated_at });
    const loadPb = (t: string, id: string): PbRow => one<PbRow>("SELECT * FROM playbooks_playbook WHERE tenant_id=? AND id=?", t, id) ?? (() => { throw refuse(404, "not_found", "No such playbook."); })();
    const loadRun = (t: string, id: string): RunRow => one<RunRow>("SELECT * FROM playbooks_run WHERE tenant_id=? AND id=?", t, id) ?? (() => { throw refuse(404, "not_found", "No such run."); })();
    const stepsOf = (t: string, id: string) => all<StepRow>("SELECT n, type, spec, status, request, response, verification, rollback, expires_at, started, finished FROM playbooks_step WHERE tenant_id=? AND run_id=? ORDER BY n", t, id);
    const approvalsOf = (t: string, id: string) => all<ApprovalRow>("SELECT n, scope, person, decision, reason, at FROM playbooks_approval WHERE tenant_id=? AND run_id=? ORDER BY at, rowid", t, id);
    const isPast = (iso: string | null) => !!iso && Date.parse(iso) <= Date.now();

    function rollbackInfo(r: RunRow, steps: StepRow[]): { available: boolean; reason: string; status: string | null; expires_at: string | null } {
      const rbPending = r.rollback_status === "awaiting_approval" && !isPast(r.rollback_expires_at);
      const status = r.rollback_status === "awaiting_approval" && !rbPending ? "expired" : r.rollback_status;
      const touched = steps.some((s) => s.type === "contain" && ["verified", "unverified", "executed", "failed", "executing"].includes(s.status));
      if (!touched) return { available: false, reason: "No contain step ran, so there is nothing to roll back.", status, expires_at: r.rollback_expires_at };
      if (r.status === "rolled_back") return { available: false, reason: "Already rolled back.", status, expires_at: r.rollback_expires_at };
      if (r.status === "awaiting_approval" || r.status === "running") return { available: false, reason: "The run is still waiting. Reject the pending approval first.", status, expires_at: r.rollback_expires_at };
      if (rbPending) return { available: false, reason: "A rollback is already waiting for approval.", status, expires_at: r.rollback_expires_at };
      if (r.rollback_status === "executing") return { available: false, reason: "A rollback is running.", status, expires_at: r.rollback_expires_at };
      return { available: true, reason: `Release ${r.host} in the ${TARGET_SYSTEM}. Needs two different approvers.`, status, expires_at: r.rollback_expires_at };
    }

    function runView(t: string, id: string) {
      const r = loadRun(t, id);
      const steps = stepsOf(t, id);
      const approvals = approvalsOf(t, id);
      const rb = rollbackInfo(r, steps);
      return {
        run: {
          id: r.id, playbook_id: r.playbook_id, playbook_name: r.playbook_name, playbook_version: r.playbook_version, playbook_sha256: r.playbook_sha256, source_kind: r.source_kind, source_ref: r.source_ref,
          host: r.host, reason: r.reason, status: r.status, requested_by: r.requested_by, error: r.error, created_at: r.created_at, updated_at: r.updated_at, finished_at: r.finished_at,
          target_system: TARGET_SYSTEM, mock: true, rollback: { ...rb, requested_by: r.rollback_by, reason: r.rollback_reason },
        },
        steps: steps.map((s) => ({
          n: s.n, type: s.type, spec: parse(s.spec), status: s.status, request: parse(s.request), response: parse(s.response), verification: parse(s.verification), rollback: parse(s.rollback),
          expires_at: s.expires_at, expired: s.status === "awaiting_approval" && isPast(s.expires_at), started: s.started, finished: s.finished,
          approvals_required: POLICY[s.type as keyof typeof POLICY]?.approvals ?? 0, target_system: isDestructive(s.type) ? TARGET_SYSTEM : null,
        })),
        approvals: approvals.map((a) => ({ n: a.n, scope: a.scope, person: a.person, decision: a.decision, reason: a.reason, at: a.at })),
        note: MOCK_NOTE,
      };
    }

    // ---- where a run starts: an alert or a case, and the host it is about ---------------------------------------------------------
    function resolveSource(t: string, b: { alert_id?: string; case_id?: string; host?: string }): { kind: "alert" | "case"; ref: string; host: string } {
      if (!!b.alert_id === !!b.case_id) throw refuse(400, "rejected", "Rejected. Start a playbook from exactly one of alert_id or case_id.");
      const wanted = b.host?.trim().toLowerCase();
      if (b.alert_id) {
        const a = safe(() => one<{ host: string }>("SELECT host FROM alerts_alert WHERE tenant_id=? AND id=?", t, b.alert_id!), undefined);
        if (!a) throw refuse(404, "not_found", `Not started. There is no alert ${b.alert_id.slice(0, 40)} (or the alerts feature is not running).`);
        if (!a.host) throw refuse(422, "no_host", "Not started. That alert names no host, so there is nothing to act on.");
        if (!validHost(a.host)) throw refuse(422, "bad_host", "Not started. The alert's host name is longer than 128 characters or has control characters, so a containment cannot be bound to it.");
        if (wanted && wanted !== a.host.toLowerCase()) throw refuse(422, "host_not_in_source", `Not started. The alert is about ${a.host}, not ${b.host}.`);
        return { kind: "alert", ref: b.alert_id, host: a.host };
      }
      const c = safe(() => one<{ id: string }>("SELECT id FROM cases_case WHERE tenant_id=? AND id=?", t, b.case_id!), undefined);
      if (!c) throw refuse(404, "not_found", `Not started. There is no case ${b.case_id!.slice(0, 40)} (or the cases feature is not running).`);
      const hosts = new Set<string>();
      for (const l of safe(() => all<{ kind: string; ref: string }>("SELECT kind, ref FROM cases_link WHERE tenant_id=? AND case_id=? AND kind IN ('entity','alert')", t, c.id), [])) {
        if (l.kind === "entity" && l.ref.startsWith("host:")) hosts.add(l.ref.slice(5));
        if (l.kind === "alert") { const a = safe(() => one<{ host: string }>("SELECT host FROM alerts_alert WHERE tenant_id=? AND id=?", t, l.ref), undefined); if (a?.host) hosts.add(a.host); }
      }
      const list = [...hosts].filter(validHost);
      if (!list.length) throw refuse(422, "no_host", "Not started. The case links no host, so there is nothing to act on. Link a host entity or an alert with a host first.");
      if (wanted) {
        const hit = list.find((h) => h.toLowerCase() === wanted);
        if (!hit) throw refuse(422, "host_not_in_source", `Not started. The case does not involve ${b.host}. Its hosts: ${list.join(", ")}.`);
        return { kind: "case", ref: c.id, host: hit };
      }
      if (list.length > 1) throw refuse(422, "host_needed", `Not started. The case involves several hosts (${list.join(", ")}). Say which one in host.`);
      return { kind: "case", ref: c.id, host: list[0]! };
    }

    // ---- enrich: internal lookups, read only ---------------------------------------------------------------------------------------
    function lookup(t: string, kind: string, host: string): Record<string, unknown> {
      if (kind === "entity_risk") {
        const alerts = safe(() => all<{ severity: string; priority: number; status: string }>("SELECT severity, priority, status FROM alerts_alert WHERE tenant_id=? AND lower(host)=lower(?) AND status IN ('open','new','triaged','investigating')", t, host), null);
        const ent = safe(() => one<{ events_total: number; first_seen: string; last_seen: string }>("SELECT events_total, first_seen, last_seen FROM entities_entity WHERE tenant_id=? AND kind='host' AND name_lc=lower(?)", t, host), undefined);
        const by: Record<string, number> = {};
        for (const a of alerts ?? []) by[a.severity] = (by[a.severity] ?? 0) + 1;
        return { lookup: kind, host, source: "alerts and entities features, read only", alerts_available: alerts !== null, open_alerts: alerts?.length ?? 0, by_severity: by, max_priority: alerts?.length ? Math.max(...alerts.map((a) => a.priority)) : null, entity_known: !!ent, events_total: ent?.events_total ?? null, first_seen: ent?.first_seen ?? null, last_seen: ent?.last_seen ?? null, entity_page: `#/entities/host/${host}` };
      }
      if (kind === "coverage") {
        const firing = safe(() => all<{ rule_id: string; ring: string; hits: number }>("SELECT rule_id, ring, SUM(hit_count) hits FROM alerts_alert WHERE tenant_id=? AND lower(host)=lower(?) GROUP BY rule_id, ring ORDER BY hits DESC LIMIT 20", t, host), null);
        const stats = safe(() => (ctx.features.get<{ stats(): { parsed: { rules: number; techniques: unknown[] } } }>("coverage")?.stats().parsed) ?? null, null);
        return { lookup: kind, host, source: "alerts and coverage features, read only", rules_firing_on_host: firing ?? [], alerts_available: firing !== null, ruleset_rules: stats?.rules ?? null, ruleset_techniques: stats ? stats.techniques.length : null, scope: "Sysmon process creation only" };
      }
      const hunts = safe(() => one<{ n: number }>("SELECT COUNT(*) n FROM hunts_hunt WHERE tenant_id=? AND enabled=1", t), undefined);
      const findings = safe(() => one<{ n: number }>("SELECT COUNT(*) n FROM hunts_finding WHERE tenant_id=? AND status='new'", t), undefined);
      return { lookup: kind, host, source: "hunts feature, read only", hunts_available: !!hunts, enabled_hunts: hunts?.n ?? 0, new_findings: findings?.n ?? 0, note: "Hunt findings are not tied to one host, so these counts cover the whole fleet." };
    }

    // ---- the run -----------------------------------------------------------------------------------------------------------------
    function failRun(t: string, p: Principal | string, run: RunRow, n: number | null, message: string): void {
      ctx.store.tx(() => {
        const at = nowIso();
        ctx.db.prepare("UPDATE playbooks_run SET status='failed', error=?, updated_at=?, finished_at=? WHERE tenant_id=? AND id=?").run(message, at, at, t, run.id);
        ctx.db.prepare("UPDATE playbooks_step SET status='not_run' WHERE tenant_id=? AND run_id=? AND status='pending'").run(t, run.id);
        ctx.record(p, "playbooks.run_failed", run.id, { playbook: run.playbook_id, host: run.host, step: n, error: message, target_system: TARGET_SYSTEM, mock: true });
      });
    }

    /** Runs pending steps in order until one needs approval, one fails, or none are left. enrich and notify run here; contain and release never do. */
    function advance(t: string, p: Principal, runId: string): void {
      for (;;) {
        const run = loadRun(t, runId);
        const next = stepsOf(t, runId).find((s) => s.status === "pending");
        if (!next) {
          ctx.store.tx(() => {
            const at = nowIso();
            ctx.db.prepare("UPDATE playbooks_run SET status='succeeded', updated_at=?, finished_at=? WHERE tenant_id=? AND id=?").run(at, at, t, runId);
            ctx.record(p, "playbooks.run_finished", runId, { playbook: run.playbook_id, host: run.host, outcome: "succeeded" });
          });
          return;
        }
        if (!(next.type in POLICY)) { failRun(t, p, run, next.n, `Step ${next.n} has type ${next.type}, which no policy allows. Stopped.`); return; }
        if (isDestructive(next.type)) {
          const at = nowIso();
          const expires = new Date(Date.now() + ctx.cfg.approvalTtlS * 1000).toISOString();
          ctx.store.tx(() => {
            ctx.db.prepare("UPDATE playbooks_step SET status='awaiting_approval', expires_at=? WHERE tenant_id=? AND run_id=? AND n=?").run(expires, t, runId, next.n);
            ctx.db.prepare("UPDATE playbooks_run SET status='awaiting_approval', updated_at=? WHERE tenant_id=? AND id=?").run(at, t, runId);
            const plan = planStep(parse(next.spec) as Step, next.n, run.host, runId, run.reason);
            ctx.record(p, "playbooks.approval_requested", runId, { step: next.n, action: next.type, host: run.host, requested_by: run.requested_by, reason: run.reason, source: `${run.source_kind}:${run.source_ref}`, approvals_needed: 2, expires_at: expires, request: plan.request, target_system: TARGET_SYSTEM, mock: true });
          });
          return;
        }
        const spec = parse(next.spec) as Step;
        const started = nowIso();
        try {
          if (spec.type === "enrich") {
            const result = lookup(t, spec.lookup!, run.host);
            ctx.store.tx(() => {
              ctx.db.prepare("UPDATE playbooks_step SET status='verified', request=?, response=?, verification=?, started=?, finished=? WHERE tenant_id=? AND run_id=? AND n=?")
                .run(JSON.stringify({ lookup: spec.lookup, host: run.host }), JSON.stringify(result), JSON.stringify({ ok: true, read_back: "The lookup answered without an error." }), started, nowIso(), t, runId, next.n);
              ctx.record(p, "playbooks.step_done", runId, { step: next.n, type: "enrich", lookup: spec.lookup, host: run.host, response_sha256: sha(result), status: "verified" });
            });
          } else {
            const request = { kind: "playbooks.notify", message: spec.message ?? "", host: run.host, run_id: runId, playbook: run.playbook_name };
            let deliveryId: string | null = null;
            let seen = false;
            ctx.store.tx(() => {
              deliveryId = ctx.facade.notify("playbooks", "playbooks.notify", request);
              seen = deliveryId !== null && !!safe(() => one<{ delivery_id: string }>("SELECT delivery_id FROM webhook_outbox WHERE delivery_id=?", deliveryId), undefined);
              const status = deliveryId === null ? "skipped" : seen ? "verified" : "unverified";
              const verification = deliveryId === null ? { ok: null, read_back: "Skipped. No webhook is configured, so nothing was queued." } : { ok: seen, read_back: seen ? "The delivery is in the webhook outbox." : "The delivery was not found in the outbox." };
              ctx.db.prepare("UPDATE playbooks_step SET status=?, request=?, response=?, verification=?, started=?, finished=? WHERE tenant_id=? AND run_id=? AND n=?")
                .run(status, JSON.stringify(request), JSON.stringify({ delivery_id: deliveryId }), JSON.stringify(verification), started, nowIso(), t, runId, next.n);
              ctx.record(p, "playbooks.step_done", runId, { step: next.n, type: "notify", host: run.host, delivery_id: deliveryId, request_sha256: sha(request), status });
              if (status === "unverified") throw new Error("__unverified__");
            });
          }
        } catch (e) {
          const msg = (e as Error).message;
          if (msg === "__unverified__") {
            // The step row rolled back with the transaction; record the stop in its own.
            ctx.store.tx(() => {
              ctx.db.prepare("UPDATE playbooks_step SET status='unverified', started=?, finished=?, verification=? WHERE tenant_id=? AND run_id=? AND n=?").run(started, nowIso(), JSON.stringify({ ok: false, read_back: "The delivery was not found in the outbox." }), t, runId, next.n);
            });
            failRun(t, p, run, next.n, `Step ${next.n} (notify) could not be verified: the delivery is not in the outbox. Stopped.`);
            return;
          }
          ctx.store.tx(() => { ctx.db.prepare("UPDATE playbooks_step SET status='failed', started=?, finished=?, response=? WHERE tenant_id=? AND run_id=? AND n=?").run(started, nowIso(), JSON.stringify({ error: msg.slice(0, 300) }), t, runId, next.n); });
          failRun(t, p, run, next.n, `Step ${next.n} (${next.type}) failed: ${msg.slice(0, 200)}. Stopped.`);
          return;
        }
      }
    }

    // ---- the kill switch ---------------------------------------------------------------------------------------------------------
    interface SwitchRow { active: number; reason: string; changed_by: string; changed_at: string }
    const switchOf = (t: string) => {
      const r = one<SwitchRow>("SELECT active, reason, changed_by, changed_at FROM playbooks_switch WHERE tenant_id=?", t);
      return { on: !!r?.active, reason: r?.active ? r.reason : null, changed_by: r?.changed_by ?? null, changed_at: r?.changed_at ?? null };
    };
    const refuseIfKilled = (t: string): void => {
      const k = switchOf(t);
      if (k.on) throw refuse(423, "kill_switch_on", `Refused. The playbook kill switch is on, so no containment or release runs. Reason given: ${k.reason}. Waiting runs stay waiting. An admin turns the switch off.`);
    };

    const edrBase = (): string => {
      if (!ctx.cfg.edrUrl) throw refuse(409, "edr_not_configured", `Refused. No ${TARGET_SYSTEM} is configured, so nothing can be contained. An operator starts the mock (node server/tools/mock-edr/mock-edr.mjs) and sets MITHRIDATE_F_PLAYBOOKS_EDR_URL to its local address.`);
      return ctx.cfg.edrUrl;
    };

    /** One read-back of the host in the Mock EDR. */
    async function readHost(host: string): Promise<{ isolated: boolean; state: string; raw: Record<string, unknown> }> {
      const r = await edrCall(edrBase(), "GET", `/v1/hosts/${encodeURIComponent(host)}`, undefined, ctx.cfg.edrTimeoutMs);
      if (r.status !== 200) throw new EdrError(`The ${TARGET_SYSTEM} answered ${r.status} when the host was read back.`);
      return { isolated: r.json.isolated === true, state: String(r.json.state ?? ""), raw: r.json };
    }

    /** Executes one approved contain or release step: record intent, call, record the answer, read back, record the verdict. */
    async function executeStep(t: string, p: Principal, run: RunRow, n: number): Promise<boolean> {
      const row = stepsOf(t, run.id).find((s) => s.n === n)!;
      const isolate = row.type === "contain";
      const approvals = approvalsOf(t, run.id).filter((a) => a.n === n && a.scope === "step" && a.decision === "approve");
      // Defence in depth: whatever called this, two different approvers other than the requester must be on record.
      const people = new Set(approvals.map((a) => a.person));
      if (people.size < POLICY[row.type as "contain"].approvals || people.has(run.requested_by)) throw refuse(409, "policy", "Refused. This step needs two different approvers, and they are not on record.");
      refuseIfKilled(t);
      const base = edrBase();
      const req = { reason: run.reason, request_id: run.id };
      const path = `/v1/hosts/${encodeURIComponent(run.host)}/${isolate ? "isolate" : "release"}`;
      const startedAt = nowIso();
      const claimed = ctx.store.tx(() => {
        const c = Number((ctx.db.prepare("UPDATE playbooks_step SET status='executing', started=?, request=? WHERE tenant_id=? AND run_id=? AND n=? AND status='awaiting_approval'").run(startedAt, JSON.stringify({ method: "POST", path, body: req }), t, run.id, n) as { changes: number | bigint }).changes);
        if (c !== 1) return false;
        ctx.db.prepare("UPDATE playbooks_run SET status='running', updated_at=? WHERE tenant_id=? AND id=?").run(startedAt, t, run.id);
        ctx.record(p, "playbooks.action_executing", run.id, { step: n, action: row.type, host: run.host, approvers: [...people], request_sha256: sha(req), target_system: TARGET_SYSTEM, mock: true });
        return true;
      });
      if (!claimed) throw refuse(409, "conflict", "Refused. That step is no longer waiting for approval.");
      let answer: { status: number; json: Record<string, unknown> };
      try {
        answer = await edrCall(base, "POST", path, req, ctx.cfg.edrTimeoutMs);
        if (answer.status !== 200) throw new EdrError(`The ${TARGET_SYSTEM} answered ${answer.status}.`);
      } catch (e) {
        const msg = (e as Error).message.slice(0, 300);
        ctx.store.tx(() => {
          ctx.db.prepare("UPDATE playbooks_step SET status='failed', response=?, finished=? WHERE tenant_id=? AND run_id=? AND n=?").run(JSON.stringify({ error: msg }), nowIso(), t, run.id, n);
          ctx.record(p, "playbooks.action_failed", run.id, { step: n, action: row.type, host: run.host, error: msg, target_system: TARGET_SYSTEM, mock: true });
        });
        failRun(t, p, loadRun(t, run.id), n, `Step ${n} (${row.type}) failed at the ${TARGET_SYSTEM}: ${msg} The host's state is unknown; read it and roll back if needed. Stopped.`);
        return false;
      }
      ctx.store.tx(() => {
        ctx.db.prepare("UPDATE playbooks_step SET status='executed', response=? WHERE tenant_id=? AND run_id=? AND n=?").run(JSON.stringify(answer.json), t, run.id, n);
        ctx.record(p, "playbooks.action_executed", run.id, { step: n, action: row.type, host: run.host, response_sha256: sha(answer.json), target_system: TARGET_SYSTEM, mock: true });
      });
      let verdict: { ok: boolean; expected: string; observed: string; raw?: Record<string, unknown>; error?: string };
      try {
        const seen = await readHost(run.host);
        verdict = { ok: seen.isolated === isolate, expected: isolate ? "isolated" : "connected", observed: seen.state || (seen.isolated ? "isolated" : "connected"), raw: seen.raw };
      } catch (e) {
        verdict = { ok: false, expected: isolate ? "isolated" : "connected", observed: "unreadable", error: (e as Error).message.slice(0, 300) };
      }
      ctx.store.tx(() => {
        ctx.db.prepare("UPDATE playbooks_step SET status=?, verification=?, finished=? WHERE tenant_id=? AND run_id=? AND n=?").run(verdict.ok ? "verified" : "unverified", JSON.stringify({ ok: verdict.ok, read_back: `GET /v1/hosts/${run.host}`, expected: verdict.expected, observed: verdict.observed, ...(verdict.error ? { error: verdict.error } : {}) }), nowIso(), t, run.id, n);
        ctx.record(p, verdict.ok ? "playbooks.action_verified" : "playbooks.action_unverified", run.id, { step: n, action: row.type, host: run.host, expected: verdict.expected, observed: verdict.observed, target_system: TARGET_SYSTEM, mock: true });
      });
      if (!verdict.ok) {
        failRun(t, p, loadRun(t, run.id), n, `Step ${n} (${row.type}) could not be verified: the ${TARGET_SYSTEM} reports ${verdict.observed}, expected ${verdict.expected}. Stopped. A rollback is offered.`);
        return false;
      }
      return true;
    }

    /** The rollback: release the host (the inverse of each contain step, last first), reading the state back each time. */
    async function executeRollback(t: string, p: Principal, run: RunRow): Promise<void> {
      const base = edrBase();
      const approvers = [...new Set(approvalsOf(t, run.id).filter((a) => a.scope === "rollback" && a.decision === "approve").map((a) => a.person))];
      if (approvers.length < 2 || approvers.includes(run.rollback_by ?? "") || approvers.includes(run.requested_by)) throw refuse(409, "policy", "Refused. A rollback needs two different approvers, and they are not on record.");
      const claimed = ctx.store.tx(() => Number((ctx.db.prepare("UPDATE playbooks_run SET rollback_status='executing', updated_at=? WHERE tenant_id=? AND id=? AND rollback_status='awaiting_approval'").run(nowIso(), t, run.id) as { changes: number | bigint }).changes) === 1);
      if (!claimed) throw refuse(409, "conflict", "Refused. That rollback is no longer waiting for approval.");
      const contains = stepsOf(t, run.id).filter((s) => s.type === "contain" && ["verified", "unverified", "executed", "failed", "executing"].includes(s.status)).reverse();
      for (const s of contains) {
        const body = { reason: `rollback of ${run.id}: ${run.rollback_reason ?? ""}`.slice(0, 300), request_id: run.id };
        let ok = false; let detail: Record<string, unknown>;
        try {
          const r = await edrCall(base, "POST", `/v1/hosts/${encodeURIComponent(run.host)}/release`, body, ctx.cfg.edrTimeoutMs);
          if (r.status !== 200) throw new EdrError(`The ${TARGET_SYSTEM} answered ${r.status}.`);
          const seen = await readHost(run.host);
          ok = !seen.isolated;
          detail = { ok, expected: "connected", observed: seen.state, read_back: `GET /v1/hosts/${run.host}`, response_sha256: sha(r.json) };
        } catch (e) { detail = { ok: false, error: (e as Error).message.slice(0, 300) }; }
        ctx.store.tx(() => {
          ctx.db.prepare("UPDATE playbooks_step SET rollback=? WHERE tenant_id=? AND run_id=? AND n=?").run(JSON.stringify({ ...detail, at: nowIso() }), t, run.id, s.n);
          if (!ok) {
            ctx.db.prepare("UPDATE playbooks_run SET rollback_status='failed', updated_at=? WHERE tenant_id=? AND id=?").run(nowIso(), t, run.id);
            ctx.record(p, "playbooks.rollback_failed", run.id, { step: s.n, host: run.host, ...detail, target_system: TARGET_SYSTEM, mock: true });
          }
        });
        if (!ok) return;
      }
      ctx.store.tx(() => {
        const at = nowIso();
        ctx.db.prepare("UPDATE playbooks_run SET rollback_status='done', status='rolled_back', updated_at=?, finished_at=COALESCE(finished_at, ?) WHERE tenant_id=? AND id=?").run(at, at, t, run.id);
        ctx.record(p, "playbooks.rollback_finished", run.id, { host: run.host, approvers, steps_released: contains.length, verified: true, target_system: TARGET_SYSTEM, mock: true });
      });
    }

    // ---- routes: playbooks -------------------------------------------------------------------------------------------------------------
    const pbItem = obj({
      id: { type: "string" }, name: { type: "string" }, description: { type: "string" }, steps: { type: "array", items: stepSchema }, owner: { type: "string" }, enabled: { type: "boolean" },
      version: { type: "integer" }, sha256: { type: "string" }, created_at: { type: "string" }, updated_at: { type: "string" },
    });
    const lim = { limit: { type: "integer", minimum: 1, maximum: 200, default: 50 }, cursor: { type: "string", maxLength: 40 } };
    const offsetOf = (cursor?: string): number => {
      if (!cursor) return 0;
      const n = Number(Buffer.from(cursor, "base64url").toString("utf8"));
      if (!Number.isInteger(n) || n < 0) throw refuse(400, "rejected", "Rejected. The cursor is not one this service issued.");
      return n;
    };
    const next = (offset: number, limit: number, more: boolean) => (more ? Buffer.from(String(offset + limit)).toString("base64url") : null);

    ctx.route({
      method: "GET", url: "/v1/playbooks/policy", role: "viewer",
      schema: { summary: "The fixed approval policy per step type", description: "Not editable: a step type that is not listed is forbidden, and no playbook can lower an approval count.", response: { 200: obj({ policy: { type: "array", items: anyObj }, target_system: { type: "string" }, note: { type: "string" }, edr_configured: { type: "boolean" } }) } },
      handler() { return { policy: Object.entries(POLICY).map(([type, v]) => ({ type, ...v })), target_system: TARGET_SYSTEM, note: MOCK_NOTE, edr_configured: !!ctx.cfg.edrUrl }; },
    });

    ctx.route({
      method: "GET", url: "/v1/playbooks", role: "viewer",
      schema: { summary: "List playbooks", querystring: obj(lim, []), response: { 200: obj({ playbooks: { type: "array", items: pbItem }, next_cursor: nstr, target_system: { type: "string" }, note: { type: "string" } }) } },
      handler(req) {
        const q = req.query as { limit?: number; cursor?: string };
        const limit = q.limit ?? 50, off = offsetOf(q.cursor);
        const rows = all<PbRow>("SELECT * FROM playbooks_playbook WHERE tenant_id=? ORDER BY name LIMIT ? OFFSET ?", T(req), limit + 1, off);
        return { playbooks: rows.slice(0, limit).map(pbOut), next_cursor: next(off, limit, rows.length > limit), target_system: TARGET_SYSTEM, note: MOCK_NOTE };
      },
    });

    ctx.route({
      method: "GET", url: "/v1/playbooks/:id", role: "viewer",
      schema: { summary: "One playbook", params: pbParams, response: { 200: pbItem } },
      handler(req) { return pbOut(loadPb(T(req), (req.params as { id: string }).id)); },
    });

    const nameProp = { type: "string", minLength: 1, maxLength: 80 };
    ctx.route({
      method: "POST", url: "/v1/playbooks", role: "approver",
      schema: {
        summary: "Create a playbook (approver)",
        description: "Saving a playbook never runs it. Steps are validated; contain and release are always gated by the fixed policy whatever the playbook says.",
        body: obj({ name: nameProp, description: { type: "string", maxLength: 500 }, steps: { type: "array", maxItems: 40, items: { type: "object", additionalProperties: true } }, enabled: { type: "boolean" } }, ["name", "steps"]),
        response: { 201: pbItem },
      },
      handler(req, reply) {
        const p = ctx.principal(req), t = T(req);
        const b = req.body as { name: string; description?: string; steps: unknown; enabled?: boolean };
        const v = validateSteps(b.steps);
        if (!v.ok) throw refuse(400, "rejected", v.message);
        const name = b.name.trim();
        if (!name) throw refuse(400, "rejected", "Rejected. A playbook needs a name.");
        if (one("SELECT 1 x FROM playbooks_playbook WHERE tenant_id=? AND name=?", t, name)) throw refuse(409, "exists", `Refused. A playbook named ${name} already exists.`);
        const id = newId("pb"), at = nowIso(), steps = JSON.stringify(v.steps), digest = sha(steps);
        ctx.store.tx(() => {
          ctx.db.prepare("INSERT INTO playbooks_playbook (tenant_id, id, name, description, steps, owner, enabled, version, sha256, created_at, updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?)").run(t, id, name, b.description ?? "", steps, who(p), b.enabled === false ? 0 : 1, 1, digest, at, at);
          ctx.record(p, "playbooks.playbook_saved", id, { name, version: 1, sha256: digest, steps: v.steps.map((s) => s.type), enabled: b.enabled !== false, created: true });
        });
        reply.status(201);
        return pbOut(loadPb(t, id));
      },
    });

    ctx.route({
      method: "PATCH", url: "/v1/playbooks/:id", role: "approver",
      schema: {
        summary: "Change a playbook (approver); changing its steps is a new version",
        params: pbParams,
        body: obj({ name: nameProp, description: { type: "string", maxLength: 500 }, steps: { type: "array", maxItems: 40, items: { type: "object", additionalProperties: true } }, enabled: { type: "boolean" } }, []),
        response: { 200: pbItem },
      },
      handler(req) {
        const p = ctx.principal(req), t = T(req), id = (req.params as { id: string }).id;
        const cur = loadPb(t, id);
        const b = req.body as { name?: string; description?: string; steps?: unknown; enabled?: boolean };
        if (!Object.keys(b).length) throw refuse(400, "rejected", "Rejected. Nothing to change.");
        let steps = cur.steps, version = cur.version, digest = cur.sha256;
        if (b.steps !== undefined) {
          const v = validateSteps(b.steps);
          if (!v.ok) throw refuse(400, "rejected", v.message);
          const s = JSON.stringify(v.steps);
          if (s !== cur.steps) { steps = s; version++; digest = sha(s); }
        }
        const name = b.name !== undefined ? b.name.trim() : cur.name;
        if (!name) throw refuse(400, "rejected", "Rejected. A playbook needs a name.");
        if (name !== cur.name && one("SELECT 1 x FROM playbooks_playbook WHERE tenant_id=? AND name=?", t, name)) throw refuse(409, "exists", `Refused. A playbook named ${name} already exists.`);
        ctx.store.tx(() => {
          ctx.db.prepare("UPDATE playbooks_playbook SET name=?, description=?, steps=?, enabled=?, version=?, sha256=?, updated_at=? WHERE tenant_id=? AND id=?").run(name, b.description ?? cur.description, steps, b.enabled === undefined ? cur.enabled : b.enabled ? 1 : 0, version, digest, nowIso(), t, id);
          ctx.record(p, "playbooks.playbook_saved", id, { name, version, previous_version: cur.version, sha256: digest, steps: (parse(steps) as Step[]).map((s) => s.type), enabled: b.enabled === undefined ? !!cur.enabled : b.enabled, created: false });
        });
        return pbOut(loadPb(t, id));
      },
    });

    // ---- dry run: shows everything, writes only its ledger entry -------------------------------------------------------------------------
    const planItem = anyObj;
    ctx.route({
      method: "POST", url: "/v1/playbooks/:id/dry-run", role: "analyst",
      schema: {
        summary: "Dry run a playbook against an alert or a case (analyst)",
        description: "Reports every step, the exact request it would send, the approvals it would need and how it would be verified. It sends nothing (the Mock EDR is not called, no webhook is queued, no run is stored). The only write is one ledger entry.",
        params: pbParams, body: obj(SOURCE, []),
        response: { 200: obj({ dry_run: { type: "boolean" }, playbook: anyObj, source: anyObj, host: { type: "string" }, plan: { type: "array", items: planItem }, writes: { type: "string" }, target_system: { type: "string" }, note: { type: "string" }, plan_sha256: { type: "string" } }) },
      },
      handler(req) {
        const p = ctx.principal(req), t = T(req), id = (req.params as { id: string }).id;
        const pb = loadPb(t, id);
        const src = resolveSource(t, req.body as { alert_id?: string; case_id?: string; host?: string });
        const steps = parse(pb.steps) as Step[];
        const plan: PlannedStep[] = steps.map((s, i) => planStep(s, i + 1, src.host, "<the run id, assigned when started>", "<the reason you give when you start it>"));
        const planSha = sha(plan);
        ctx.store.tx(() => { ctx.record(p, "playbooks.dry_run", id, { playbook: pb.name, version: pb.version, sha256: pb.sha256, source: `${src.kind}:${src.ref}`, host: src.host, steps: plan.length, plan_sha256: planSha, writes: "this ledger entry only", target_system: TARGET_SYSTEM, mock: true }); });
        return { dry_run: true, playbook: { id: pb.id, name: pb.name, version: pb.version, enabled: !!pb.enabled }, source: { kind: src.kind, ref: src.ref }, host: src.host, plan, writes: "One ledger entry. No run, step, approval, webhook or Mock EDR call was made.", target_system: TARGET_SYSTEM, note: MOCK_NOTE, plan_sha256: planSha };
      },
    });

    // ---- start a real run ------------------------------------------------------------------------------------------------------------------
    ctx.route({
      method: "POST", url: "/v1/playbooks/:id/run", role: "analyst",
      schema: {
        summary: "Start a playbook from an alert or a case (analyst), manually",
        description: "enrich and notify steps run now. The first contain or release step stops the run until two different approvers approve it. A person starts this; nothing starts it automatically.",
        params: pbParams, body: obj({ ...SOURCE, reason: { type: "string", minLength: 3, maxLength: 300 } }, ["reason"]),
        response: { 201: obj({ run: anyObj, steps: { type: "array", items: anyObj }, approvals: { type: "array", items: anyObj }, note: { type: "string" } }) },
      },
      handler(req, reply) {
        const p = ctx.principal(req), t = T(req), id = (req.params as { id: string }).id;
        const pb = loadPb(t, id);
        if (!pb.enabled) throw refuse(409, "disabled", `Not started. ${pb.name} is disabled. An approver enables it.`);
        const b = req.body as { alert_id?: string; case_id?: string; host?: string; reason: string };
        const reason = b.reason.trim();
        if (reason.length < 3) throw refuse(400, "rejected", "Rejected. Say why in at least 3 characters.");
        const src = resolveSource(t, b);
        const steps = parse(pb.steps) as Step[];
        const check = validateSteps(steps);
        if (!check.ok) throw refuse(409, "malformed", `Not started. The stored playbook no longer validates: ${check.message}`);
        if (steps.some((s) => isDestructive(s.type))) edrBase();
        const runId = newId("run"), at = nowIso();
        ctx.store.tx(() => {
          ctx.db.prepare("INSERT INTO playbooks_run (tenant_id, id, playbook_id, playbook_name, playbook_version, playbook_sha256, source_kind, source_ref, host, reason, status, requested_by, created_at, updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)")
            .run(t, runId, pb.id, pb.name, pb.version, pb.sha256, src.kind, src.ref, src.host, reason, "running", who(p), at, at);
          steps.forEach((s, i) => ctx.db.prepare("INSERT INTO playbooks_step (tenant_id, run_id, n, type, spec, status) VALUES (?,?,?,?,?,?)").run(t, runId, i + 1, s.type, JSON.stringify(s), "pending"));
          ctx.record(p, "playbooks.run_started", runId, { playbook: pb.id, name: pb.name, version: pb.version, sha256: pb.sha256, source: `${src.kind}:${src.ref}`, host: src.host, reason, steps: steps.map((s) => s.type), manual: true });
        });
        advance(t, p, runId);
        reply.status(201);
        return runView(t, runId);
      },
    });

    // ---- runs --------------------------------------------------------------------------------------------------------------------------------
    const RUN_STATUS = ["running", "awaiting_approval", "succeeded", "failed", "rejected", "rolled_back", "cancelled"];
    ctx.route({
      method: "GET", url: "/v1/playbook-runs", role: "viewer",
      schema: {
        summary: "Run history, newest first",
        querystring: obj({ ...lim, status: { type: "string", enum: RUN_STATUS }, source_ref: { type: "string", maxLength: 64 }, playbook_id: { type: "string", maxLength: 20 } }, []),
        response: { 200: obj({ runs: { type: "array", items: anyObj }, awaiting_approval: { type: "integer" }, next_cursor: nstr, target_system: { type: "string" } }) },
      },
      handler(req) {
        const q = req.query as { limit?: number; cursor?: string; status?: string; source_ref?: string; playbook_id?: string };
        const t = T(req), limit = q.limit ?? 50, off = offsetOf(q.cursor);
        const where = ["tenant_id=?"]; const args: unknown[] = [t];
        if (q.status) { where.push("status=?"); args.push(q.status); }
        if (q.source_ref) { where.push("source_ref=?"); args.push(q.source_ref); }
        if (q.playbook_id) { where.push("playbook_id=?"); args.push(q.playbook_id); }
        const rows = all<RunRow>(`SELECT * FROM playbooks_run WHERE ${where.join(" AND ")} ORDER BY created_at DESC, rowid DESC LIMIT ? OFFSET ?`, ...args, limit + 1, off);
        const pending = one<{ n: number }>("SELECT COUNT(*) n FROM playbooks_run WHERE tenant_id=? AND status='awaiting_approval'", t)?.n ?? 0;
        return {
          runs: rows.slice(0, limit).map((r) => ({ id: r.id, playbook_id: r.playbook_id, playbook_name: r.playbook_name, playbook_version: r.playbook_version, source_kind: r.source_kind, source_ref: r.source_ref, host: r.host, reason: r.reason, status: r.status, requested_by: r.requested_by, error: r.error, rollback_status: r.rollback_status, created_at: r.created_at, finished_at: r.finished_at })),
          awaiting_approval: pending, next_cursor: next(off, limit, rows.length > limit), target_system: TARGET_SYSTEM,
        };
      },
    });

    const runItem = obj({ run: anyObj, steps: { type: "array", items: anyObj }, approvals: { type: "array", items: anyObj }, note: { type: "string" } });
    ctx.route({
      method: "GET", url: "/v1/playbook-runs/:id", role: "viewer",
      schema: { summary: "One run: each step with its request, response, verification and approvals", params: runParams, response: { 200: runItem } },
      handler(req) { return runView(T(req), (req.params as { id: string }).id); },
    });

    /** The checks that apply to anyone who decides on a step or a rollback: a named person, not the one who asked, and in time. */
    function judge(run: RunRow, p: Principal, scope: "step" | "rollback"): { n: number; asker: string; person: string } {
      const person = p.person;
      if (!person) throw refuse(403, "person_required", "Refused. Approving takes a named person. This credential names none.");
      if (scope === "rollback") {
        if (run.rollback_status !== "awaiting_approval") throw refuse(409, "nothing_pending", "Refused. No rollback is waiting for approval on this run.");
        if (isPast(run.rollback_expires_at)) throw refuse(409, "expired", "Refused. The rollback request expired. Ask for it again.");
        if (person === run.rollback_by || person === run.requested_by) throw refuse(403, "same_person", "Refused. The person who asked cannot approve it. Two other people must.");
        return { n: 0, asker: run.rollback_by ?? run.requested_by, person };
      }
      if (run.status !== "awaiting_approval") throw refuse(409, "nothing_pending", `Refused. This run is ${run.status}; no step is waiting for approval.`);
      return { n: -1, asker: run.requested_by, person };
    }

    const decideBody = obj({ scope: { type: "string", enum: ["step", "rollback"] }, reason: { type: "string", maxLength: 300 } }, []);

    ctx.route({
      method: "POST", url: "/v1/playbook-runs/:id/approve", role: "approver",
      schema: {
        summary: "Approve the waiting step (or the rollback) of a run (approver)",
        description: "The person who asked cannot approve, and two different approvers are needed. Each approval spends a step-up bound to this run and its host (ctx.auth.stepUp, x-stepup header). The second approval runs the step against the Mock EDR and reads the host back. While the kill switch is on, a step approval is refused with 423; a rollback approval is still allowed.",
        params: runParams, body: decideBody, response: { 200: runItem },
      },
      async handler(req) {
        const p = ctx.principal(req), t = T(req), id = (req.params as { id: string }).id;
        const b = (req.body ?? {}) as { scope?: "step" | "rollback"; reason?: string };
        const scope = b.scope ?? "step";
        if (busy.has(id)) throw refuse(409, "busy", "Refused. This run is being worked on. Try again in a moment.");
        busy.add(id);
        try {
          let run = loadRun(t, id);
          const j = judge(run, p, scope);
          let step: StepRow | undefined;
          if (scope === "step") {
            step = stepsOf(t, id).find((s) => s.status === "awaiting_approval");
            if (!step) throw refuse(409, "nothing_pending", "Refused. No step is waiting for approval.");
            if (isPast(step.expires_at)) {
              ctx.store.tx(() => {
                const at = nowIso();
                ctx.db.prepare("UPDATE playbooks_step SET status='expired' WHERE tenant_id=? AND run_id=? AND n=?").run(t, id, step!.n);
                ctx.db.prepare("UPDATE playbooks_step SET status='not_run' WHERE tenant_id=? AND run_id=? AND status='pending'").run(t, id);
                ctx.db.prepare("UPDATE playbooks_run SET status='failed', error=?, updated_at=?, finished_at=? WHERE tenant_id=? AND id=?").run(`Step ${step!.n} was not approved in time and expired. Nothing ran.`, at, at, t, id);
                ctx.record("playbooks", "playbooks.run_failed", id, { step: step!.n, error: "approval expired", host: run.host });
              });
              throw refuse(409, "expired", "Refused. The approval request expired and nothing ran. Start the playbook again.");
            }
            if (j.person === run.requested_by) throw refuse(403, "same_person", "Refused. The person who started the run cannot approve it. Two other people must.");
            j.n = step.n;
          }
          const n = scope === "step" ? step!.n : 0;
          if (scope === "step") refuseIfKilled(t);
          if (all<ApprovalRow>("SELECT n, scope, person, decision, reason, at FROM playbooks_approval WHERE tenant_id=? AND run_id=? AND n=? AND scope=? AND person=?", t, id, n, scope, j.person).length) throw refuse(409, "already_approved", "Refused. You already decided on this. A second, different approver is needed.");
          edrBase();
          const action = scope === "rollback" ? STEPUP_ACTION.release : STEPUP_ACTION[step!.type as "contain" | "release"];
          const su = await ctx.auth.stepUp(action, p, { ruleId: stepUpTarget(id, run.host), req });
          if (!su.ok) throw refuse(su.status, su.code, su.message);
          ctx.store.tx(() => {
            ctx.db.prepare("INSERT INTO playbooks_approval (tenant_id, run_id, n, scope, person, decision, reason, at) VALUES (?,?,?,?,?,?,?,?)").run(t, id, n, scope, j.person, "approve", b.reason?.trim() || null, nowIso());
            ctx.record(p, "playbooks.approval_given", id, { scope, step: n || null, action: scope === "rollback" ? "release" : step!.type, host: run.host, requester: j.asker, step_up: "evidence" in su && su.evidence ? { ...su.evidence } : "none required on this service", target_system: TARGET_SYSTEM, mock: true });
          });
          const given = new Set(approvalsOf(t, id).filter((a) => a.n === n && a.scope === scope && a.decision === "approve").map((a) => a.person));
          if (given.size >= 2) {
            run = loadRun(t, id);
            if (scope === "rollback") await executeRollback(t, p, run);
            else if (await executeStep(t, p, run, n)) advance(t, p, id);
          }
          return runView(t, id);
        } finally { busy.delete(id); }
      },
    });

    ctx.route({
      method: "POST", url: "/v1/playbook-runs/:id/reject", role: "approver",
      schema: { summary: "Reject the waiting step (or the rollback) of a run (approver)", description: "Stops the run; nothing runs. The person who asked cannot be the one to reject on its behalf.", params: runParams, body: decideBody, response: { 200: runItem } },
      handler(req) {
        const p = ctx.principal(req), t = T(req), id = (req.params as { id: string }).id;
        const b = (req.body ?? {}) as { scope?: "step" | "rollback"; reason?: string };
        const scope = b.scope ?? "step";
        const run = loadRun(t, id);
        const j = judge(run, p, scope);
        if (scope === "step") {
          const step = stepsOf(t, id).find((s) => s.status === "awaiting_approval");
          if (!step) throw refuse(409, "nothing_pending", "Refused. No step is waiting for approval.");
          ctx.store.tx(() => {
            const at = nowIso();
            ctx.db.prepare("INSERT OR REPLACE INTO playbooks_approval (tenant_id, run_id, n, scope, person, decision, reason, at) VALUES (?,?,?,?,?,?,?,?)").run(t, id, step.n, "step", j.person, "reject", b.reason?.trim() || null, at);
            ctx.db.prepare("UPDATE playbooks_step SET status='rejected' WHERE tenant_id=? AND run_id=? AND n=?").run(t, id, step.n);
            ctx.db.prepare("UPDATE playbooks_step SET status='not_run' WHERE tenant_id=? AND run_id=? AND status='pending'").run(t, id);
            ctx.db.prepare("UPDATE playbooks_run SET status='rejected', error=?, updated_at=?, finished_at=? WHERE tenant_id=? AND id=?").run(`Step ${step.n} was rejected by ${j.person}. Nothing ran.`, at, at, t, id);
            ctx.record(p, "playbooks.approval_rejected", id, { scope, step: step.n, host: run.host, reason: b.reason ?? null, target_system: TARGET_SYSTEM, mock: true });
            ctx.record(p, "playbooks.run_rejected", id, { step: step.n, host: run.host });
          });
        } else {
          ctx.store.tx(() => {
            ctx.db.prepare("INSERT OR REPLACE INTO playbooks_approval (tenant_id, run_id, n, scope, person, decision, reason, at) VALUES (?,?,?,?,?,?,?,?)").run(t, id, 0, "rollback", j.person, "reject", b.reason?.trim() || null, nowIso());
            ctx.db.prepare("UPDATE playbooks_run SET rollback_status='rejected', updated_at=? WHERE tenant_id=? AND id=?").run(nowIso(), t, id);
            ctx.record(p, "playbooks.approval_rejected", id, { scope, host: run.host, reason: b.reason ?? null, target_system: TARGET_SYSTEM, mock: true });
          });
        }
        return runView(t, id);
      },
    });


    // ---- cancel ----------------------------------------------------------------------------------------------------------------------------
    ctx.route({
      method: "POST", url: "/v1/playbook-runs/:id/cancel", role: "analyst",
      schema: {
        summary: "Cancel a run that has not finished (the person who started it, or any approver)",
        description: `Pending and waiting steps become not_run and nothing further runs. A host that is already contained stays contained: the answer says so and a rollback can release it (two approvers).`,
        params: runParams, body: obj({ reason: { type: "string", maxLength: 300 } }, []),
        response: { 200: obj({ run: anyObj, steps: { type: "array", items: anyObj }, approvals: { type: "array", items: anyObj }, note: { type: "string" }, message: { type: "string" }, host_contained: { type: "boolean" } }) },
      },
      handler(req) {
        const p = ctx.principal(req), t = T(req), id = (req.params as { id: string }).id;
        const reason = ((req.body ?? {}) as { reason?: string }).reason?.trim() || null;
        const run = loadRun(t, id);
        if (who(p) !== run.requested_by && p.role !== "approver" && p.role !== "admin") throw refuse(403, "forbidden", "Refused. Only the person who started this run, or an approver, can cancel it.");
        if (!["running", "awaiting_approval"].includes(run.status)) throw refuse(409, "finished", `Refused. This run is already ${run.status}, so there is nothing to cancel.`);
        if (busy.has(id)) throw refuse(409, "busy", "Refused. A step of this run is running right now. Try again in a moment.");
        const steps = stepsOf(t, id);
        const contained = steps.some((s) => s.type === "contain" && ["verified", "unverified", "executed", "failed", "executing"].includes(s.status));
        const dropped = steps.filter((s) => s.status === "pending" || s.status === "awaiting_approval").map((s) => s.n);
        ctx.store.tx(() => {
          const at = nowIso();
          ctx.db.prepare("UPDATE playbooks_step SET status='not_run' WHERE tenant_id=? AND run_id=? AND status IN ('pending','awaiting_approval')").run(t, id);
          ctx.db.prepare("UPDATE playbooks_run SET status='cancelled', error=?, updated_at=?, finished_at=? WHERE tenant_id=? AND id=?").run(`Cancelled by ${who(p)}.${reason ? ` ${reason}` : ""}`.slice(0, 400), at, at, t, id);
          ctx.record(p, "playbooks.run_cancelled", id, { host: run.host, reason, was: run.status, steps_not_run: dropped, host_contained: contained, target_system: TARGET_SYSTEM, mock: true });
        });
        const message = contained
          ? `Run cancelled. ${run.host} was already contained in the ${TARGET_SYSTEM} and stays contained. Ask for a rollback to release it; that needs two different approvers.`
          : `Run cancelled. Nothing was changed in the ${TARGET_SYSTEM}.`;
        return { ...runView(t, id), message, host_contained: contained };
      },
    });

    // ---- kill switch -------------------------------------------------------------------------------------------------------------------
    const switchItem = obj({ on: { type: "boolean" }, reason: nstr, changed_by: nstr, changed_at: nstr });
    ctx.route({
      method: "GET", url: "/v1/playbooks/kill-switch", role: "viewer",
      schema: { summary: "Is the playbook kill switch on", description: "While it is on, no contain or release step runs. Enrich and notify still run, and a rollback is still allowed.", response: { 200: switchItem } },
      handler(req) { return switchOf(T(req)); },
    });
    ctx.route({
      method: "POST", url: "/v1/playbooks/kill-switch", role: "admin",
      schema: {
        summary: "Turn the playbook kill switch on or off (admin)",
        description: "On stops all containment and release at once: approvals are refused with 423, runs waiting for approval stay waiting, enrich and notify still run, and a rollback of an existing containment is still allowed. Turning it on needs no confirmation, so it is fast in an emergency. Turning it off needs a fresh passkey confirmation (action automation.resume, target kill-switch) when the identity feature runs.",
        body: obj({ on: { type: "boolean" }, reason: { type: "string", minLength: 3, maxLength: 300 } }),
        response: { 200: obj({ ...switchItem.properties, changed: { type: "boolean" } }) },
      },
      async handler(req) {
        const p = ctx.principal(req), t = T(req);
        const b = req.body as { on: boolean; reason: string };
        const reason = b.reason.trim();
        if (reason.length < 3) throw refuse(400, "rejected", "Rejected. Say why in at least 3 characters.");
        if (!b.on) {
          const su = await ctx.auth.stepUp(STEPUP_ACTION.resume, p, { ruleId: KILL_SWITCH_TARGET, req });
          if (!su.ok) throw refuse(su.status, su.code, su.message);
        }
        const was = switchOf(t).on;
        ctx.store.tx(() => {
          ctx.db.prepare("INSERT OR REPLACE INTO playbooks_switch (tenant_id, active, reason, changed_by, changed_at) VALUES (?,?,?,?,?)")
            .run(t, b.on ? 1 : 0, reason, who(p), nowIso());
          ctx.record(p, b.on ? "playbooks.kill_switch_on" : "playbooks.kill_switch_off", "kill-switch", { reason, was_on: was, changed: was !== b.on });
        });
        return { ...switchOf(t), changed: was !== b.on };
      },
    });

    ctx.route({
      method: "POST", url: "/v1/playbook-runs/:id/rollback", role: "analyst",
      schema: {
        summary: "Ask to roll a run back: release the host (analyst asks, two approvers decide)",
        description: `Offered after a run contained a host and then failed verification or finished. It does nothing until two different approvers approve it (POST /v1/playbook-runs/:id/approve with scope rollback), then it releases the host in the ${TARGET_SYSTEM} and reads it back.`,
        params: runParams, body: obj({ reason: { type: "string", minLength: 3, maxLength: 300 } }), response: { 200: runItem },
      },
      handler(req) {
        const p = ctx.principal(req), t = T(req), id = (req.params as { id: string }).id;
        const run = loadRun(t, id);
        const info = rollbackInfo(run, stepsOf(t, id));
        if (!info.available) throw refuse(409, "rollback_unavailable", `Refused. ${info.reason}`);
        edrBase();
        const reason = (req.body as { reason: string }).reason.trim();
        const expires = new Date(Date.now() + ctx.cfg.approvalTtlS * 1000).toISOString();
        ctx.store.tx(() => {
          ctx.db.prepare("DELETE FROM playbooks_approval WHERE tenant_id=? AND run_id=? AND scope='rollback'").run(t, id);
          ctx.db.prepare("UPDATE playbooks_run SET rollback_status='awaiting_approval', rollback_by=?, rollback_reason=?, rollback_expires_at=?, updated_at=? WHERE tenant_id=? AND id=?").run(who(p), reason, expires, nowIso(), t, id);
          ctx.record(p, "playbooks.rollback_requested", id, { host: run.host, reason, approvals_needed: 2, expires_at: expires, target_system: TARGET_SYSTEM, mock: true });
        });
        return runView(t, id);
      },
    });
  },
});
