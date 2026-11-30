/**
 * Playbooks: the list with a dry run and a manual start, an editor for the steps, run history, and one run (each step's request, result,
 * verification and approvals, and the rollback). Containment goes to the MOCK EDR, a local stand-in with no vendor; the page says so
 * wherever it shows a contain or release step. The page draws what /v1/playbooks* and /v1/playbook-runs* say and decides nothing itself.
 * Built from the kit and the console's existing classes only.
 */
import { api, ApiError, useResource, type Resource } from "../../api.ts";
import { type Page, ago, esc, head, once, setHTML, tabs, when } from "../ui.ts";
import { badge, bindFilterBar, emptyState, filterBar, resourceState, stepUp, table } from "../kit/index.ts";
import type { NavSpec } from "../registry.ts";

interface Step { type: string; lookup?: string; message?: string }
interface Pb { id: string; name: string; description: string; steps: Step[]; owner: string; enabled: boolean; version: number; sha256: string; updated_at: string }
interface PbList { playbooks: Pb[]; note: string; target_system: string }
interface RunRow { id: string; playbook_id: string; playbook_name: string; playbook_version: number; source_kind: string; source_ref: string; host: string; status: string; requested_by: string; error: string | null; rollback_status: string | null; created_at: string; finished_at: string | null }
interface RunList { runs: RunRow[]; awaiting_approval: number }
interface Plan { n: number; type: string; summary: string; request: unknown; approvals_required: number; step_up: boolean; reversible: boolean; verification: string; target_system: string | null }
interface Dry { playbook: { name: string; version: number }; host: string; source: { kind: string; ref: string }; plan: Plan[]; writes: string; note: string }
interface RunStep { n: number; type: string; spec: Step; status: string; request: unknown; response: unknown; verification: { ok: boolean | null; read_back?: string; expected?: string; observed?: string; error?: string } | null; rollback: { ok?: boolean; observed?: string; error?: string } | null; expires_at: string | null; expired: boolean; approvals_required: number; target_system: string | null }
interface RunView {
  run: { id: string; playbook_id: string; playbook_name: string; playbook_version: number; source_kind: string; source_ref: string; host: string; reason: string; status: string; requested_by: string; error: string | null; created_at: string; finished_at: string | null; rollback: { available: boolean; reason: string; status: string | null; requested_by: string | null; reason_given?: string | null; expires_at: string | null } };
  steps: RunStep[]; approvals: { n: number; scope: string; person: string; decision: string; reason: string | null; at: string }[]; note: string;
}
interface Kill { on: boolean; reason: string | null; changed_by: string | null; changed_at: string | null }
interface Policy { policy: { type: string; role: string; approvals: number; step_up: boolean; reversible: boolean; summary: string }[]; note: string; edr_configured: boolean }

const MOCK = "Sandbox EDR: a local receiver with the same contract as a vendor EDR. Contain and release run against it.";
const TYPES: [string, string][] = [["enrich", "Enrich (read internal state)"], ["notify", "Notify (webhook)"], ["contain", "Contain (isolate host, Sandbox EDR)"], ["release", "Release (un-isolate host, Sandbox EDR)"]];
const LOOKUPS: [string, string][] = [["entity_risk", "Entity risk"], ["coverage", "Coverage"], ["hunts", "Hunts"]];
const RUN_STATUS: [string, string][] = [["awaiting_approval", "Awaiting approval"], ["running", "Running"], ["succeeded", "Succeeded"], ["failed", "Failed"], ["rejected", "Rejected"], ["rolled_back", "Rolled back"], ["cancelled", "Cancelled"]];
const enc = encodeURIComponent;
const statusKind = (s: string) => (s === "succeeded" || s === "verified" ? "enforce" : s === "awaiting_approval" ? "canary" : s === "failed" || s === "unverified" || s === "rejected" || s === "expired" ? "foreign" : s === "rolled_back" || s === "cancelled" ? "shadow" : "");
const word = (s: string) => s.replace(/_/g, " ");
const stepText = (s: Step) => (s.type === "enrich" ? `enrich ${s.lookup ?? ""}` : s.type === "notify" ? `notify${s.message ? `: ${s.message}` : ""}` : s.type);
const json = (x: unknown) => (x === null || x === undefined ? "" : JSON.stringify(x));
const said = (e: unknown) => (e instanceof ApiError ? e.message : "The service did not answer. Nothing changed.");

let pbs: Resource<PbList> | null = null;
let runs: Resource<RunList> | null = null; let runsPath = "";
let run: Resource<RunView> | null = null; let runId = "";
let policy: Resource<Policy> | null = null;
let kill: Resource<Kill> | null = null;
const T = { said: "", refused: false, dry: null as Dry | null, edit: null as { id: string | null; name: string; description: string; enabled: boolean; steps: Step[] } | null, editFor: "" };

function stop(): void { pbs?.stop(); pbs = null; runs?.stop(); runs = null; runsPath = ""; run?.stop(); run = null; runId = ""; policy?.stop(); policy = null; kill?.stop(); kill = null; }

export const page: Page = {
  id: "playbooks",
  title: "Playbooks",
  enter() { stop(); T.said = ""; T.dry = null; T.editFor = ""; },
  render(root, ctx) {
    const me = ctx.S.people.find((p: any) => p.id === ctx.actor);
    const role: string = me?.role ?? "viewer";
    once(root, `<div id="pb-main"></div>`);
    const a0 = ctx.args[0] ?? "";
    if (a0 === "run" && ctx.args[1]) renderRun(ctx, ctx.args[1], role, me?.id ?? "");
    else if (a0 === "edit") renderEdit(ctx, ctx.args[1] ?? "new", role);
    else renderList(ctx, role);
    if (!root.dataset.bound) { root.dataset.bound = "1"; bind(root, ctx); }
  },
};

const banner = `<p class="note"><b>Sandbox EDR.</b> ${esc(MOCK)} Contain and release need two different approvers; the person who starts a run cannot approve it.</p>`;
/** The kill switch, as a plain banner while it is on. */
const killBanner = (): string => {
  const k = kill?.get();
  return k && k.state === "ready" && k.data.on ? `<p class="voice refused" role="alert"><b>Kill switch is on.</b> No containment or release runs. Waiting runs stay waiting. Enrich and notify still run, and a rollback is still allowed. Reason: ${esc(k.data.reason ?? "")}. Turned on by ${esc(k.data.changed_by ?? "")} ${esc(when(k.data.changed_at ?? ""))}. An admin turns it off on the Policy tab.</p>` : "";
};
const voice = () => `<p id="pb-say" class="voice${T.refused ? " refused" : ""}" role="status"${T.said ? "" : " hidden"}>${esc(T.said)}</p>`;

function renderList(ctx: Parameters<Page["render"]>[1], role: string): void {
  const view = ctx.query.get("tab") ?? "";
  const canRun = ["analyst", "approver", "admin"].includes(role), canEdit = ["approver", "admin"].includes(role);
  if (!pbs) pbs = useResource<PbList>("/v1/playbooks?limit=200", { every: 5000, onChange: () => ctx.schedule() });
  const rp = `/v1/playbook-runs?limit=100${ctx.query.get("status") ? `&status=${enc(ctx.query.get("status")!)}` : ""}`;
  if (!runs || rp !== runsPath) { runs?.stop(); runsPath = rp; runs = useResource<RunList>(rp, { every: 4000, onChange: () => ctx.schedule() }); }
  if (!kill) kill = useResource<Kill>("/v1/playbooks/kill-switch", { every: 4000, onChange: () => ctx.schedule() });
  if (view === "policy" && !policy) policy = useResource<Policy>("/v1/playbooks/policy", { onChange: () => ctx.schedule() });
  const pending = runs.get().state === "ready" ? (runs.get() as { data: RunList }).data.awaiting_approval : 0;
  let body = "";
  if (view === "runs") {
    body = `${filterBar("pb-form", [{ key: "status", label: "Status", options: RUN_STATUS }], ctx.query)}
      ${resourceState(runs.get(), "runs", (d) => (d.runs.length ? table(d.runs, [
        { key: "id", label: "Run", cls: "mono", cell: (r) => esc(r.id) },
        { key: "p", label: "Playbook", cell: (r) => `${esc(r.playbook_name)} <span class="faint">v${r.playbook_version}</span>` },
        { key: "s", label: "Status", cell: (r) => `${badge(statusKind(r.status), word(r.status))}${r.rollback_status ? ` <span class="faint">rollback ${esc(word(r.rollback_status))}</span>` : ""}` },
        { key: "h", label: "Host", cls: "mono", cell: (r) => esc(r.host) },
        { key: "o", label: "From", cell: (r) => `${esc(r.source_kind)} <span class="mono">${esc(r.source_ref)}</span>` },
        { key: "b", label: "Started by", cell: (r) => esc(r.requested_by) },
        { key: "t", label: "Started", attrs: (r) => ` title="${esc(when(r.created_at))}"`, cell: (r) => esc(ago(r.created_at)) },
      ], { go: (r) => `#/playbooks/run/${r.id}` }) : emptyState("No runs yet. Start a playbook from an alert or a case.")))}`;
  } else if (view === "policy") {
    body = resourceState(policy!.get(), "the policy", (d) => `<p class="note">${esc(d.note)} ${d.edr_configured ? "A Sandbox EDR is configured." : `<b>No Sandbox EDR is configured</b>, so contain and release are refused until an operator sets one.`} The policy is fixed in the service: a playbook cannot lower it, and a step type that is not listed is forbidden.</p>
      ${killForm(role)}
      ${table(d.policy, [
        { key: "t", label: "Step", cell: (x) => esc(x.type) },
        { key: "r", label: "Starts with", cell: (x) => esc(x.role) },
        { key: "a", label: "Approvers needed", cls: "num", cell: (x) => String(x.approvals) },
        { key: "s", label: "Step-up", cell: (x) => (x.step_up ? "Yes, bound to run and host" : "No") },
        { key: "rv", label: "Reversible", cell: (x) => (x.reversible ? "Yes (rollback)" : "No") },
        { key: "d", label: "What it does", cell: (x) => esc(x.summary) },
      ])}`);
  } else {
    body = `${resourceState(pbs.get(), "playbooks", (d) => (d.playbooks.length ? table(d.playbooks, [
      { key: "n", label: "Playbook", cell: (p) => `<b>${esc(p.name)}</b> <span class="faint">v${p.version}</span>${p.description ? `<br><span class="faint">${esc(p.description)}</span>` : ""}` },
      { key: "s", label: "Steps", cell: (p) => p.steps.map((s, i) => `${i + 1}. ${esc(stepText(s))}${s.type === "contain" || s.type === "release" ? ` ${badge("foreign", "Sandbox EDR")}` : ""}`).join("<br>") },
      { key: "e", label: "State", cell: (p) => badge(p.enabled ? "enforce" : "", p.enabled ? "Enabled" : "Disabled") },
      { key: "o", label: "Owner", cell: (p) => esc(p.owner) },
      { key: "a", label: "", cell: (p) => `<a class="btn" href="#/playbooks/edit/${esc(p.id)}">${canEdit ? "Edit" : "View"}</a>` },
    ]) : emptyState("No playbooks. The mock EDR is the only contain target.")))}
    <h3 class="sub">Dry run or start</h3>
    <form class="form" id="pb-start" autocomplete="off">
      <label>Playbook<select name="playbook">${(pbs.get().state === "ready" ? (pbs.get() as { data: PbList }).data.playbooks : []).map((p) => `<option value="${esc(p.id)}">${esc(p.name)}</option>`).join("")}</select></label>
      <label>From<select name="kind"><option value="alert_id">Alert</option><option value="case_id">Case</option></select></label>
      <label>Its id<input name="ref" maxlength="64" placeholder="al_... or case_..."></label>
      <label>Host (only if the case has several)<input name="host" maxlength="128"></label>
      <label class="wide">Why<input name="reason" maxlength="300" placeholder="Needed to start a run; a dry run does not use it"></label>
      <div class="actions"><button class="btn" type="button" data-dry${canRun ? "" : " disabled"}>Dry run (writes one ledger entry only)</button> <button class="btn gold" type="submit"${canRun ? "" : " disabled"}>Start run</button></div>
      ${canRun ? "" : `<p class="note">You can read playbooks. Running them is an analyst's.</p>`}
    </form>
    ${T.dry ? dryView(T.dry) : ""}`;
  }
  setHTML("#pb-main", `${head("Playbooks", canEdit ? `<a class="btn gold" href="#/playbooks/edit/new">New playbook</a>` : "")}${banner}${killBanner()}
    ${tabs("#/playbooks", [["", "Playbooks"], ["runs", `Runs${pending ? ` (${pending} waiting)` : ""}`], ["policy", "Policy"]], view)}${voice()}${body}`, document.getElementById("pb-main")!.parentElement!);
  const f = document.getElementById("pb-form") as HTMLFormElement | null;
  if (f) bindFilterBar(f);
}

function killForm(role: string): string {
  const k = kill?.get();
  const on = !!(k && k.state === "ready" && k.data.on);
  const admin = role === "admin";
  return `<h3 class="sub">Kill switch: ${on ? "on" : "off"}</h3>
    <p class="note">The switch stops all containment and release at once. While it is on, approvals of contain and release are refused and runs waiting for approval stay waiting. Enrich and notify still run, and a rollback of an existing containment is still allowed. Turning it on needs no confirmation. Turning it off needs your passkey confirmation.${admin ? "" : " Only an admin can change it."}</p>
    <form class="form" id="pb-kill" autocomplete="off"><label class="wide">Why<input name="reason" maxlength="300" placeholder="At least 3 characters"${admin ? "" : " disabled"}></label>
      <div class="actions"><button class="btn gold" type="submit"${admin ? "" : " disabled"}>${on ? "Turn the kill switch off" : "Turn the kill switch on"}</button></div></form>`;
}

function dryView(d: Dry): string {
  return `<h3 class="sub">Dry run: ${esc(d.playbook.name)} v${d.playbook.version} on ${esc(d.host)}</h3>
    <p class="note">${esc(d.writes)} ${esc(d.note)}</p>
    ${table(d.plan, [
      { key: "n", label: "Step", cls: "num", cell: (p) => String(p.n) },
      { key: "t", label: "What it would do", cell: (p) => `${esc(p.summary)}${p.target_system ? ` ${badge("foreign", p.target_system)}` : ""}` },
      { key: "r", label: "Exact request", cls: "mono clip", cell: (p) => esc(json(p.request)) },
      { key: "a", label: "Approvals", cell: (p) => (p.approvals_required ? `${p.approvals_required} different people, step-up` : "Analyst role") },
      { key: "v", label: "Verified by", cell: (p) => esc(p.verification) },
    ])}`;
}

function renderRun(ctx: Parameters<Page["render"]>[1], id: string, role: string, me: string): void {
  if (!kill) kill = useResource<Kill>("/v1/playbooks/kill-switch", { every: 4000, onChange: () => ctx.schedule() });
  if (!run || runId !== id) { run?.stop(); runId = id; run = useResource<RunView>(`/v1/playbook-runs/${enc(id)}`, { every: 3000, onChange: () => ctx.schedule() }); }
  const r = run.get();
  const back = `<p><a href="#/playbooks?tab=runs">All runs</a></p>`;
  if (r.state !== "ready") { setHTML("#pb-main", `${back}${resourceState(r, "the run", () => "")}`, document.getElementById("pb-main")!.parentElement!); return; }
  const d = r.data, u = d.run;
  const isApprover = ["approver", "admin"].includes(role);
  const canAsk = ["analyst", "approver", "admin"].includes(role);
  const waiting = d.steps.find((s) => s.status === "awaiting_approval");
  const given = (n: number, scope: string) => d.approvals.filter((a) => a.n === n && a.scope === scope && a.decision === "approve");
  const rb = u.rollback;
  const rbWaiting = rb.status === "awaiting_approval";
  const decide = (scope: string, n: number, label: string) => {
    const people = given(n, scope).map((a) => a.person);
    return `<p class="note">${people.length} of 2 approvals${people.length ? `: ${esc(people.join(", "))}` : ""}. The person who asked cannot approve. Each approval needs your step-up, bound to this run and host ${esc(u.host)}.</p>
      <div class="actions"><button class="btn gold" type="button" data-approve="${scope}"${isApprover ? "" : " disabled"}>${esc(label)}</button> <button class="btn" type="button" data-reject="${scope}"${isApprover ? "" : " disabled"}>Reject</button></div>
      ${isApprover ? "" : `<p class="note">Approving is an approver's.</p>`}`;
  };
  setHTML("#pb-main", `${back}${head(`${u.playbook_name} on ${u.host}`)}${banner}${killBanner()}
    <p>${badge(statusKind(u.status), word(u.status))} Run <span class="mono">${esc(u.id)}</span>, version ${u.playbook_version}, started by <b>${esc(u.requested_by)}</b> ${esc(ago(u.created_at))} from ${esc(u.source_kind)} <span class="mono">${esc(u.source_ref)}</span>. Why: ${esc(u.reason)}</p>
    ${u.error ? `<p class="voice refused">${esc(u.error)}</p>` : ""}${voice()}
    <h3 class="sub">Steps</h3>
    ${table(d.steps, [
      { key: "n", label: "Step", cls: "num", cell: (s) => String(s.n) },
      { key: "t", label: "What", cell: (s) => `${esc(stepText(s.spec))}${s.target_system ? ` ${badge("foreign", s.target_system)}` : ""}` },
      { key: "s", label: "Status", cell: (s) => `${badge(statusKind(s.expired ? "expired" : s.status), word(s.expired ? "expired" : s.status))}${s.expires_at && s.status === "awaiting_approval" ? ` <span class="faint">expires ${esc(when(s.expires_at))}</span>` : ""}` },
      { key: "rq", label: "Request", cls: "mono clip", cell: (s) => esc(json(s.request)) },
      { key: "rs", label: "Result", cls: "mono clip", cell: (s) => esc(json(s.response)) },
      { key: "v", label: "Verification", cell: (s) => (s.verification ? `${s.verification.ok === true ? "Verified" : s.verification.ok === false ? "<b>Not verified</b>" : "Skipped"}${s.verification.expected ? `: expected ${esc(s.verification.expected)}, saw ${esc(s.verification.observed ?? "")}` : s.verification.read_back ? `: ${esc(s.verification.read_back)}` : ""}${s.verification.error ? ` ${esc(s.verification.error)}` : ""}` : `<span class="faint">none yet</span>`) },
      { key: "a", label: "Approvals", cell: (s) => (s.approvals_required ? esc(given(s.n, "step").map((a) => a.person).join(", ") || "none yet") + ` <span class="faint">of ${s.approvals_required}</span>` : `<span class="faint">analyst role</span>`) },
    ])}
    ${waiting ? `<h3 class="sub">Waiting on you: step ${waiting.n}, ${esc(waiting.type)} ${esc(u.host)} in the Sandbox EDR</h3>
      <p class="note">Exact request: <span class="mono">${esc(json(waiting.request) || `POST /v1/hosts/${u.host}/${waiting.type === "contain" ? "isolate" : "release"} {reason, request_id: ${u.id}}`)}</span>. It runs the moment a second, different approver approves, and the host is read back.</p>
      ${decide("step", waiting.n, `Approve and ${waiting.type} ${u.host}`)}` : ""}
    ${["running", "awaiting_approval"].includes(u.status) && (isApprover || me === u.requested_by) ? `<div class="actions"><button class="btn" type="button" data-cancel>Cancel this run</button></div><p class="note">Cancelling stops the run. Steps that have not run are marked not run. A host that is already contained stays contained until a rollback releases it.</p>` : ""}
    <h3 class="sub">Rollback</h3>
    ${rbWaiting ? `<p class="note">${esc(rb.requested_by ?? "")} asked to release ${esc(u.host)}: ${esc(rb.reason_given ?? "")}</p>${decide("rollback", 0, `Approve the rollback of ${u.host}`)}`
      : rb.available ? `<p class="note">${esc(rb.reason)} This asks for approval; nothing is released until two approvers agree.</p>
        <form class="form" id="pb-rb" autocomplete="off"><label class="wide">Why<input name="reason" maxlength="300"></label><div class="actions"><button class="btn gold" type="submit"${canAsk ? "" : " disabled"}>Ask for a rollback</button></div></form>`
        : `<p class="note">${esc(rb.reason)}${rb.status ? ` (rollback ${esc(word(rb.status))})` : ""}</p>`}
    <h3 class="sub">Approvals on record</h3>
    ${d.approvals.length ? table(d.approvals, [
      { key: "p", label: "Person", cell: (a) => esc(a.person) }, { key: "s", label: "For", cell: (a) => (a.scope === "rollback" ? "Rollback" : `Step ${a.n}`) },
      { key: "d", label: "Decision", cell: (a) => badge(a.decision === "approve" ? "enforce" : "foreign", a.decision) }, { key: "w", label: "When", cell: (a) => esc(when(a.at)) }, { key: "r", label: "Reason", cell: (a) => esc(a.reason ?? "") },
    ]) : emptyState("No approvals yet.")}`, document.getElementById("pb-main")!.parentElement!);
}

function renderEdit(ctx: Parameters<Page["render"]>[1], id: string, role: string): void {
  const canEdit = ["approver", "admin"].includes(role);
  if (T.editFor !== id) {
    T.editFor = id; T.edit = { id: id === "new" ? null : id, name: "", description: "", enabled: true, steps: [{ type: "enrich", lookup: "entity_risk" }] };
    if (id !== "new") api<Pb>(`/v1/playbooks/${enc(id)}`).then((p) => { T.edit = { id: p.id, name: p.name, description: p.description, enabled: p.enabled, steps: p.steps }; ctx.schedule(); }).catch((e) => { T.said = said(e); T.refused = true; ctx.schedule(); });
  }
  const e = T.edit!;
  const row = (s: Step, i: number) => `<tr><td class="num">${i + 1}</td>
    <td><select name="type_${i}" aria-label="Step ${i + 1} type"${canEdit ? "" : " disabled"}>${TYPES.map(([v, l]) => `<option value="${v}"${s.type === v ? " selected" : ""}>${esc(l)}</option>`).join("")}</select></td>
    <td>${s.type === "enrich" ? `<select name="param_${i}" aria-label="Lookup"${canEdit ? "" : " disabled"}>${LOOKUPS.map(([v, l]) => `<option value="${v}"${s.lookup === v ? " selected" : ""}>${esc(l)}</option>`).join("")}</select>`
      : s.type === "notify" ? `<input name="param_${i}" value="${esc(s.message ?? "")}" maxlength="500" placeholder="Message" aria-label="Message"${canEdit ? "" : " disabled"}>`
      : `<span class="faint">Host from the alert or case. Needs two approvers. ${badge("foreign", "Sandbox EDR")}</span>`}</td>
    <td><button class="btn" type="button" data-up="${i}"${canEdit && i ? "" : " disabled"}>Up</button> <button class="btn" type="button" data-down="${i}"${canEdit && i < e.steps.length - 1 ? "" : " disabled"}>Down</button> <button class="btn" type="button" data-del="${i}"${canEdit && e.steps.length > 1 ? "" : " disabled"}>Remove</button></td></tr>`;
  setHTML("#pb-main", `<p><a href="#/playbooks">All playbooks</a></p>${head(e.id ? `Edit ${e.name}` : "New playbook")}${banner}${voice()}
    <form id="pb-edit" autocomplete="off" class="form">
      <label>Name<input name="name" value="${esc(e.name)}" maxlength="80"${canEdit ? "" : " disabled"}></label>
      <label>Enabled<select name="enabled"${canEdit ? "" : " disabled"}><option value="1"${e.enabled ? " selected" : ""}>Enabled</option><option value="0"${e.enabled ? "" : " selected"}>Disabled</option></select></label>
      <label class="wide">Description<input name="description" value="${esc(e.description)}" maxlength="500"${canEdit ? "" : " disabled"}></label>
      <div class="wide"><table class="grid"><thead><tr><th>Step</th><th>Kind</th><th>Detail</th><th></th></tr></thead><tbody>${e.steps.map(row).join("")}</tbody></table></div>
      <div class="actions wide"><button class="btn" type="button" data-add${canEdit && e.steps.length < 20 ? "" : " disabled"}>Add a step</button> <button class="btn gold" type="submit"${canEdit ? "" : " disabled"}>Save${e.id ? " (a changed list of steps is a new version)" : ""}</button></div>
      ${canEdit ? "" : `<p class="note wide">Writing playbooks is an approver's. You can read this one.</p>`}
    </form>`, document.getElementById("pb-main")!.parentElement!);
}

function bind(root: HTMLElement, ctx: Parameters<Page["render"]>[1]): void {
  const fail = (e: unknown) => { T.said = said(e); T.refused = true; };
  const val = (f: HTMLFormElement, n: string) => ((f.elements.namedItem(n) as HTMLInputElement | null)?.value ?? "").trim();
  const readEdit = () => {
    const f = root.querySelector<HTMLFormElement>("#pb-edit"); const e = T.edit;
    if (!f || !e) return;
    e.name = val(f, "name"); e.description = val(f, "description"); e.enabled = val(f, "enabled") !== "0";
    e.steps = e.steps.map((s, i) => { const type = val(f, `type_${i}`) || s.type; const p = val(f, `param_${i}`); return type === "enrich" ? { type, lookup: p || (s.type === "enrich" ? s.lookup : "entity_risk") } : type === "notify" ? { type, ...(p && s.type === "notify" ? { message: p } : {}) } : { type }; });
  };
  const source = (f: HTMLFormElement) => ({ [val(f, "kind")]: val(f, "ref"), ...(val(f, "host") ? { host: val(f, "host") } : {}) });
  const refresh = () => { run?.refresh(); runs?.refresh(); pbs?.refresh(); ctx.schedule(); };
  root.addEventListener("change", (e) => { if ((e.target as HTMLElement).closest("#pb-edit")) { const t = e.target as HTMLInputElement; readEdit(); if (t.name.startsWith("type_")) ctx.schedule(); } });
  root.addEventListener("click", (ev) => {
    const b = (ev.target as HTMLElement).closest<HTMLButtonElement>("button");
    if (!b) return;
    const f = root.querySelector<HTMLFormElement>("#pb-start");
    if (b.hasAttribute("data-dry") && f) {
      T.said = ""; T.dry = null;
      void api<Dry>(`/v1/playbooks/${enc(val(f, "playbook"))}/dry-run`, { method: "POST", body: source(f) }).then((d) => { T.dry = d; }).catch(fail).finally(() => ctx.schedule());
    } else if (b.dataset.approve || b.dataset.reject) {
      const scope = b.dataset.approve ?? b.dataset.reject!;
      const v = run?.get(); if (!v || v.state !== "ready") return;
      const approve = !!b.dataset.approve;
      const step = v.data.steps.find((s) => s.status === "awaiting_approval");
      void (async () => {
        let headers: Record<string, string> = {};
        if (approve) {
          const su = await stepUp({ action: scope === "rollback" || step?.type === "release" ? "automation.release" : "automation.contain", target: `${v.data.run.id}:${v.data.run.host}` });
          if ("refused" in su) { T.said = su.refused; T.refused = true; ctx.schedule(); return; }
          headers = su.headers;
        }
        await api(`/v1/playbook-runs/${enc(v.data.run.id)}/${approve ? "approve" : "reject"}`, { method: "POST", body: { scope }, headers });
        T.said = approve ? "Approval recorded." : "Rejected. Nothing ran."; T.refused = false;
      })().catch(fail).finally(refresh);
    } else if (b.hasAttribute("data-cancel")) {
      const v = run?.get(); if (!v || v.state !== "ready") return;
      void api<{ message: string }>(`/v1/playbook-runs/${enc(v.data.run.id)}/cancel`, { method: "POST", body: {} }).then((r) => { T.said = r.message; T.refused = false; }).catch(fail).finally(refresh);
    } else if (b.hasAttribute("data-add")) { readEdit(); T.edit!.steps.push({ type: "enrich", lookup: "entity_risk" }); ctx.schedule(); }
    else if (b.dataset.del !== undefined) { readEdit(); T.edit!.steps.splice(Number(b.dataset.del), 1); ctx.schedule(); }
    else if (b.dataset.up !== undefined || b.dataset.down !== undefined) {
      readEdit(); const i = Number(b.dataset.up ?? b.dataset.down), j = b.dataset.up !== undefined ? i - 1 : i + 1, s = T.edit!.steps;
      if (s[j]) { [s[i], s[j]] = [s[j]!, s[i]!]; ctx.schedule(); }
    }
  });
  root.addEventListener("submit", (ev) => {
    ev.preventDefault();
    const f = ev.target as HTMLFormElement;
    if (f.id === "pb-start") {
      void api<RunView>(`/v1/playbooks/${enc(val(f, "playbook"))}/run`, { method: "POST", body: { ...source(f), reason: val(f, "reason") } }).then((r) => { T.said = ""; T.dry = null; ctx.go(`#/playbooks/run/${r.run.id}`); }).catch((e) => { fail(e); ctx.schedule(); });
    } else if (f.id === "pb-kill") {
      const k = kill?.get(); const on = !!(k && k.state === "ready" && k.data.on);
      void (async () => {
        let headers: Record<string, string> = {};
        if (on) {
          const su = await stepUp({ action: "automation.resume", target: "kill-switch" });
          if ("refused" in su) { T.said = su.refused; T.refused = true; return; }
          headers = su.headers;
        }
        await api<Kill>("/v1/playbooks/kill-switch", { method: "POST", body: { on: !on, reason: val(f, "reason") }, headers });
        T.said = on ? "Kill switch is off. Containment can run again once two approvers approve." : "Kill switch is on. No containment or release runs."; T.refused = false;
      })().catch(fail).finally(() => { kill?.refresh(); ctx.schedule(); });
    } else if (f.id === "pb-rb") {
      const v = run?.get(); if (!v || v.state !== "ready") return;
      void api(`/v1/playbook-runs/${enc(v.data.run.id)}/rollback`, { method: "POST", body: { reason: val(f, "reason") } }).then(() => { T.said = "Rollback requested. Two approvers must approve it before anything is released."; T.refused = false; }).catch(fail).finally(refresh);
    } else if (f.id === "pb-edit") {
      readEdit(); const e = T.edit!;
      const body = { name: e.name, description: e.description, enabled: e.enabled, steps: e.steps };
      void (e.id ? api<Pb>(`/v1/playbooks/${enc(e.id)}`, { method: "PATCH", body }) : api<Pb>("/v1/playbooks", { method: "POST", body }))
        .then((p) => { T.said = `Saved as version ${p.version}.`; T.refused = false; T.editFor = ""; pbs?.refresh(); ctx.go("#/playbooks"); }).catch((er) => { fail(er); ctx.schedule(); });
    }
  });
}

export const routes = ["playbooks"];
export const nav: NavSpec = { group: "Operate", label: "Playbooks", order: 4, roles: ["viewer", "analyst", "approver", "admin"] };
export const feature = "playbooks";
