/**
 * Detection library (F7): every rule with owner, tags, packs, ring, last hit and certificate state; per rule its version chain with the
 * gate's verdict and metrics next to the previous version and a YAML diff, exceptions (with a preview of what they hide), reviews, and a form
 * to propose an edit. Also Sigma import, packs and detections-as-code (an export into a local Git repository). A change is always a NEW
 * version: certified rules are content-addressed and cannot change in place, so every version runs the engine's gate and enters shadow only if
 * it passes. `#/library` is the list, `#/library/<rule id>` one rule.
 */
import { api, ApiError, useResource, type Resource } from "../../api.ts";
import { type Page, ago, esc, fmt, head, once, setHTML, tag, when } from "../ui.ts";
import type { NavSpec } from "../registry.ts";
import { badge, emptyState, resourceState, stepUp, table } from "../kit/index.ts";

interface Metrics { seed_recall: number | null; seeds: number; mutants_tested: number; mutants_caught: number; mutant_recall: number | null; held_out_family: string | null; held_out_recall: number | null; holdout_events: number; holdout_hits: number; holdout_upper95: number | null; sigmahq_coverage_delta: number }
interface Check { name: string; pass: boolean; value: string; threshold: string; detail: string }
interface Ver { id: string; version_no: number; source: string; status: string; rule_id: string | null; ring: string | null; verdict: string | null; reasons: string[]; checks: Check[]; metrics: Metrics | null; proposed_by: string; note: string; created_at: string; yaml_sha256: string; dry_run: boolean }
interface Exc { id: string; status: string; scope: { host_glob: string | null; conditions: { field: string; op: string; value: string }[] }; reason: string; expires_at: string; hidden_at_preview: number; applied_in_rule_id: string | null; needs_removal: boolean; created_by: string }
interface Row { id: string; title: string | null; ring: string; state: string; owner: string | null; tags: string[]; packs: string[]; techniques: string[]; last_hit: string | null; hits_4w: number[]; certificate_verified: boolean; versions: number; imported: boolean }
interface Detail {
  id: string; title: string | null; ring: string; yaml: string; rule_level: string | null; severity_override: { level: string; reason: string; set_by: string; set_role: string; set_at: string } | null; owner: string | null; tags: string[]; packs: string[]; root_id: string;
  certificate: { verified: boolean; check: string; key_id: string | null; verdict: string | null; engine_version: string | null; metrics: Metrics | null };
  versions: Ver[]; exceptions: Exc[]; reviews: { id: string; target: string; reviewer: string; verdict: string; note: string; at: string }[];
  review_summary: { approvals: number; change_requests: number }; links: { rule: string; export: string; overlap: string; verify: string };
}
interface Diff { from: string; to: string; added: number; removed: number; identical: boolean; lines: { op: string; line: string }[]; certificate_changes: { field: string; from: unknown; to: unknown }[] }
interface Preview { preview_id: string; hits_before: number; hits_after: number; hidden: number; complete: boolean; hidden_event_ids: string[]; alerts_hidden: number | null; alerts_note: string; note: string }
interface Pack { id: string; name: string; version: string; enabled: boolean; rules: number }

let list: Resource<{ rules: Row[] }> | null = null;
let packs: Resource<{ packs: Pack[] }> | null = null;
let detail: Resource<Detail> | null = null;
let detailId = "";
const T: { said: string; refused: boolean; busy: boolean; preview: Preview | null; previewRule: string; diff: Diff | null; diffKey: string; batch: { index: number; title: string | null; status: string; version: Ver }[] | null; batchId: string; gitSaid: string } =
  { said: "", refused: false, busy: false, preview: null, previewRule: "", diff: null, diffKey: "", batch: null, batchId: "", gitSaid: "" };

const pct = (x: number | null | undefined) => (x == null ? "n/a" : `${(x * 100).toFixed(1)}%`);
const bars = (w: number[]) => { const m = Math.max(1, ...w); return `<span class="mono" title="Hits per week, oldest first: ${w.join(", ")}">${w.map((n) => "▁▂▃▄▅▆▇█"[Math.min(7, Math.round((n / m) * 7))]).join("")}</span> ${w.reduce((a, b) => a + b, 0)}`; };
const statusTag = (v: Pick<Ver, "status" | "verdict">) =>
  v.status === "shadow" ? tag("canary", "Shadow") : v.status === "origin" ? tag("shadow", "Origin") : v.status === "passed" ? tag("canary", "Would enter shadow") : v.status === "rejected" ? tag("foreign", "Rejected by the gate")
    : v.status === "invalid" ? tag("retired", "Invalid") : v.status === "failed" ? tag("foreign", "Failed to run") : tag("shadow", v.status === "gating" ? "Gating" : "Queued");
const mline = (m: Metrics | null) => (m ? `seed ${pct(m.seed_recall)} (${m.seeds}), variants ${pct(m.mutant_recall)} (${m.mutants_caught}/${m.mutants_tested}), held-out ${esc(m.held_out_family ?? "none")} ${pct(m.held_out_recall)}, holdout ${m.holdout_hits} of ${fmt(m.holdout_events)}` : `<span class="faint">no metrics</span>`);

export const page: Page = {
  id: "library",
  title: "Library",
  enter(ctx) {
    list?.stop(); packs?.stop(); detail?.stop(); detail = null; detailId = ""; T.preview = null; T.diff = null; T.diffKey = "";
    list = useResource<{ rules: Row[] }>("/v1/library/rules?limit=200", { every: 8000, onChange: ctx.schedule });
    packs = useResource<{ packs: Pack[] }>("/v1/library/packs", { every: 15000, onChange: ctx.schedule });
  },
  render(root, ctx) {
    once(root, `${head("Library")}<div id="l-say"></div><div id="l-main"></div>`);
    const me = ctx.S.people.find((p: any) => p.id === ctx.actor);
    const role: string = me?.role ?? "viewer";
    const can = /^(analyst|approver|admin)$/.test(role);
    const id = ctx.args[0] ?? "";
    setHTML("#l-say", T.said ? `<p class="voice ${T.refused ? "refused" : ""}" role="status">${esc(T.said)}</p>` : "", root);
    if (!id) { detail?.stop(); detail = null; detailId = ""; T.preview = null; T.diff = null; setHTML("#l-main", home(can, role === "admin"), root); }
    else {
      if (detailId !== id) { detail?.stop(); detailId = id; T.preview = null; T.diff = null; T.diffKey = ""; detail = useResource<Detail>(`/v1/library/rules/${encodeURIComponent(id)}`, { every: 4000, onChange: ctx.schedule }); }
      const d = detail?.get() ?? { state: "loading" as const };
      const diffKey = ctx.query.get("diff") ?? "";
      if (d.state === "ready" && diffKey && T.diffKey !== diffKey) {
        T.diffKey = diffKey;
        api<Diff>(`/v1/library/rules/${encodeURIComponent(id)}/diff?to=${encodeURIComponent(diffKey)}`).then((x) => { T.diff = x; ctx.schedule(); }).catch((e) => { T.diff = null; say(e, ctx.schedule); });
      }
      setHTML("#l-main", `<p class="note"><a href="#/library">All rules</a></p>` + resourceState(d, "the rule", (x) => one(x, can, ctx.query.get("diff"), /^(approver|admin)$/.test(role))), root);
    }
    if (!root.dataset.libBound) {
      root.dataset.libBound = "1";
      const field = (name: string) => (root.querySelector<HTMLInputElement | HTMLTextAreaElement | HTMLSelectElement>(`[name="${name}"]`)?.value ?? "").trim();
      const checked = (name: string) => !!root.querySelector<HTMLInputElement>(`[name="${name}"]`)?.checked;
      const run = (p: Promise<unknown>, ok: (v: any) => string, after?: () => void) => {
        if (T.busy) return;
        T.busy = true; T.said = ""; ctx.schedule();
        (p as Promise<any>).then((v) => { T.said = ok(v); T.refused = false; after?.(); }).catch((e) => say(e, ctx.schedule)).finally(() => { T.busy = false; ctx.schedule(); });
      };
      root.addEventListener("click", (e) => {
        const b = (e.target as Element).closest<HTMLButtonElement>("button[data-act]");
        if (!b || b.disabled) return;
        const rid = detailId;
        const act = b.dataset.act!;
        const post = (url: string, body: unknown, method = "POST") => api(url, { method, body, as: ctx.actor });
        if (act === "propose") run(post(`/v1/library/rules/${encodeURIComponent(rid)}/versions`, { yaml: field("yaml"), note: field("note"), dry_run: b.dataset.dry === "1" }), (v) => `Queued as ${v.version_id} (version ${v.version_no}). The engine's gate runs now; the verdict appears in the versions table.`, () => detail?.refresh());
        else if (act === "import") run(post("/v1/library/import", { yaml: field("imp-yaml"), dry_run: checked("imp-dry"), ...(field("imp-pack") ? { pack: field("imp-pack") } : {}) }), (v) => { T.batchId = v.batch_id; T.batch = null; poll(v.batch_id, ctx.schedule); return `Import ${v.batch_id}: ${v.results.length} rule${v.results.length === 1 ? "" : "s"} (${v.results.filter((r: any) => r.status === "queued").length} sent to the gate, ${v.results.filter((r: any) => r.status === "invalid").length} invalid, ${v.results.filter((r: any) => r.status === "duplicate").length} duplicate).`; }, () => list?.refresh());
        else if (act === "preview") {
          const cond = field("ex-value") ? [{ field: field("ex-field"), op: field("ex-op"), value: field("ex-value") }] : [];
          run(post("/v1/library/exceptions/preview", { rule_id: rid, scope: { ...(field("ex-host") ? { host_glob: field("ex-host") } : {}), ...(cond.length ? { conditions: cond } : {}) } }), (v: Preview) => { T.preview = v; T.previewRule = rid; return `Preview: this exception would hide ${v.hidden} of ${v.hits_before} stored hits.`; });
        } else if (act === "create-exception" && T.preview) run(post("/v1/library/exceptions", { preview_id: T.preview.preview_id, reason: field("ex-reason"), ...(field("ex-days") ? { expires_at: new Date(Date.now() + Number(field("ex-days")) * 86_400_000).toISOString() } : {}) }), (v) => { T.preview = null; return `Exception ${v.exception_id} queued as version ${v.version_id}. It is active only when the gate lets that version into shadow.`; }, () => detail?.refresh());
        else if (act === "remove-exception") run(post(`/v1/library/exceptions/${encodeURIComponent(b.dataset.id!)}`, undefined, "DELETE"), (v) => `Removal queued as version ${v.version_id}; the gate runs on the rule without the exception.`, () => detail?.refresh());
        else if (act === "review") run(post(`/v1/library/rules/${encodeURIComponent(rid)}/reviews`, { target: field("rv-target"), verdict: b.dataset.verdict, note: field("rv-note") }), () => "Review recorded in the ledger. It is advice: the ring changes only through the core's approvals.", () => detail?.refresh());
        else if (act === "owner") run(post(`/v1/library/rules/${encodeURIComponent(rid)}/owner`, { owner: field("meta-owner") || null }), () => "Owner saved.", () => detail?.refresh());
        else if (act === "severity") run(stepUp({ action: "library.severity", target: rid }).then((su) => { if ("refused" in su) throw new Error(su.refused); return api(`/v1/library/rules/${encodeURIComponent(rid)}/severity`, { method: "POST", body: { level: field("sev-level") || null, reason: field("sev-reason") }, as: ctx.actor, headers: su.headers }); }), (v) => (v.level ? `Alert severity for this rule is now ${v.level}. It applies to alerts made from now on.` : "The override is cleared. The rule's own level applies to alerts made from now on."), () => detail?.refresh());
        else if (act === "tags") run(post(`/v1/library/rules/${encodeURIComponent(rid)}/tags`, { tags: field("meta-tags").split(/[\s,]+/).filter(Boolean) }), () => "Tags saved.", () => detail?.refresh());
        else if (act === "pack-create") run(post("/v1/library/packs", { name: field("pk-name"), version: field("pk-version") || undefined, rule_ids: field("pk-rules").split(/[\s,]+/).filter(Boolean) }), (v) => `Pack ${v.name}@${v.version} created with ${v.rules} rules.`, () => { packs?.refresh(); list?.refresh(); });
        else if (act === "pack-enable") run(post(`/v1/library/packs/${encodeURIComponent(b.dataset.id!)}/enable`, {}), (v) => v.note, () => packs?.refresh());
        else if (act === "git") run(post("/v1/library/git/export", { repo_dir: field("git-dir"), ...(field("git-branch") ? { branch: field("git-branch") } : {}), ...(field("git-msg") ? { message: field("git-msg") } : {}), ...(field("git-pack") ? { pack_id: field("git-pack") } : {}) }), (v) => (T.gitSaid = v.unchanged ? `Nothing changed since the last export; head is ${String(v.head).slice(0, 10)}.` : `Committed ${String(v.commit).slice(0, 10)} on ${v.branch} with ${v.files.length} files.`));
      });
    }
  },
};

function say(e: unknown, schedule: () => void) {
  T.said = e instanceof ApiError ? e.message : "The service did not answer. Nothing changed.";
  T.refused = true;
  schedule();
}
function poll(batch: string, schedule: () => void) {
  api<{ done: boolean; results: typeof T.batch }>(`/v1/library/import/${encodeURIComponent(batch)}`).then((r) => { if (T.batchId !== batch) return; T.batch = r.results; schedule(); if (!r.done) setTimeout(() => poll(batch, schedule), 2500); }).catch(() => undefined);
}

function home(can: boolean, admin: boolean): string {
  const r = list?.get() ?? { state: "loading" as const };
  const pk = packs?.get();
  const packRows = pk?.state === "ready" ? pk.data.packs : [];
  return `${resourceState(r, "the library", (d) => d.rules.length ? `<p class="note">Every change to a rule is a new version: certified rules are content-addressed and cannot change in place. A version enters shadow only after the engine's gate passes; it never changes a ring. Scope: Sysmon process creation (event ID 1).</p>${table(d.rules, [
    { key: "t", label: "Rule", cell: (x) => `<a href="#/library/${encodeURIComponent(x.id)}">${esc(x.title ?? x.id)}</a>${x.imported ? ` ${tag("shadow", "Imported")}` : ""}<br><span class="faint mono">${esc(x.id)}</span>` },
    { key: "r", label: "Ring", cell: (x) => badge(x.ring === "enforce" ? "enforce" : x.ring === "canary" ? "canary" : "shadow", x.ring) + (x.state !== "active" ? ` <span class="faint">${esc(x.state)}</span>` : "") },
    { key: "o", label: "Owner", cell: (x) => (x.owner ? esc(x.owner) : `<span class="faint">none</span>`) },
    { key: "g", label: "Tags and packs", cell: (x) => [...x.tags.map((g) => esc(g)), ...x.packs.map((p) => `<span class="mono">${esc(p)}</span>`)].join(" ") || `<span class="faint">none</span>` },
    { key: "h", label: "Hits, 4 weeks", cell: (x) => bars(x.hits_4w) },
    { key: "l", label: "Last hit", cell: (x) => (x.last_hit ? ago(x.last_hit) : `<span class="faint">never</span>`) },
    { key: "c", label: "Certificate", cell: (x) => (x.certificate_verified ? tag("enforce", "Verifies") : tag("foreign", "Does not verify")) },
    { key: "v", label: "Versions", cls: "num", cell: (x) => String(x.versions) },
  ])}` : emptyState("No rule yet. Rules appear after an incident starts an immune response, or after you import a Sigma rule below."))}
  ${can ? `<section class="block"><h2>Import Sigma rules</h2><p class="note">Paste one or more rules separated by a line of three dashes. Each is parsed by the engine, capped in size and run through the gate; a rule that passes enters shadow as an imported rule. Imported rules are shadow only until approved the usual way.</p>
    <div class="form"><label class="wide">Sigma YAML<textarea name="imp-yaml" rows="10" spellcheck="false" maxlength="500000"></textarea></label>
    <label>Add to pack (optional)<input name="imp-pack" autocomplete="off" maxlength="64" /></label><label><span>Dry run: run the gate, import nothing</span><input type="checkbox" name="imp-dry" /></label>
    <div class="actions"><button class="btn gold" type="button" data-act="import" ${T.busy ? "disabled" : ""}>Run the gate</button></div></div>${batch()}</section>` : ""}
  <section class="block"><h2>Packs</h2>${packRows.length ? table(packRows, [
    { key: "n", label: "Pack", cell: (p) => `${esc(p.name)} <span class="mono">${esc(p.version)}</span><br><span class="faint mono">${esc(p.id)}</span>` },
    { key: "r", label: "Rules", cls: "num", cell: (p) => String(p.rules) },
    { key: "e", label: "State", cell: (p) => (p.enabled ? tag("canary", "Enabled (shadow only)") : tag("shadow", "Not enabled")) },
    { key: "a", label: "", cell: (p) => (can && !p.enabled ? `<button class="btn" type="button" data-act="pack-enable" data-id="${esc(p.id)}">Enable</button>` : "") },
  ]) : `<p class="dim">No pack yet.</p>`}
  ${can ? `<div class="form"><label>Name<input name="pk-name" autocomplete="off" maxlength="64" /></label><label>Version<input name="pk-version" autocomplete="off" maxlength="20" placeholder="1" /></label>
    <label class="wide">Rule ids, separated by spaces or commas<input name="pk-rules" autocomplete="off" /></label><div class="actions"><button class="btn" type="button" data-act="pack-create">Create pack</button></div></div>` : ""}</section>
  ${admin ? `<section class="block"><h2>Detections as code</h2><p class="note">Writes rules, certificates and ADS documents into a local Git repository you name, one commit per export. It never pushes, and it refuses this project's own repository. Admin only.</p>
    <div class="form"><label class="wide">Repository directory (absolute path)<input name="git-dir" autocomplete="off" maxlength="1000" /></label><label>Branch (optional)<input name="git-branch" autocomplete="off" maxlength="100" /></label>
    <label>Pack id (optional, default the whole library)<input name="git-pack" autocomplete="off" maxlength="40" /></label><label class="wide">Commit message<input name="git-msg" autocomplete="off" maxlength="200" /></label>
    <div class="actions"><button class="btn gold" type="button" data-act="git">Export and commit</button></div></div>${T.gitSaid ? `<p class="voice" role="status">${esc(T.gitSaid)}</p>` : ""}</section>` : ""}`;
}

function batch(): string {
  if (!T.batch) return T.batchId ? `<p class="note">Waiting for the gate on import ${esc(T.batchId)}.</p>` : "";
  return `<h3 class="sub">Per-rule verdicts</h3>${table(T.batch, [
    { key: "t", label: "Rule", cell: (r) => esc(r.title ?? `Rule ${r.index + 1}`) },
    { key: "s", label: "Result", cell: (r) => statusTag(r.version) },
    { key: "w", label: "Why", cell: (r) => (r.version.reasons.length ? r.version.reasons.map((x) => esc(x)).join("<br>") : r.version.status === "shadow" ? `Entered shadow as <a href="#/library/${esc(r.version.rule_id ?? "")}">${esc(r.version.rule_id ?? "")}</a>` : "") },
    { key: "m", label: "Gate metrics", cell: (r) => mline(r.version.metrics) },
  ])}`;
}

function one(d: Detail, can: boolean, diffKey: string | null, approver: boolean): string {
  const prev = (v: Ver) => { const i = d.versions.findIndex((x) => x.id === v.id); return i > 0 ? d.versions[i - 1]! : null; };
  const open = d.versions.some((v) => v.status === "queued" || v.status === "gating");
  const verdictBlock = (v: Ver) => `<div class="facts"><dl class="facts wide"><dt>Gate</dt><dd>${statusTag(v)} ${esc(v.verdict ?? "")}</dd><dt>Measured</dt><dd>${mline(v.metrics)}</dd>${prev(v)?.metrics ? `<dt>Previous version</dt><dd>${mline(prev(v)!.metrics)}</dd>` : ""}</dl>
    ${v.reasons.length ? `<p class="note">${v.reasons.map((r) => esc(r)).join("<br>")}</p>` : ""}${v.checks.length ? `<p class="faint">${v.checks.map((c) => `${c.pass ? "pass" : "FAIL"} ${esc(c.name)} ${esc(c.value)} (needs ${esc(c.threshold)})`).join("; ")}</p>` : ""}</div>`;
  const diff = T.diff && diffKey && T.diff.to ? `<h3 class="sub">Diff: ${esc(T.diff.from)} to ${esc(T.diff.to)} (+${T.diff.added} -${T.diff.removed})</h3>${T.diff.identical ? `<p class="dim">The two texts are identical.</p>` : `<pre class="yaml">${T.diff.lines.filter((l) => l.op !== "eq" || true).map((l) => `${l.op === "add" ? "+ " : l.op === "del" ? "- " : "  "}${esc(l.line)}`).join("\n")}</pre>`}
    ${T.diff.certificate_changes.length ? table(T.diff.certificate_changes, [{ key: "f", label: "Certificate or gate field", cls: "mono", cell: (c) => esc(c.field) }, { key: "a", label: "Before", cell: (c) => esc(String(c.from ?? "none")) }, { key: "b", label: "After", cell: (c) => esc(String(c.to ?? "none")) }]) : ""}` : "";
  const latest = d.versions[d.versions.length - 1]!;
  return `<section class="block"><h2>${esc(d.title ?? d.id)}</h2>
    <dl class="facts wide"><dt>Rule id</dt><dd class="mono">${esc(d.id)}</dd><dt>Ring</dt><dd>${badge(d.ring === "enforce" ? "enforce" : d.ring === "canary" ? "canary" : "shadow", d.ring)}</dd>
      <dt>Certificate</dt><dd>${d.certificate.verified ? tag("enforce", "Verifies") : tag("foreign", "Does not verify")} <span class="dim">${esc(d.certificate.check)}</span> ${d.certificate.engine_version ? `<span class="faint">engine ${esc(d.certificate.engine_version)}, key ${esc(d.certificate.key_id ?? "")}</span>` : ""}</dd>
      <dt>Alert severity</dt><dd>${d.severity_override ? `${tag("canary", esc(d.severity_override.level))} override by ${esc(d.severity_override.set_by)} (${esc(d.severity_override.set_role)}), ${esc(when(d.severity_override.set_at))}: ${esc(d.severity_override.reason)}. <span class="faint">The rule's own level is ${esc(d.rule_level ?? "not set")}.</span>` : `${esc(d.rule_level ?? "medium")} <span class="faint">${d.rule_level ? "the rule's own level" : "the rule has no level, so medium"}</span>`}</dd>
      <dt>Owner</dt><dd>${d.owner ? esc(d.owner) : `<span class="faint">none</span>`}</dd><dt>Tags</dt><dd>${d.tags.map(esc).join(" ") || `<span class="faint">none</span>`}</dd><dt>Packs</dt><dd>${d.packs.map(esc).join(" ") || `<span class="faint">none</span>`}</dd>
      <dt>Elsewhere</dt><dd><a href="${esc(d.links.rule)}">Rule page and certificate proof</a> · <a href="${esc(d.links.export)}">Export</a> · <a href="${esc(d.links.overlap)}">Overlap</a> · <a href="${esc(d.links.verify)}">Verify proof</a></dd></dl>
    ${can ? `<div class="form"><label>Owner<input name="meta-owner" value="${esc(d.owner ?? "")}" maxlength="80" autocomplete="off" /></label><label>Tags<input name="meta-tags" value="${esc(d.tags.join(" "))}" autocomplete="off" /></label>
      <div class="actions"><button class="btn" type="button" data-act="owner">Save owner</button> <button class="btn" type="button" data-act="tags">Save tags</button></div></div>` : ""}
    ${approver ? `<h3 class="sub">Alert severity override</h3><p class="note">Alerts take their severity from the rule's own level. An override changes it for alerts made after you save it. It is kept outside the rule text, so the rule's hash and certificate stay valid, and it belongs to this rule id only: a new version does not inherit it.</p>
      <div class="form"><label>Severity<select name="sev-level"><option value="">No override (use the rule's level)</option>${["critical", "high", "medium", "low"].map((l) => `<option value="${l}"${d.severity_override?.level === l ? " selected" : ""}>${l}</option>`).join("")}</select></label><label>Reason, recorded in the signed ledger<input name="sev-reason" autocomplete="off" maxlength="500" /></label>
      <div class="actions"><button class="btn" type="button" data-act="severity">Save severity</button></div></div>` : `<p class="note">Setting an alert severity override is an approver's.</p>`}</section>
  <section class="block"><h2>Versions</h2><p class="note">A new version is gated like a new rule: negative selection on benign training events, fresh variants with a held-out family, the benign holdout, then certification.${open ? " A version is waiting for the gate; this page refreshes itself." : ""}</p>
    ${table(d.versions, [
      { key: "n", label: "Version", cls: "num", cell: (v) => `v${v.version_no}` },
      { key: "s", label: "Status", cell: (v) => statusTag(v) + (v.dry_run ? ` ${tag("shadow", "Dry run")}` : "") },
      { key: "w", label: "Rule", cell: (v) => (v.rule_id ? `<a href="#/library/${esc(v.rule_id)}" class="mono">${esc(v.rule_id)}</a>${v.ring ? ` ${badge("shadow", v.ring)}` : ""}` : `<span class="faint">not created</span>`) },
      { key: "m", label: "Gate metrics", cell: (v) => mline(v.metrics) },
      { key: "p", label: "Proposed", cell: (v) => `${esc(v.proposed_by)}<br><span class="faint">${esc(v.source)} ${ago(v.created_at)}</span>` },
      { key: "d", label: "", cell: (v) => (v.version_no > 1 || v.source !== "core" ? `<a href="#/library/${esc(d.id)}?diff=${esc(v.id)}">Diff</a>` : "") },
    ])}${diff}
    ${d.versions.filter((v) => ["rejected", "invalid", "failed", "passed"].includes(v.status)).map((v) => `<h3 class="sub">v${v.version_no} verdict</h3>${verdictBlock(v)}`).join("")}
    ${can ? `<h3 class="sub">Propose a new version</h3><div class="form"><label class="wide">Sigma YAML<textarea name="yaml" rows="16" spellcheck="false" maxlength="500000">${esc(d.yaml)}</textarea></label><label class="wide">Note<input name="note" maxlength="500" autocomplete="off" /></label>
      <div class="actions"><button class="btn gold" type="button" data-act="propose" ${T.busy ? "disabled" : ""}>Run the gate</button> <button class="btn" type="button" data-act="propose" data-dry="1" ${T.busy ? "disabled" : ""}>Dry run</button></div></div>` : ""}</section>
  <section class="block"><h2>Exceptions</h2><p class="note">An exception is a new version of the rule with an allow-list term, so it goes through the gate too. Preview first: it shows the stored hits it would hide.</p>
    ${d.exceptions.length ? table(d.exceptions, [
      { key: "s", label: "State", cell: (x) => tag(x.status === "active" ? "canary" : x.status === "rejected" || x.status === "expired" ? "foreign" : "shadow", x.status) + (x.needs_removal ? " needs removal" : "") },
      { key: "c", label: "Scope", cls: "mono", cell: (x) => esc([x.scope.host_glob ? `Computer ~ ${x.scope.host_glob}` : "", ...x.scope.conditions.map((c) => `${c.field} ${c.op} ${c.value}`)].filter(Boolean).join(" and ")) },
      { key: "r", label: "Reason", cell: (x) => `${esc(x.reason)}<br><span class="faint">by ${esc(x.created_by)}, expires ${esc(x.expires_at.slice(0, 10))}, hid ${x.hidden_at_preview} at preview</span>` },
      { key: "a", label: "", cell: (x) => (can && (x.status === "active" || x.status === "expired") ? `<button class="btn" type="button" data-act="remove-exception" data-id="${esc(x.id)}">Remove</button>` : "") },
    ]) : `<p class="dim">No exception.</p>`}
    ${can ? `<div class="form"><label>Host (name, name* , *name or *name*)<input name="ex-host" autocomplete="off" maxlength="200" /></label><label>Field<select name="ex-field">${["Image", "CommandLine", "ParentImage", "User", "Computer"].map((f) => `<option>${f}</option>`).join("")}</select></label>
      <label>Operator<select name="ex-op">${["equals", "contains", "startswith", "endswith"].map((f) => `<option>${f}</option>`).join("")}</select></label><label>Value (optional)<input name="ex-value" autocomplete="off" maxlength="300" /></label>
      <div class="actions"><button class="btn" type="button" data-act="preview" ${T.busy ? "disabled" : ""}>Preview what it hides</button></div></div>
      ${T.preview && T.previewRule === d.id ? `<p class="note"><b>${T.preview.hidden}</b> of ${T.preview.hits_before} stored hits would be hidden (${T.preview.hits_after} would remain). ${esc(T.preview.alerts_hidden == null ? T.preview.alerts_note : `${T.preview.alerts_hidden} alert${T.preview.alerts_hidden === 1 ? "" : "s"} affected. ${T.preview.alerts_note}`)}${T.preview.complete ? "" : " The list is incomplete: too many hits."}</p>
      ${T.preview.hidden_event_ids.length ? `<p class="faint mono">${T.preview.hidden_event_ids.map(esc).join(" ")}</p>` : ""}
      <div class="form"><label class="wide">Reason<input name="ex-reason" autocomplete="off" maxlength="300" /></label><label>Expires in days (1 to 90)<input name="ex-days" type="number" min="1" max="90" value="30" /></label>
      <div class="actions"><button class="btn gold" type="button" data-act="create-exception" ${T.busy ? "disabled" : ""}>Create exception (new gated version)</button></div></div>` : ""}` : ""}</section>
  <section class="block"><h2>Reviews</h2><p class="note">Reviews are advice recorded in the ledger. ${d.review_summary.approvals} approval${d.review_summary.approvals === 1 ? "" : "s"}, ${d.review_summary.change_requests} request${d.review_summary.change_requests === 1 ? "" : "s"} for changes. Moving to canary or enforce still takes the core's two-person approval. You cannot review your own proposal.</p>
    ${d.reviews.length ? table(d.reviews, [{ key: "w", label: "When", cell: (r) => ago(r.at) }, { key: "p", label: "Reviewer", cell: (r) => esc(r.reviewer) }, { key: "v", label: "Verdict", cell: (r) => tag(r.verdict === "approve" ? "canary" : "foreign", r.verdict === "approve" ? "Approve" : "Request changes") }, { key: "t", label: "Version", cls: "mono", cell: (r) => esc(r.target) }, { key: "n", label: "Note", cell: (r) => esc(r.note) }]) : `<p class="dim">No review yet.</p>`}
    ${can ? `<div class="form"><label>Version<select name="rv-target">${d.versions.map((v) => `<option value="${esc(v.rule_id ?? v.id)}"${v.id === latest.id ? " selected" : ""}>v${v.version_no} ${esc(v.status)}</option>`).join("")}</select></label><label>Note<input name="rv-note" maxlength="1000" autocomplete="off" /></label>
      <div class="actions"><button class="btn gold" type="button" data-act="review" data-verdict="approve">Approve</button> <button class="btn" type="button" data-act="review" data-verdict="request_changes">Request changes</button></div></div>` : ""}</section>`;
}

export const routes = ["library"];
export const nav: NavSpec = { group: "Detect", label: "Library", order: 30, roles: ["viewer", "analyst", "approver", "admin"] };
export const feature = "library";
