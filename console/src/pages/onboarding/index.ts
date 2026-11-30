/**
 * Data onboarding (F9). Import: upload an EVTX or JSONL file of process-creation events, see what maps to the CONTRACT schema
 * (with an OCSF Process Activity (1007) attribute path, checked against a named OCSF schema release), what does not, and what was rejected. Sources: each imported source with
 * its provenance, what normal looks like in it, and the two-person baseline mark. Intel input: a STIX 2.1 bundle or a MISP event
 * turned into the input of the engine's intel step. Imported events are not sensor events and are never canary evidence.
 * Reads and writes /v1/onboarding/*. A file goes up as raw octet-stream chunks. The engine step runs through POST /v1/intel/run, or
 * in one call with the conversion (POST /v1/onboarding/intel/run), which answers at once and is polled.
 */
import { api, ApiError, useResource, type Resource } from "../../api.ts";
import { type Page, esc, fmt, head, once, setHTML, tabs, tag, when } from "../ui.ts";
import type { NavSpec } from "../registry.ts";
import { emptyState, resourceState, table } from "../kit/index.ts";

interface Mapping { from: string; to: string; transform: string | null; ocsf: string | null; count: number }
interface Unmapped { field: string; count: number; examples: string[]; note: string | null }
interface Detail {
  id: string; source: string; filename: string; kind: string; status: string; size: number; received_bytes: number; sha256: string | null; imported_by: string; credential: string;
  created_at: string; finished_at: string | null; error: string | null; scope: string;
  counts: { total: number; mapped: number; rejected: number; not_process_creation: number; by_event_id: { event_id: string; count: number }[]; reject_reasons: { reason: string; count: number }[]; overflow_fields: number; read_error: string | null } | null;
  mapping: Mapping[] | null; unmapped: Unmapped[] | null; rejects: { line: number; reason: string }[];
}
interface ImportRow { id: string; source: string; filename: string; kind: string; status: string; size: number; sha256: string | null; imported_by: string; created_at: string; mapped: number | null; rejected: number | null; not_process_creation: number | null }
interface Schema { scope: string; ocsf: { class_uid: number; class_name: string; schema_version: string; checked_on: string }; fields: { field: string; ocsf: string | null; note: string }[]; set_by_import: string[] }
interface Src { name: string; events: number; imports: number; first_import_at: string | null; last_import_at: string | null; created_by: string; baseline_state: string }
interface Top { value: string; count: number }
interface Baseline { state: string; marked_by: string | null; marked_at: string | null; confirmed_by: string | null; confirmed_at: string | null; note: string | null; snapshot: { import_id: string; sha256: string; events: number }[] | null; explanation: string }
interface SrcDetail {
  name: string; created_by: string; created_at: string; events: number; hosts: number; first_utc: string | null; last_utc: string | null; distinct_images: number;
  top_images: Top[]; top_parents: Top[]; top_users: Top[];
  imports: { id: string; filename: string; kind: string; sha256: string | null; imported_by: string; credential: string; finished_at: string | null; mapped: number }[]; baseline: Baseline; note: string;
}
interface Converted {
  id: string; source: string; format: string; content_sha256: string; input_id: string; title: string; techniques: string[];
  observables: { command: string; label: string; techniques: string[]; ref: string }[]; skipped: { ref: string; reason: string }[];
  run_request: { id: string; url: string; text: string };
}

interface RunView { id: string; run_id: string; state: "none" | "running" | "done" | "failed"; error: { code: string; message: string } | null; result: { tdos: number } | null }
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
const T = {
  said: "", refused: false, busy: false, progress: "",
  result: null as Detail | null, conv: null as Converted | null, ran: "", running: false,
};
let schema: Resource<Schema> | null = null;
let imports: Resource<{ imports: ImportRow[] }> | null = null;
let sources: Resource<{ sources: Src[]; note: string }> | null = null;
let srcDetail: Resource<SrcDetail> | null = null;
let srcFor = "";
let detail: Resource<Detail> | null = null;
let detailFor = "";
let intels: Resource<{ inputs: { id: string; source: string; format: string; observables: number; created_by: string; created_at: string; techniques: string[] }[] }> | null = null;

const say = (e: unknown) => (e instanceof ApiError ? e.message : "The service did not answer. Nothing changed.");
const val = (root: ParentNode, name: string) => (root.querySelector<HTMLInputElement | HTMLSelectElement | HTMLTextAreaElement>(`[name="${name}"]`)?.value ?? "").trim();
const kb = (n: number) => (n >= 1_048_576 ? `${(n / 1_048_576).toFixed(1)} MB` : n >= 1024 ? `${Math.round(n / 1024)} KB` : `${n} bytes`);
const statusTag = (s: string) => tag(s === "committed" ? "enforce" : s === "rejected" || s === "failed" || s === "abandoned" ? "foreign" : "canary", s === "committed" ? "Imported" : s === "rejected" ? "Nothing mapped" : s[0]!.toUpperCase() + s.slice(1));
const tabOf = (ctx: { query: URLSearchParams }) => (["import", "sources", "intel"].includes(ctx.query.get("tab") ?? "") ? ctx.query.get("tab")! : "import");

/**
 * One chunk of a file as raw bytes (application/octet-stream). `api()` sends JSON only, so this call is made here; it needs the
 * session's CSRF token, which GET /v1/me returns and which stays in memory for the one upload.
 */
async function putChunk(id: string, n: number, bytes: Blob, csrf: string): Promise<void> {
  let r: Response;
  try {
    r = await fetch(`/v1/onboarding/imports/${encodeURIComponent(id)}/chunks/${n}`, { method: "PUT", headers: { accept: "application/json", "content-type": "application/octet-stream", ...(csrf ? { "x-csrf": csrf } : {}) }, credentials: "same-origin", body: bytes });
  } catch { throw new ApiError(0, "network", "The service did not answer. Nothing changed."); }
  if (r.ok) return;
  let j: { error?: { code?: string; message?: string } } | null = null;
  try { j = await r.json(); } catch { /* not JSON */ }
  throw new ApiError(r.status, j?.error?.code ?? "error", j?.error?.message ?? `The service answered ${r.status}.`);
}

function mappingView(d: Detail): string {
  const c = d.counts;
  if (!c) return `<p class="dim">${esc(d.error ?? "No result yet.")}</p>`;
  const mapping = d.mapping ?? [], unmapped = d.unmapped ?? [];
  return `<section class="block"><h2>Import ${esc(d.id)} ${statusTag(d.status)}</h2>
    <dl class="facts wide"><dt>Source</dt><dd>${esc(d.source)}</dd><dt>File</dt><dd>${esc(d.filename)} (${esc(d.kind.toUpperCase())}, ${esc(kb(d.size))})</dd>
      <dt>File sha256</dt><dd class="mono">${esc(d.sha256 ?? "")}</dd><dt>Imported by</dt><dd>${esc(d.imported_by)} <span class="dim">(${esc(d.credential)})</span>, ${esc(when(d.finished_at ?? d.created_at))}</dd>
      <dt>Records read</dt><dd>${fmt(c.total)}: ${fmt(c.mapped)} mapped, ${fmt(c.rejected)} rejected, ${fmt(c.not_process_creation)} not process creation</dd></dl>
    ${d.error ? `<p class="voice refused" role="status">${esc(d.error)}</p>` : ""}
    ${c.read_error ? `<p class="note">The file ended in a damaged part (${esc(c.read_error)}). What was read before it stands.</p>` : ""}
    <p class="note">${esc(d.scope)} Not process creation: not analysed${c.by_event_id.length ? `. By event ID: ${esc(c.by_event_id.slice(0, 12).map((x) => `${x.event_id} (${fmt(x.count)})`).join(", "))}` : ""}.</p>
    <h3>Mapped fields</h3>${mapping.length ? table(mapping, [
      { key: "from", label: "In the file", cls: "mono", cell: (m) => esc(m.from) },
      { key: "to", label: "CONTRACT field", cls: "mono", cell: (m) => esc(m.to) + (m.transform ? ` <span class="faint">(${esc(m.transform)})</span>` : "") },
      { key: "ocsf", label: "OCSF path (1007)", cls: "mono", cell: (m) => (m.ocsf ? esc(m.ocsf) : `<span class="faint">no attribute</span>`) },
      { key: "n", label: "Records", cls: "num", cell: (m) => fmt(m.count) },
    ]) : `<p class="dim">No field mapped.</p>`}
    <h3>Unmapped fields</h3>${unmapped.length ? table(unmapped, [
      { key: "f", label: "Field", cls: "mono", cell: (u) => esc(u.field) },
      { key: "n", label: "Records", cls: "num", cell: (u) => fmt(u.count) },
      { key: "e", label: "Examples", cls: "mono clip", cell: (u) => esc(u.examples.join("  |  ")) + (u.note ? ` <span class="faint">${esc(u.note)}</span>` : "") },
    ]) : `<p class="dim">Every field in the mapped records was mapped.</p>`}${c.overflow_fields ? `<p class="note">${fmt(c.overflow_fields)} more field names were seen than are tracked here.</p>` : ""}
    <h3>Rejected records</h3>${c.rejected ? `${c.reject_reasons.length ? `<p class="note">${esc(c.reject_reasons.map((r) => `${r.reason} (${fmt(r.count)})`).join("; "))}</p>` : ""}${table(d.rejects, [
      { key: "l", label: "Line", cls: "num", cell: (r) => fmt(r.line) }, { key: "r", label: "Reason", cell: (r) => esc(r.reason) },
    ])}${c.rejected > d.rejects.length ? `<p class="note">The first ${d.rejects.length} of ${fmt(c.rejected)} are shown. For an EVTX file the number counts the process-creation records the reader kept, in order.</p>` : ""}` : `<p class="dim">None.</p>`}
    <p class="note">Imported events are stored as source <span class="mono">${esc(d.source)}</span> with the provenance above. They are not sensor events: they are not analysed as live telemetry and never count as canary or shadow evidence.</p></section>`;
}

function topTable(title: string, rows: Top[]): string {
  return `<h3>${esc(title)}</h3>${rows.length ? table(rows, [{ key: "v", label: "Value", cls: "mono clip", cell: (r) => esc(r.value) }, { key: "n", label: "Events", cls: "num", cell: (r) => fmt(r.count) }]) : `<p class="dim">None.</p>`}`;
}

export const page: Page = {
  id: "onboarding",
  title: "Onboarding",
  enter(ctx) {
    schema?.stop(); imports?.stop(); sources?.stop(); srcDetail?.stop(); detail?.stop(); intels?.stop();
    srcDetail = null; srcFor = ""; detail = null; detailFor = "";
    schema = useResource<Schema>("/v1/onboarding/schema", { onChange: ctx.schedule });
    imports = useResource("/v1/onboarding/imports", { onChange: ctx.schedule });
    sources = useResource("/v1/onboarding/sources", { onChange: ctx.schedule });
    intels = useResource("/v1/onboarding/intel", { onChange: ctx.schedule });
  },
  render(root, ctx) {
    once(root, `${head("Onboarding")}<div id="ob-tabs"></div>
      <div data-pane="import"><p class="note">Bring a file of process-creation events from a new source: an EVTX log or JSON lines. The engine reads Sysmon process creation (event ID 1) only; Security 4688 is mapped when it carries the command line, and every other event type is counted, not analysed. Imported events are stored as a named source and are <strong>not sensor events</strong>.</p>
        <form class="form" id="ob-import-form"><label>Source name<input name="ob-source" maxlength="48" autocomplete="off" placeholder="lab-win11" /></label>
          <label>File (.evtx or .jsonl)<input type="file" id="ob-file" accept=".evtx,.jsonl,.json,.ndjson,.txt" /></label>
          <div class="actions"><button class="btn gold" type="submit" id="ob-go">Import</button></div></form>
        <p class="note" id="ob-progress" role="status"></p><div id="ob-say"></div><div id="ob-import-out"></div><div id="ob-imports"></div><div id="ob-schema"></div></div>
      <div data-pane="sources" hidden><div id="ob-sources"></div></div>
      <div data-pane="intel" hidden><p class="note">Turn a STIX 2.1 bundle (indicator and attack-pattern objects with process or command-line observables) or a MISP event (process or command-line attributes) into the input of the engine's intel step. The input is read as data, never executed. Anything that does not parse, or holds no command, is refused with the reason. Convert and run does both steps in one request; the run itself takes a few seconds and this page follows it.</p>
        <form class="form" id="ob-intel-form"><label>Source name<input name="in-source" maxlength="48" autocomplete="off" placeholder="vendor-feed" /></label>
          <label>Format<select name="in-format"><option value="auto">Detect</option><option value="stix">STIX 2.1 bundle</option><option value="misp">MISP event</option></select></label>
          <label>Load a file<input type="file" id="in-file" accept=".json,.txt" /></label>
          <label class="wide">Content (JSON)<textarea name="in-content" rows="8" placeholder='{"type": "bundle", ...}  or  {"Event": {...}}'></textarea></label>
          <div class="actions"><button class="btn gold" type="submit">Convert</button> <button class="btn" type="button" data-convert-run>Convert and run</button></div></form>
        <div id="ob-intel-say"></div><div id="ob-intel-out"></div><div id="ob-intel-list"></div></div>`);
    const me = ctx.S.people.find((p: any) => p.id === ctx.actor);
    const role = me?.role ?? "viewer";
    const analyst = /^(analyst|approver|admin)$/.test(role), approver = /^(approver|admin)$/.test(role);
    const tab = tabOf(ctx);
    setHTML("#ob-tabs", tabs("#/onboarding", [["import", "Import"], ["sources", "Sources"], ["intel", "Intel input"]], tab), root);
    for (const p of root.querySelectorAll<HTMLElement>("[data-pane]")) p.hidden = p.dataset.pane !== tab;
    const go = root.querySelector<HTMLButtonElement>("#ob-go");
    if (go) go.disabled = T.busy || !analyst;
    const pr = root.querySelector("#ob-progress");
    if (pr) pr.textContent = T.progress;
    setHTML("#ob-say", T.said && tab === "import" ? `<p class="voice ${T.refused ? "refused" : ""}" role="status">${esc(T.said)}</p>${analyst ? "" : ""}` : (!analyst ? `<p class="note">Importing needs an analyst or above. You can read everything here.</p>` : ""), root);

    // ---- Import tab ----
    const pick = ctx.query.get("import") ?? "";
    if (pick && detailFor !== pick) { detail?.stop(); detailFor = pick; detail = useResource<Detail>(`/v1/onboarding/imports/${encodeURIComponent(pick)}`, { onChange: ctx.schedule }); }
    const shown = pick ? detail?.get() : null;
    setHTML("#ob-import-out", pick
      ? resourceState(shown ?? { state: "loading" as const }, "the import", (d) => mappingView(d))
      : T.result ? mappingView(T.result) : "", root);
    setHTML("#ob-imports", resourceState(imports?.get() ?? { state: "loading" as const }, "imports", (d) => `<section class="block"><h2>Imports</h2>${d.imports.length ? table(d.imports, [
      { key: "id", label: "Import", cls: "mono", cell: (r) => `<a href="#/onboarding?import=${esc(r.id)}">${esc(r.id)}</a>` },
      { key: "s", label: "Source", cell: (r) => `<a href="#/onboarding?tab=sources&source=${encodeURIComponent(r.source)}">${esc(r.source)}</a>` },
      { key: "f", label: "File", cls: "clip", cell: (r) => esc(r.filename) },
      { key: "st", label: "State", cell: (r) => statusTag(r.status) },
      { key: "m", label: "Mapped", cls: "num", cell: (r) => (r.mapped == null ? "" : fmt(r.mapped)) },
      { key: "r", label: "Rejected", cls: "num", cell: (r) => (r.rejected == null ? "" : fmt(r.rejected)) },
      { key: "p", label: "Not process creation", cls: "num", cell: (r) => (r.not_process_creation == null ? "" : fmt(r.not_process_creation)) },
      { key: "w", label: "By", cell: (r) => `${esc(r.imported_by)} <span class="faint">${esc(when(r.created_at))}</span>` },
    ]) : emptyState("No import yet. Choose a file above.")}</section>`), root);
    setHTML("#ob-schema", resourceState(schema?.get() ?? { state: "loading" as const }, "the schema", (s) => `<details class="block"><summary>CONTRACT fields and their OCSF Process Activity (${s.ocsf.class_uid}) attribute paths</summary>
      ${table(s.fields, [{ key: "f", label: "CONTRACT field", cls: "mono", cell: (r) => esc(r.field) }, { key: "o", label: "OCSF attribute", cls: "mono", cell: (r) => (r.ocsf ? esc(r.ocsf) : `<span class="faint">none</span>`) }, { key: "n", label: "Note", cell: (r) => esc(r.note) }])}
      <p class="note">OCSF Process Activity (${s.ocsf.class_uid}) attribute paths, checked against OCSF schema ${esc(s.ocsf.schema_version)} on ${esc(s.ocsf.checked_on)}. This is a mapping table. The engine is not OCSF-native and the service does not emit OCSF. The import sets ${esc(s.set_by_import.join(", "))} itself; a file cannot choose them.</p></details>`), root);

    // ---- Sources tab ----
    const name = ctx.query.get("source") ?? "";
    if (name && srcFor !== name) { srcDetail?.stop(); srcFor = name; srcDetail = useResource<SrcDetail>(`/v1/onboarding/sources/${encodeURIComponent(name)}`, { onChange: ctx.schedule }); }
    if (!name) { srcDetail?.stop(); srcDetail = null; srcFor = ""; }
    const list = resourceState(sources?.get() ?? { state: "loading" as const }, "sources", (d) => `<p class="note">${esc(d.note)}</p>${d.sources.length ? table(d.sources, [
      { key: "n", label: "Source", cell: (s) => `<a href="#/onboarding?tab=sources&source=${encodeURIComponent(s.name)}"${s.name === name ? ' aria-current="true"' : ""}>${esc(s.name)}</a>` },
      { key: "e", label: "Events", cls: "num", cell: (s) => fmt(s.events) }, { key: "i", label: "Imports", cls: "num", cell: (s) => fmt(s.imports) },
      { key: "l", label: "Last import", cell: (s) => esc(s.last_import_at ? when(s.last_import_at) : "") },
      { key: "b", label: "Baseline", cell: (s) => tag(s.baseline_state === "confirmed" ? "enforce" : s.baseline_state === "pending" ? "canary" : "retired", s.baseline_state === "confirmed" ? "Confirmed" : s.baseline_state === "pending" ? "Waiting for a second person" : "Not marked") },
    ]) : emptyState("No sources. Sensors appear on Sensors after their first event; an import adds a file as a source here.")}`);
    const one = name ? resourceState(srcDetail?.get() ?? { state: "loading" as const }, "the source", (s) => {
      const b = s.baseline;
      const act = approver
        ? b.state === "none" ? `<label class="wide">Note (optional)<input name="bl-note" maxlength="500" autocomplete="off" /></label><div class="actions"><button class="btn" type="button" data-bl="mark" data-name="${esc(s.name)}">Mark as benign baseline material</button></div>`
          : b.state === "pending" ? `<div class="actions"><button class="btn gold" type="button" data-bl="confirm" data-name="${esc(s.name)}">Confirm (a second person)</button> <button class="btn" type="button" data-bl="withdraw" data-name="${esc(s.name)}">Withdraw</button></div><p class="note">Marked by ${esc(b.marked_by ?? "")}. The person who marked it cannot confirm it.</p>`
          : `<div class="actions"><button class="btn" type="button" data-bl="withdraw" data-name="${esc(s.name)}">Withdraw</button></div>`
        : `<p class="note">Marking a baseline needs an approver or above.</p>`;
      return `<section class="block"><h2>${esc(s.name)}</h2>
        <dl class="facts wide"><dt>Events</dt><dd>${fmt(s.events)} on ${fmt(s.hosts)} host${s.hosts === 1 ? "" : "s"}, ${fmt(s.distinct_images)} distinct images</dd><dt>Time span</dt><dd class="mono">${esc(s.first_utc ?? "")} to ${esc(s.last_utc ?? "")}</dd>
          <dt>Created</dt><dd>${esc(s.created_by)}, ${esc(when(s.created_at))}</dd></dl>
        <p class="note">${esc(s.note)}</p>
        <h3>Provenance</h3>${table(s.imports, [
          { key: "i", label: "Import", cls: "mono", cell: (i) => `<a href="#/onboarding?import=${esc(i.id)}">${esc(i.id)}</a>` }, { key: "f", label: "File", cls: "clip", cell: (i) => esc(i.filename) },
          { key: "h", label: "sha256", cls: "mono clip", cell: (i) => esc(i.sha256 ?? "") }, { key: "w", label: "Imported by", cell: (i) => `${esc(i.imported_by)} <span class="faint">(${esc(i.credential)})</span>` },
          { key: "m", label: "Events", cls: "num", cell: (i) => fmt(i.mapped) },
        ])}
        <h3>What normal looks like in this source</h3><p class="note">Counts of this source's own events, lower-cased.</p>
        ${topTable("Top images", s.top_images)}${topTable("Top parent images", s.top_parents)}${topTable("Top users", s.top_users)}
        <h3>Baseline</h3><p>${tag(b.state === "confirmed" ? "enforce" : b.state === "pending" ? "canary" : "retired", b.state === "confirmed" ? "Confirmed" : b.state === "pending" ? "Waiting for a second person" : "Not marked")}${b.state === "confirmed" ? ` marked by ${esc(b.marked_by ?? "")}, confirmed by ${esc(b.confirmed_by ?? "")}, ${esc(when(b.confirmed_at ?? ""))}` : ""}${b.note ? ` <span class="dim">${esc(b.note)}</span>` : ""}</p>
        <p class="note">${esc(b.explanation)} Marking a source means: use these events as benign material in a future measurement. It takes effect only after a second person confirms, and a new import into the source resets the mark.</p>${act}</section>`;
    }) : "";
    setHTML("#ob-sources", `${list}${T.said && tab === "sources" ? `<p class="voice ${T.refused ? "refused" : ""}" role="status">${esc(T.said)}</p>` : ""}${one}`, root);

    // ---- Intel tab ----
    const c = T.conv;
    setHTML("#ob-intel-say", T.said && tab === "intel" ? `<p class="voice ${T.refused ? "refused" : ""}" role="status">${esc(T.said)}</p>` : (!analyst ? `<p class="note">Converting intel input needs an analyst or above.</p>` : ""), root);
    setHTML("#ob-intel-out", c ? `<section class="block"><h2>${esc(c.title)} <span class="faint">${esc(c.format === "stix" ? "STIX 2.1" : "MISP")}</span></h2>
      <dl class="facts wide"><dt>Source</dt><dd>${esc(c.source)}</dd><dt>Content sha256</dt><dd class="mono">${esc(c.content_sha256)}</dd><dt>Input id</dt><dd class="mono">${esc(c.input_id)}</dd><dt>Techniques</dt><dd class="mono">${esc(c.techniques.join(" ") || "none named")}</dd></dl>
      <h3>Commands taken (${fmt(c.observables.length)})</h3>${table(c.observables, [
        { key: "c", label: "Command line", cls: "mono clip", cell: (o) => esc(o.command) }, { key: "l", label: "From", cell: (o) => esc(o.label) }, { key: "t", label: "Technique", cls: "mono", cell: (o) => esc(o.techniques.join(" ")) },
      ])}
      ${c.skipped.length ? `<h3>Not used (${fmt(c.skipped.length)})</h3>${table(c.skipped, [{ key: "r", label: "Object", cls: "mono clip", cell: (s) => esc(s.ref) }, { key: "w", label: "Reason", cell: (s) => esc(s.reason) }])}` : ""}
      <div class="actions"><button class="btn gold" type="button" data-run ${T.running || !analyst ? "disabled" : ""}>${T.running ? "Running the engine" : "Run the engine's intel step"}</button></div>
      ${T.ran ? `<p class="voice" role="status">Run ${esc(T.ran)} stored. <a href="#/intel?run=${encodeURIComponent(T.ran)}">Open it in Intel</a>.</p>` : ""}
      <p class="note">The engine simulates events from these commands and scores each against the installed ruleset. Every match is a simulated match. The run is the intelimport feature's (POST /v1/intel/run); this page only supplies its input.</p></section>` : "", root);
    setHTML("#ob-intel-list", resourceState(intels?.get() ?? { state: "loading" as const }, "intel inputs", (d) => d.inputs.length ? `<section class="block"><h2>Converted inputs</h2>${table(d.inputs, [
      { key: "i", label: "Id", cls: "mono", cell: (x) => esc(x.id) }, { key: "s", label: "Source", cell: (x) => esc(x.source) }, { key: "f", label: "Format", cell: (x) => esc(x.format === "stix" ? "STIX 2.1" : "MISP") },
      { key: "o", label: "Commands", cls: "num", cell: (x) => fmt(x.observables) }, { key: "t", label: "Techniques", cls: "mono", cell: (x) => esc(x.techniques.join(" ")) }, { key: "w", label: "By", cell: (x) => `${esc(x.created_by)} <span class="faint">${esc(when(x.created_at))}</span>` },
    ])}</section>` : ""), root);

    if (root.dataset.bound) return;
    root.dataset.bound = "1";
    const done = (msg: string, refused: boolean) => { T.said = msg; T.refused = refused; ctx.schedule(); };

    root.addEventListener("submit", (e) => {
      const f = e.target as HTMLFormElement;
      e.preventDefault();
      if (f.id === "ob-import-form") void doImport();
      if (f.id === "ob-intel-form") void doConvert();
    });
    root.querySelector<HTMLInputElement>("#in-file")?.addEventListener("change", (e) => {
      const file = (e.target as HTMLInputElement).files?.[0];
      if (!file) return;
      if (file.size > 1_000_000) { done("That file is over 1 MB, the limit for intel input.", true); return; }
      void file.text().then((t) => { const ta = root.querySelector<HTMLTextAreaElement>('[name="in-content"]'); if (ta) ta.value = t; });
    });

    async function doImport() {
      const input = root.querySelector<HTMLInputElement>("#ob-file");
      const file = input?.files?.[0];
      const source = val(root, "ob-source");
      if (!source || !file) { done("Give the source a name and choose a file.", true); return; }
      T.busy = true; T.said = ""; T.result = null; T.progress = ""; ctx.schedule();
      try {
        const kind = /\.evtx$/i.test(file.name) ? "evtx" : "jsonl";
        const b = await api<{ id: string; chunk_bytes_max: number }>("/v1/onboarding/imports", { as: ctx.actor, method: "POST", body: { source, filename: file.name, kind, size: file.size } });
        const step = Math.max(1, b.chunk_bytes_max);
        const csrf = (await api<{ csrf: string | null }>("/v1/me")).csrf ?? "";
        T.progress = `Uploading 0 of ${kb(file.size)}`; ctx.schedule();
        for (let n = 0, at = 0; at < file.size; n++, at += step) {
          const end = Math.min(at + step, file.size);
          await putChunk(b.id, n, file.slice(at, end), csrf);
          T.progress = `Uploading ${kb(end)} of ${kb(file.size)} (${Math.floor((end / file.size) * 100)}%)`; ctx.schedule();
        }
        T.progress = "Reading the file and mapping its records. An EVTX file can take a while."; ctx.schedule();
        T.result = await api<Detail>(`/v1/onboarding/imports/${b.id}/finish`, { as: ctx.actor, method: "POST" });
        T.said = T.result.status === "committed" ? `Imported as source ${T.result.source}: ${fmt(T.result.counts?.mapped ?? 0)} events.` : "Nothing in the file mapped, so nothing was stored. The rejects below say why.";
        T.refused = T.result.status !== "committed";
        imports?.refresh(); sources?.refresh();
        if (input) input.value = "";
      } catch (err) { T.said = say(err); T.refused = true; } finally { T.busy = false; T.progress = ""; ctx.schedule(); }
    }

    async function doConvertRun() {
      T.busy = true; T.running = true; T.said = ""; T.conv = null; T.ran = ""; ctx.schedule();
      try {
        const r = await api<{ id: string; converted: Converted }>("/v1/onboarding/intel/run", { as: ctx.actor, method: "POST", body: { source: val(root, "in-source"), format: val(root, "in-format") || "auto", content: root.querySelector<HTMLTextAreaElement>('[name="in-content"]')?.value ?? "" } });
        T.conv = r.converted; T.busy = false;
        T.said = `${fmt(r.converted.observables.length)} command${r.converted.observables.length === 1 ? "" : "s"} taken. The engine step is running.`; T.refused = false; ctx.schedule();
        intels?.refresh();
        for (let i = 0; i < 150; i++) {
          await sleep(2000);
          const s = await api<RunView>(`/v1/onboarding/intel/${encodeURIComponent(r.id)}/run`, { as: ctx.actor });
          if (s.state === "running") continue;
          if (s.state === "done") { T.ran = s.run_id; T.said = `The engine found ${fmt(s.result?.tdos ?? 0)} behaviour${s.result?.tdos === 1 ? "" : "s"}.`; T.refused = false; }
          else { T.said = s.error?.message ?? "The run did not finish."; T.refused = true; }
          return;
        }
        T.said = "The run is still going. Open Intel in a moment to see it."; T.refused = false;
      } catch (err) {
        if (err instanceof ApiError && err.refusal?.code === "run_exists") T.said = "This input already ran. Its run is stored; open Intel to see it.";
        else T.said = say(err);
        T.refused = true;
      } finally { T.busy = false; T.running = false; ctx.schedule(); }
    }

    async function doConvert() {
      T.busy = true; T.said = ""; T.conv = null; T.ran = ""; ctx.schedule();
      try {
        T.conv = await api<Converted>("/v1/onboarding/intel", { as: ctx.actor, method: "POST", body: { source: val(root, "in-source"), format: val(root, "in-format") || "auto", content: root.querySelector<HTMLTextAreaElement>('[name="in-content"]')?.value ?? "" } });
        T.said = `${fmt(T.conv.observables.length)} command${T.conv.observables.length === 1 ? "" : "s"} taken from the input.`; T.refused = false;
        intels?.refresh();
      } catch (err) { T.said = say(err); T.refused = true; } finally { T.busy = false; ctx.schedule(); }
    }

    root.addEventListener("click", (e) => {
      const b = (e.target as Element).closest<HTMLButtonElement>("button");
      if (!b || b.disabled) return;
      if (b.dataset.convertRun !== undefined) { if (!T.busy) void doConvertRun(); return; }
      if (b.dataset.run !== undefined && T.conv) {
        T.running = true; T.said = ""; ctx.schedule();
        api<{ id: string; tdos: number }>("/v1/intel/run", { as: ctx.actor, method: "POST", body: T.conv.run_request })
          .then((r) => { T.ran = r.id; T.said = `The engine found ${fmt(r.tdos)} behaviour${r.tdos === 1 ? "" : "s"}.`; T.refused = false; })
          .catch((err) => { if (err instanceof ApiError && err.refusal?.code === "run_exists") { T.ran = T.conv!.run_request.id; T.said = "This input already ran. Its run is stored."; T.refused = false; } else { T.said = say(err); T.refused = true; } })
          .finally(() => { T.running = false; ctx.schedule(); });
        return;
      }
      const act = b.dataset.bl;
      if (act) {
        const n = b.dataset.name!;
        const body = act === "mark" ? { note: val(root, "bl-note") } : undefined;
        api<Baseline>(`/v1/onboarding/sources/${encodeURIComponent(n)}/baseline${act === "mark" ? "" : `/${act}`}`, { as: ctx.actor, method: "POST", ...(body ? { body } : {}) })
          .then((r) => { done(act === "mark" ? "Marked. It takes effect when a second person confirms." : act === "confirm" ? `Confirmed. Recorded as intent only: the engine's measurement corpus is unchanged.` : "Withdrawn.", false); srcDetail?.refresh(); sources?.refresh(); void r; })
          .catch((err) => done(say(err), true));
      }
    });
  },
};

export const routes = ["onboarding"];
export const nav: NavSpec = { group: "Admin", label: "Onboarding", order: 20, roles: ["viewer", "analyst", "approver", "admin"] };
export const feature = "onboarding";
