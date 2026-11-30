/**
 * Threat-intel input: a STIX 2.1 bundle or a MISP event to the plain report text the engine's intel step reads
 * (engine/src/intel: commands in fenced blocks under headings, technique ids in the section text).
 *
 * Nothing is executed or fetched. The input is parsed as JSON, a pattern is read with a bounded scanner (no backtracking over
 * untrusted text), and every command that enters the report is one string taken verbatim from a process or command-line
 * observable. Anything that cannot be used is listed with the reason, not dropped.
 */

export interface Observable { command: string; label: string; techniques: string[]; ref: string }
export interface Skipped { ref: string; reason: string }
export interface Converted {
  format: "stix" | "misp";
  /** The bundle or event identifier as the input names it (shown, never trusted as a path or URL). */
  inputId: string;
  title: string;
  observables: Observable[];
  skipped: Skipped[];
}
export class IntelRefusal extends Error {}

const TECH = /\bT\d{4}(?:\.\d{3})?\b/g;
const MAX_OBJECTS = 5000;
const MAX_COMMANDS = 500;
const MAX_COMMAND_CHARS = 2000;
const MAX_PATTERN = 8192;
const CONTROL = new RegExp("[\\r\\n\\u0000-\\u0008\\u000b\\u000c\\u000e-\\u001f\\u2028\\u2029]");

const clean = (s: unknown, n: number): string => String(s ?? "").replace(/[^\p{L}\p{N} ._:/@()+,-]/gu, " ").replace(/\s+/g, " ").trim().slice(0, n);
const asObj = (v: unknown): Record<string, unknown> | null => (v && typeof v === "object" && !Array.isArray(v) ? (v as Record<string, unknown>) : null);
const techsIn = (s: string): string[] => [...new Set(s.match(TECH) ?? [])];

/** Why a string cannot be a single report command, or null when it can. A command is one line and cannot open a fence or a heading. */
export function commandProblem(cmd: string): string | null {
  if (!cmd.trim()) return "empty command line";
  if (cmd.length > MAX_COMMAND_CHARS) return `command line longer than ${MAX_COMMAND_CHARS} characters`;
  if (CONTROL.test(cmd)) return "command line holds a line break or control character";
  const t = cmd.trim();
  if (t.startsWith("```") || t.startsWith("#")) return "command line begins with a character the report format reserves";
  return null;
}

/** `'...'` literals after `process:command_line =`. Reads the STIX string syntax (backslash escapes `\\` and `\'`) by hand. */
function readString(p: string, at: number): { value: string; end: number } | null {
  if (p[at] !== "'") return null;
  let out = "";
  for (let i = at + 1; i < p.length; i++) {
    const c = p[i]!;
    if (c === "\\" && i + 1 < p.length) { out += p[i + 1]; i++; continue; }
    if (c === "'") return { value: out, end: i + 1 };
    out += c;
  }
  return null;
}

/** Command lines and unusable process comparisons in one STIX pattern. */
export function commandsInPattern(pattern: string): { commands: string[]; unusable: string[] } {
  const commands: string[] = [];
  const unusable: string[] = [];
  if (pattern.length > MAX_PATTERN) return { commands, unusable: [`pattern longer than ${MAX_PATTERN} characters`] };
  const lower = pattern.toLowerCase();
  let at = 0;
  while (true) {
    const i = lower.indexOf("process:", at);
    if (i < 0) break;
    let j = i + "process:".length;
    let k = j;
    while (k < pattern.length && /[a-z0-9_.]/i.test(pattern[k]!)) k++;
    const prop = lower.slice(j, k);
    j = k;
    while (pattern[j] === " ") j++;
    let negated = false;
    if (lower.startsWith("not ", j)) { negated = true; j += 4; while (pattern[j] === " ") j++; }
    let op = "";
    for (const o of ["!=", "=", "like", "matches", "in"]) if (lower.startsWith(o, j) && (o.length === 1 || o === "!=" || /[\s']|\(/.test(pattern[j + o.length] ?? " "))) { op = o; break; }
    j += op.length;
    while (pattern[j] === " ") j++;
    at = Math.max(j, i + 8);
    if (prop !== "command_line") continue;
    if (op !== "=" || negated) { unusable.push(`process:command_line used with ${negated ? "NOT " : ""}${op.toUpperCase() || "an operator this reader does not take"}: only an exact command line (=) is a command`); continue; }
    const s = readString(pattern, j);
    if (!s) { unusable.push("process:command_line is not followed by a quoted string"); continue; }
    commands.push(s.value);
    at = s.end;
  }
  return { commands, unusable };
}

function stixTechniques(o: Record<string, unknown>): string[] {
  const out: string[] = [];
  const refs = Array.isArray(o["external_references"]) ? (o["external_references"] as unknown[]) : [];
  for (const r of refs) {
    const e = asObj(r);
    if (e && /mitre/i.test(String(e["source_name"] ?? "")) && typeof e["external_id"] === "string") out.push(...techsIn(String(e["external_id"])));
  }
  return out;
}

export function fromStix(root: unknown): Converted {
  const b = asObj(root);
  if (!b || b["type"] !== "bundle" || !Array.isArray(b["objects"])) throw new IntelRefusal('Not a STIX bundle: the top level must be an object with "type": "bundle" and an "objects" list.');
  if (b["spec_version"] !== undefined && b["spec_version"] !== "2.1") throw new IntelRefusal(`This bundle declares spec_version ${JSON.stringify(String(b["spec_version"]).slice(0, 10))}; only STIX 2.1 is read.`);
  const objects = b["objects"] as unknown[];
  if (objects.length > MAX_OBJECTS) throw new IntelRefusal(`The bundle holds ${objects.length} objects; at most ${MAX_OBJECTS} are read.`);
  const byId = new Map<string, Record<string, unknown>>();
  for (const x of objects) { const o = asObj(x); if (o && typeof o["id"] === "string") byId.set(o["id"], o); }
  // indicator id -> technique ids, through "indicates" relationships to attack-pattern objects.
  const via = new Map<string, string[]>();
  for (const o of byId.values()) {
    if (o["type"] !== "relationship" || o["relationship_type"] !== "indicates") continue;
    const s = String(o["source_ref"] ?? ""), t = byId.get(String(o["target_ref"] ?? ""));
    if (t && t["type"] === "attack-pattern") via.set(s, [...(via.get(s) ?? []), ...stixTechniques(t)]);
  }
  const observables: Observable[] = [];
  const skipped: Skipped[] = [];
  const seen = new Set<string>();
  const add = (command: string, label: string, techniques: string[], ref: string) => {
    const bad = commandProblem(command);
    if (bad) { skipped.push({ ref, reason: bad }); return; }
    const key = `${command}\u0000${techniques.join(",")}`;
    if (seen.has(key)) return;
    seen.add(key);
    if (observables.length >= MAX_COMMANDS) { skipped.push({ ref, reason: `more than ${MAX_COMMANDS} commands: the rest are not read` }); return; }
    observables.push({ command: command.trim(), label, techniques: [...new Set(techniques)].sort(), ref });
  };
  for (const o of byId.values()) {
    const ref = String(o["id"]).slice(0, 80);
    const type = o["type"];
    if (type !== "indicator" && type !== "attack-pattern") continue;
    if (o["spec_version"] !== "2.1") { skipped.push({ ref, reason: `${type} without spec_version 2.1 (this looks like STIX 2.0 or an unversioned object)` }); continue; }
    const name = clean(o["name"], 80) || String(type);
    if (type === "indicator") {
      if (o["pattern_type"] !== "stix") { skipped.push({ ref, reason: `pattern_type ${JSON.stringify(clean(o["pattern_type"], 20))} is not stix, so the pattern is not read` }); continue; }
      if (typeof o["pattern"] !== "string") { skipped.push({ ref, reason: "indicator without a pattern" }); continue; }
      const { commands, unusable } = commandsInPattern(o["pattern"]);
      for (const u of unusable) skipped.push({ ref, reason: u });
      if (!commands.length && !unusable.length) skipped.push({ ref, reason: "the pattern names no process:command_line observable (a process name alone is not a command)" });
      const techs = [...stixTechniques(o), ...(via.get(String(o["id"])) ?? [])];
      for (const c of commands) add(c, name, techs, ref);
    } else {
      // An attack-pattern carries commands only where its description quotes them in backticks.
      const desc = typeof o["description"] === "string" ? (o["description"] as string).slice(0, 20_000) : "";
      const techs = stixTechniques(o);
      let n = 0;
      for (const m of desc.matchAll(/`([^`\n]{3,2000})`/g)) { add(m[1]!, name, techs, ref); n++; }
      if (!n) skipped.push({ ref, reason: "attack-pattern whose description quotes no command in backticks" });
    }
  }
  if (!observables.length) throw new IntelRefusal(`The bundle holds no process or command-line observable the engine can read. ${skipped.slice(0, 3).map((s) => s.reason).join("; ")}`.trim());
  return { format: "stix", inputId: clean(b["id"], 80) || "bundle", title: clean(b["name"], 80) || "STIX bundle", observables, skipped };
}

const CMD_TYPES = new Set(["command-line", "process-command-line", "cmdline"]);
const CMD_RELATIONS = new Set(["command-line", "process-command-line", "cmdline"]);

export function fromMisp(root: unknown): Converted {
  const r = asObj(root);
  let ev: Record<string, unknown> | null = null;
  if (r && asObj(r["Event"])) ev = asObj(r["Event"]);
  else if (r && Array.isArray(r["response"]) && asObj((r["response"] as unknown[])[0]) && asObj(asObj((r["response"] as unknown[])[0])!["Event"])) ev = asObj(asObj((r["response"] as unknown[])[0])!["Event"]);
  if (!ev) throw new IntelRefusal('Not a MISP event: expected {"Event": {...}} or {"response": [{"Event": {...}}]}.');
  const tagTechs = (o: Record<string, unknown>): string[] => {
    const tags = Array.isArray(o["Tag"]) ? (o["Tag"] as unknown[]) : [];
    const out: string[] = [];
    for (const t of tags) { const n = String(asObj(t)?.["name"] ?? ""); if (/mitre/i.test(n)) out.push(...techsIn(n)); }
    return out;
  };
  const eventTechs = tagTechs(ev);
  const observables: Observable[] = [];
  const skipped: Skipped[] = [];
  const seen = new Set<string>();
  const add = (command: string, label: string, techniques: string[], ref: string) => {
    const bad = commandProblem(command);
    if (bad) { skipped.push({ ref, reason: bad }); return; }
    const key = `${command}\u0000${techniques.join(",")}`;
    if (seen.has(key)) return;
    seen.add(key);
    if (observables.length >= MAX_COMMANDS) { skipped.push({ ref, reason: `more than ${MAX_COMMANDS} commands: the rest are not read` }); return; }
    observables.push({ command: command.trim(), label, techniques: [...new Set(techniques)].sort(), ref });
  };
  const attrs: { a: Record<string, unknown>; object: string | null }[] = [];
  for (const a of Array.isArray(ev["Attribute"]) ? (ev["Attribute"] as unknown[]) : []) { const o = asObj(a); if (o) attrs.push({ a: o, object: null }); }
  const objects = Array.isArray(ev["Object"]) ? (ev["Object"] as unknown[]) : [];
  if (attrs.length + objects.length > MAX_OBJECTS) throw new IntelRefusal(`The event holds more than ${MAX_OBJECTS} attributes and objects; that many are not read.`);
  for (const ob of objects) {
    const o = asObj(ob);
    if (!o) continue;
    for (const a of Array.isArray(o["Attribute"]) ? (o["Attribute"] as unknown[]) : []) { const x = asObj(a); if (x) attrs.push({ a: x, object: clean(o["name"], 40) || "object" }); }
  }
  for (const { a, object } of attrs) {
    const type = String(a["type"] ?? ""), rel = String(a["object_relation"] ?? "");
    const ref = String(a["uuid"] ?? a["id"] ?? `${object ?? "attribute"}:${type}`).slice(0, 80);
    const isCmd = CMD_TYPES.has(type) || (object !== null && CMD_RELATIONS.has(rel));
    if (!isCmd) continue;
    if (typeof a["value"] !== "string") { skipped.push({ ref, reason: "command attribute whose value is not text" }); continue; }
    add(a["value"], clean(a["comment"], 80) || clean(ev["info"], 80) || "MISP attribute", [...eventTechs, ...tagTechs(a)], ref);
  }
  if (!observables.length) throw new IntelRefusal(`The event holds no process or command-line attribute (type command-line, or object relation command-line). ${skipped.slice(0, 3).map((s) => s.reason).join("; ")}`.trim());
  return { format: "misp", inputId: clean(ev["uuid"], 80) || clean(ev["id"], 40) || "event", title: clean(ev["info"], 80) || "MISP event", observables, skipped };
}

/** The report text the engine reads. Every command sits alone in a fenced block under its own heading. */
export function toReportText(c: Converted, o: { source: string; sha256: string }): string {
  const lines = [
    `Threat intelligence input: ${c.title}`,
    "",
    `This report text was made by Mithridate onboarding from a ${c.format === "stix" ? "STIX 2.1 bundle" : "MISP event"} (input id ${c.inputId}, source name ${clean(o.source, 48)}, content sha256 ${o.sha256}).`,
    `Each command below is one process or command-line observable copied unchanged from that input. Nothing in it was executed, fetched or run.`,
    "",
  ];
  c.observables.forEach((ob, i) => {
    lines.push(`## Observable ${i + 1}: ${ob.label}`, ob.techniques.length ? `Technique: ${ob.techniques.join(", ")}` : "Technique: none named", "```", ob.command, "```", "");
  });
  return lines.join("\n");
}
