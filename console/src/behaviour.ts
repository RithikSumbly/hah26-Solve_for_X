/**
 * Names what a bred rule binds, in plain words, from the rule's own conditions. Nothing is invented: each phrase
 * comes from one switch or verb that a condition requires, read in the vocabulary of the program the seed event
 * ran (a "/create" means one thing to bitsadmin and another to schtasks). A value with no entry is shown as the
 * literal the rule requires, and a rule with no known switch at all is named by its conditions verbatim.
 */
export interface Condition { field: string; values?: string[]; text?: string; modifiers?: string[] }
export interface Behaviour { name: string; program: string; literal: boolean; binds: string[] }

type Phrase = [verb: string, object: string];
const VOCAB: Record<string, Record<string, Phrase>> = {
  bitsadmin: {
    "/create": ["creates", "a BITS job"],
    "/addfile": ["adds a file to", "a BITS job"],
    "/transfer": ["starts", "a BITS transfer"],
    "/download": ["downloads", "a file"],
    "/upload": ["uploads", "a file"],
    "/setnotifycmdline": ["sets a command to run when", "a BITS job finishes"],
    "/resume": ["starts the transfer of", "a BITS job"],
    "/complete": ["completes", "a BITS job"],
    "/cancel": ["cancels", "a BITS job"],
  },
  schtasks: {
    "/create": ["creates", "a scheduled task"],
    "/tn": ["names", "a scheduled task"],
    "/sc onstart": ["triggers it at", "startup"],
    "/sc onlogon": ["triggers it at", "logon"],
    "/sc daily": ["schedules it", "daily"],
    "/ru system": ["runs it as", "SYSTEM"],
    "/rp": ["gives a password for", "the task account"],
    "/s": ["targets", "a remote computer"],
    "/delete": ["deletes", "a scheduled task"],
    "/run": ["runs", "a scheduled task"],
    "/change": ["changes", "a scheduled task"],
    "onlogon": ["triggers it at", "logon"],
    "onstart": ["triggers it at", "startup"],
    "/ru": ["runs it as", "another account"],
  },
  wevtutil: { "cl": ["clears", "an event log"], "clear-log": ["clears", "an event log"] },
  vssadmin: { "delete": ["deletes", "shadow copies"], "shadows": ["targets", "shadow copies"], "resize": ["resizes", "shadow storage"] },
  wbadmin: { "delete": ["deletes", "backups"], "catalog": ["targets", "the backup catalogue"], "systemstatebackup": ["targets", "system state backups"] },
  bcdedit: { "/set": ["sets", "a boot option"], "recoveryenabled": ["turns off", "boot recovery"], "bootstatuspolicy": ["changes", "the boot failure policy"] },
  wmic: {
    "shadowcopy": ["targets", "shadow copies"], "delete": ["deletes", "objects"], "process": ["targets", "processes"], "call create": ["starts", "a process"],
    "caption": ["reads", "the caption of each object"], "/format": ["formats output through", "a stylesheet"],
    "/user": ["signs in as", "another user"], "/password": ["passes", "a password"], "/node": ["targets", "a remote computer"],
  },
  certutil: { "urlcache": ["fetches a file into", "the URL cache"], "-urlcache": ["fetches a file into", "the URL cache"], "verifyctl": ["fetches a URL with", "verifyctl"], "-decode": ["decodes", "a file"] },
};
const PROGRAMS = Object.keys(VOCAB);

/**
 * Reads a bred regex back into the literal words it requires, or null when it needs more than literals. The engine's
 * regexes add only tolerance around words: a start or separator group, optional quote and caret runs between
 * letters (["^]{0,8}), runs of blanks, an optional ".exe" and word ends. Anything else is left unread.
 */
export function regexWords(re: string): string | null {
  let s = String(re ?? "")
    .replace(/\(\?:\^\|\[[^\]]*\]\)/g, " ")
    .replace(/\[([^\]]*)\]\{\d+,\d+\}/g, (_m, cls: string) => (/ |\\t|\\s/.test(cls) ? " " : ""))
    .replace(/\\s(?:\{\d+,\d+\}|[+*])?/g, " ")
    .replace(/\(\?:\\\.exe\)\?/gi, "")
    .replace(/"\?/g, "")
    .replace(/\\b/g, "")
    .replace(/\\([\\/.\-"'])/g, "$1");
  if (/[\\[\](){}|*+?^$]/.test(s)) return null;
  s = s.replace(/\s+/g, " ").trim();
  return s || null;
}

/** A condition's required values as literal text: a regex is read back into its words when it can be. */
function readValues(c: Condition): string[] {
  const re = c.modifiers?.includes("re");
  return (c.values ?? []).map((v) => (re ? regexWords(v) ?? "" : v)).filter(Boolean);
}

function programOf(seedImage: string, seedCmd: string, conds: Condition[]): string {
  const img = seedImage.split(/[\\/]/).pop()?.toLowerCase().replace(/\.exe$/, "") ?? "";
  if (PROGRAMS.includes(img)) return img;
  const hay = [seedCmd, ...conds.flatMap(readValues)].join(" ").toLowerCase();
  const named = PROGRAMS.find((p) => hay.includes(p));
  if (named) return named;
  // No program in sight: the vocabulary that explains the most required values, if exactly one does.
  const vals = conds.flatMap(readValues).flatMap((v) => [v, ...v.split(" ")]).map((v) => v.toLowerCase().trim());
  const score = PROGRAMS.map((p) => [p, vals.filter((v) => VOCAB[p]![v] ?? VOCAB[p]![v.replace(/^[-/]/, "")]).length] as const).sort((x, y) => y[1] - x[1]);
  return score[0]![1] > 0 && score[0]![1] > (score[1]?.[1] ?? 0) ? score[0]![0] : img;
}

export function nameBehaviour(conds: Condition[], seedImage = "", seedCmd = ""): Behaviour {
  const program = programOf(seedImage, seedCmd, conds);
  const vocab = VOCAB[program] ?? {};
  const binds = conds.map((c) => c.text ?? `${c.field} ${(c.values ?? []).join(" or ")}`);
  const hits: { at: number; phrase: Phrase }[] = [];
  const extra: string[] = [];
  let needs = "";
  let via = "";
  const lowerCmd = seedCmd.toLowerCase();
  const keys = Object.keys(vocab);
  const take = (v: string): boolean => {
    const key = v.toLowerCase().trim();
    const phrase = vocab[key] ?? vocab[key.replace(/^[-/]/, "")];
    // Ordered as the seed command line ran them; without it, in the order the vocabulary lists a job's life.
    if (phrase) hits.push({ at: lowerCmd.includes(key) ? lowerCmd.indexOf(key) : 10_000 + keys.indexOf(vocab[key] ? key : key.replace(/^[-/]/, "")), phrase });
    return !!phrase;
  };
  for (const c of conds) {
    const unread = c.modifiers?.includes("re") && (c.values ?? []).some((v) => !regexWords(v));
    if (unread) { extra.push(...(c.values ?? [])); continue; }
    for (const v of readValues(c)) {
      const key = v.toLowerCase().trim();
      const exe = key.replace(/\.exe$/, "").split(/[\\/]/).pop() ?? "";
      if (/^(originalfilename|image)$/i.test(c.field)) { if (PROGRAMS.includes(exe)) needs = exe; else via = key.split(/[\\/]/).pop() ?? key; continue; } // the process itself
      if (PROGRAMS.includes(exe)) { needs = exe; continue; } // the program, named on the command line
      if (take(v)) continue;
      // A value of several words: each word the program's vocabulary knows is named, the rest are quoted.
      const words = key.split(" ");
      if (words.length > 1) {
        const rest: string[] = [];
        for (const w of words) { if (PROGRAMS.includes(w.replace(/\.exe$/, ""))) needs = w.replace(/\.exe$/, ""); else if (!take(w)) rest.push(w); }
        if (rest.length < words.length) { if (rest.length) extra.push(rest.join(" ")); continue; }
      }
      extra.push(v.split(/[\\/]/).pop() || v);
    }
  }
  if (!hits.length) return { name: binds.join(" and "), program, literal: true, binds };
  // Read in the order the seed command line ran them; a repeated object becomes "it".
  hits.sort((a, b) => a.at - b.at);
  const parts: string[] = [];
  let lastObj = "";
  for (const { phrase: [verb, obj] } of hits) {
    parts.push(obj === lastObj ? `${verb} it` : `${verb} ${obj}`);
    lastObj = obj;
  }
  let name = parts.length > 1 ? `${parts.slice(0, -1).join(", ")} and ${parts[parts.length - 1]}` : parts[0]!;
  if (needs) name += ` with ${needs}`;
  if (via) name += ` through ${via}`;
  if (extra.length) name += ` (${extra.map((x) => `"${x}"`).join(", ")})`;
  return { name: name[0]!.toUpperCase() + name.slice(1), program, literal: false, binds };
}

/** Reads the positive conditions of a stored Sigma rule's detection block (filters are left out), for naming. */
export function conditionsFromYaml(yaml: string): Condition[] {
  const det = String(yaml ?? "").split(/\ndetection:\n/)[1] ?? "";
  const out: Condition[] = [];
  let block = "";
  let field: Condition | null = null;
  const unq = (v: string) => v.trim().replace(/^'(.*)'$/s, "$1").replace(/''/g, "'").replace(/^"(.*)"$/s, "$1");
  for (const line of det.split("\n")) {
    if (/^\S/.test(line) || /^\s*condition:/.test(line)) break;
    const b = /^ {2}([A-Za-z0-9_]+):\s*$/.exec(line);
    if (b) { block = b[1]!; field = null; continue; }
    if (/^filter/i.test(block)) continue;
    const f = /^\s*(?:-\s*)?([A-Z][A-Za-z]*)((?:\|[a-z]+)*):\s*(.*)$/.exec(line);
    if (f) {
      field = { field: f[1]!, modifiers: f[2]!.split("|").filter(Boolean), values: [] };
      out.push(field);
      if (f[3]!.trim()) { field.values!.push(unq(f[3]!)); field = null; }
      continue;
    }
    const v = /^\s*-\s*(.+)$/.exec(line);
    if (v && field) field.values!.push(unq(v[1]!));
  }
  for (const c of out) c.text = `${c.field}${c.modifiers?.length ? " " + c.modifiers.join(" ") : " is"} ${(c.values ?? []).map((x) => `"${x}"`).join(c.modifiers?.includes("all") ? " and " : " or ")}`;
  return out;
}
