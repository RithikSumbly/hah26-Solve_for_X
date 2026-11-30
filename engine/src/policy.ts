// Atom policy: which strings may become conditions of a bred rule, and why. It lives in code, with
// a reason per entry, because the attack corpus is emulation, not intrusions: Atomic Red Team
// (Invoke-AtomicTest), the OTRF Security Datasets (Mordor) and Splunk attack_data ranges. Strings
// that belong to the emulation harness, and details of one run, survive every behaviour-preserving
// mutation and never occur in benign data, so negative selection and dosing alone rate them as
// perfect conditions while they generalise to nothing. The review of round 2 found the cost: a
// regsvr32 rule that fired on the word "atomics", a PowerShell antibody carrying "Hello", and four
// rules anchored on the PowerShell process that launches every Atomic test.
//
// Four kinds, each applied before selection ever sees an atom:
//   harness  (exclude)  names of the emulation framework, its lab and its stand-in payloads
//   one-run  (exclude)  details of one execution: URLs, hosts, user and temp paths, the sample's
//                       user and host, GUIDs, long hex, bare numbers, random names, string
//                       literals inside a PowerShell script (the payload's data)
//   context  (context)  the parent process: how the process was launched. A shell or a launcher
//                       parent is excluded outright; any other parent may join a rule but is never
//                       its behaviour condition (selection requires a command-line behaviour anchor)
//   generic  (penalise) Windows syntax that thousands of benign scripts use (REG_DWORD, /f, /all,
//                       .ps1). A small benign sample not showing it is not evidence that it is
//                       rare, so it can never anchor a rule; it may only join one.
// Browser-safe; every pattern is bounded and runs on atom values capped at 256 characters.
import type { ProcEvent } from "./types.ts";
import { REGISTRY_PATH, URL_SPAN, USER_PATH } from "./util/cmdline.ts";
import { matchPsSwitch } from "./mutate/pscli.ts";
import { basename } from "./util/text.ts";

export type PolicyKind = "harness" | "one-run" | "context" | "generic";

/** Documented enum values of common switches (window style, execution policy, schedule types, BITS priorities, dump types, output formats). */
export const ENUM_VALUES = new Set([
  "hidden", "normal", "minimized", "maximized", "bypass", "unrestricted", "remotesigned", "allsigned", "restricted",
  "minute", "hourly", "daily", "weekly", "monthly", "once", "onstart", "onlogon", "onidle", "onevent", "system", "highest",
  "reg_sz", "reg_dword", "reg_qword", "reg_binary", "reg_multi_sz", "reg_expand_sz", "reg_none",
  "foreground", "high", "low", "full", "mini", "csv", "list", "table",
]);
export type PolicyAction = "exclude" | "context" | "penalise";

export interface PolicyRule {
  id: string;
  kind: PolicyKind;
  action: PolicyAction;
  reason: string;
}

interface Check extends PolicyRule {
  /** value: the atom value; field: the event field; e: a seed event (for its user and host). */
  test: (value: string, field: string, e: ProcEvent | null) => boolean;
}

/**
 * Launchers: shells, Explorer and the hosts that start processes for WMI, WinRM, services and
 * scheduled tasks. Atomic Red Team runs every test from powershell.exe (Invoke-AtomicTest) or
 * through cmd.exe /c (its command_prompt executor); Red Canary's AtomicTestHarnesses and the OTRF
 * datasets launch through WMI and PowerShell; Splunk's attack range runs commands over WinRM. An
 * attacker chooses the launcher as freely, so a launcher parent says how a process was started,
 * not what it does.
 */
export const LAUNCHER_PARENTS = new Set([
  "cmd.exe", "powershell.exe", "pwsh.exe", "powershell_ise.exe", "explorer.exe", "wmiprvse.exe", "winrshost.exe",
  "wsmprovhost.exe", "services.exe", "svchost.exe", "taskeng.exe", "taskhostw.exe", "runtimebroker.exe", "conhost.exe",
]);

/** System programs whose names contain digits or few vowels; never a random name. */
const KNOWN_NAMES = /^(schtasks|rundll32|regsvr32|cscript|wscript|mshta|msxsl|wmic|wbadmin|bcdedit|vssadmin|netsh|nltest|certutil|bitsadmin|wevtutil|procdump|procdump64|system32|syswow64|sysnative|ntdll|kernel32|shdocvw|shell32|advpack|ieadvpack|setupapi|syssetup|pcwutl|zipfldr|url|mshtml|scrobj|comsvcs|dbghelp|dbgcore|svchost|lsass|csrss|smss|wininit|winlogon|dllhost|msbuild|csc|vbc|jsc|xwizard|ftp|tftp|sftp|ssh|scp|curl|wget)(\.exe|\.dll)?$/i;

function vowelShare(s: string): number {
  const letters = s.replace(/[^a-z]/gi, "");
  if (letters.length === 0) return 1;
  return letters.replace(/[^aeiouy]/gi, "").length / letters.length;
}

const TLDS = "com|net|org|io|co|uk|de|ru|cn|info|biz|xyz|top|me|local|lan|corp|internal|gov|edu|us|ly|gl|sh|cc|tk|pw|onion|site|online|club|app|dev|cloud";
// The top-level label may not be followed by a dot, so .NET names (System.Net.WebClient, System.IO.File) are not hosts.
const DOMAIN = new RegExp(`(?:^|[^a-z0-9.-])(?:[a-z0-9-]{1,63}\\.){1,4}(?:${TLDS})(?![a-z0-9.-])`, "i");
const IPV4 = /(?:^|[^0-9.])(?:\d{1,3}\.){3}\d{1,3}(?![0-9.])/;
/** Windows programs whose file name ends in .com: names of programs, not hosts. */
const WINDOWS_COM = /^(?:[a-z]:\\[^ ]*\\)?(?:chcp|more|tree|mode|format|diskcomp|diskcopy|edit|edlin|mem|loadfix|kb16|win|command|graftabl)\.com$/i;

function sampleIdentity(value: string, e: ProcEvent | null): string | null {
  if (!e) return null;
  const v = value.toLowerCase();
  const user = /\\([^\\]+)$/.exec(e.User ?? "")?.[1]?.toLowerCase();
  const domain = /^([^\\]+)\\/.exec(e.User ?? "")?.[1]?.toLowerCase();
  const host = (e.Computer ?? "").toLowerCase();
  const shortHost = host.split(".")[0] ?? "";
  if (user && user.length >= 3 && v.includes(user)) return "contains the user name of the sample host";
  if (domain && domain.length >= 3 && !["nt authority", "nt service", "builtin", "window manager", "font driver host"].includes(domain) && v.includes(domain)) return "contains the domain of the sample host";
  if (shortHost.length >= 3 && v.includes(shortHost)) return "contains the host name";
  return null;
}

const CHECKS: readonly Check[] = [
  // ---------------------------------------------------------------- harness
  {
    id: "harness.atomic-red-team",
    kind: "harness",
    action: "exclude",
    reason: "Atomic Red Team: its folder (C:\\AtomicRedTeam\\atomics), PowerShell module (Invoke-AtomicTest, PathToAtomicsFolder), and the 'Atomic' prefix its tests give to job, task, file and password names. It names the emulation framework, not the attack.",
    test: (v) => /at[o0]mic/i.test(v),
  },
  {
    id: "harness.red-canary",
    kind: "harness",
    action: "exclude",
    reason: "redcanaryco, the GitHub owner of the Atomic Red Team repository, appears in every payload URL of its tests.",
    test: (v) => /red[ _-]?canary/i.test(v),
  },
  {
    id: "harness.technique-id",
    kind: "harness",
    action: "exclude",
    reason: "An ATT&CK technique id. Emulation frameworks write it into paths, file, task and job names (T1218.010\\src, T1053_005_OnLogon); an intrusion does not label its files with the technique it uses.",
    test: (v) => /(?:^|[^a-z0-9])t1\d{3}(?:[._]\d{3})?(?![0-9])/i.test(v),
  },
  {
    id: "harness.otrf-lab",
    kind: "harness",
    action: "exclude",
    reason: "Names from the OTRF Security Datasets (Mordor) lab: its user (wardog), domain (theshire) and task names (MordorElevated).",
    test: (v) => /mordor|wardog|theshire|cyb3rward0g|pgustavo/i.test(v),
  },
  {
    id: "harness.attack-range",
    kind: "harness",
    action: "exclude",
    reason: "Host and domain names of Splunk's Attack Range, where the splunk/attack_data captures were recorded.",
    test: (v) => /attack[ _-]?range/i.test(v),
  },
  {
    id: "harness.test-harnesses",
    kind: "harness",
    action: "exclude",
    reason: "Red Canary's AtomicTestHarnesses folder and test file names (TestHarnesses, Test.hta).",
    test: (v) => /testharness/i.test(v),
  },
  {
    id: "harness.stand-in-payload",
    kind: "harness",
    action: "exclude",
    reason: "calc.exe is the stand-in payload of emulation tests (it proves that execution happened); an intrusion runs something else.",
    test: (v) => /(?:^|[^a-z0-9])calc(?:\.exe)?(?![a-z0-9])/i.test(v),
  },
  {
    id: "harness.test-string",
    kind: "harness",
    action: "exclude",
    reason: "A stand-in string that an emulation test prints or writes (Write-Host \"Hello World\"); it is the test's output, not what the command does.",
    test: (v) => /(?:^|[^a-z])(?:hello|world|helloworld|foo|bar|foobar|pwned)(?![a-z])/i.test(v),
  },
  // ---------------------------------------------------------------- one run
  {
    id: "one-run.url",
    kind: "one-run",
    action: "exclude",
    reason: "A URL: where this run fetched its payload. The same command works from any host.",
    test: (v) => {
      URL_SPAN.lastIndex = 0;
      return URL_SPAN.test(v);
    },
  },
  {
    id: "one-run.host",
    kind: "one-run",
    action: "exclude",
    reason: "A host name, domain or IP address of this run.",
    test: (v) => (DOMAIN.test(v) && !WINDOWS_COM.test(v.trim())) || IPV4.test(v),
  },
  {
    id: "one-run.user-path",
    kind: "one-run",
    action: "exclude",
    reason: "A user profile, temp, download or staging path: where this run kept its files, chosen by the operator.",
    test: (v) => USER_PATH.test(v),
  },
  {
    id: "one-run.sample-identity",
    kind: "one-run",
    action: "exclude",
    reason: "The user, domain or host name of the sample host.",
    test: (v, _f, e) => sampleIdentity(v, e) !== null,
  },
  {
    id: "one-run.guid",
    kind: "one-run",
    action: "exclude",
    reason: "A GUID: generated for one object of one run.",
    test: (v) => /[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/i.test(v),
  },
  {
    id: "one-run.hex",
    kind: "one-run",
    action: "exclude",
    reason: "A long hex string: a hash, address or key of one run.",
    test: (v) => /[0-9a-f]{12,}/i.test(v),
  },
  {
    id: "one-run.base64",
    kind: "one-run",
    action: "exclude",
    reason: "A run of Base64 text: a piece of this run's encoded payload. What the payload does is read from the decoded script instead.",
    test: (v) => {
      const t = v.trim();
      return t.length >= 24 && /^[A-Za-z0-9+/=]+$/.test(t) && (/\d/.test(t) || /[+/]/.test(t)) && (t.match(/[A-Z]/g)?.length ?? 0) >= 4;
    },
  },
  {
    id: "one-run.number",
    kind: "one-run",
    action: "exclude",
    reason: "A bare number: a process id, port, time or size of one run.",
    test: (v) => /^\d{3,}$/.test(v.trim()),
  },
  {
    id: "one-run.random-name",
    kind: "one-run",
    action: "exclude",
    reason: "A name that looks generated (ten or more letters in one case, under a fifth of them vowels): a random file, job or folder name of one run.",
    test: (v) => {
      const core = v.replace(/^[-/]+/, "").replace(/\.[a-z0-9]{1,4}$/i, "");
      // Identifiers people write mix cases (ScriptBlock, DownloadString); generated names rarely do.
      return /^(?:[a-z]{10,}|[A-Z]{10,})$/.test(core) && vowelShare(core) < 0.2 && !KNOWN_NAMES.test(core);
    },
  },
  // ---------------------------------------------------------------- generic syntax
  {
    id: "generic.registry-type",
    kind: "generic",
    action: "penalise",
    reason: "A registry value type (REG_DWORD, REG_SZ): every reg.exe add uses one, installers and policy scripts included.",
    test: (v, f) => f === "CommandLine" && /^(?:\/t\s+)?reg_(?:sz|dword|qword|binary|multi_sz|expand_sz|none)$/i.test(v.trim()),
  },
  {
    id: "generic.modifier",
    kind: "generic",
    action: "penalise",
    reason: "A generic modifier switch (force, quiet, silent, all, yes, command, priority) that thousands of benign scripts pass.",
    test: (v, f) => f === "CommandLine" && /^(?:[-/\u2013\u2014\u2015](?:f|q|y|s|n|u|c|k|r)|[-/\u2013\u2014\u2015]?(?:all|quiet|force|nologo|priority|split|accepteula))$/i.test(v.trim()),
  },
  {
    id: "generic.enum-value",
    kind: "generic",
    action: "penalise",
    reason: "A documented enum value of a switch (Hidden, Bypass, Foreground, Daily, REG_SZ): it sets how a tool runs, not what it does.",
    test: (v, f) => f === "CommandLine" && ENUM_VALUES.has(v.trim().toLowerCase()),
  },
  {
    id: "generic.path-word",
    kind: "generic",
    action: "penalise",
    reason: "A registry hive or a folder name every Windows path contains (HKLM, Software, Microsoft, Windows, System32): it locates, it does not act.",
    test: (v, f) => f === "CommandLine" && /^(?:hklm|hkcu|hkcr|hku|hkey_local_machine|hkey_current_user|hkey_classes_root|hkey_users|software|microsoft|windows|system32|syswow64|sysnative|policies|currentversion|classes|wow6432node|program|files|programdata|users|bin|src|temp)$/i.test(v.trim()),
  },
  {
    id: "generic.verb",
    kind: "generic",
    action: "penalise",
    reason: "A verb that every administration tool takes (add, delete, query, get, set, create, start, stop): it names an action class, not this behaviour.",
    test: (v, f) => f === "CommandLine" && /^(?:add|delete|del|query|get|set|list|create|new|start|startw|stop|run|call|show|export|import|config|copy|move|echo|type|exit|open|close|remove|rem|if|else|not|exist|for|do|in|out|write|read)$/i.test(v.trim()),
  },
  {
    id: "generic.powershell",
    kind: "generic",
    action: "penalise",
    reason: "A PowerShell host switch, common parameter or enum value (-NoProfile, -WindowStyle Hidden, -ExecutionPolicy Bypass, -Force) that benign automation passes every day; the script it runs is what acts.",
    test: (v, f) => {
      if (f !== "CommandLine") return false;
      const t = v.trim();
      // Any accepted spelling of a powershell.exe host switch (-ExecutionP, -enc, /nop, en dash forms).
      if (/^[-/\u2013\u2014\u2015][a-z]+$/i.test(t) && matchPsSwitch("-" + t.slice(1)) !== null) return true;
      return /^(?:[-/\u2013\u2014\u2015]?(?:force|verbose|erroraction|silentlycontinue|whatif|confirm|bypass|unrestricted|remotesigned|allsigned|hidden|minimized|normal|noprofile|nologo|noninteractive|noexit|windowstyle|executionpolicy|sta|mta|nop|noni|exec|ep|ex|enc|ec|command|file|outputformat|inputformat))$/i.test(t);
    },
  },
  {
    id: "generic.file-type",
    kind: "generic",
    action: "penalise",
    reason: "A common file type (.ps1, .txt, .exe, .dll, .bat, .log, .tmp, .dat, .zip): it says a file is involved, not what is done with it.",
    test: (v, f) => f === "CommandLine" && /^\.(?:ps1|txt|exe|dll|bat|cmd|log|tmp|dat|zip|csv|xml|json)$/i.test(v.trim()),
  },
];

const PARENT_RULE_LAUNCHER: PolicyRule = {
  id: "context.launcher-parent",
  kind: "context",
  action: "exclude",
  reason: "The parent is a shell, Explorer or a WMI, WinRM, service or task host: how this process was launched. Atomic Red Team starts every test from powershell.exe or cmd.exe /c, and an attacker picks the launcher as freely, so it is never a condition.",
};

const PARENT_RULE_CONTEXT: PolicyRule = {
  id: "context.parent",
  kind: "context",
  action: "context",
  reason: "The parent process is context. It may join a rule, but a rule must also name what the process itself does (a command-line condition), because an attacker can relaunch the same child from another parent.",
};

const LITERAL_RULE: PolicyRule = {
  id: "one-run.script-literal",
  kind: "one-run",
  action: "exclude",
  reason: "Text inside a string literal of the PowerShell script: the payload's data (a URL, a file name, a message), not the code that runs.",
};

const ONLY_IN_VALUES_RULE: PolicyRule = {
  id: "one-run.only-in-run-values",
  kind: "one-run",
  action: "exclude",
  reason: "Occurs only inside URLs, user or temp paths, or harness paths of the seed events: a piece of this run's locations, not of the behaviour.",
};

/** Every policy entry, for the certificate's ADS document, the bench and the docs. */
export const ATOM_POLICY: readonly PolicyRule[] = [
  ...CHECKS.map(({ test: _t, ...r }) => (void _t, r)),
  PARENT_RULE_LAUNCHER,
  PARENT_RULE_CONTEXT,
  LITERAL_RULE,
  ONLY_IN_VALUES_RULE,
];

export const POLICY_RULES = {
  launcherParent: PARENT_RULE_LAUNCHER,
  parentContext: PARENT_RULE_CONTEXT,
  scriptLiteral: LITERAL_RULE,
  onlyInRunValues: ONLY_IN_VALUES_RULE,
} as const;

export interface PolicyVerdict {
  action: "allow" | PolicyAction;
  rule: PolicyRule | null;
}

/** Fields that describe the launch context rather than the process itself. */
export const CONTEXT_FIELDS = new Set(["ParentImage", "ParentCommandLine", "ParentUser", "User", "IntegrityLevel", "CurrentDirectory", "LogonId"]);

/**
 * The policy verdict for one atom value. Harness and one-run checks apply to every field except
 * program identity (Image and OriginalFileName name the program; a renamed system binary is the
 * masquerade itself). Parent-process values are context, and launcher parents are excluded.
 */
export function atomPolicy(field: string, value: string, e: ProcEvent | null): PolicyVerdict {
  if (field === "ParentImage") {
    const name = basename(value.replace(/^\\+/, "")).toLowerCase();
    if (LAUNCHER_PARENTS.has(name)) return { action: "exclude", rule: PARENT_RULE_LAUNCHER };
  }
  if (field !== "Image" && field !== "OriginalFileName") {
    for (const c of CHECKS) {
      if (c.kind === "generic") continue;
      if (c.test(value, field, e)) return { action: c.action, rule: c };
    }
  }
  if (CONTEXT_FIELDS.has(field)) return { action: "context", rule: PARENT_RULE_CONTEXT };
  // Generic when the value, or every word of a switch-value pair (-WindowStyle Hidden), is generic syntax.
  const parts = value.trim().split(/\s+/);
  for (const c of CHECKS) {
    if (c.kind !== "generic") continue;
    if (c.test(value, field, e)) return { action: c.action, rule: c };
  }
  if (parts.length > 1) {
    const rules = parts.map((p) => CHECKS.find((c) => c.kind === "generic" && c.test(p, field, e)));
    if (rules.every(Boolean)) return { action: "penalise", rule: rules[0]! };
  }
  return { action: "allow", rule: null };
}

/** True when a value is generic syntax by the policy (it may join a rule, never anchor one). */
export function isGeneric(field: string, value: string): boolean {
  const v = atomPolicy(field, value, null);
  return v.rule?.kind === "generic";
}

/** True when a token is an instance value of one run by the harness or one-run checks (relatedness uses it). */
export function isRunValue(value: string, e: ProcEvent | null = null): boolean {
  return CHECKS.some((c) => (c.kind === "harness" || c.kind === "one-run") && c.test(value, "CommandLine", e));
}

/** Registry paths name locations the system or a product defines; values inside them are behaviour targets. */
export function isRegistryPath(v: string): boolean {
  return REGISTRY_PATH.test(v.replace(/^"+/, ""));
}
