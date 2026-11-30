// Behaviour signals of a process event for the innate layer (baseline model v3). Each function
// turns one event into a small categorical value whose frequency among benign events the baseline
// learns. Nothing here reads who or where the event came from as identity: host name, user name,
// hashes, file versions, GUIDs and process ids are never used. The account is reduced to its class
// (system, service, interactive user) so the model learns privilege context, not people.
import type { ProcEvent } from "../types.ts";
import { isPowerShell, isCmd, basename, exeName } from "../util/text.ts";
import { psDecode } from "../util/encoding.ts";
import { parsePsCli } from "../mutate/pscli.ts";
import { capField } from "../sigma/view.ts";
import { replaceVersions, trimDotsColons } from "./features.ts";

// ------------------------------------------------------------------ program identity

/** OriginalFileName as a program key: lowercased, trimmed, ".mui" suffix dropped; null when absent or "-". */
export function ofnKey(e: ProcEvent): string | null {
  const raw = (e.OriginalFileName ?? "").trim().toLowerCase().replace(/\s*\.mui$/, "").trim();
  if (!raw || raw === "-") return null;
  return raw;
}

// ------------------------------------------------------------------ where the program ran from

/** Directory classes of an image path, from most to least specific. */
export const DIR_CLASSES = [
  "system32",
  "syswow64",
  "system32-sub",
  "windows",
  "windows-temp",
  "windows-sub",
  "program-files",
  "programdata",
  "user-temp",
  "appdata",
  "user-profile",
  "drive-root",
  "unc",
  "other",
] as const;
export type DirClass = (typeof DIR_CLASSES)[number];

export const DIR_CLASS_TEXT: Record<DirClass, string> = {
  "system32": "C:\\Windows\\System32",
  "syswow64": "C:\\Windows\\SysWOW64",
  "system32-sub": "a folder under System32 or SysWOW64",
  "windows": "C:\\Windows",
  "windows-temp": "C:\\Windows\\Temp",
  "windows-sub": "a folder under C:\\Windows",
  "program-files": "Program Files",
  "programdata": "ProgramData",
  "user-temp": "a user's Temp folder",
  "appdata": "a user's AppData folder",
  "user-profile": "a user's profile folder",
  "drive-root": "the root of a drive",
  "unc": "a network share",
  "other": "another folder",
};

/** Class of the folder an image ran from. Drive letter and user name are ignored. */
export function dirClass(image: string): DirClass {
  let p = (image ?? "").replace(/^"+|"+$/g, "").replace(/\//g, "\\").toLowerCase();
  p = p.replace(/^\\\\\?\\/, "").replace(/^\\\?\?\\/, "");
  if (p.startsWith("\\\\")) return "unc";
  const i = p.lastIndexOf("\\");
  const d = i >= 0 ? p.slice(0, i) : "";
  if (/^[a-z]:$/.test(d)) return "drive-root";
  if (/^[a-z]:\\windows\\(system32|sysnative)$/.test(d)) return "system32";
  if (/^[a-z]:\\windows\\syswow64$/.test(d)) return "syswow64";
  if (/^[a-z]:\\windows\\(system32|syswow64|sysnative)\\/.test(d)) return "system32-sub";
  if (/^[a-z]:\\windows$/.test(d)) return "windows";
  if (/^[a-z]:\\windows\\temp(\\|$)/.test(d)) return "windows-temp";
  if (/^[a-z]:\\windows\\/.test(d)) return "windows-sub";
  if (/^[a-z]:\\program files( \(x86\))?(\\|$)/.test(d)) return "program-files";
  if (/^[a-z]:\\programdata(\\|$)/.test(d)) return "programdata";
  if (/^[a-z]:\\users\\[^\\]+\\appdata\\local\\temp(\\|$)/.test(d)) return "user-temp";
  if (/^[a-z]:\\users\\[^\\]+\\appdata(\\|$)/.test(d)) return "appdata";
  if (/^[a-z]:\\users\\/.test(d)) return "user-profile";
  return "other";
}

// ------------------------------------------------------------------ privilege context

export type AccountClass = "system" | "service" | "user" | "none";

/**
 * Account class of a Sysmon User field, in any Windows display language: the LocalSystem account
 * ("NT AUTHORITY\SYSTEM", "AUTORITE NT\Syst\u00e8me", ...), service accounts (LOCAL SERVICE,
 * NETWORK SERVICE, DWM and UMFD), or an interactive user. The user's own name is never kept.
 */
export function accountClass(user: string | undefined): AccountClass {
  const u = (user ?? "").trim();
  if (!u) return "none";
  const plain = u.normalize("NFD").replace(/[\u0300-\u036f]/g, "").toLowerCase();
  const slash = plain.lastIndexOf("\\");
  const domain = slash >= 0 ? plain.slice(0, slash) : "";
  const name = slash >= 0 ? plain.slice(slash + 1) : plain;
  if (name === "system" || name === "systeme" || name === "sistema") return "system";
  if (/service|servicio|dienst/.test(name)) return "service";
  if (/^(font driver host|window manager)$/.test(domain) || /^(umfd|dwm)-\d+$/.test(name)) return "service";
  return "user";
}

/** Privilege context of an event: account class and integrity level, e.g. "user/high". */
export function contextKey(e: ProcEvent): string {
  return `${accountClass(e.User)}/${(e.IntegrityLevel ?? "none").trim().toLowerCase() || "none"}`;
}

export function contextText(key: string): string {
  const [acct, il] = key.split("/");
  const who = acct === "system" ? "as SYSTEM" : acct === "service" ? "as a service account" : acct === "user" ? "as an interactive user" : "with no user recorded";
  return `${il === "none" ? "with no integrity level" : `at ${il![0]!.toUpperCase()}${il!.slice(1)} integrity`} ${who}`;
}

// ------------------------------------------------------------------ indicators (pattern recognition)

/**
 * Generic indicator classes, each a documented detector of a conserved tradecraft pattern, not of
 * any one technique: a network URL, encoded content, command-line obfuscation characters, and
 * hidden or policy-bypassing PowerShell. How surprising an indicator is depends on the program:
 * a URL on a browser is ordinary, a URL on a certificate tool is not. The baseline learns that.
 */
export const INDICATORS = ["url", "encoded", "obfuscation", "hidden"] as const;
export type Indicator = (typeof INDICATORS)[number];

export const INDICATOR_TEXT: Record<Indicator, string> = {
  url: "a network URL",
  encoded: "encoded content",
  obfuscation: "obfuscation characters",
  hidden: "a hidden window or bypassed execution policy",
};

const URL_RX = /\b(?:https?|ftps?|tftp|smb|file):\/\/[^\s"'`]+/i;
const B64_RUN_RX = /[A-Za-z0-9+/]{100,}={0,2}/;
const FROM_B64_RX = /frombase64string|\[convert\]::frombase64|-encodedcommand\b|\bencodedcommand\b/i;
const CARET_RX = /[A-Za-z0-9]\^[A-Za-z0-9]/;
const BACKTICK_RX = /[A-Za-z]`[A-Za-z]/;
const CONCAT_RX = /(['"])[^'"\s]{1,40}\1\s*\+\s*(['"])[^'"\s]{1,40}\2/;
const ENVSUB_RX = /%[A-Za-z0-9_]+:~-?\d+(,-?\d+)?%/;
const CHARCODE_RX = /\[char\]\s*\d{2,3}/i;
const FORMAT_RX = /["']\s*(\{\d\}){2,}\s*["']\s*-f\b/i;

function psSwitchValue(cmd: string, names: RegExp): string[] {
  const out: string[] = [];
  const cli = parsePsCli(cmd);
  for (const g of cli.groups) {
    if (!g.spec || !names.test(g.spec.name) || g.idx.length < 2) continue;
    out.push(cli.argv[g.idx[1]!]!.value.toLowerCase());
  }
  return out;
}

/** The indicators present in an event's command line. */
export function indicators(e: ProcEvent): Indicator[] {
  const cmd = capField(e.CommandLine ?? "");
  const out: Indicator[] = [];
  if (URL_RX.test(cmd)) out.push("url");
  const ps = isPowerShell(e.Image, e.OriginalFileName);
  let encoded = FROM_B64_RX.test(cmd) || B64_RUN_RX.test(cmd);
  if (!encoded && ps) {
    const cli = parsePsCli(cmd);
    if (cli.encodedIdx !== null && psDecode(cli.argv[cli.encodedIdx + 1]?.value ?? "") !== null) encoded = true;
  }
  if (encoded) out.push("encoded");
  const cmdParses = isCmd(e.Image, e.OriginalFileName) || /\bcmd(\.exe)?\b[^|]{0,256}\/[ckr]\b/i.test(cmd);
  if ((cmdParses && CARET_RX.test(cmd)) || (ps && BACKTICK_RX.test(cmd)) || CONCAT_RX.test(cmd) || ENVSUB_RX.test(cmd) || CHARCODE_RX.test(cmd) || FORMAT_RX.test(cmd)) {
    out.push("obfuscation");
  }
  if (ps) {
    const ws = psSwitchValue(cmd, /^windowstyle$/);
    const ep = psSwitchValue(cmd, /^executionpolicy$/);
    if (ws.some((v) => v.startsWith("h") || v === "1") || ep.some((v) => v === "bypass" || v === "unrestricted")) out.push("hidden");
  }
  return out;
}

/** Categorical key of an event's indicator set, e.g. "none" or "url+encoded". */
export function indicatorKey(e: ProcEvent): string {
  const xs = indicators(e);
  return xs.length === 0 ? "none" : xs.join("+");
}

// ------------------------------------------------------------------ command-line tokens

const GUID = /\{?[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\}?/g;
const IPV4 = /\b\d{1,3}(?:\.\d{1,3}){3}\b/g;
const URL = /\b([a-z][a-z0-9+.-]{0,31}):\/\/([^\/\s"'`]+)[^\s"'`]*/g;
const UNICODE_DASH = new RegExp("[" + String.fromCharCode(0x2013, 0x2014, 0x2015) + "]", "g");
/** Program and component files keep their name: which program a command line names is behaviour. */
const COMPONENT_EXT = /\.(exe|com|dll|cpl|ocx|sys|msc|scr)$/;
const FILE_EXT = /\.([a-z0-9]{1,5})$/;

function normaliseTokenV3(raw: string): string | null {
  let tok = trimDotsColons(raw);
  if (/[\\\/]/.test(tok) && /[a-z]/.test(tok) && !tok.includes("://")) {
    const segs = tok.split(/[\\\/]+/).filter(Boolean);
    tok = segs[segs.length - 1] ?? "";
  }
  if (tok.length < 2) return null;
  if (/^0x[0-9a-f]+$/.test(tok) || /^[0-9a-f]{16,}$/.test(tok)) return "<hex>";
  if (/^\d+$/.test(tok)) return "<n>";
  if (/^[a-z0-9+\/]{40,}={0,2}$/i.test(tok)) return "<b64>";
  tok = replaceVersions(tok)
    .replace(/[a-z0-9]{1,6}~\d+/g, "<short>")
    .replace(/\d{4,}/g, "<n>");
  // A data or script file stands for its type: the name of one run's file is an instance, not behaviour.
  if (!tok.startsWith("<") && !tok.includes("://") && !COMPONENT_EXT.test(tok)) {
    const m = FILE_EXT.exec(tok);
    if (m && tok.length > m[0].length && /[a-z]/.test(m[1]!)) return `<.${m[1]}>`;
  }
  return tok;
}

/**
 * Normalised command-line tokens (model v3). As cmdTokens in features.ts, plus: the program token
 * itself is dropped (identity is scored by the image component), Unicode dashes become "-", and a
 * data or script file name becomes its type ("<.txt>", "<.ps1>") while program and component names
 * (".exe", ".dll") are kept, because which program a command line names is behaviour.
 */
export function cmdTokensV3(e: ProcEvent): string[] {
  const cmd = capField(e.CommandLine ?? "");
  const s = cmd
    .toLowerCase()
    .replace(UNICODE_DASH, "-")
    .replace(GUID, " <guid> ")
    .replace(IPV4, "<ip>")
    .replace(URL, " $1://$2 ");
  const self = exeName(e.Image);
  const selfBare = self.replace(/\.exe$/, "");
  const parts = s.split(/[\s"'`,;|&(){}<>=\[\]]+/).filter(Boolean);
  const out = new Set<string>();
  parts.forEach((raw, i) => {
    const tok = normaliseTokenV3(raw);
    if (tok === null) return;
    // The first token naming the program itself says nothing beyond the image component.
    if (i === 0 && (tok === self || tok === selfBare || basename(raw) === self)) return;
    out.add(tok);
  });
  return [...out];
}

export function isProgramToken(tok: string): boolean {
  return /\.(exe|com)$/.test(tok);
}

// ------------------------------------------------------------------ program roles (explanations only)

/**
 * The role of a Windows program, for explanations. Written from public documentation (the LOLBAS
 * project catalogue of signed Windows binaries that proxy execution or transfer files, and
 * Microsoft's command references), and deliberately broader than any one corpus. It does not
 * change any score: it tells the reader why an unusual use of the program matters.
 */
const ROLE_SETS: { role: string; names: string[] }[] = [
  { role: "a command shell", names: ["cmd.exe", "powershell.exe", "pwsh.exe", "powershell_ise.exe"] },
  { role: "a script host", names: ["wscript.exe", "cscript.exe", "mshta.exe", "scriptrunner.exe"] },
  {
    role: "a signed Windows binary that can run other code or move files (LOLBAS)",
    names: [
      "rundll32.exe", "regsvr32.exe", "certutil.exe", "bitsadmin.exe", "msiexec.exe", "wmic.exe", "cmstp.exe", "installutil.exe",
      "regasm.exe", "regsvcs.exe", "msbuild.exe", "odbcconf.exe", "forfiles.exe", "schtasks.exe", "at.exe", "sc.exe", "reg.exe",
      "netsh.exe", "mavinject.exe", "control.exe", "hh.exe", "infdefaultinstall.exe", "presentationhost.exe", "ieexec.exe",
      "esentutl.exe", "expand.exe", "extrac32.exe", "makecab.exe", "replace.exe", "xwizard.exe", "pcalua.exe",
      "syncappvpublishingserver.exe", "msdt.exe", "diskshadow.exe", "dnscmd.exe", "ftp.exe", "finger.exe", "wsl.exe", "bash.exe",
      "desktopimgdownldr.exe", "certreq.exe", "csc.exe", "jsc.exe", "vbc.exe", "ilasm.exe", "msconfig.exe", "mmc.exe",
      "fodhelper.exe", "computerdefaults.exe", "eventvwr.exe", "sdclt.exe", "wsreset.exe", "verclsid.exe", "runonce.exe",
      "pnputil.exe", "tttracer.exe", "conhost.exe", "explorer.exe", "procdump.exe", "procdump64.exe", "psexec.exe", "psexec64.exe",
    ],
  },
  {
    role: "a built-in administration tool",
    names: [
      "vssadmin.exe", "wbadmin.exe", "bcdedit.exe", "wevtutil.exe", "net.exe", "net1.exe", "whoami.exe", "nltest.exe", "tasklist.exe",
      "taskkill.exe", "ipconfig.exe", "systeminfo.exe", "quser.exe", "qwinsta.exe", "klist.exe", "fsutil.exe", "icacls.exe",
      "takeown.exe", "attrib.exe", "auditpol.exe", "gpupdate.exe", "dism.exe", "sfc.exe", "route.exe", "arp.exe", "netstat.exe",
      "nslookup.exe", "ping.exe", "query.exe", "setspn.exe", "dsquery.exe", "cipher.exe", "manage-bde.exe", "reagentc.exe",
    ],
  },
  { role: "the host process for remote WMI or WinRM commands", names: ["wmiprvse.exe", "winrshost.exe", "wsmprovhost.exe"] },
];
const ROLE = new Map<string, string>();
for (const s of ROLE_SETS) for (const n of s.names) if (!ROLE.has(n)) ROLE.set(n, s.role);

/** "a command shell", "a script host", ... or null for programs outside the list. */
export function programRole(name: string): string | null {
  return ROLE.get(name.toLowerCase()) ?? null;
}
