// TDO to synthetic Sysmon EID 1 events (CONTRACT section 3). CommandLine is verbatim from the
// report. Everything else is either stated by the report, copied from a benign TRAINING event
// with the same Image, or a labelled default; _fieldBasis says which, per field. The benign
// holdout is never read here. Every event carries _synthetic, _tdo and _source, and none of them
// can enter a benign set (assertNoSynthetic in context.ts and in the pipeline).
import { sha256Hex } from "../util/hash.ts";
import { baseName, commandExe } from "./exes.ts";
import type { FieldBasis, ProcEvent, Tdo } from "./types.ts";

const SYSTEM32 = "C:\\Windows\\System32\\";

/** What the benign training corpus says about one executable. */
export interface ExeProfile {
  image: string;
  template: ProcEvent;
  parentImage: string | null;
  parentCommandLine: string | null;
}

export type BenignIndex = Map<string, ExeProfile>;

function mostCommon<T>(items: readonly T[], key: (t: T) => string): T | undefined {
  const counts = new Map<string, { n: number; item: T }>();
  for (const it of items) {
    const k = key(it);
    const c = counts.get(k);
    if (c) c.n++;
    else counts.set(k, { n: 1, item: it });
  }
  let best: { n: number; k: string; item: T } | undefined;
  for (const [k, v] of counts) if (!best || v.n > best.n || (v.n === best.n && k < best.k)) best = { ...v, k };
  return best?.item;
}

/** Index benign events by executable basename. Pass benign.train only. */
export function buildBenignIndex(benign: readonly ProcEvent[]): BenignIndex {
  const byExe = new Map<string, ProcEvent[]>();
  for (const e of benign) {
    if (e._synthetic) throw new Error("buildBenignIndex: synthetic event in a benign set");
    const b = baseName(e.Image);
    (byExe.get(b) ?? byExe.set(b, []).get(b)!).push(e);
  }
  const index: BenignIndex = new Map();
  for (const [exe, evs] of byExe) {
    const sorted = evs.slice().sort((a, b) => (a.id < b.id ? -1 : 1));
    const img = mostCommon(sorted, (e) => e.Image)!.Image;
    const sameImage = sorted.filter((e) => e.Image === img);
    const template = mostCommon(sameImage, (e) => [e.OriginalFileName, e.Company, e.Description, e.Product, e.FileVersion].join("|"))!;
    const withParent = sameImage.filter((e) => e.ParentImage);
    const par = mostCommon(withParent, (e) => e.ParentImage!);
    const parentEvent = par ? withParent.find((e) => e.ParentImage === par.ParentImage && e.ParentCommandLine) ?? par : undefined;
    index.set(exe, { image: img, template, parentImage: par?.ParentImage ?? null, parentCommandLine: parentEvent?.ParentCommandLine ?? null });
  }
  return index;
}

function guid(seed: string): string {
  const h = sha256Hex(seed);
  return `{${h.slice(0, 8)}-${h.slice(8, 12)}-${h.slice(12, 16)}-${h.slice(16, 20)}-${h.slice(20, 32)}}`;
}
const pid = (seed: string) => 1000 + (parseInt(sha256Hex(seed).slice(0, 6), 16) % 15000) * 4;

function sysmonTime(retrievedAt: string | null, ordinal: number): string {
  const base = retrievedAt ? new Date(retrievedAt).getTime() : 0;
  const d = new Date(base + ordinal * 1000);
  const p = (n: number, w = 2) => String(n).padStart(w, "0");
  return `${d.getUTCFullYear()}-${p(d.getUTCMonth() + 1)}-${p(d.getUTCDate())} ${p(d.getUTCHours())}:${p(d.getUTCMinutes())}:${p(d.getUTCSeconds())}.${p(d.getUTCMilliseconds(), 3)}`;
}

/** The path in the command's first token, when the report prints one. */
function reportImagePath(command: string): string | null {
  const t = command.trimStart();
  const tok = t.startsWith('"') ? t.slice(1, Math.max(1, t.indexOf('"', 1))) : t.split(/\s/)[0]!;
  return /^[A-Za-z]:\\/.test(tok) && /\.[A-Za-z]{3}$/.test(tok) ? tok : null;
}

export interface SimulateOptions {
  index: BenignIndex;
  url: string;
  retrievedAt: string | null;
  /** First ordinal for event ids (ids are sha256(_source:ordinal)). */
  ordinalStart?: number;
  /** Parent stated by the report, when a caller has one (the parser does not extract it). */
  reportParentImage?: string;
}

export const SYNTHETIC_SOURCE_PREFIX = "synthetic:intel:";

/** One synthetic event per observable of the TDO. */
export function simulateTdo(tdo: Tdo, opts: SimulateOptions): ProcEvent[] {
  const source = SYNTHETIC_SOURCE_PREFIX + opts.url;
  return tdo.observables.map((o, i) => {
    const ordinal = (opts.ordinalStart ?? 0) + i;
    const exe = commandExe(o.command);
    const prof = opts.index.get(exe);
    const basis: Record<string, FieldBasis> = {};
    const e: ProcEvent = {
      id: sha256Hex(`${source}:${ordinal}`).slice(0, 16),
      UtcTime: sysmonTime(opts.retrievedAt, ordinal),
      Image: "",
      CommandLine: o.command,
      _source: source,
      _label: "attack",
      _technique: tdo.techniques[0] ?? null,
      _synthetic: true,
      _tdo: tdo.id,
    };
    basis["UtcTime"] = "synthetic";
    basis["CommandLine"] = "report";
    e.Computer = "INTEL-SIM-01";
    basis["Computer"] = "synthetic";
    e.ProcessGuid = guid(`${e.id}:proc`);
    e.ProcessId = pid(`${e.id}:proc`);
    basis["ProcessGuid"] = "synthetic";
    basis["ProcessId"] = "synthetic";
    e.User = "INTEL-SIM-01\\sim-user";
    basis["User"] = "synthetic";
    e.LogonId = "0x1a2b3c";
    basis["LogonId"] = "synthetic";
    e.IntegrityLevel = "High";
    basis["IntegrityLevel"] = "synthetic";
    e.CurrentDirectory = "C:\\Windows\\system32\\";
    basis["CurrentDirectory"] = "synthetic";

    const stated = reportImagePath(o.command);
    if (prof) {
      e.Image = prof.image;
      basis["Image"] = "benign-corpus";
    } else if (stated) {
      e.Image = stated;
      basis["Image"] = "report";
    } else {
      e.Image = SYSTEM32 + exe;
      basis["Image"] = "default";
    }
    const t = prof?.template;
    const copy = (f: "OriginalFileName" | "Company" | "Description" | "Product" | "FileVersion" | "Hashes", dflt: string | undefined) => {
      const v = t?.[f];
      if (v !== undefined) {
        e[f] = v;
        basis[f] = "benign-corpus";
      } else if (dflt !== undefined) {
        e[f] = dflt;
        basis[f] = "default";
      }
    };
    copy("OriginalFileName", baseName(e.Image));
    // Sysmon writes "-" for a value it could not read.
    copy("Company", "-");
    copy("Description", "-");
    copy("Product", "-");
    copy("FileVersion", "-");
    copy("Hashes", undefined);

    if (opts.reportParentImage) {
      e.ParentImage = opts.reportParentImage;
      e.ParentCommandLine = opts.reportParentImage;
      basis["ParentImage"] = "report";
      basis["ParentCommandLine"] = "default";
    } else if (prof?.parentImage) {
      e.ParentImage = prof.parentImage;
      e.ParentCommandLine = prof.parentCommandLine ?? prof.parentImage;
      basis["ParentImage"] = "benign-corpus";
      basis["ParentCommandLine"] = prof.parentCommandLine ? "benign-corpus" : "default";
    } else {
      e.ParentImage = "C:\\Windows\\explorer.exe";
      e.ParentCommandLine = "C:\\Windows\\Explorer.EXE";
      basis["ParentImage"] = "default";
      basis["ParentCommandLine"] = "default";
    }
    e.ParentProcessGuid = guid(`${e.id}:parent`);
    e.ParentProcessId = pid(`${e.id}:parent`);
    basis["ParentProcessGuid"] = "synthetic";
    basis["ParentProcessId"] = "synthetic";
    // ParentUser is not logged by Sysmon (data/README.md): left absent.
    e._fieldBasis = basis;
    return e;
  });
}

/** Fields whose value is not stated by the report (the "assumed" ones). */
export function assumedFields(e: ProcEvent): string[] {
  return Object.entries(e._fieldBasis ?? {}).filter(([, b]) => b !== "report").map(([f]) => f).sort();
}
