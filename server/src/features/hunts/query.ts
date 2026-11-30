/**
 * Event search over stored events. Every user value is a bound parameter; column and JSON paths come from the fixed table
 * below, never from the request. The FTS5 trigram index (through the facade) only narrows candidates: every candidate is
 * confirmed against the stored event with SQL, so the index never decides a match. A search is bounded three ways (a time
 * range, a scan cap in rows, a deadline) and says when a bound stopped it: never a silent partial answer.
 */
import { ServiceError, type FeatureDb, type ServiceFacade } from "../runtime.ts";

export interface FieldDef { label: string; path?: string; column?: "disposition"; fts?: string; cost: "indexed" | "scan" }
/** The searchable fields. `indexed` fields can use the trigram prefilter for a substring of 3 or more characters. */
export const FIELDS: Record<string, FieldDef> = {
  host: { label: "Host (Computer)", path: "Computer", cost: "scan" },
  user: { label: "User", path: "User", cost: "scan" },
  image: { label: "Image", path: "Image", fts: "image", cost: "indexed" },
  parent: { label: "Parent image", path: "ParentImage", fts: "parentimage", cost: "indexed" },
  command: { label: "Command line", path: "CommandLine", fts: "commandline", cost: "indexed" },
  parent_command: { label: "Parent command line", path: "ParentCommandLine", fts: "parentcommandline", cost: "indexed" },
  integrity: { label: "Integrity level", path: "IntegrityLevel", cost: "scan" },
  disposition: { label: "Disposition", column: "disposition", cost: "scan" },
};
export const FTS_FIELDS = Object.entries(FIELDS).filter(([, d]) => d.fts).map(([k]) => k);
export const FTS_COLS = ["image", "commandline", "parentimage", "parentcommandline", "originalfilename"];
export const MAX_VALUE = 300;

export interface Filters {
  /** Per field: a value, matched as a case-insensitive substring unless the field is in `exact`. */
  values: Record<string, string>;
  exact: string[];
  /** A bare word searched in the five indexed fields (substring, at least 3 characters). */
  text?: string;
}

export interface Limits { maxScan: number; deadlineMs: number; maxRangeDays: number }

export interface Plan { mode: "fts" | "scan"; reason: string }
export interface AggTop { kind: "top"; field: string; n: number }
export interface AggTime { kind: "time"; bucket: "1m" | "5m" | "1h" | "1d" }
export type Agg = AggTop | AggTime;

export interface ExecIn {
  fromSeq: number; // exclusive
  toSeq: number; // inclusive
  filters: Filters;
  order: "desc" | "asc";
  rowCap: number;
  aggs?: Agg[];
  /** Stop as soon as rowCap rows are collected and no aggregation is asked for (a paged search). */
  stopAtCap?: boolean;
  limits: Limits;
}
export interface Row { seq: number; id: string; received_at: string; disposition: string; response_id: string | null; json: string }
export interface ExecOut {
  rows: Row[];
  /** Matches among the scanned events; null when the walk stopped at the row cap before the end. */
  matched: number | null;
  scanned: number;
  truncated: boolean;
  partial_reason: string | null;
  /** Ascending walks: every event up to here was checked (the high-water mark for a hunt). */
  through: number;
  has_more: boolean;
  plan: Plan;
  aggs: { top: Record<string, { value: string; count: number }[]>; missing: Record<string, number>; time: { bucket: string; count: number }[] | null };
}

const CHUNK = 10_000;
const CAND_CHUNK = 1_000;
const FTS_LIMIT = 10_000;
const BUCKET_MS = { "1m": 60_000, "5m": 300_000, "1h": 3_600_000, "1d": 86_400_000 } as const;
export const bucketMs = (b: keyof typeof BUCKET_MS) => BUCKET_MS[b];

const refuse = (m: string) => new ServiceError(400, "rejected", `Rejected. ${m}`);
const exprOf = (f: string): string => {
  const d = FIELDS[f];
  if (!d) throw refuse(`Unknown field ${f}. Fields are ${Object.keys(FIELDS).join(", ")}.`);
  return d.column ? `e.${d.column}` : `json_extract(e.json, '$.${d.path}')`;
};

/** Validates the filters and compiles them to one parameterised WHERE fragment. */
export function compile(f: Filters): { sql: string; params: string[] } {
  const parts: string[] = [];
  const params: string[] = [];
  const exact = new Set(f.exact);
  for (const x of exact) if (!FIELDS[x]) throw refuse(`Unknown field ${x} in exact.`);
  for (const [field, raw] of Object.entries(f.values)) {
    const v = String(raw);
    if (!v.length || [...v].length > MAX_VALUE) throw refuse(`${field} takes 1 to ${MAX_VALUE} characters.`);
    const e = exprOf(field);
    if (exact.has(field)) {
      parts.push(`(${e} = ? OR lower(${e}) = lower(?))`);
      params.push(v, v);
    } else {
      if ([...v].length < 3) throw refuse(`${field} is a substring match and needs at least 3 characters (the index is built from 3-character pieces). Use an exact match for a shorter value.`);
      parts.push(`(instr(lower(${e}), lower(?)) > 0 OR instr(${e}, ?) > 0)`);
      params.push(v, v);
    }
  }
  if (f.text !== undefined) {
    const v = f.text;
    if ([...v].length < 3 || [...v].length > MAX_VALUE) throw refuse(`A bare word needs 3 to ${MAX_VALUE} characters.`);
    const ors = FTS_FIELDS.map((k) => { const e = exprOf(k); params.push(v, v); return `(instr(lower(${e}), lower(?)) > 0 OR instr(${e}, ?) > 0)`; });
    parts.push(`(${ors.join(" OR ")})`);
  }
  return { sql: parts.length ? parts.join(" AND ") : "1", params };
}

/** First seq whose received_at is at or after `iso` (max+1 when none). received_at is monotone in seq. */
export function firstSeqAtOrAfter(db: FeatureDb, iso: string, max: number): number {
  const q = db.prepare("SELECT seq, received_at FROM events WHERE seq >= ? ORDER BY seq LIMIT 1");
  let lo = 1;
  let hi = max + 1;
  while (lo < hi) {
    const mid = Math.floor((lo + hi) / 2);
    const r = q.get(mid) as { seq: number; received_at: string } | undefined;
    if (!r || r.seq >= hi) hi = mid;
    else if (r.received_at >= iso) hi = r.seq <= mid ? mid : r.seq;
    else lo = r.seq + 1;
  }
  return lo;
}

/** Resolves a time range to an exclusive lower and inclusive upper seq, enforcing the range limit. */
export function resolveRange(db: FeatureDb, from: string | undefined, to: string | undefined, limits: Limits): { fromIso: string; toIso: string; fromSeq: number; toSeq: number } {
  const now = Date.now();
  const toMs = to ? Date.parse(to) : now;
  const fromMs = from ? Date.parse(from) : toMs - 86_400_000;
  if (!Number.isFinite(toMs) || !Number.isFinite(fromMs)) throw refuse("from and to must be ISO times.");
  if (fromMs >= toMs) throw refuse("from must be before to.");
  if (toMs - fromMs > limits.maxRangeDays * 86_400_000) throw refuse(`A search covers at most ${limits.maxRangeDays} days. Narrow the range (try the last 24 hours).`);
  const fromIso = new Date(fromMs).toISOString();
  const toIso = new Date(toMs).toISOString();
  const max = (db.prepare("SELECT COALESCE(MAX(seq),0) m FROM events").get() as { m: number }).m;
  const lo = firstSeqAtOrAfter(db, fromIso, max) - 1;
  const hi = firstSeqAtOrAfter(db, new Date(toMs + 1).toISOString(), max) - 1;
  return { fromIso, toIso, fromSeq: lo, toSeq: Math.max(lo, hi) };
}

type Segment = { kind: "range"; lo: number; hi: number } | { kind: "cands"; seqs: number[] };

/** Plans the walk: trigram candidates for the longest indexable value, plus a direct scan of what is not indexed yet. */
function planWalk(facade: ServiceFacade, inp: ExecIn): { segments: Segment[]; plan: Plan } {
  const { fromSeq, toSeq, filters } = inp;
  const cands: { terms: string[]; cols: string[] }[] = [];
  for (const [field, v] of Object.entries(filters.values)) {
    const d = FIELDS[field];
    if (d?.fts && [...v].length >= 3) cands.push({ terms: [v], cols: [d.fts] });
  }
  if (filters.text !== undefined) cands.push({ terms: [filters.text], cols: FTS_COLS });
  const plain = (reason: string): { segments: Segment[]; plan: Plan } => {
    const segs: Segment[] = [];
    if (inp.order === "desc") for (let hi = toSeq; hi > fromSeq; hi -= CHUNK) segs.push({ kind: "range", lo: Math.max(fromSeq, hi - CHUNK), hi });
    else for (let lo = fromSeq; lo < toSeq; lo += CHUNK) segs.push({ kind: "range", lo, hi: Math.min(toSeq, lo + CHUNK) });
    return { segments: segs, plan: { mode: "scan", reason } };
  };
  if (!cands.length) return plain("No filter on an indexed field of 3 or more characters, so the time range is scanned.");
  const best = cands.sort((a, b) => b.terms[0]!.length - a.terms[0]!.length)[0]!;
  const r = facade.ftsCandidates(best.cols, best.terms, { fromSeq, toSeq, limit: FTS_LIMIT });
  if (!r.available) return plain("The trigram index is not available, so the time range is scanned.");
  if (r.seqs.length >= FTS_LIMIT) return plain(`The index returned ${FTS_LIMIT} or more candidates, so the time range is scanned.`);
  const segs: Segment[] = [];
  const indexedTo = Math.min(toSeq, r.indexed_through);
  const sorted = [...r.seqs].sort((a, b) => (inp.order === "desc" ? b - a : a - b));
  const candSegs: Segment[] = [];
  for (let i = 0; i < sorted.length; i += CAND_CHUNK) candSegs.push({ kind: "cands", seqs: sorted.slice(i, i + CAND_CHUNK) });
  const tail: Segment[] = [];
  const tailFrom = Math.max(fromSeq, indexedTo);
  if (toSeq > tailFrom) {
    if (inp.order === "desc") for (let hi = toSeq; hi > tailFrom; hi -= CHUNK) tail.push({ kind: "range", lo: Math.max(tailFrom, hi - CHUNK), hi });
    else for (let lo = tailFrom; lo < toSeq; lo += CHUNK) tail.push({ kind: "range", lo, hi: Math.min(toSeq, lo + CHUNK) });
  }
  segs.push(...(inp.order === "desc" ? [...tail, ...candSegs] : [...candSegs, ...tail]));
  return { segments: segs, plan: { mode: "fts", reason: `Trigram prefilter on ${best.cols.join(", ")} gave ${r.seqs.length} candidates; each was confirmed against the stored event.${toSeq > tailFrom ? " Events not indexed yet were scanned directly." : ""}` } };
}

export async function execute(db: FeatureDb, facade: ServiceFacade, inp: ExecIn): Promise<ExecOut> {
  const w = compile(inp.filters);
  const { segments, plan } = planWalk(facade, inp);
  const started = Date.now();
  const out: ExecOut = { rows: [], matched: 0, scanned: 0, truncated: false, partial_reason: null, through: inp.order === "asc" ? inp.fromSeq : inp.toSeq, has_more: false, plan, aggs: { top: {}, missing: {}, time: null } };
  const tops = (inp.aggs ?? []).filter((a): a is AggTop => a.kind === "top");
  const time = (inp.aggs ?? []).find((a): a is AggTime => a.kind === "time");
  const topMaps = new Map<string, Map<string, number>>(tops.map((a) => [a.field, new Map()]));
  const missing = new Map<string, number>();
  const minutes = new Map<string, number>();
  const cols = "e.seq, e.id, e.received_at, e.disposition, e.response_id, e.json";
  const dir = inp.order === "desc" ? "DESC" : "ASC";
  const needAll = tops.length > 0 || !!time;

  for (const seg of segments) {
    const size = seg.kind === "range" ? seg.hi - seg.lo : seg.seqs.length;
    if (out.scanned > 0 && out.scanned + size > inp.limits.maxScan) {
      out.truncated = true;
      out.partial_reason = `The scan cap of ${inp.limits.maxScan.toLocaleString("en-GB")} rows was reached. Narrow the time range or add a filter on image, parent or command line.`;
      break;
    }
    if (Date.now() - started > inp.limits.deadlineMs) {
      out.truncated = true;
      out.partial_reason = `The ${inp.limits.deadlineMs} ms deadline was reached. Narrow the time range or add a filter on image, parent or command line.`;
      break;
    }
    const scope = seg.kind === "range" ? "e.seq > ? AND e.seq <= ?" : "e.seq IN (SELECT value FROM json_each(?))";
    const sp = seg.kind === "range" ? [seg.lo, seg.hi] : [JSON.stringify(seg.seqs)];
    const where = `${scope} AND ${w.sql}`;
    const args = [...sp, ...w.params] as (string | number)[];
    const c = (db.prepare(`SELECT COUNT(*) c FROM events e WHERE ${where}`).get(...args) as { c: number }).c;
    out.matched = (out.matched ?? 0) + c;
    if (c > 0 && out.rows.length < inp.rowCap) {
      const rows = db.prepare(`SELECT ${cols} FROM events e WHERE ${where} ORDER BY e.seq ${dir} LIMIT ?`).all(...args, inp.rowCap - out.rows.length) as unknown as Row[];
      out.rows.push(...rows);
    }
    if (c > 0) {
      for (const a of tops) {
        const e = exprOf(a.field);
        const g = db.prepare(`SELECT ${e} v, COUNT(*) n FROM events e WHERE ${where} GROUP BY v`).all(...args) as { v: string | null; n: number }[];
        const m = topMaps.get(a.field)!;
        for (const r of g) {
          if (r.v === null || r.v === undefined) missing.set(a.field, (missing.get(a.field) ?? 0) + r.n);
          else m.set(String(r.v), (m.get(String(r.v)) ?? 0) + r.n);
        }
      }
      if (time) {
        const g = db.prepare(`SELECT substr(e.received_at, 1, 16) b, COUNT(*) n FROM events e WHERE ${where} GROUP BY b`).all(...args) as { b: string; n: number }[];
        for (const r of g) minutes.set(r.b, (minutes.get(r.b) ?? 0) + r.n);
      }
    }
    out.scanned += size;
    out.through = seg.kind === "range" ? (inp.order === "asc" ? seg.hi : seg.lo) : seg.seqs[seg.seqs.length - 1]!;
    if (inp.stopAtCap && !needAll && out.rows.length >= inp.rowCap && c > 0 && out.rows.length >= inp.rowCap) { out.matched = null; out.has_more = true; break; }
    await new Promise<void>((r) => setImmediate(r));
  }
  // Ascending walks that checked everything reached the end of the range.
  if (!out.truncated && out.matched !== null) out.through = inp.order === "asc" ? inp.toSeq : inp.fromSeq;
  for (const [f, m] of topMaps) {
    const n = tops.find((a) => a.field === f)!.n;
    out.aggs.top[f] = [...m.entries()].sort((a, b) => b[1] - a[1] || (a[0] < b[0] ? -1 : 1)).slice(0, n).map(([value, count]) => ({ value, count }));
  }
  for (const [f, n] of missing) out.aggs.missing[f] = n;
  if (time) {
    const step = BUCKET_MS[time.bucket];
    const b = new Map<number, number>();
    for (const [m, n] of minutes) {
      const t = Date.parse(`${m}:00.000Z`);
      const k = Math.floor(t / step) * step;
      b.set(k, (b.get(k) ?? 0) + n);
    }
    out.aggs.time = [...b.entries()].sort((a, c) => a[0] - c[0]).map(([k, count]) => ({ bucket: new Date(k).toISOString(), count }));
  }
  return out;
}
