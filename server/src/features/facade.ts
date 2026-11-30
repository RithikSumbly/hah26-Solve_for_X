/**
 * The narrow door from a feature to the core's writes and heavy reads. No method here approves, promotes, restores or
 * changes a ring: the two-person rule stays inside the core's own routes.
 */
import type { Principal } from "../auth.ts";
import { FTS_COLUMNS, hasFts } from "../db.ts";
import type { CertifyResult } from "../certify-job.ts";
import type { Certificate, ProcEvent } from "../engine-adapter.ts";
import { necessaryCondition, scanHistory, type Need, type ScanResult } from "../retrohunt.ts";
import { Service, ServiceError } from "../service.ts";

export interface ScanRange {
  /** Only events with seq above this (default 0). */
  fromSeq?: number;
  /** Only events with seq up to this (default: the newest stored event now). */
  toSeq?: number;
  /** Only events whose Computer is one of these (case-insensitive). */
  hostFilter?: string[];
  /** At most this many event ids returned (default 1,000, at most 5,000); `hits` still counts them all. */
  limit?: number;
}

export interface ScanSummary {
  through_seq: number;
  from_seq: number;
  prefilter: { mode: "fts" | "full"; reason: string; phrases: number };
  events_scanned: number;
  candidates: number;
  hits: number;
  by_disposition: Record<string, number>;
  hit_event_ids: string[];
  truncated: boolean;
  samples: ScanResult["samples"];
  coverage: ScanResult["coverage"];
}

export class ServiceFacade {
  // A native private field: a feature holding the facade cannot reach the service through it.
  readonly #svc: Service;
  constructor(svc: Service) {
    this.#svc = svc;
  }

  /** `POST /v1/responses`: stored events become one response. Same limits, ledgered by the core. */
  openResponse(eventIds: string[], p: Principal, reason: string, requestId: string): Promise<Record<string, unknown>> {
    return this.#svc.report(p, { event_ids: eventIds, reason }, requestId);
  }

  /**
   * Intel import: puts a rule whose certificate was made elsewhere into shadow, nowhere else. The core verifies the certificate with
   * its own key ring, binds it to the rule text, records the provenance in the `rule.created` ledger entry, seals the state and
   * queues the retrohunt on birth. Call it inside your own transaction. It cannot approve, promote or change a ring.
   */
  importCertifiedRule(cert: Certificate, yaml: string, p: Principal, provenance: string, requestId: string): { rule_id: string; created: boolean } {
    return this.#svc.importCertified(cert, yaml, p, provenance, requestId);
  }

  /**
   * Runs the engine's certification of a proposed Sigma rule (negative selection against self, the experiment on the benign holdout,
   * the gate, the certificate) inside the sandboxed response worker that holds the service's certificate-only key. The certificate
   * comes out signed like every other. `seeds` are the events the rule must catch; with `discover`, events it catches among the lab's
   * attack recordings and `candidates` are added. Gates are the engine's own and are never relaxed. It does not store anything.
   */
  async certifyProposedRule(yaml: string, seeds: ProcEvent[], options: { discover?: boolean; candidates?: ProcEvent[]; seed?: number; budgetMs?: number } = {}): Promise<CertifyResult> {
    const pool = this.#svc.responses;
    if (!pool || !pool.ready) throw new ServiceError(503, "not_ready", "Not ready. The certification worker is not running.", 5);
    return pool.certify({ yaml, required: seeds, candidates: options.candidates ?? [], discover: options.discover ?? false, seed: options.seed ?? 1 }, { ...(options.budgetMs ? { budgetMs: options.budgetMs } : {}) });
  }

  /** The ADS (Alerting and Detection Strategy) document of each rule, from the engine's own toADS. A rule it cannot write is null. */
  adsDocuments(items: { id: string; yaml: string; certificate: unknown }[]): Record<string, string | null> {
    const engine = this.#svc.engine;
    if (!engine) throw new ServiceError(503, "not_ready", "Not ready. The engine is not loaded.", 5);
    const out: Record<string, string | null> = {};
    for (const it of items.slice(0, 2000)) {
      try { out[it.id] = engine.toADS(it.yaml, it.certificate as Certificate); } catch { out[it.id] = null; }
    }
    return out;
  }

  /** The engine's own `projectBaseRate` (95% upper bound on false alerts per day). Throws RangeError on bad input, as the engine does. */
  projectBaseRate(hits: number, events: number, eventsPerDay: number): { eventsPerDay: number; falseAlertsPerDayUpper: number | null; upper95: number | null; upper95Method: string } {
    const f = this.#svc.engine?.projectBaseRate;
    if (!f) throw new ServiceError(503, "not_ready", "Not ready. The engine is not loaded.", 5);
    return f(hits, events, eventsPerDay);
  }

  /** True when a stored ledger row is an entry this deployment wrote: its hash recomputes and its own signature verifies with the ledger's keys. False with no ledger. */
  ledgerEntryAuthentic(json: string, sig: string | null): boolean {
    const l = this.#svc.ledger;
    return !!l && l.authentic(json, sig) !== null;
  }

  /** One rule as `GET /v1/rules/:id` shows it: ring, whether its certificate verifies and covers the rule text, hits, retrohunt. */
  ruleView(id: string, role?: string): Record<string, unknown> {
    const s = this.#svc;
    const r = s.getRule(id);
    const v = s.engine && s.keys ? s.verifyRule(r) : { ok: false, reason: "not ready", cert: s.certificateOf(r) };
    return { ...s.ruleView(r, { ...(role ? { role } : {}) }), certificate: v.cert, certificate_verified: v.ok, certificate_check: v.reason };
  }

  /** Stored events by id (newest row per id), with their disposition. */
  eventsByIds(ids: string[]): { seq: number; id: string; received_at: string; disposition: string; response_id: string | null; event: ProcEvent }[] {
    const out: { seq: number; id: string; received_at: string; disposition: string; response_id: string | null; event: ProcEvent }[] = [];
    const q = this.#svc.db.prepare("SELECT seq, id, received_at, disposition, response_id, json FROM events WHERE id=? ORDER BY seq DESC LIMIT 1");
    for (const id of [...new Set(ids)].slice(0, 500)) {
      const r = q.get(id) as { seq: number; id: string; received_at: string; disposition: string; response_id: string | null; json: string } | undefined;
      if (!r) continue;
      let event: ProcEvent;
      try { event = JSON.parse(r.json) as ProcEvent; } catch { continue; }
      out.push({ seq: r.seq, id: r.id, received_at: r.received_at, disposition: r.disposition, response_id: r.response_id, event });
    }
    return out;
  }

  /** The existing rule's hits over history, without storing a run (the retrohunt scan loop minus the run row). */
  async scanRule(ref: string, range: ScanRange = {}): Promise<ScanSummary> {
    const row = this.#svc.db.prepare("SELECT yaml FROM rules WHERE id=?").get(ref) as { yaml: string } | undefined;
    if (!row && !ref.includes("\n")) throw new ServiceError(404, "not_found", "No such rule.");
    return this.scanSigma(row ? row.yaml : ref, range);
  }

  /**
   * A Sigma rule's hits over stored history. Exact: the FTS5 trigram index only narrows candidates, and the engine's compiled
   * rule confirms each one. Fails closed like a retrohunt: a row that cannot be read or a matcher that throws makes the scan
   * incomplete, and an incomplete scan is refused (409 `scan_incomplete`), never reported as a smaller number.
   */
  async scanSigma(yaml: string, range: ScanRange = {}): Promise<ScanSummary> {
    const s = this.#svc;
    const engine = s.engine;
    if (!engine) throw new ServiceError(503, "not_ready", "Not ready. The engine is not loaded.", 5);
    let test: (e: ProcEvent) => boolean;
    let need: Need;
    try {
      const parsed = engine.parseSigma(yaml);
      test = engine.compile(parsed);
      need = necessaryCondition(parsed);
    } catch (err) {
      throw new ServiceError(400, "rule_invalid", `Rejected. The rule does not compile: ${(err as Error).message.split("\n")[0]}`);
    }
    const hosts = range.hostFilter?.length ? new Set(range.hostFilter.map((h) => h.trim().toLowerCase())) : null;
    const guarded = hosts ? (e: ProcEvent) => typeof e.Computer === "string" && hosts.has(e.Computer.trim().toLowerCase()) && test(e) : test;
    const newest = (s.db.prepare("SELECT COALESCE(MAX(seq),0) m FROM events").get() as { m: number }).m;
    const through = Math.min(range.toSeq ?? newest, newest);
    const from = Math.max(0, range.fromSeq ?? 0);
    const res = await scanHistory({
      db: s.db, test: guarded, need, throughSeq: through, fromSeq: from, indexedThrough: s.retro.index.indexedThrough(), collect: true,
      yieldNow: () => new Promise<void>((r) => setImmediate(r)),
    });
    if (!res.coverage.complete) {
      throw new ServiceError(409, "scan_incomplete", `Not answered. The scan could not check every event (${res.coverage.skipped.unparsable} unreadable, ${res.coverage.errors.matcher} matcher errors), so no count is given.`);
    }
    const cap = Math.min(Math.max(1, range.limit ?? 1000), 5000);
    const seqs = (res.hit_seqs ?? []).slice(0, cap);
    const ids: string[] = [];
    const q = s.db.prepare("SELECT id FROM events WHERE seq=?");
    for (const sq of seqs) {
      const r = q.get(sq) as { id: string } | undefined;
      if (r) ids.push(r.id);
    }
    return {
      through_seq: through, from_seq: from, prefilter: { mode: res.prefilter.mode, reason: res.prefilter.reason, phrases: res.prefilter.phrases },
      events_scanned: res.events_scanned, candidates: res.candidates, hits: res.hits, by_disposition: res.by_disposition,
      hit_event_ids: ids, truncated: res.hits > ids.length, samples: res.samples, coverage: res.coverage,
    };
  }

  /**
   * Event seqs whose indexed fields contain every term (substring, case-folded as the engine folds). A PREFILTER: it can include
   * events a rule would not match, and it covers only events indexed so far (`indexed_through`). Callers confirm with the engine.
   */
  ftsCandidates(columns: string[], terms: string[], range: { fromSeq?: number; toSeq?: number; limit?: number } = {}): { available: boolean; indexed_through: number; seqs: number[] } {
    const db = this.#svc.db;
    const cols = columns.filter((c): c is (typeof FTS_COLUMNS)[number] => (FTS_COLUMNS as readonly string[]).includes(c));
    if (!cols.length || cols.length !== columns.length) throw new ServiceError(400, "rejected", `Rejected. Columns are ${FTS_COLUMNS.join(", ")}.`);
    const clean = terms.map((t) => t.toLowerCase());
    if (!clean.length || clean.length > 20 || clean.some((t) => [...t].length < 3 || t.length > 200)) throw new ServiceError(400, "rejected", "Rejected. Give 1 to 20 terms of 3 to 200 characters.");
    const indexed = this.#svc.retro.index.indexedThrough();
    if (!hasFts(db)) return { available: false, indexed_through: 0, seqs: [] };
    const phrase = clean.map((t) => `"${t.replace(/"/g, '""')}"`).join(" AND ");
    const query = `{${cols.join(" ")}} : (${phrase})`;
    const limit = Math.min(Math.max(1, range.limit ?? 1000), 10_000);
    const rows = db.prepare("SELECT rowid FROM events_fts WHERE events_fts MATCH ? AND rowid > ? AND rowid <= ? ORDER BY rowid LIMIT ?")
      .all(query, range.fromSeq ?? 0, Math.min(range.toSeq ?? indexed, indexed), limit) as { rowid: number }[];
    return { available: true, indexed_through: indexed, seqs: rows.map((r) => r.rowid) };
  }

  /** True when a webhook address and secret are configured. */
  get webhookEnabled(): boolean {
    return this.#svc.webhooks.enabled;
  }

  /**
   * Queues one outbound notification in the caller's transaction (signed and retried like the core's). The kind must start with
   * `<feature>.` so a feature cannot send a core kind. Returns the delivery id, or null when no webhook is configured.
   */
  notify(feature: string, kind: string, data: Record<string, unknown>): string | null {
    if (!kind.startsWith(`${feature}.`)) throw new Error(`A notification from ${feature} must be a kind starting ${feature}.`);
    return this.#svc.webhooks.enqueue(kind, data);
  }
}
