// The real engine, in a Web Worker, through its public API (engine/src/index.ts): SigmaHQ compiled by the
// engine, a baseline fitted on normal activity, respond() streaming every ImmuneEvent, rings promoted by the
// engine's own rules, certificates signed and verified with Ed25519, a hash-chained ledger.
//
// The visitor's dose follows the engine's worker (engine/src/worker.ts): evaluateVariant() on the antibody in
// memory with the engine's relatedness verdict, and a dose is the engine's respondDose(): it refuses to learn
// from anything that is no longer the attack, and otherwise runs the secondary response (respondSecondary)
// that learns the evasion class. An antibody joins memory, and can catch anything on the page, only when the
// gate passed it (verdict shadow). A rejected, known or unrelated result is reported with the engine's words
// and leaves memory as it was.
//
// Keys: the release key never leaves the build machine (CONTRACT.md §5.7). Certificates made in this browser
// are signed with a key generated here for this visit and say so; the certificates signed at build time are
// verified here against the release public key (engine/keys/public.json).

import {
  createContext, respond, evaluateVariant, memoryFromSummary, qualityPass,
  respondDose, doseEvent, relatedness, antibodyCounts,
  scanInjection, mutate, FAMILY_REASONS, loadRuleset,
  generateKeyPair, verifyCertificateDetailed, appendLedger, verifyLedger,
  newRingState, promote, issueApproval,
  type ImmuneContext, type ResponseSummary, type MemoryAntibody, type VariantVerdict, type Relatedness,
  type RingState, type Ruleset, type CompiledRule, type CertificateBody, type Certificate, type CorpusFileRef,
  type ImmuneEvent, type LedgerEntry, type ProcEvent, type WinnerCondition, type MutationFamily, type Atom,
} from '@engine/index.ts';
import { atomGene, compileGene } from '@engine/antigen.ts';
import { canonicalJson, sha256Hex } from '@engine/util/hash.ts';
import facts from 'virtual:engine-facts';

import type { FromWorker, Antibody, IncidentInfo, ReleasedAntibody, Evaluation, DoseOutcome, Epitope, SelfSeen, GroupInfo, Coverage, SelfStatement, RecordingResponse } from './protocol';
import type { DoseOutcome as EngineDoseOutcome } from '@engine/index.ts';
import type { LoadedCorpus } from './corpus';
import type { EngineSession } from './session';

/** The bench's response seed (engine/out/bench.json), so the browser runs the same procedure. */
const RESPONSE_SEED = facts.summary?.seed ?? 1;
/**
 * Where this page's self came from, stated in every certificate the visit signs (engine round 4,
 * ImmuneContext.selfProvenance, written into body.corpus.self). The same facts the engine's CLI states for
 * the full corpus, for the sample this page ships.
 */
const SELF_PROVENANCE =
  "Public lab sample (data/corpus-web/benign.self.sample.jsonl, drawn from the bench's self, data/corpus/benign.train.jsonl; see its manifest), not the deploying organisation's own telemetry. Zero self hits say nothing about that organisation's ordinary software; review canary hits before enforce.";
/**
 * The recording the memory scene responds to whole (engine round 4: every antigen group bred on its own).
 * Chosen because its most novel event cannot anchor a rule while other events of the same recording can;
 * what the page shows is whatever the engine returns for it in this browser.
 */
const RECORDING = /__uac-bypass-fodhelper-eventvwr$/;
/** At most this many epitopes on the attack body (the incident's most foreign antigen atoms). */
const MAX_EPITOPES = 18;

interface Learned extends Antibody {
  rule: CompiledRule;
  ring: RingState;
  body: CertificateBody | null;
  memory: MemoryAntibody;
}

const basename = (p: string) => (p.split(/[\\/]/).pop() || p).toLowerCase();

/**
 * The parts of a certificate body a re-run must reproduce exactly. Volatile by design (the engine says so):
 * the signing time, the measured cost, and the gate's runtime check, which carries a measured time.
 */
function stableBody(body: CertificateBody): unknown {
  const { time: _t, metrics, gate, ...rest } = body;
  const { cost: _c, ...m } = metrics;
  void _t; void _c;
  const checks = gate.checks.map((c) => (c.name === 'runtime' ? { name: c.name, pass: c.pass, threshold: c.threshold } : c));
  const reasons = gate.reasons.filter((r) => !/ms per 100k|runtime/i.test(r));
  return { ...rest, metrics: m, gate: { ...gate, checks, reasons } };
}
function deterministicDigest(body: CertificateBody | null): string {
  return body ? sha256Hex(canonicalJson(stableBody(body))) : '';
}
/** Paths where two bodies differ (for an honest re-run report). */
function diffPaths(a: unknown, b: unknown, prefix = '', out: string[] = []): string[] {
  if (out.length > 12) return out;
  if (JSON.stringify(a) === JSON.stringify(b)) return out;
  if (a && b && typeof a === 'object' && typeof b === 'object' && !Array.isArray(a) && !Array.isArray(b)) {
    const keys = new Set([...Object.keys(a as object), ...Object.keys(b as object)]);
    keys.forEach((k) => diffPaths((a as Record<string, unknown>)[k], (b as Record<string, unknown>)[k], prefix ? `${prefix}.${k}` : k, out));
  } else out.push(prefix || '(root)');
  return out;
}

/**
 * The demo incident. Default: the evasion the engine's bench found (engine/out/bench.json): a
 * behaviour-preserving variant of a real event that SigmaHQ catches, which slipped past every SigmaHQ rule.
 * It is rebuilt here with the engine's own mutate(parent, family, seed), so it is the same event.
 * ?incident=<event id> picks any real attack event instead.
 */
function chooseIncident(c: LoadedCorpus, ruleset: Ruleset, wanted: string | null): { incident: ProcEvent[]; provenance: string; info: IncidentInfo } | null {
  const all: { e: ProcEvent; file: string }[] = [];
  for (const [file, evs] of Object.entries(c.attacks)) for (const e of evs) all.push({ e, file });
  const missed = all.filter((m) => ruleset.matchAll(m.e).length === 0);

  const real = (pick: { e: ProcEvent; file: string }) => ({
    incident: [pick.e],
    provenance: `real event ${pick.e.id} · ${pick.e._source} · one of ${missed.length} attack events here that the SigmaHQ rules miss`,
    info: { kind: 'real' as const, parentId: null, parentKnownBy: 0, parentCommandLine: null, family: null, description: null, reason: null, source: pick.e._source },
  });

  if (wanted) {
    const pick = all.find((m) => m.e.id === wanted);
    if (pick) return real(pick);
  }
  const v = facts.variant;
  if (v) {
    const parent = all.find((m) => m.e.id === v.parentId);
    if (parent) {
      const fam = v.family as MutationFamily;
      const m = mutate(parent.e, fam, v.seed);
      if (m.applicable && ruleset.matchAll(m.event).length === 0) {
        const same = m.event.id === v.eventId ? '' : ' (rebuilt id differs from the bench)';
        return {
          incident: [m.event],
          provenance: `variant ${m.event.id} of real event ${parent.e.id} · family ${fam}, seed ${v.seed} · ${parent.e._source}${same}`,
          info: {
            kind: 'variant',
            parentId: parent.e.id,
            parentKnownBy: ruleset.matchAll(parent.e).length,
            parentCommandLine: parent.e.CommandLine,
            family: fam,
            description: m.description,
            reason: m.reason || FAMILY_REASONS[fam] || null,
            source: parent.e._source,
          },
        };
      }
    }
  }
  const prefer = ['T1197', 'T1562.001', 'T1218.011', 'T1218.010', 'T1105', 'T1490', 'T1047', 'T1053.005'];
  const score = (m: { e: ProcEvent }) => {
    const t = prefer.indexOf(m.e._technique || '');
    const len = m.e.CommandLine.length;
    const direct = basename(m.e.Image) !== 'cmd.exe' ? 0 : 1;
    return (t < 0 ? 50 : t) * 10 + direct * 5 + (len < 30 || len > 180 ? 3 : 0);
  };
  const pick = missed.slice().sort((a, b) => score(a) - score(b) || a.e.id.localeCompare(b.e.id))[0];
  return pick ? real(pick) : null;
}

export async function createRealSession(corpus: LoadedCorpus, post: (m: FromWorker) => void, wanted: string | null = null): Promise<EngineSession | null> {
  post({ type: 'progress', stage: 'Compiling SigmaHQ rules', done: 0, total: 3 });
  const ruleset = loadRuleset(corpus.ruleFiles.map((f) => ({ path: f.name, text: f.yaml })));
  const chosen = chooseIncident(corpus, ruleset, wanted);
  if (!chosen) return null;

  post({ type: 'progress', stage: 'Fitting the baseline on normal activity', done: 1, total: 3 });
  const signing = generateKeyPair();   // this visit's certificate key
  const approver = generateKeyPair();  // this visitor's approval key
  const ledger: LedgerEntry[] = [];
  const files: CorpusFileRef[] = Object.entries(corpus.manifest.files)
    .filter(([n]) => !n.startsWith('attacks/'))
    .map(([name, f]) => ({ name: `data/corpus-web/${name}`, sha256: f.sha256, events: f.events }));
  const ctx: ImmuneContext = createContext({
    seed: RESPONSE_SEED,
    benignTrain: corpus.self,
    benignHoldout: corpus.holdout,
    rules: ruleset,
    signingKey: signing.secretKey,
    corpus: files,
    ledger,
    selfProvenance: SELF_PROVENANCE,
  });
  post({ type: 'progress', stage: 'Ready', done: 3, total: 3 });

  let runNo = 0;
  /** Deployable antibodies only (gate verdict shadow), oldest first; the last one is the antibody in memory. */
  const learned: Learned[] = [];
  let firstDigest = '';
  let firstBody: CertificateBody | null = null;
  const incident = chosen.incident;
  let epitopeTests: CompiledRule[] = [];

  async function stream<S>(gen: AsyncGenerator<ImmuneEvent, S>, run: number, live: boolean): Promise<{ summary: S; events: ImmuneEvent[] }> {
    const events: ImmuneEvent[] = [];
    for (;;) {
      const r = await gen.next();
      if (r.done) return { summary: r.value, events };
      events.push(r.value);
      if (live) post({ type: 'event', run, ev: r.value });
    }
  }

  async function respondTo(events: ProcEvent[], seed: number, live: boolean): Promise<{ summary: ResponseSummary; ms: number; run: number; events: ImmuneEvent[] }> {
    const run = ++runNo;
    const t0 = performance.now();
    const c: ImmuneContext = { ...ctx, seed, ledger: live ? ledger : [] };
    const r = await stream(respond(events, c), run, live);
    return { summary: r.summary, ms: performance.now() - t0, run, events: r.events };
  }

  /** The engine worker's done.groups entry, plus what the page shows of each group. */
  function groupsOf(summary: ResponseSummary): GroupInfo[] {
    return (summary.groups ?? []).map((g) => ({
      group: g.group ?? 0,
      verdict: g.verdict,
      reasons: g.reasons.slice(),
      ruleId: g.ruleId,
      title: g.rule?.title ?? null,
      seedEventIds: g.seeds.map((e) => e.id),
      seedPrograms: g.seeds.map((e) => basename(e.Image)),
      seedLines: g.seeds.map((e) => e.CommandLine),
      signed: g.certificate !== null,
      unsignedReason: g.certificate ? null : g.verdict === 'shadow' ? 'Not signed: no signing key was supplied.' : `Not signed: only rules the gate releases to shadow are signed, and this verdict is ${g.verdict}.`,
    }));
  }
  const coverageOf = (summary: ResponseSummary): Coverage[] => (summary.coverage ?? []).map((c) => ({ eventId: c.eventId, knownBy: c.knownBy.slice(), group: c.group, verdict: c.verdict, boundBy: c.boundBy.slice() }));

  function toAntibody(summary: ResponseSummary, events: ImmuneEvent[], learnedFrom: string, memory: MemoryAntibody, maturedFrom: number | null): Learned | null {
    if (!summary.rule || !summary.ruleId || !summary.yaml || summary.verdict !== 'shadow') return null;
    const win = [...events].reverse().find((e) => e.type === 'winner');
    const cert = summary.certificate;
    const verified = cert ? verifyCertificateDetailed(cert, signing.publicKey).ok : null;
    const body = summary.body;
    let ring = newRingState(summary.ruleId, { sha256: body?.rule.sha256 ?? sha256Hex(summary.yaml), yaml: summary.yaml, certificateSha256: cert?.bodySha256 ?? null });
    ring = promote(ring, { by: 'engine', gateVerdict: 'shadow' }).state;
    return {
      version: learned.length + 1,
      ruleId: summary.ruleId,
      title: summary.rule.title,
      yaml: summary.yaml,
      conditions: (win && win.type === 'winner' ? win.conditions : []) as WinnerCondition[],
      certificate: cert,
      bodySha256: cert?.bodySha256 ?? (body ? sha256Hex(canonicalJson(body)) : ''),
      verified,
      technique: body?.incident.technique ?? null,
      verdict: summary.verdict,
      learnedFrom,
      maturedFrom,
      seeds: summary.seeds.length,
      rule: summary.rule,
      ring,
      body,
      memory,
    };
  }

  /** Canary is promoted by this page for the demo; enforce waits for a human, as the engine requires. */
  function releaseSteps(run: number, ab: Learned) {
    const canary = promote(ab.ring, { by: 'this page (demo: the shadow period is the held-out replay)' });
    ab.ring = canary.state;
    post({ type: 'event', run, ev: { type: 'ring', t: 0, ruleId: ab.ruleId, from: canary.from, to: canary.to, needsHuman: canary.needsHuman } });
    appendLedger(ledger, { kind: 'ring', data: { ruleId: ab.ruleId, from: canary.from, to: canary.to, by: 'site demo' } });
    try {
      promote(ab.ring, { by: 'this page' });
    } catch (e) {
      // the engine refuses enforce without a human approval token: that refusal is the pending step
      post({ type: 'event', run, ev: { type: 'ring', t: 0, ruleId: ab.ruleId, from: 'canary', to: 'enforce', needsHuman: true, pending: (e as Error).message } as ImmuneEvent });
    }
  }

  const postLedger = () => post({ type: 'ledger', entries: ledger.slice(), verified: verifyLedger(ledger) });
  const inMemory = (): Learned | null => learned[learned.length - 1] ?? null;
  const postMemory = () => {
    const m = inMemory();
    post({ type: 'memory', memory: m ? { version: m.version, ruleId: m.ruleId, seeds: m.memory.seeds.length, exposures: m.memory.exposures ?? 1 } : null });
  };

  /**
   * The attack body's epitopes: the incident's antigen atoms as the engine extracted them, most foreign
   * first. Each one is compiled with the engine's own atom test, so a variant shows which it still carries.
   */
  /** Pieces of the attack the engine's self check found in normal activity (Atom.selfHits), each with one real example. */
  function selfSeenOf(events: ImmuneEvent[]): SelfSeen[] {
    const ag = events.find((e) => e.type === 'antigen' && ((e as { group?: number }).group ?? 0) === 0);
    if (!ag || ag.type !== 'antigen') return [];
    return ag.atoms
      .filter((a) => a.selfHits > 0 && typeof a.value === 'string' && a.value.length > 0)
      .slice()
      .sort((a, b) => b.selfHits - a.selfHits)
      .slice(0, 3)
      .map((a) => {
        let example: SelfSeen['example'] = null;
        try {
          const rule = compileGene(atomGene(a));
          const e = ctx.self.find((x) => rule.test(x));
          if (e) example = { Image: e.Image, CommandLine: e.CommandLine };
        } catch { /* an atom the evaluator refuses has no example */ }
        return { field: a.field, value: a.value, hits: a.selfHits, total: a.selfTotal, example };
      });
  }

  function postEpitopes(events: ImmuneEvent[]) {
    const ag = events.find((e) => e.type === 'antigen');
    if (!ag || ag.type !== 'antigen') return;
    const kindOf = (a: Atom) => (a.generality === 'instance' ? 2 : a.field === 'ParentImage' || a.field === 'ParentCommandLine' || a.source === 'parent' ? 3 : a.generality === 'identity' || a.source === 'image' || a.source === 'original' ? 1 : 0);
    const atoms = ag.atoms
      .filter((a) => typeof a.value === 'string' && a.value.length > 0)
      .slice()
      .sort((a, b) => (a.selfHits - b.selfHits) || (kindOf(a) - kindOf(b)) || (b.seedHits - a.seedHits) || (a.id < b.id ? -1 : 1))
      .slice(0, MAX_EPITOPES);
    const tests: CompiledRule[] = [];
    const kept: Atom[] = [];
    for (const a of atoms) {
      try {
        tests.push(compileGene(atomGene(a)));
        kept.push(a);
      } catch {
        /* an atom the engine cannot compile is not drawn */
      }
    }
    epitopeTests = tests;
    const out: Epitope[] = kept.map((a) => ({
      id: a.id,
      field: a.field,
      value: a.value,
      kind: kindOf(a),
      rarity: a.selfHits === 0 ? 1 : Math.max(0, 1 - Math.log1p(a.selfHits) / Math.log1p(Math.max(2, a.selfTotal))),
    }));
    post({ type: 'epitopes', atoms: out, present: tests.map((t) => t.test(incident[0])) });
  }

  /**
   * The page's view of the engine's verdict on a command line: evaluateVariant() on the antibody in memory,
   * the engine's relatedness verdict, and which deployed versions catch the event. The event is the engine's
   * doseEvent(): a line that names another program file is a renamed copy (Image changes, OriginalFileName stays).
   */
  function toEvaluation(reqId: number, commandLine: string, verdict: VariantVerdict | null, event: ProcEvent, relation: Relatedness | null, mem: Learned | null): Evaluation {
    const source = incident[0];
    const renamed = event.Image !== source.Image;
    const t0 = performance.now();
    const caughtBy = learned.filter((a) => a.rule.test(event)).map((a) => ({ version: a.version, ruleId: a.ruleId }));
    const missedBy = learned.filter((a) => !a.rule.test(event)).map((a) => a.version);
    // a renamed copy keeps the real program's OriginalFileName: which catches depend on that alone
    const own = { ...event, OriginalFileName: event.Image.slice(event.Image.lastIndexOf('\\') + 1) };
    const ofnDecides = renamed && source.OriginalFileName
      ? learned.filter((a) => a.rule.test(event) && !a.rule.test(own)).map((a) => a.version)
      : [];
    return {
      reqId,
      commandLine,
      memory: mem ? { version: mem.version, ruleId: mem.ruleId } : null,
      bound: verdict?.counts ?? (!!verdict?.bound && !!mem && antibodyCounts(mem.memory)),
      counts: verdict?.counts ?? null,
      related: relation ? relation.related : null,
      relation: relation ? { reason: relation.reason, same: relation.identity.same, source: relation.identity.source, variant: relation.identity.variant, missing: relation.missing.slice(0, 6), renamed: relation.identity.renamed } : null,
      conditions: (verdict?.conditions ?? []).map((c) => ({ field: c.field, text: c.text, bound: c.bound })),
      caughtBy,
      missedBy,
      knownBy: verdict?.knownBy ?? ruleset.matchAll(event),
      injections: verdict?.injections ?? scanInjection(event),
      image: renamed ? event.Image : null,
      originalFileName: renamed ? (source.OriginalFileName ?? null) : null,
      ofnDecides,
      epitopes: epitopeTests.map((t) => t.test(event)),
      ms: Number(((verdict?.ms ?? 0) + (performance.now() - t0)).toFixed(2)),
    };
  }

  function evaluateNow(reqId: number, commandLine: string): Evaluation {
    const source = incident[0];
    const event0 = doseEvent(source, commandLine);
    const image = event0.Image !== source.Image ? event0.Image : undefined;
    const mem = inMemory();
    const verdict = mem ? evaluateVariant(mem.memory, source, commandLine, image !== undefined ? { ruleset, image } : { ruleset }) : null;
    const event = verdict?.event ?? event0;
    return toEvaluation(reqId, commandLine, verdict, event, relatedness(source, event), mem);
  }

  /** Certificates signed at build time with the release key, verified here with the public key. */
  async function loadReleased(base: string) {
    const pub = facts.publicKey;
    if (!pub) return;
    const want = facts.rows.filter((r) => r.verdict === 'shadow' && r.certificate).map((r) => ({ name: r.certificate!, row: r, derived: false }));
    if (facts.variant) want.push({ name: facts.variant.certificate, row: facts.rows.find((r) => r.file === facts.variant!.file)!, derived: true });
    const entries: ReleasedAntibody[] = [];
    for (const w of want) {
      try {
        const r = await fetch(new URL('engine-out/bench/certificates/' + w.name, base).href);
        if (!r.ok) continue;
        const cert = (await r.json()) as Certificate;
        // only release certificates (gate verdict shadow) are listed as antibodies in memory
        if (cert.body.gate.verdict !== 'shadow') continue;
        const v = verifyCertificateDetailed(cert, pub.publicKey);
        const m = cert.body.metrics;
        entries.push({
          file: w.name.replace(/\.json$/, ''),
          technique: cert.body.incident.technique,
          program: w.row?.seedProgram ?? null,
          verdict: cert.body.gate.verdict,
          ruleId: cert.body.rule.id,
          title: cert.body.rule.title,
          yaml: cert.body.rule.yaml,
          keyId: cert.keyId,
          bodySha256: cert.bodySha256,
          verified: v.ok,
          reason: v.reason,
          variants: m ? { tested: m.mutants.all.tested, caught: m.mutants.all.caught } : null,
          holdout: m ? { hits: m.holdout.hits, events: m.holdout.events, upper95: m.holdout.upper95 } : null,
          derived: w.derived,
          self: selfOf(cert.body),
        });
      } catch {
        /* a missing certificate is left out, never faked */
      }
    }
    post({ type: 'released', entries, keyId: pub.keyId });
  }

  const session: EngineSession = {
    kind: 'real',
    rules: ruleset.rules.length,
    rulesSkipped: ruleset.issues.length,
    incident,
    provenance: chosen.provenance,
    info: chosen.info,

    async run() {
      const r = await respondTo(incident, RESPONSE_SEED, true);
      firstDigest = deterministicDigest(r.summary.body);
      firstBody = r.summary.body;
      postEpitopes(r.events);
      // as the engine worker: memory is kept, and handed out, only when the antibody passed the gate's quality checks
      const passed = qualityPass(r.summary);
      const mem = r.summary.verdict === 'shadow' && passed ? memoryFromSummary(r.summary) : null;
      const ab = mem ? toAntibody(r.summary, r.events, 'the incident', mem, null) : null;
      if (ab) {
        learned.push(ab);
        releaseSteps(r.run, ab);
      }
      // the top-level verdict is group 0's; every group bred, and per event its coverage, as the engine worker's done
      post({
        type: 'run-done', run: r.run, ms: Math.round(r.ms), antibody: ab ? strip(ab) : null, verdict: r.summary.verdict, reasons: r.summary.reasons,
        groups: groupsOf(r.summary), coverage: coverageOf(r.summary), uncovered: (r.summary.uncovered ?? []).slice(), qualityPass: passed,
        selfSeen: selfSeenOf(r.events),
      });
      postMemory();
      postLedger();
    },

    async released(base: string) {
      await loadReleased(base);
    },

    memory() {
      postMemory();
    },

    async evaluate(reqId, commandLine) {
      post({ type: 'evaluated', result: evaluateNow(reqId, commandLine) });
    },

    async dose(reqId, commandLine) {
      const t0 = performance.now();
      const base: DoseOutcome = {
        reqId, commandLine, kind: 'response', outcome: null, run: null, verdict: null, reasons: [], related: null, message: '', evasion: null, ofClass: null,
        antibody: null, fromVisitor: false, dosed: null, ofVisitor: null, slip: null, matured: null, ms: 0,
      };
      const mem = inMemory();
      if (!mem) {
        post({ type: 'evaluated', result: evaluateNow(reqId, commandLine) });
        post({ type: 'dose-done', outcome: { ...base, kind: 'none', ms: Math.round(performance.now() - t0) } });
        return;
      }
      // the engine's dose: evaluate, refuse what is no longer the attack, else learn the evasion class
      const run = ++runNo;
      const c: ImmuneContext = { ...ctx, seed: RESPONSE_SEED, ledger };
      let event: ProcEvent | null = null;
      const gen = respondDose(mem.memory, incident[0], commandLine, c, {
        onEvaluated: (v) => {
          event = v.event;
          post({ type: 'evaluated', result: toEvaluation(reqId, commandLine, v, v.event, v.relation ?? relatedness(incident[0], v.event), mem) });
        },
      });
      const events: ImmuneEvent[] = [];
      let o: EngineDoseOutcome;
      for (;;) {
        const r = await gen.next();
        if (r.done) { o = r.value; break; }
        events.push(r.value);
        post({ type: 'event', run, ev: r.value });
      }
      const ev = (event ?? o.verdict.event) as ProcEvent;
      const outcome: DoseOutcome = { ...base, outcome: o.outcome, related: o.relation.related, message: o.message };
      if (o.outcome === 'bound') {
        post({ type: 'dose-done', outcome: { ...outcome, kind: 'caught', ms: Math.round(performance.now() - t0) } });
        return;
      }
      if (o.outcome === 'unrelated' || !o.summary) {
        post({ type: 'dose-done', outcome: { ...outcome, kind: 'unrelated', reasons: [o.relation.reason], ms: Math.round(performance.now() - t0) } });
        postLedger();
        return;
      }
      const s = o.summary;
      const fromVisitor = s.seeds.some((x) => x.id === ev.id);
      const ab = o.outcome === 'learned' && o.memory ? toAntibody(s, events, fromVisitor ? 'your dose' : 'the incident', o.memory, mem.version) : null;
      if (ab) {
        learned.push(ab);
        releaseSteps(run, ab);
      }
      // what was measured: the certificate's fresh variants (every seed), those of the learned class, those made from the visitor's
      const outcomes = s.mutantOutcomes ?? [];
      const families = (s.secondary.learnedFamilies ?? []) as string[];
      const ofClass = families.length ? outcomes.filter((x) => families.includes(x.family)) : [];
      const mine = outcomes.filter((x) => x.parentId === ev.id);
      // one fresh variant that still slips past the antibody now in memory: of the learned class first, then made from the visitor's
      const now = inMemory();
      let slip: DoseOutcome['slip'] = null;
      if (ab && now && s.mutantsB) {
        const fresh = s.mutantsB.mutants.filter((m) => m.applicable && !now.rule.test(m.event));
        const pick = fresh.find((m) => families.includes(m.family)) ?? fresh.find((m) => m.parentId === ev.id) ?? fresh[0];
        if (pick) slip = { commandLine: pick.event.CommandLine, family: pick.family, description: pick.description, fromVisitor: pick.parentId === ev.id, sigmahq: ruleset.matchAll(pick.event).length };
      }
      const matured = events.find((e) => e.type === 'memory_matured');
      post({
        type: 'dose-done',
        outcome: {
          ...outcome,
          run,
          verdict: s.verdict,
          reasons: s.reasons,
          antibody: ab ? strip(ab) : null,
          fromVisitor,
          evasion: o.evasion ? { classes: [...o.evasion.classes], families, trained: s.secondary.learnedTrainingVariants ?? 0 } : null,
          ofClass: ofClass.length ? { tested: ofClass.length, caught: ofClass.filter((x) => x.caught).length } : null,
          dosed: s.metrics ? { tested: s.metrics.mutants.all.tested, caught: s.metrics.mutants.all.caught } : null,
          ofVisitor: mine.length ? { tested: mine.length, caught: mine.filter((x) => x.caught).length } : null,
          slip,
          matured: matured && matured.type === 'memory_matured'
            ? { from: mem.version, generations: matured.generations, born: matured.born, oldSeeds: matured.coveredOld.total, newSeeds: matured.coveredNew.total, fromMemory: matured.fromMemory }
            : null,
          ms: Math.round(performance.now() - t0),
        },
      });
      postMemory();
      postLedger();
    },

    async approve(ruleId, time) {
      const ab = learned.find((a) => a.ruleId === ruleId);
      if (!ab) return;
      const now = new Date(time);
      const token = issueApproval(approver.secretKey, {
        approver: 'the visitor, in this browser',
        ticket: `web-${now.toISOString().slice(0, 19)}`,
        ruleId,
        ruleSha256: ab.ring.current.sha256,
        ring: 'enforce',
        issuedAt: now.toISOString(),
        expiresAt: new Date(now.getTime() + 3600_000).toISOString(),
      });
      const t = promote(ab.ring, { by: 'visitor', approval: token, trustedApprovers: [approver.publicKey], now });
      ab.ring = t.state;
      post({ type: 'event', run: 0, ev: { type: 'ring', t: 0, ruleId, from: t.from, to: t.to, needsHuman: false } });
      appendLedger(ledger, { kind: 'approval', data: { ruleId, ruleSha256: token.ruleSha256, ring: 'enforce', approver: token.approver, ticket: token.ticket, approverKey: token.approverKey, signature: token.signature }, time: now.toISOString() });
      postLedger();
    },

    async rollback(ruleId, time) {
      const ab = learned.find((a) => a.ruleId === ruleId);
      if (!ab) return;
      // the service's semantics (server/src/service.ts rollback, README "Pin, pause, roll back"): one ring
      // back, and from shadow the rule is retired. The engine's own rollback() steps back a version instead.
      const back: Record<string, RingState['ring']> = { enforce: 'canary', canary: 'shadow', shadow: 'retired' };
      const from = ab.ring.ring;
      const to = back[from];
      if (!to) return;
      ab.ring = { ...ab.ring, ring: to, history: [...ab.ring.history, { at: time, from, to, sha256: ab.ring.current.sha256, by: 'visitor', reason: to === 'retired' ? 'rolled back from shadow: retired' : `rolled back one ring, from ${from} to ${to}` }] };
      const t = { from, to };
      post({ type: 'event', run: 0, ev: { type: 'ring', t: 0, ruleId, from: t.from, to: t.to, needsHuman: false } });
      appendLedger(ledger, { kind: 'rollback', data: { ruleId, from: t.from, to: t.to, by: 'visitor' }, time });
      postLedger();
    },

    async recording() {
      const file = Object.keys(corpus.attacks).find((k) => RECORDING.test(k));
      const evs = file ? corpus.attacks[file] : null;
      if (!file || !evs || !evs.length) return;
      const t0 = performance.now();
      // a response of its own, outside the visit's ledger and memory: nothing here is learned by the page
      const r = await stream(respond(evs, { ...ctx, seed: RESPONSE_SEED, ledger: [] }), 0, false);
      const s = r.summary;
      const result: RecordingResponse = {
        file,
        technique: evs[0]._technique ?? null,
        events: evs.length,
        groups: groupsOf(s),
        skipped: (s.skippedGroups ?? []).map((k) => ({ group: k.group, eventIds: k.eventIds.slice(), boundBy: k.boundBy.slice() })),
        coverage: coverageOf(s),
        uncovered: (s.uncovered ?? []).slice(),
        ms: Math.round(performance.now() - t0),
      };
      post({ type: 'recording-done', result });
    },

    async rerun() {
      const r = await respondTo(incident, RESPONSE_SEED, false);
      const d = deterministicDigest(r.summary.body);
      const cert = r.summary.certificate;
      const volatile = firstBody && r.summary.body ? diffPaths(firstBody, r.summary.body) : [];
      post({
        type: 'rerun-done',
        ms: Math.round(r.ms),
        bodySha256: d,
        same: d === firstDigest && d !== '',
        signatureOk: cert ? verifyCertificateDetailed(cert, signing.publicKey).ok : null,
        differs: volatile,
      });
    },
  };
  return session;
}

function selfOf(body: CertificateBody | null | undefined): SelfStatement | null {
  const s = body?.corpus.self;
  return s ? { events: s.events, sources: s.sources.map((x) => ({ source: x.source, events: x.events })), provenance: s.provenance } : null;
}

/** What crosses back to the page: no compiled functions, no ring internals. */
function strip(a: Learned): Antibody {
  return {
    version: a.version, ruleId: a.ruleId, title: a.title, yaml: a.yaml, conditions: a.conditions,
    certificate: a.certificate, bodySha256: a.bodySha256, verified: a.verified, technique: a.technique,
    verdict: a.verdict, learnedFrom: a.learnedFrom, maturedFrom: a.maturedFrom, seeds: a.seeds,
  };
}
