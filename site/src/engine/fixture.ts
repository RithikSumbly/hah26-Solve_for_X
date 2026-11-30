// FIXTURE STREAM. Development only (?fixture=1 on the dev server). Never shipped: the worker imports this
// file behind import.meta.env.DEV, which the production build replaces with false and removes.
// Events and payloads are real corpus events where the shape needs one (the incident, the benign events
// a candidate hit); every number in here is a fixture and is labelled as such on screen.

import type { FromWorker, Antibody } from './protocol';
import type { ImmuneEvent, ProcEvent, ExperimentMetrics, CertificateBody, WinnerCondition, MutationFamily } from './types';
import type { LoadedCorpus } from './corpus';
import type { EngineSession } from './session';

const FAMILIES: MutationFamily[] = ['case', 'caret', 'psparam', 'whitespace', 'pathalias', 'rename', 'argorder', 'encode', 'backtick'];

export function createFixtureSession(corpus: LoadedCorpus, post: (m: FromWorker) => void): EngineSession {
  const key = Object.keys(corpus.attacks).find((k) => /encoded-hidden/.test(k)) || Object.keys(corpus.attacks)[0];
  const incident: ProcEvent[] = (corpus.attacks[key] || []).slice(0, 1);
  const seed = incident[0];
  let run = 0;
  let version = 0;
  const antibodies: Antibody[] = [];
  const conds: WinnerCondition[] = [
    { id: 'c1', field: 'Image', modifiers: ['endswith'], values: ['\\powershell.exe'], any: true, text: 'Image ends with "\\powershell.exe"' },
    { id: 'c2', field: 'CommandLine', modifiers: ['contains', 'windash'], values: ['-EncodedCommand', '-enc '], any: true, text: 'CommandLine contains "-EncodedCommand" or "-enc "' },
    { id: 'c3', field: 'CommandLine', modifiers: ['contains'], values: ['-NonInteractive'], any: true, text: 'CommandLine contains "-NonInteractive"' },
    { id: 'c4', field: 'ParentImage', modifiers: ['endswith'], values: ['\\cmd.exe'], any: true, text: 'ParentImage ends with "\\cmd.exe"' },
  ];
  const yaml = [
    'title: FIXTURE encoded PowerShell launched from cmd',
    'id: 00000000-fixture',
    'status: experimental',
    'logsource:',
    '  category: process_creation',
    '  product: windows',
    'detection:',
    '  selection_img:',
    "    Image|endswith: '\\powershell.exe'",
    '  selection_enc:',
    '    CommandLine|contains|windash:',
    "      - '-EncodedCommand'",
    "      - '-enc '",
    '  selection_flags:',
    "    CommandLine|contains: '-NonInteractive'",
    '  selection_parent:',
    "    ParentImage|endswith: '\\cmd.exe'",
    '  condition: all of selection_*',
    'level: high',
  ].join('\n');

  const metrics = (): ExperimentMetrics => ({
    seedEvents: { total: 1, caught: 1, recall: 1, ids: [seed.id] },
    incidentEvents: { total: 1, caught: 1, recall: 1 },
    mutants: {
      seedSet: 'B',
      perFamily: FAMILIES.map((f, i) => ({ family: f, heldOut: f === 'encode', applicable: true, generated: 8, duplicatesRemoved: 0, tested: 8, caught: i === 2 ? 5 : 8, recall: i === 2 ? 0.625 : 1, sigmahqCaught: 0, sigmahqRecall: 0 })),
      all: { tested: 72, caught: 69, recall: 69 / 72 },
      trainingFamilies: { tested: 64, caught: 61, recall: 61 / 64 },
      heldOutFamily: 'encode',
      heldOut: { tested: 8, caught: 8, recall: 1 },
    },
    holdout: { events: corpus.holdout.length, hits: 0, per10k: 0, upper95: 3 / Math.max(1, corpus.holdout.length), upper95Method: 'rule-of-three', hitIds: [], weighted: { events: corpus.holdout.length, hits: 0, per10k: 0, note: 'fixture' } },
    sigmahq: { rules: corpus.ruleFiles.length, seedsCaught: 0, seedRuleIds: [], mutantsCaught: 0, mutantsTested: 72, mutantRecall: 0, onlyCandidate: 69, onlySigmahq: 0, both: 0, neither: 3, coverageDelta: 69, byLevel: [] },
    cost: { eventsTimed: 10000, repeats: 3, ruleMsPer100k: 4.1, rulesetMsPer100k: 1900, share: 0.002, note: 'fixture' },
    rule: { complexity: 9, genes: 4, values: 5 },
  });

  const emit = (ev: ImmuneEvent) => post({ type: 'event', run, ev });
  const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

  async function respond(learnedFrom: string, extra?: ProcEvent) {
    run++;
    const t0 = performance.now();
    const t = () => Math.round(performance.now() - t0);
    const ev = extra || seed;
    emit({ type: 'detected', t: t(), event: ev, knownBy: [], target: true, novelty: { score: 7.2, threshold: 3.1, novel: true, components: [], reasons: ['FIXTURE: powershell.exe launched by cmd.exe was never seen in normal activity', 'FIXTURE: -EncodedCommand never appears in normal activity'] } });
    await sleep(20);
    emit({ type: 'antigen', t: t(), seedEventIds: [ev.id], atoms: [] });
    const benign = corpus.self.filter((e) => /powershell|cmd\.exe/i.test(e.Image)).slice(0, 6);
    for (let g = 1; g <= 3; g++) {
      for (let i = 0; i < 5; i++) {
        const id = `fx-${run}-${g}-${i}`;
        emit({ type: 'candidate_born', t: t(), id, yaml, parentId: g > 1 ? `fx-${run}-${g - 1}-${i}` : null, proposer: 'immune', operator: g === 1 ? 'combination' : 'point', generation: g });
        if ((i + g) % 3 === 0 && benign.length) {
          const b = benign[(i + g) % benign.length];
          emit({ type: 'candidate_destroyed', t: t(), id, reason: 'self', detail: 'FIXTURE: fired on a benign event', benignEvent: { id: b.id, Image: b.Image, CommandLine: b.CommandLine, ParentImage: b.ParentImage } });
        }
      }
      for (const f of FAMILIES.slice(0, 3)) emit({ type: 'dose_round', t: t(), generation: g, family: f, tested: 8, caught: 6 + g - 1, candidateId: `fx-${run}-${g}-1` });
      emit({ type: 'generation', t: t(), generation: g, survivors: [{ id: `fx-${run}-${g}-1`, fitness: 0.6 + g * 0.1, recall: 0.7 + g * 0.08, complexity: 9 }] });
    }
    version++;
    const ruleId = `fixture-rule-${version}`;
    emit({ type: 'winner', t: t(), id: `fx-${run}-3-1`, ruleId, yaml, conditions: conds, fitness: 0.91 });
    const m = metrics();
    emit({ type: 'experiment', t: t(), metrics: m });
    const body = { schema: 'mithridate.certificate/1', rule: { id: ruleId, title: 'FIXTURE', sha256: 'fixture', yaml }, metrics: m } as unknown as CertificateBody;
    emit({ type: 'certificate', t: t(), certificate: null, unsignedBody: body, bodySha256: 'f1x7u4e0000000000000000000000000000000000000000000000000000000000' });
    emit({ type: 'gate', t: t(), verdict: 'shadow', reasons: ['FIXTURE: all checks passed'], checks: [] });
    emit({ type: 'ring', t: t(), ruleId, from: 'proposed', to: 'shadow', needsHuman: false });
    emit({ type: 'ring', t: t(), ruleId, from: 'shadow', to: 'canary', needsHuman: false });
    emit({ type: 'ring', t: t(), ruleId, from: 'canary', to: 'enforce', needsHuman: true });
    emit({ type: 'bound', t: t(), eventId: ev.id, ruleId, by: 'candidate' });
    const ab: Antibody = { version, ruleId, title: 'FIXTURE antibody', yaml, conditions: conds, certificate: null, bodySha256: 'fixture', verified: null, technique: seed._technique || null, verdict: 'shadow', learnedFrom, maturedFrom: version > 1 ? version - 1 : null, seeds: 1 };
    antibodies.push(ab);
    if (learnedFrom === 'the incident') post({ type: 'run-done', run, ms: t(), antibody: ab, verdict: 'shadow', reasons: ['FIXTURE'], groups: [], coverage: [], uncovered: [], qualityPass: true, selfSeen: [] });
    return ab;
  }

  return {
    kind: 'fixture',
    rules: corpus.ruleFiles.length,
    rulesSkipped: 0,
    incident,
    provenance: `FIXTURE provenance: ${seed?._source} event ${seed?.id}`,
    run: async () => { await respond('the incident'); },
    memory() {
      const a = antibodies[antibodies.length - 1];
      post({ type: 'memory', memory: a ? { version: a.version, ruleId: a.ruleId, seeds: 1, exposures: a.version } : null });
    },
    async evaluate(reqId, commandLine) {
      const caught = /-e(nc|ncodedcommand)?\b/i.test(commandLine);
      const inj = /ignore|instruction|assistant|benign/i.test(commandLine);
      const a = antibodies[antibodies.length - 1];
      post({ type: 'evaluated', result: {
        reqId, commandLine, memory: a ? { version: a.version, ruleId: a.ruleId } : null, bound: caught, counts: caught, related: null, relation: null,
        conditions: conds.map((c) => ({ field: c.field, text: c.text, bound: caught })),
        caughtBy: caught ? antibodies.map((x) => ({ version: x.version, ruleId: x.ruleId })) : [], missedBy: caught ? [] : antibodies.map((x) => x.version),
        knownBy: [], image: null, originalFileName: null, ofnDecides: [], epitopes: [], ms: 0,
        injections: inj ? [{ eventId: 'fixture', field: 'CommandLine', excerpt: commandLine.slice(-60), match: 'fixture', pattern: 'fixture', description: 'FIXTURE instruction-like text', kind: 'instruction' }] : [],
      } });
    },
    async dose(reqId, commandLine) {
      await this.evaluate(reqId, commandLine);
      const r = run + 1;
      const ab = await respond('your dose', { ...seed, id: 'fixture-dose', CommandLine: commandLine });
      post({ type: 'dose-done', outcome: { reqId, commandLine, kind: 'response', outcome: 'learned', run: r, verdict: 'shadow', reasons: ['FIXTURE'], related: null, message: 'FIXTURE', evasion: null, ofClass: null, antibody: ab, fromVisitor: true, dosed: null, ofVisitor: null, slip: null, matured: null, ms: 0 } });
    },
    async approve(ruleId) {
      post({ type: 'ledger', entries: [{ seq: 1, time: new Date().toISOString(), kind: 'approve', data: { ruleId }, prevHash: '0', hash: 'fixture' }], verified: true });
    },
    async rollback() { /* fixture */ },
    async rerun() {
      post({ type: 'rerun-done', ms: 12, bodySha256: 'fixture', same: true, signatureOk: null, differs: [] });
    },
  };
}
