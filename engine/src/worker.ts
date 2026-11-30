// Web Worker entry. The page posts plain data (events and rule texts); the worker builds the
// context once and streams ImmuneEvents back. Usage from the page:
//   const w = new Worker(new URL("../engine/src/worker.ts", import.meta.url), { type: "module" });
//   w.postMessage({ type: "init", benignTrain, benignHoldout, rules, seed });
//   w.postMessage({ type: "respond", incident, seed });
//   w.onmessage = (m) => { if (m.data.type === "event") animate(m.data.event); };
// Round 2 (additive): the worker remembers the antibody of the last response that produced one.
//   { type: "evaluate", commandLine, reqId?, source?, memory? }  -> { type: "evaluated", reqId, verdict }
//   { type: "respondSecondary", incident, memory?, seed?, policy?, naive? }  -> events, then done (with secondary, memory)
//   { type: "dose", commandLine, reqId?, source?, seed? }  -> evaluated; if the antibody misses, a secondary response to the variant
//   { type: "memory", memory }  -> sets the remembered antibody; replies { type: "memory", memory }
// Round 3 (dose semantics, src/dose.ts):
//   dose: the evaluated verdict carries relation (is it still the attack) and counts (bound by an
//   antibody the gate did not reject). A variant that is no longer the attack is not learned: the
//   reply after evaluated is { type: "not_learned", reqId, reason, relation } and nothing is bred,
//   signed or remembered. A related variant that slips starts a secondary response that learns its
//   evasion class; its done message adds dose: { outcome, evasion, relation, message }.
//   done.memory is set only when the antibody passed the gate's quality checks (a rejected
//   antibody is never handed out as memory).
import { createContext } from "./context.ts";
import { respond, type ImmuneContext, type ResponseSummary } from "./respond.ts";
import { evaluateVariant, memoryFromSummary, qualityPass, respondSecondary, type MemoryAntibody, type SecondarySummary } from "./secondary.ts";
import { respondDose } from "./dose.ts";
import type { ImmuneEvent, ProcEvent } from "./types.ts";

type InitMsg = {
  type: "init";
  benignTrain: ProcEvent[];
  benignHoldout: ProcEvent[];
  rules: { path: string; text: string }[];
  seed?: number;
  policy?: "reported" | "novel";
};
type RespondMsg = { type: "respond"; incident: ProcEvent[]; seed?: number; policy?: "reported" | "novel" };
type EvaluateMsg = { type: "evaluate"; commandLine: string; reqId?: number; source?: ProcEvent; memory?: MemoryAntibody };
type SecondaryMsg = { type: "respondSecondary"; incident: ProcEvent[]; memory?: MemoryAntibody; seed?: number; policy?: "reported" | "novel"; naive?: boolean };
type DoseMsg = { type: "dose"; commandLine: string; reqId?: number; source?: ProcEvent; seed?: number };
type MemoryMsg = { type: "memory"; memory: MemoryAntibody | null };
type InMsg = InitMsg | RespondMsg | EvaluateMsg | SecondaryMsg | DoseMsg | MemoryMsg;

let ctx: ImmuneContext | null = null;
let memory: MemoryAntibody | null = null;
const post = (m: unknown) => (self as unknown as { postMessage(x: unknown): void }).postMessage(m);

function need(): ImmuneContext {
  if (!ctx) throw new Error("send init first");
  return ctx;
}

async function stream(gen: AsyncGenerator<ImmuneEvent, ResponseSummary | SecondarySummary>): Promise<ResponseSummary | SecondarySummary> {
  for (;;) {
    const r = await gen.next();
    if (r.done) return r.value;
    post({ type: "event", event: r.value });
  }
}

async function secondary(incident: ProcEvent[], mem: MemoryAntibody, seed: number | undefined, policy: "reported" | "novel" | undefined, naive: boolean): Promise<void> {
  const c = need();
  const run: ImmuneContext = { ...c, seed: seed ?? c.seed, policy: policy ?? c.policy ?? "reported" };
  const s = (await stream(respondSecondary(mem, incident, run, { naive }))) as SecondarySummary;
  // A matured antibody becomes the memory only when it passed the gate's quality checks.
  if (!naive && s.memory && s.secondary.qualityPass) memory = s.memory;
  post({ type: "done", verdict: s.verdict, reasons: s.reasons, ruleId: s.ruleId, secondary: s.secondary, memory: s.memory });
}

self.addEventListener("message", async (ev: MessageEvent<InMsg>) => {
  const msg = ev.data;
  try {
    if (msg.type === "init") {
      const t0 = performance.now();
      ctx = createContext({ benignTrain: msg.benignTrain, benignHoldout: msg.benignHoldout, rules: msg.rules, seed: msg.seed ?? 1, policy: msg.policy ?? "reported" });
      memory = null;
      post({ type: "ready", ms: Math.round(performance.now() - t0), rules: ctx.ruleset.rules.length, refused: ctx.ruleset.issues.length, threshold: ctx.baseline.threshold });
      return;
    }
    if (msg.type === "respond") {
      const c = need();
      const run: ImmuneContext = { ...c, seed: msg.seed ?? c.seed, policy: msg.policy ?? c.policy ?? "reported" };
      const s = await stream(respond(msg.incident, run));
      // Remembered, and handed out, only if it passed the gate's quality checks (the same rule as secondary responses).
      const m = memoryFromSummary(s);
      const keep = m && qualityPass(s) ? m : null;
      if (keep) memory = keep;
      post({
        type: "done", verdict: s.verdict, reasons: s.reasons, ruleId: s.ruleId, memory: keep,
        // Round 4 (N1): every antigen group bred, and per event which group seeded it and which released rules bind it.
        groups: (s.groups ?? []).map((g) => ({ group: g.group ?? 0, verdict: g.verdict, reasons: g.reasons, ruleId: g.ruleId, seedEventIds: g.seeds.map((e) => e.id) })),
        coverage: s.coverage ?? [],
        uncovered: s.uncovered ?? [],
      });
      return;
    }
    if (msg.type === "memory") {
      memory = msg.memory;
      post({ type: "memory", memory });
      return;
    }
    if (msg.type === "evaluate") {
      const c = need();
      const mem = msg.memory ?? memory;
      if (!mem) throw new Error("no antibody to evaluate against: run a response first or send memory");
      const source = msg.source ?? mem.seeds[0]!;
      const verdict = evaluateVariant(mem, source, msg.commandLine, { ruleset: c.ruleset, baseline: c.baseline });
      post({ type: "evaluated", reqId: msg.reqId ?? null, verdict });
      return;
    }
    if (msg.type === "dose") {
      const c = need();
      const mem = memory;
      if (!mem) throw new Error("no antibody to evaluate against: run a response first or send memory");
      const source = msg.source ?? mem.seeds[0]!;
      const run: ImmuneContext = { ...c, seed: msg.seed ?? c.seed, policy: c.policy ?? "reported" };
      const gen = respondDose(mem, source, msg.commandLine, run, { onEvaluated: (verdict) => post({ type: "evaluated", reqId: msg.reqId ?? null, verdict }) });
      for (;;) {
        const r = await gen.next();
        if (r.done) {
          const o = r.value;
          if (o.summary === null) {
            if (o.outcome === "unrelated") post({ type: "not_learned", reqId: msg.reqId ?? null, reason: o.message, relation: o.relation });
          } else {
            const s = o.summary;
            if (o.memory) memory = o.memory;
            post({ type: "done", verdict: s.verdict, reasons: s.reasons, ruleId: s.ruleId, secondary: s.secondary, memory: o.memory, dose: { outcome: o.outcome, evasion: o.evasion, relation: o.relation, message: o.message } });
          }
          return;
        }
        post({ type: "event", event: r.value });
      }
    }
    if (msg.type === "respondSecondary") {
      const mem = msg.memory ?? memory;
      if (!mem) throw new Error("no memory antibody: run a response first or send memory");
      await secondary(msg.incident, mem, msg.seed, msg.policy, msg.naive === true);
    }
  } catch (e) {
    post({ type: "error", message: (e as Error).message });
  }
});
