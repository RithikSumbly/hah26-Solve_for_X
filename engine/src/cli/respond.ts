// respond --incident <jsonl> [--seed N] [--policy reported|novel] [--out <dir>] [--ledger <path>] [--quiet]
// Prints ImmuneEvents as JSON lines on stdout; writes the certificate, rule and ADS document.
// The hash-chained ledger is written only when --ledger names a file: the response's entries
// (detected, winner, certificate, gate, ring) are appended to it after its chain verifies.
// Without --ledger no ledger file is read or changed.
import { mkdirSync, writeFileSync } from "node:fs";
import { basename, join } from "node:path";
import { toADS } from "../cert/ads.ts";
import { createContext } from "../context.ts";
import { modelProposer, selectModelProvider } from "../proposers/model.ts";
import { immuneProposer } from "../proposers/immune.ts";
import { respond } from "../respond.ts";
import type { Proposer } from "../proposers/types.ts";
import { fmtPct } from "../util/text.ts";
import { LAB_SELF_PROVENANCE, loadCorpus, loadSigningKey, OUT_DIR, readLedger, writeLedger } from "./corpus.ts";
import type { LedgerEntry } from "../types.ts";
import { ROOT_DIR, flagStr, readJsonl, sha256File } from "./io.ts";

export async function runRespond(flags: Record<string, string | true>): Promise<number> {
  const incidentPath = flagStr(flags, "incident");
  if (!incidentPath) {
    console.error("usage: respond --incident <jsonl> [--seed N] [--policy reported|novel] [--out <dir>] [--ledger <path>] [--quiet]");
    return 2;
  }
  const seed = Number(flagStr(flags, "seed", "1"));
  const policy = (flagStr(flags, "policy", "reported") as "reported" | "novel");
  const outDir = flagStr(flags, "out", OUT_DIR)!;
  const quiet = flags["quiet"] === true;
  const t0 = performance.now();
  const corpus = loadCorpus({ train: flagStr(flags, "train"), holdout: flagStr(flags, "holdout"), rules: flagStr(flags, "rules") });
  const incident = readJsonl(incidentPath);
  const signingKey = loadSigningKey();
  if (!signingKey) console.error("No signing key in notes/private/; run keygen. The certificate body will be computed but unsigned.");
  const proposers: Proposer[] = [immuneProposer()];
  const provider = selectModelProvider(process.env);
  if (provider) {
    proposers.push(modelProposer(provider, (r) => console.error(`model proposal rejected: ${r.reason}`)));
    console.error(`Model proposer configured: ${provider.id}. Its proposals are validated against the incident before use.`);
  }
  if (flags["ledger"] === true) {
    console.error("--ledger needs a file path, for example --ledger out/ledger.jsonl");
    return 2;
  }
  const ledgerPath = flagStr(flags, "ledger");
  const ledger: LedgerEntry[] | undefined = ledgerPath ? readLedger(ledgerPath) : undefined;
  const ctx = createContext({
    seed,
    benignTrain: corpus.train,
    benignHoldout: corpus.holdout,
    rules: corpus.ruleset,
    signingKey,
    corpus: [...corpus.refs, { name: `incident ${basename(incidentPath)}`, sha256: sha256File(incidentPath), events: incident.length }],
    proposers,
    policy,
    selfProvenance: LAB_SELF_PROVENANCE,
    ...(ledger ? { ledger } : {}),
  });
  const tCtx = performance.now() - t0;
  const gen = respond(incident, ctx);
  let summary;
  for (;;) {
    const r = await gen.next();
    if (r.done) {
      summary = r.value;
      break;
    }
    if (!quiet) process.stdout.write(JSON.stringify(r.value) + "\n");
  }
  const tTotal = performance.now() - t0;
  if (ledger && ledgerPath) {
    writeLedger(ledger, ledgerPath);
    console.error(`ledger: appended to ${ledgerPath} (${ledger.length} entries, chain verified before writing)`);
  }
  console.error(`context ${Math.round(tCtx)} ms (baseline, ruleset compile), response ${Math.round(tTotal - tCtx)} ms`);
  const groups = summary.groups ?? [summary];
  // Round 4 (N1): every antigen group bred gets its own rule and certificate files.
  for (const g of groups) {
    const label = groups.length > 1 ? `group ${(g.group ?? 0) + 1} of ${groups.length + (summary.skippedGroups?.length ?? 0)} (${g.seeds.length} seed${g.seeds.length === 1 ? "" : "s"}): ` : "";
    console.error(`${label}verdict: ${g.verdict}. ${g.reasons.join(" ")}`);
    if (!(g.body && g.yaml && g.ruleId)) continue;
    const m = g.body.metrics;
    const id = g.ruleId;
    mkdirSync(join(outDir, "certificates"), { recursive: true });
    mkdirSync(join(outDir, "rules"), { recursive: true });
    mkdirSync(join(outDir, "ads"), { recursive: true });
    const certPath = join(outDir, "certificates", `${id}.json`);
    writeFileSync(certPath, JSON.stringify(g.certificate ?? { unsigned: true, body: g.body }, null, 2) + "\n");
    writeFileSync(join(outDir, "rules", `${id}.yml`), g.yaml);
    if (g.certificate) writeFileSync(join(outDir, "ads", `${id}.md`), toADS(g.yaml, g.certificate));
    console.error(
      `seed recall ${fmtPct(m.seedEvents.recall)} (${m.seedEvents.caught}/${m.seedEvents.total}); fresh variants ${fmtPct(m.mutants.all.recall)} (${m.mutants.all.caught}/${m.mutants.all.tested}); ` +
        `held-out ${m.mutants.heldOutFamily ?? "none"} ${fmtPct(m.mutants.heldOut.recall)}; holdout ${m.holdout.hits}/${m.holdout.events}` +
        `${m.holdout.upper95 !== null ? ` (95% upper ${(m.holdout.upper95 * 10000).toFixed(2)}/10k, ${m.holdout.upper95Method})` : ""}; SigmaHQ on the same variants ${fmtPct(m.sigmahq.mutantRecall)}`,
    );
    console.error(`certificate: ${certPath.startsWith(ROOT_DIR + "/") ? certPath.slice(ROOT_DIR.length + 1) : certPath}${g.certificate ? "" : g.verdict === "shadow" ? " (unsigned: no signing key)" : ` (unsigned: only rules the gate releases to shadow are signed; this verdict is ${g.verdict})`}`);
  }
  for (const k of summary.skippedGroups ?? []) console.error(`group ${k.group + 1}: not bred, already bound by ${k.boundBy.join(", ")}`);
  if (summary.uncovered?.length) console.error(`${summary.uncovered.length} unknown events were past the group cap and need a response of their own: ${summary.uncovered.join(", ")}`);
  return 0;
}
