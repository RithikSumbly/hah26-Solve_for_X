// Node-side loading of the corpus, rules, signing key and ledger, with file hashes for certificates.
import { existsSync, readFileSync, writeFileSync, mkdirSync } from "node:fs";
import { basename, dirname, join } from "node:path";
import { loadRuleset, type Ruleset } from "../sigma/ruleset.ts";
import { verifyLedgerDetailed } from "../cert/ledger.ts";
import type { CorpusFileRef, LedgerEntry, ProcEvent } from "../types.ts";
import { DATA_DIR, ENGINE_DIR, readJsonl, readRuleFiles, sha256File } from "./io.ts";
import { PRIVATE_KEY_PATH } from "./keygen.ts";

export const DEFAULT_TRAIN = join(DATA_DIR, "corpus", "benign.train.jsonl");
export const DEFAULT_HOLDOUT = join(DATA_DIR, "corpus", "benign.holdout.jsonl");
export const DEFAULT_RULES = join(DATA_DIR, "rules", "sigmahq");
export const DEFAULT_ATTACKS = join(DATA_DIR, "corpus", "attacks");
export const OUT_DIR = join(ENGINE_DIR, "out");
/** Round 4 (N10): the CLI's self is a public lab corpus, and certificates say so. */
export const LAB_SELF_PROVENANCE =
  "Public lab corpus (data/corpus/benign.train.jsonl, see its manifest), not the deploying organisation's own telemetry. Zero self hits say nothing about that organisation's ordinary software; review canary hits before enforce.";

export interface LoadedCorpus {
  train: ProcEvent[];
  holdout: ProcEvent[];
  ruleset: Ruleset;
  refs: CorpusFileRef[];
}

export function loadCorpus(paths: { train?: string; holdout?: string; rules?: string } = {}): LoadedCorpus {
  const trainPath = paths.train ?? DEFAULT_TRAIN;
  const holdoutPath = paths.holdout ?? DEFAULT_HOLDOUT;
  const rulesPath = paths.rules ?? DEFAULT_RULES;
  for (const p of [trainPath, holdoutPath, rulesPath]) {
    if (!existsSync(p)) throw new Error(`missing ${p}; the data builder produces data/corpus and data/rules`);
  }
  const train = readJsonl(trainPath);
  const holdout = readJsonl(holdoutPath);
  const ruleset = loadRuleset(readRuleFiles(rulesPath));
  const refs: CorpusFileRef[] = [
    { name: `data/corpus/${basename(trainPath)}`, sha256: sha256File(trainPath), events: train.length },
    { name: `data/corpus/${basename(holdoutPath)}`, sha256: sha256File(holdoutPath), events: holdout.length },
    { name: "data/rules/sigmahq (sorted path+sha256 digest)", sha256: ruleset.sha256, events: ruleset.total },
  ];
  return { train, holdout, ruleset, refs };
}

/** The signing secret key, or null. Never printed. */
export function loadSigningKey(): string | null {
  if (!existsSync(PRIVATE_KEY_PATH)) return null;
  const k = JSON.parse(readFileSync(PRIVATE_KEY_PATH, "utf8")) as { secretKey?: string };
  return typeof k.secretKey === "string" ? k.secretKey : null;
}

export const LEDGER_PATH = join(OUT_DIR, "ledger.jsonl");

export function readLedger(path = LEDGER_PATH): LedgerEntry[] {
  if (!existsSync(path)) return [];
  const log = readFileSync(path, "utf8").split("\n").filter((l) => l.trim()).map((l) => JSON.parse(l) as LedgerEntry);
  const check = verifyLedgerDetailed(log);
  if (!check.ok) throw new Error(`ledger ${path} failed verification: ${check.reason}`);
  return log;
}

export function writeLedger(log: LedgerEntry[], path = LEDGER_PATH): void {
  mkdirSync(dirname(path), { recursive: true });
  writeFileSync(path, log.map((e) => JSON.stringify(e)).join("\n") + (log.length ? "\n" : ""));
}
