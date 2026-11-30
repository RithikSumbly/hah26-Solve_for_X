/**
 * Real-corpus history for retrohunt tests and the benchmark: the repository's own corpus files
 * (benign train and holdout, background, every attack file) and the SigmaHQ ruleset, inserted into an
 * events table the way the service stores them (disposition from the file's label, never from the sender).
 */
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { EventIndex } from "../src/retrohunt.ts";
import type { Db } from "../src/db.ts";
import type { ProcEvent } from "../src/engine-adapter.ts";

export const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..", "..");
export const CORPUS = path.join(ROOT, "data", "corpus");
export const RULES_DIR = path.join(ROOT, "data", "rules", "sigmahq");

const readJsonl = (f: string): ProcEvent[] => fs.readFileSync(f, "utf8").split("\n").filter((l) => l.trim()).map((l) => JSON.parse(l) as ProcEvent);

export interface CorpusEvent { e: ProcEvent; disposition: string; file: string }

export function haveCorpus(): boolean {
  return fs.existsSync(path.join(CORPUS, "benign.train.jsonl")) && fs.existsSync(path.join(CORPUS, "attacks")) && fs.existsSync(RULES_DIR);
}

export function loadCorpus(): CorpusEvent[] {
  const out: CorpusEvent[] = [];
  for (const f of ["benign.train.jsonl", "benign.holdout.jsonl"]) for (const e of readJsonl(path.join(CORPUS, f))) out.push({ e, disposition: "self", file: f });
  // The contaminated background file is optional: it is never shipped or committed (data/corpus/manifest.json ship:false).
  const background = path.join(CORPUS, "unknown.background.jsonl");
  if (fs.existsSync(background)) for (const e of readJsonl(background)) out.push({ e, disposition: "self", file: "unknown.background.jsonl" });
  for (const f of fs.readdirSync(path.join(CORPUS, "attacks")).sort()) {
    if (!f.endsWith(".jsonl")) continue;
    for (const e of readJsonl(path.join(CORPUS, "attacks", f))) out.push({ e, disposition: "novel", file: f });
  }
  return out;
}

export function loadRuleTexts(): { path: string; text: string }[] {
  const out: { path: string; text: string }[] = [];
  const walk = (d: string) => {
    for (const n of fs.readdirSync(d, { withFileTypes: true })) {
      const p = path.join(d, n.name);
      if (n.isDirectory()) walk(p);
      else if (/\.ya?ml$/.test(n.name)) out.push({ path: path.relative(RULES_DIR, p), text: fs.readFileSync(p, "utf8") });
    }
  };
  walk(RULES_DIR);
  return out.sort((a, b) => (a.path < b.path ? -1 : 1));
}

/** Inserts events as the service stores them and indexes them in the same transaction. Returns the highest seq. */
export function insertHistory(db: Db, index: EventIndex, events: { e: object; disposition: string; id: string }[], base = Date.parse("2026-01-01T00:00:00Z")): number {
  const ins = db.prepare("INSERT INTO events (id, received_at, key_id, signature, json, disposition, novelty, known_by, injection, response_id, findings, source, bytes, priority) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)");
  db.exec("BEGIN");
  let last = 0;
  events.forEach((x, i) => {
    const json = JSON.stringify(x.e);
    const r = ins.run(x.id, new Date(base + i * 1000).toISOString(), "k_test", `sig${i % 5000}`, json, x.disposition, null, "[]", "[]", null, "[]", "corpus", json.length, 1);
    last = Number(r.lastInsertRowid);
    index.add(last, x.e);
  });
  db.exec("COMMIT");
  return last;
}
