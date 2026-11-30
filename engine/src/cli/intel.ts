// intel --report <file> [--out <dir>] [--url <url>] [--id <advisory id>] [--seed N] [--no-model]
// Report to observables, TDOs, synthetic events, coverage, robustness, and a bred, proven rule for
// every gap or brittle TDO. Writes tdo.json, intel.md and the rule, certificate and ADS files in the
// layout respond uses. With a report listed in data/intel/manifest.json (matched by file name) the url,
// retrieval time and hashes come from there; the extracted text and observables are saved under data/intel/.
import { existsSync, mkdirSync, readFileSync, readdirSync, writeFileSync } from "node:fs";
import { basename, extname, join, relative, resolve } from "node:path";
import { toADS } from "../cert/ads.ts";
import { exeFromImages, exeFromSigma, htmlToReport, runIntel, textToReport, toIntelMd, toTdoJson } from "../intel/index.ts";
import type { AttackRecording } from "../intel/pipeline.ts";
import { modelProposerForIntel } from "./intelmodel.ts";
import { ENGINE_NAME, ENGINE_VERSION } from "../version.ts";
import { sha256Hex } from "../util/hash.ts";
import { DEFAULT_ATTACKS, LAB_SELF_PROVENANCE, loadCorpus, loadSigningKey, OUT_DIR } from "./corpus.ts";
import { DATA_DIR, flagStr, readJsonl, readRuleFiles } from "./io.ts";

export const INTEL_DIR = join(DATA_DIR, "intel");

interface ManifestReport {
  id: string;
  url: string;
  raw: string;
  retrievedAt: string;
  sha256: string;
  [k: string]: unknown;
}

/** Find the manifest entry for a report file given as data/intel/raw/<id>.html or data/intel/text/<id>.txt (matched by file name). */
export function matchManifestEntry(reports: readonly ManifestReport[], file: string): { entry: ManifestReport; via: "raw" | "text" } | null {
  const name = basename(file);
  const stem = basename(file, extname(file));
  for (const r of reports) if (basename(r.raw) === name) return { entry: r, via: "raw" };
  for (const r of reports) if (r.id === stem && /\.txt$/i.test(name)) return { entry: r, via: "text" };
  return null;
}

export async function runIntelCmd(flags: Record<string, string | true>): Promise<number> {
  const reportPath = flagStr(flags, "report");
  if (!reportPath) {
    console.error("usage: intel --report <file> [--out <dir>] [--url <url>] [--id <advisory id>] [--seed N]");
    return 2;
  }
  const abs = resolve(reportPath);
  const fileBytes = readFileSync(abs);
  const manifestPath = join(INTEL_DIR, "manifest.json");
  const manifest = existsSync(manifestPath) ? (JSON.parse(readFileSync(manifestPath, "utf8")) as { reports: ManifestReport[] }) : { reports: [] };
  const found = matchManifestEntry(manifest.reports, abs);
  const entry = found?.entry;
  // Given the extracted text, the hashes in the manifest are those of the raw download, which is read from data/intel.
  const rawPath = found?.via === "text" ? join(INTEL_DIR, entry!.raw) : abs;
  if (found?.via === "text" && !existsSync(rawPath)) {
    console.error(`${abs} is the extracted text of ${entry!.id}, but its raw file ${rawPath} is missing, so the manifest hash cannot be checked.`);
    return 1;
  }
  const rawBytes = found?.via === "text" ? readFileSync(rawPath) : fileBytes;
  const rawSha = sha256Hex(rawBytes);
  if (entry && entry.sha256 !== rawSha) {
    console.error(`${rawPath} does not match the sha256 in data/intel/manifest.json (${entry.sha256.slice(0, 12)} vs ${rawSha.slice(0, 12)}); refusing to run on a changed file.`);
    return 1;
  }
  const url = flagStr(flags, "url") ?? entry?.url;
  if (!url) {
    console.error("this report is not in data/intel/manifest.json; pass --url <where it came from>");
    return 2;
  }
  const id = flagStr(flags, "id") ?? entry?.id ?? basename(abs, extname(abs));
  const outDir = resolve(flagStr(flags, "out", join(OUT_DIR, "intel", id))!);
  const seed = Number(flagStr(flags, "seed", "1"));
  const html = /\.html?$/i.test(abs);
  const report = html ? htmlToReport(fileBytes.toString("utf8")) : textToReport(fileBytes.toString("utf8"));
  const textSha256 = sha256Hex(report.text);

  const corpus = loadCorpus();
  const ruleFiles = readRuleFiles(join(DATA_DIR, "rules", "sigmahq"));
  // The executable list is built from training events, attack recordings and SigmaHQ only: the holdout is not read before the experiment.
  const attacks: AttackRecording[] = readdirSync(DEFAULT_ATTACKS)
    .filter((f) => f.endsWith(".jsonl"))
    .sort()
    .map((f) => ({ file: f, technique: f.split("__")[0]!, events: readJsonl(join(DEFAULT_ATTACKS, f)) }));
  const exes = exeFromImages(corpus.train.map((e) => e.Image));
  exeFromImages(attacks.flatMap((a) => a.events.map((e) => e.Image)), exes);
  exeFromSigma(ruleFiles.map((f) => f.text), exes);
  console.error(`${exes.size} known executable names`);

  const signingKey = loadSigningKey();
  if (!signingKey) console.error("No signing key in notes/private/; run keygen. Certificates will be unsigned.");
  const model = flags["no-model"] === true ? null : modelProposerForIntel(process.env);
  if (model) console.error(`Model step configured: ${model.id}. Every proposed command must appear verbatim in the report.`);

  const generatedAt = new Date().toISOString();
  const result = await runIntel({
    source: { id, url, textSha256, retrievedAt: entry?.retrievedAt ?? null },
    report,
    exes,
    benignTrain: corpus.train,
    benignHoldout: corpus.holdout,
    ruleFiles,
    attacks,
    corpusRefs: corpus.refs,
    signingKey,
    seed,
    selfProvenance: LAB_SELF_PROVENANCE,
    model,
    onProgress: (m) => console.error(m),
  });

  mkdirSync(join(outDir, "rules"), { recursive: true });
  mkdirSync(join(outDir, "certificates"), { recursive: true });
  mkdirSync(join(outDir, "ads"), { recursive: true });
  for (const t of result.tdos) {
    for (const b of t.bred) {
      if (!(b.ruleId && b.yaml)) continue;
      writeFileSync(join(outDir, "rules", `${b.ruleId}.yml`), b.yaml);
      writeFileSync(join(outDir, "certificates", `${b.ruleId}.json`), JSON.stringify(b.certificate ?? { unsigned: true, body: null, note: "rule not released to shadow; see tdo.json" }, null, 2) + "\n");
      if (b.certificate) writeFileSync(join(outDir, "ads", `${b.ruleId}.md`), toADS(b.yaml, b.certificate));
    }
  }
  const paths = { rule: (i: string) => `rules/${i}.yml`, certificate: (i: string) => `certificates/${i}.json`, ads: (i: string) => `ads/${i}.md` };
  const extras = { reportFile: relative(DATA_DIR, abs), rawSha256: rawSha, seed };
  writeFileSync(join(outDir, "tdo.json"), JSON.stringify(toTdoJson(result, generatedAt, { name: ENGINE_NAME, version: ENGINE_VERSION }, paths, extras), null, 2) + "\n");
  writeFileSync(join(outDir, "intel.md"), toIntelMd(result, generatedAt, paths));

  // The saved text is a lossy extraction, so a run on that file never overwrites it or the observables.
  if (entry && found?.via === "raw") {
    mkdirSync(join(INTEL_DIR, "text"), { recursive: true });
    mkdirSync(join(INTEL_DIR, "observables"), { recursive: true });
    writeFileSync(join(INTEL_DIR, "text", `${id}.txt`), report.text);
    writeFileSync(join(INTEL_DIR, "observables", `${id}.json`), JSON.stringify({ schema: "mithridate.intel.observables/1", report: result.source, rawSha256: rawSha, count: result.observables.length, observables: result.observables }, null, 2) + "\n");
  }
  const s = result.summary;
  console.error(`observables ${s.observables}, TDOs ${s.tdos}: covered ${s.covered}, brittle ${s.brittle}, gaps ${s.gaps}; rules bred ${s.rulesBred} (shadow ${s.verdicts.shadow}, reject ${s.verdicts.reject}; ${s.noRule} responses bred no rule); holdout false positives ${s.holdoutFalsePositives.released} released, ${s.holdoutFalsePositives.allBred} all bred; real-recording cross-check ${s.crossCheck.hits}/${s.crossCheck.events}`);
  console.error(`wrote ${outDir}`);
  return 0;
}
