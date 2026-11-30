import { randomBytes } from "node:crypto";
import { fileURLToPath } from "node:url";
import { buildApp } from "../src/app.ts";
import { createApiKey, type Role } from "../src/auth.ts";
import { loadConfig, type Config } from "../src/config.ts";
import { openDb, type Db } from "../src/db.ts";
import type { ScoringSource } from "../src/scoring.ts";

export const FIXTURE_ENGINE = fileURLToPath(new URL("./fixtures/fixture-engine.ts", import.meta.url));
export const KNOWN_RULE_YAML = "title: Existing rule\ndetection:\n  contains: FIXTURE_KNOWN\n";
export const FIXTURE_SOURCE: ScoringSource = { kind: "inline", benignTrain: [], benignHoldout: [], rules: [{ path: "known.yml", text: KNOWN_RULE_YAML }] };
export const ROLES_ALL: Role[] = ["sensor", "viewer", "analyst", "approver", "admin"];

export interface MakeOpts {
  engineEntry?: string | null;
  fetchImpl?: typeof fetch;
  source?: ScoringSource;
  db?: Db;
  signingKey?: string | null;
  /** Create the five role keys (default true). */
  keys?: boolean;
  /** Extra trusted public keys (certificate verification). */
  trustedKeys?: import("../src/signing.ts").TrustedKey[];
  /**
   * The legacy certificate key (the root seed's own public key, which signed every certificate before
   * security round 5). Default for tests: trusted without an end date, so a certificate signed with the
   * seed still verifies. false: not trusted at all (a deployment installed after round 5).
   */
  legacyCertKey?: false | { notAfter: string | null };
  /** Folder holding feature folders (a test's scratch features). Omitted: src/features. */
  featuresDir?: string;
}

/** Fixture defaults: one analysis worker, no dwell, generous limits. Each test overrides what it exercises. */
export async function makeApp(over: Partial<Config> = {}, opts: MakeOpts = {}) {
  const cfg = loadConfig({
    dbPath: ":memory:", rateLimitPerMinute: 0, publicRateLimitPerMinute: 0, canaryDwellS: 0, analysisWorkers: 1, analysisSpare: false,
    maxConcurrentResponses: 1, webhookBackoffBaseMs: 1, canaryHosts: ["fixture-host"], canaryPercent: 0, checkpointEvery: 0, shadowMinEvents: 0, shadowMaxHits: 1_000_000, canaryMinEvents: 0, ...over,
  });
  const db = opts.db ?? openDb(":memory:");
  const signingKey = opts.signingKey === undefined ? randomBytes(32).toString("hex") : opts.signingKey;
  const { app, svc } = await buildApp({
    db, cfg, engineEntry: opts.engineEntry === undefined ? FIXTURE_ENGINE : opts.engineEntry, source: opts.source ?? FIXTURE_SOURCE,
    signingKey, logger: false, ...(opts.fetchImpl ? { fetchImpl: opts.fetchImpl } : {}),
    ...(opts.trustedKeys ? { trustedKeys: opts.trustedKeys } : {}),
    ...(opts.featuresDir ? { featuresDir: opts.featuresDir } : {}),
    ...(opts.legacyCertKey === false ? {} : { legacyCertKey: opts.legacyCertKey ?? { notAfter: null } }),
  });
  const keys = (opts.keys === false ? {} : Object.fromEntries(ROLES_ALL.map((r) => [r, createApiKey(db, r, `fixture-${r}`)]))) as Record<Role, string>;
  const h = (role: Role) => ({ authorization: `Bearer ${keys[role]}` });
  return { app, svc, db, keys, h, cfg, signingKey };
}

/** Named fixture event: marker FIXTURE_NOVEL makes the fixture engine treat it as novel. */
export const FIXTURE_NOVEL_EVENT = {
  UtcTime: "2026-01-01 00:00:00.000", Image: "C:\\Windows\\System32\\cmd.exe", CommandLine: "cmd.exe /c FIXTURE_NOVEL one",
  Computer: "fixture-host", ProcessId: 4242, _label: "attack", _technique: "T0000", id: "sender-chosen-id",
};
export const FIXTURE_BENIGN_EVENT = { UtcTime: "2026-01-01 00:00:01.000", Image: "C:\\Windows\\notepad.exe", CommandLine: "notepad.exe fixture.txt" };
export const FIXTURE_KNOWN_EVENT = { UtcTime: "2026-01-01 00:00:02.000", Image: "C:\\Windows\\System32\\cmd.exe", CommandLine: "cmd.exe /c FIXTURE_KNOWN" };
export const nd = (...evs: object[]) => evs.map((e) => JSON.stringify(e)).join("\n");
