// Per-rule attestation: an in-toto Statement v1 with a SLSA Provenance v1 predicate, wrapped in a
// DSSE envelope and signed with Ed25519. Each bundle's envelope digest becomes a leaf in the log.
import { ed25519 } from "@noble/curves/ed25519.js";
import { b64decode, bytesToHex, canonicalJson, equalBytes, hexToBytes, sha256Hex, utf8ToBytes, bytesToUtf8 } from "./bytes.ts";
import { dsseKeyId, signDsse, verifyDsse, type DsseEnvelope } from "./dsse.ts";

export const IN_TOTO_STATEMENT_V1 = "https://in-toto.io/Statement/v1";
export const SLSA_PROVENANCE_V1 = "https://slsa.dev/provenance/v1";
export const IN_TOTO_PAYLOAD_TYPE = "application/vnd.in-toto+json";
export const BUILD_TYPE = "https://mithridate.dev/attestation/rule-breeding/v1";
export const BUILDER_ID = "https://mithridate.dev/builders/engine";
export const BUNDLE_SCHEMA = "mithridate.attestation-bundle/1";
export const LOG_ENTRY_SCHEMA = "mithridate.log-entry/1";

/** The parts of an engine certificate this library reads (structural, so no engine import is needed). */
export interface CertificateLike {
  body: {
    schema: string;
    engine: { name: string; version: string };
    rule: { id: string; title: string; sha256: string; yaml: string };
    incident: { sha256: string; events: number; seedEventIds: string[]; technique: string | null; source: string | null; policy: string; [k: string]: unknown };
    corpus: { files: { name: string; sha256: string; [k: string]: unknown }[]; rulesetSha256: string; rulesetRules: number; baselineDigest: string; [k: string]: unknown };
    seeds: { response: number; trainingSeeds: number[]; certificateSeeds: number[]; heldOutFamily: string | null; trainingFamilies: string[] };
    selection: { generations: number; populationSize: number; candidatesBorn: number; destroyedSelf: number; destroyedInvalid: number };
    model: { id: string; promptSha256: string | null };
    metrics: unknown;
    gate: { verdict: string; configSha256: string; reasons: string[]; [k: string]: unknown };
    time: string;
    [k: string]: unknown;
  };
  bodySha256: string;
  alg: "Ed25519";
  publicKey: string;
  keyId: string;
  signature: string;
}

export interface Approval {
  /** Role of the approver, for example "approver". */
  role: string;
  /** Who approved (a person label, never a key). */
  by: string;
  /** What they approved, for example "promote canary->enforce". */
  action: string;
  time: string;
  ticket?: string;
  reason?: string;
}

export interface AttestOptions {
  secretKey: Uint8Array;
  approvals?: Approval[];
  builderId?: string;
  /** Defaults to the certificate's own time. */
  finishedOn?: string;
}

export interface DigestSet { sha256: string }
export interface Subject { name: string; digest: DigestSet; annotations?: Record<string, string> }

export interface Statement {
  _type: typeof IN_TOTO_STATEMENT_V1;
  subject: Subject[];
  predicateType: typeof SLSA_PROVENANCE_V1;
  predicate: SlsaProvenance;
}

export interface ResourceDescriptor { name: string; uri?: string; digest: DigestSet; mediaType?: string; annotations?: Record<string, unknown> }
export interface SlsaProvenance {
  buildDefinition: {
    buildType: string;
    externalParameters: Record<string, unknown>;
    internalParameters: Record<string, unknown>;
    resolvedDependencies: ResourceDescriptor[];
  };
  runDetails: {
    builder: { id: string; version: Record<string, string> };
    metadata: { invocationId: string; startedOn?: string; finishedOn: string };
    byproducts: ResourceDescriptor[];
  };
}

export interface AttestationBundle {
  schema: typeof BUNDLE_SCHEMA;
  envelope: DsseEnvelope;
  /** Optional: the engine certificate the statement is about, carried so a verifier needs one file. Not part of the leaf. */
  certificate?: CertificateLike;
}

export const ruleSubjectName = (id: string): string => `sigma-rule/${id}`;
export const certificateSubjectName = (id: string): string => `mithridate-certificate/${id}`;

export function buildStatement(cert: CertificateLike, approvals: Approval[] = [], builderId: string = BUILDER_ID, finishedOn?: string): Statement {
  const b = cert.body;
  const deps: ResourceDescriptor[] = [
    ...b.corpus.files.map((f) => ({ name: `corpus/${f.name}`, digest: { sha256: f.sha256 } })),
    { name: "ruleset/sigmahq", digest: { sha256: b.corpus.rulesetSha256 }, annotations: { rules: b.corpus.rulesetRules } },
    { name: "novelty-baseline", digest: { sha256: b.corpus.baselineDigest } },
    { name: "gate-config", digest: { sha256: b.gate.configSha256 } },
    { name: "incident", digest: { sha256: b.incident.sha256 }, annotations: { events: b.incident.events, technique: b.incident.technique, source: b.incident.source } },
  ];
  // Model provenance: a model is a dependency when one was used; "none" is stated, never omitted.
  if (b.model.id !== "none") deps.push({ name: `model/${b.model.id}`, digest: { sha256: b.model.promptSha256 ?? sha256Hex(`model:${b.model.id}`) }, annotations: { kind: "model", promptSha256: b.model.promptSha256 } });
  return {
    _type: IN_TOTO_STATEMENT_V1,
    subject: [
      { name: ruleSubjectName(b.rule.id), digest: { sha256: b.rule.sha256 }, annotations: { title: b.rule.title } },
      { name: certificateSubjectName(b.rule.id), digest: { sha256: cert.bodySha256 }, annotations: { keyId: cert.keyId, signature: cert.signature } },
    ],
    predicateType: SLSA_PROVENANCE_V1,
    predicate: {
      buildDefinition: {
        buildType: BUILD_TYPE,
        externalParameters: {
          incidentSha256: b.incident.sha256,
          seedEventIds: b.incident.seedEventIds,
          policy: b.incident.policy,
          seeds: b.seeds,
          approvals,
        },
        internalParameters: {
          engine: b.engine,
          selection: b.selection,
          model: b.model,
          gate: { verdict: b.gate.verdict, configSha256: b.gate.configSha256 },
        },
        resolvedDependencies: deps,
      },
      runDetails: {
        builder: { id: builderId, version: { [b.engine.name]: b.engine.version } },
        metadata: { invocationId: `mithridate-certificate/${b.rule.id}/${cert.bodySha256}`, finishedOn: finishedOn ?? b.time },
        byproducts: [
          { name: "certificate-body", digest: { sha256: cert.bodySha256 }, mediaType: "application/json" },
          { name: "experiment-metrics", digest: { sha256: sha256Hex(canonicalJson(b.metrics)) }, mediaType: "application/json" },
        ],
      },
    },
  };
}

/** Build, sign and wrap the attestation for one certificate. */
export function attestRule(cert: CertificateLike, opts: AttestOptions, embedCertificate = true): AttestationBundle {
  const st = buildStatement(cert, opts.approvals ?? [], opts.builderId, opts.finishedOn);
  const envelope = signDsse(IN_TOTO_PAYLOAD_TYPE, utf8ToBytes(canonicalJson(st)), opts.secretKey);
  return { schema: BUNDLE_SCHEMA, envelope, ...(embedCertificate ? { certificate: cert } : {}) };
}

/** Digest of a bundle: sha256 of the canonical JSON of its DSSE envelope (the optional certificate is excluded). */
export function bundleDigest(bundle: Pick<AttestationBundle, "envelope">): string {
  return sha256Hex(canonicalJson(bundle.envelope));
}

export interface LogEntry { schema: typeof LOG_ENTRY_SCHEMA; kind: "rule-attestation"; ruleId: string; ruleSha256: string; envelopeSha256: string }

/** The exact leaf data for a bundle. The log hashes this with the 0x00 prefix. */
export function logEntryData(bundle: AttestationBundle): Uint8Array {
  const st = parseStatement(bundle.envelope);
  const rule = st.subject[0]!;
  const entry: LogEntry = {
    schema: LOG_ENTRY_SCHEMA, kind: "rule-attestation",
    ruleId: rule.name.replace(/^sigma-rule\//, ""), ruleSha256: rule.digest.sha256,
    envelopeSha256: bundleDigest(bundle),
  };
  return utf8ToBytes(canonicalJson(entry));
}

export function parseStatement(env: DsseEnvelope): Statement {
  const st = JSON.parse(bytesToUtf8(b64decode(env.payload))) as Statement;
  return st;
}

export interface Check { name: string; ok: boolean; detail: string }

export function toPublicKey(k: string | Uint8Array): Uint8Array {
  const b = typeof k === "string" ? hexToBytes(k) : k;
  if (b.length !== 32) throw new Error("public key must be 32 bytes");
  return b;
}

/** Verify the engine certificate by itself: body hash, rule hash, Ed25519 signature over canonical body JSON. */
export function verifyCertificateSignature(cert: CertificateLike, publicKey: string | Uint8Array): Check {
  const name = "certificate signature";
  try {
    const pub = toPublicKey(publicKey);
    if (cert.alg !== "Ed25519") return { name, ok: false, detail: `unsupported algorithm ${String(cert.alg)}` };
    if (cert.publicKey.toLowerCase() !== bytesToHex(pub)) return { name, ok: false, detail: "certificate names a different public key" };
    if (cert.keyId !== sha256Hex(pub).slice(0, 16)) return { name, ok: false, detail: "keyId does not match the public key" };
    const canon = canonicalJson(cert.body);
    if (sha256Hex(canon) !== cert.bodySha256) return { name, ok: false, detail: "body hash does not match: the body was changed after signing" };
    if (sha256Hex(cert.body.rule.yaml) !== cert.body.rule.sha256) return { name, ok: false, detail: "rule hash does not match the rule text" };
    return ed25519.verify(hexToBytes(cert.signature), utf8ToBytes(canon), pub, { zip215: false })
      ? { name, ok: true, detail: "Ed25519 signature over the canonical body verifies" }
      : { name, ok: false, detail: "signature does not verify" };
  } catch (e) {
    return { name, ok: false, detail: `malformed certificate: ${(e as Error).message}` };
  }
}

/**
 * Verify a bundle: DSSE signature under the trusted attestation key, statement shape, and (when a
 * certificate is given or embedded) that the statement binds to exactly that certificate and rule.
 */
export function verifyBundle(bundle: AttestationBundle, attestationKey: string | Uint8Array, certificate?: CertificateLike, certificateKey?: string | Uint8Array): Check[] {
  const checks: Check[] = [];
  try { return verifyBundleInner(bundle, attestationKey, certificate, certificateKey, checks); }
  catch (e) { checks.push({ name: "malformed input", ok: false, detail: (e as Error).message }); return checks; }
}

function verifyBundleInner(bundle: AttestationBundle, attestationKey: string | Uint8Array, certificate: CertificateLike | undefined, certificateKey: string | Uint8Array | undefined, checks: Check[]): Check[] {
  let pub: Uint8Array;
  try { pub = toPublicKey(attestationKey); } catch (e) { return [{ name: "attestation key", ok: false, detail: (e as Error).message }]; }
  if (bundle?.schema !== BUNDLE_SCHEMA) return [{ name: "bundle schema", ok: false, detail: `expected ${BUNDLE_SCHEMA}` }];
  const d = verifyDsse(bundle.envelope, [pub]);
  checks.push({ name: "DSSE signature", ok: d.ok, detail: d.ok ? `signed by attestation key ${d.keyid}` : d.reason });
  if (!d.ok || !d.payload) return checks;
  checks.push({ name: "payload type", ok: bundle.envelope.payloadType === IN_TOTO_PAYLOAD_TYPE, detail: bundle.envelope.payloadType });
  let st: Statement;
  try { st = JSON.parse(bytesToUtf8(d.payload)) as Statement; } catch { checks.push({ name: "statement", ok: false, detail: "payload is not JSON" }); return checks; }
  const shapeOk = st._type === IN_TOTO_STATEMENT_V1 && st.predicateType === SLSA_PROVENANCE_V1 && Array.isArray(st.subject) && st.subject.length >= 2
    && !!st.predicate?.buildDefinition && !!st.predicate?.runDetails
    && st.subject.every((s) => typeof s?.name === "string" && /^[0-9a-f]{64}$/.test(s?.digest?.sha256 ?? ""));
  checks.push({ name: "in-toto Statement v1 / SLSA Provenance v1", ok: shapeOk, detail: shapeOk ? "statement and predicate types are as expected" : "unexpected statement shape" });
  if (!shapeOk) return checks;

  const cert = certificate ?? bundle.certificate;
  if (!cert) { checks.push({ name: "certificate binding", ok: false, detail: "no certificate supplied or embedded" }); return checks; }
  if (certificateKey !== undefined) checks.push(verifyCertificateSignature(cert, certificateKey));
  else checks.push(verifyCertificateSignature(cert, cert.publicKey));
  const ruleSub = st.subject.find((s) => s.name === ruleSubjectName(cert.body.rule.id));
  const certSub = st.subject.find((s) => s.name === certificateSubjectName(cert.body.rule.id));
  const bodyHash = sha256Hex(canonicalJson(cert.body));
  const ruleHash = sha256Hex(cert.body.rule.yaml);
  const bound = !!ruleSub && !!certSub && ruleSub.digest.sha256 === ruleHash && certSub.digest.sha256 === bodyHash;
  checks.push({ name: "certificate binding", ok: bound, detail: bound ? "statement subjects match this certificate and rule text" : "statement subjects do not match this certificate or rule text" });
  const metricsOk = st.predicate.runDetails.byproducts.some((p) => p.name === "experiment-metrics" && p.digest.sha256 === sha256Hex(canonicalJson(cert.body.metrics)));
  checks.push({ name: "metrics digest", ok: metricsOk, detail: metricsOk ? "experiment metrics digest matches the certificate" : "metrics digest does not match the certificate" });
  const model = st.predicate.buildDefinition.internalParameters["model"] as { id?: string } | undefined;
  const modelOk = !!model && model.id === cert.body.model.id;
  checks.push({ name: "model provenance", ok: modelOk, detail: modelOk ? `model ${cert.body.model.id} recorded` : "model in statement differs from certificate" });
  return checks;
}

export { equalBytes, dsseKeyId };
