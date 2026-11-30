/**
 * The deployment's root of trust. One Ed25519 seed (the certificate key, compatible with every
 * certificate already issued) and purpose keys derived from it with HKDF-SHA256, so a signature made
 * for one purpose can never be replayed as another: approvals, ledger entries and the canary host
 * hash each get their own key. Keys are never logged or returned; only public keys leave this module.
 */
import { createHash, createHmac, createPrivateKey, createPublicKey, hkdfSync, randomBytes, sign, verify, type KeyObject } from "node:crypto";
import fs from "node:fs";
import path from "node:path";

const PKCS8_ED25519 = Buffer.from("302e020100300506032b657004220420", "hex");
const SPKI_ED25519 = Buffer.from("302a300506032b6570032100", "hex");

export class SigningKeyError extends Error {}

/** Key id: first 16 hex characters of sha256(public key bytes). The engine's definition (engine/src/cert/index.ts). */
export function keyIdOf(publicKeyHex: string): string {
  return createHash("sha256").update(Buffer.from(publicKeyHex, "hex")).digest("hex").slice(0, 16);
}

function privateKey(seedHex: string): KeyObject {
  return createPrivateKey({ key: Buffer.concat([PKCS8_ED25519, Buffer.from(seedHex, "hex")]), format: "der", type: "pkcs8" });
}

export function publicKeyHexOf(seedHex: string): string {
  const der = createPublicKey(privateKey(seedHex)).export({ format: "der", type: "spki" }) as Buffer;
  return der.subarray(-32).toString("hex");
}

function publicKeyObject(publicKeyHex: string): KeyObject {
  return createPublicKey({ key: Buffer.concat([SPKI_ED25519, Buffer.from(publicKeyHex, "hex")]), format: "der", type: "spki" });
}

export function ed25519Verify(publicKeyHex: string, message: string, signatureHex: string): boolean {
  try {
    if (!/^[0-9a-f]{64}$/i.test(publicKeyHex) || !/^[0-9a-f]{128}$/i.test(signatureHex)) return false;
    return verify(null, Buffer.from(message, "utf8"), publicKeyObject(publicKeyHex), Buffer.from(signatureHex, "hex"));
  } catch {
    return false;
  }
}

/** Reads a 32-byte seed from a file holding 64 hex characters, or JSON with a `secretKey` field. */
function parseKeyFile(text: string, file: string): string {
  const t = text.trim();
  if (/^[0-9a-f]{64}$/i.test(t)) return t.toLowerCase();
  try {
    const j = JSON.parse(t) as { secretKey?: unknown };
    if (typeof j.secretKey === "string" && /^[0-9a-f]{64}$/i.test(j.secretKey)) return j.secretKey.toLowerCase();
  } catch {
    /* fall through */
  }
  throw new SigningKeyError(`Signing key file ${path.basename(file)} does not hold a 32-byte Ed25519 seed.`);
}

export interface LoadedKey { seedHex: string; created: boolean }

/**
 * Loads the deployment seed. When the file is missing it is created (mode 0600) only if `create` is
 * true; production refuses, so a lost volume never silently becomes a new root of trust.
 */
export function loadSigningSeed(file: string, opts: { create: boolean }): LoadedKey {
  if (fs.existsSync(file)) return { seedHex: parseKeyFile(fs.readFileSync(file, "utf8"), file), created: false };
  if (!opts.create) {
    throw new SigningKeyError(
      `Not started. No signing key at ${file}. Create one on purpose with \`npm run keys -- init-signing\`, or mount the existing key. A missing key is never replaced silently in production.`,
    );
  }
  return { seedHex: createSigningSeed(file), created: true };
}

export function createSigningSeed(file: string): string {
  if (fs.existsSync(file)) throw new SigningKeyError(`A signing key already exists at ${file}. It is not overwritten.`);
  fs.mkdirSync(path.dirname(file), { recursive: true, mode: 0o700 });
  const k = randomBytes(32).toString("hex");
  fs.writeFileSync(file, k + "\n", { mode: 0o600, flag: "wx" });
  return k;
}

export interface TrustedKey { publicKey: string; keyId: string; purpose: string; notAfter: string | null; notBefore?: string | null }

/** A trusted key is in its window now: not before `notBefore`, and before `notAfter`. */
const inWindow = (t: TrustedKey, now: number) => (!t.notBefore || Date.parse(t.notBefore) <= now) && (!t.notAfter || Date.parse(t.notAfter) > now);

/** Optional JSON list of extra public keys accepted when verifying certificates: [{ "publicKey": "<hex>", "notBefore": "<iso>", "notAfter": "<iso>" }] (both dates optional, evaluated on every decision). */
export function loadTrustedKeys(file: string | null): TrustedKey[] {
  if (!file) return [];
  const raw = JSON.parse(fs.readFileSync(file, "utf8")) as unknown;
  if (!Array.isArray(raw)) throw new SigningKeyError("The trusted keys file must hold a JSON array.");
  return raw.map((k, i) => {
    const o = k as { publicKey?: unknown; notAfter?: unknown; purpose?: unknown };
    if (typeof o.publicKey !== "string" || !/^[0-9a-f]{64}$/i.test(o.publicKey)) throw new SigningKeyError(`Trusted key ${i + 1} is not a 32-byte hex public key.`);
    const notAfter = typeof o.notAfter === "string" ? o.notAfter : null;
    const notBefore = typeof (o as { notBefore?: unknown }).notBefore === "string" ? (o as { notBefore: string }).notBefore : null;
    return { publicKey: o.publicKey.toLowerCase(), keyId: keyIdOf(o.publicKey.toLowerCase()), purpose: typeof o.purpose === "string" ? o.purpose : "certificate", notAfter, notBefore };
  });
}

/**
 * The legacy certificate window (round 5, N15). Before round 5 the root seed signed certificates itself.
 * The first boot after the upgrade of a deployment that already holds certificates records, once, in a
 * file next to the signing key, how long the root seed's public key stays trusted for them
 * (`days` from that moment). A fresh deployment never trusts it. The file names the public key it is
 * for, so a file from another key is ignored. Returns null when there is no window.
 */
export function loadLegacyWindow(file: string, seedHex: string, hasCertificates: boolean, days: number): { notAfter: string | null; created: boolean } | null {
  const pub = publicKeyHexOf(seedHex);
  if (fs.existsSync(file)) {
    try {
      const j = JSON.parse(fs.readFileSync(file, "utf8")) as { public_key?: unknown; not_after?: unknown };
      if (j.public_key === pub && typeof j.not_after === "string" && Number.isFinite(Date.parse(j.not_after))) return { notAfter: j.not_after, created: false };
    } catch {
      /* unreadable: treated as absent below only if no certificates exist; otherwise recreated */
    }
    return null;
  }
  if (!hasCertificates) return null;
  const notAfter = new Date(Date.now() + days * 86_400_000).toISOString();
  fs.mkdirSync(path.dirname(file), { recursive: true, mode: 0o700 });
  fs.writeFileSync(file, JSON.stringify({ public_key: pub, key_id: keyIdOf(pub), not_after: notAfter, recorded_at: new Date().toISOString(), note: "Certificates signed by the root seed before round 5 verify until not_after. Re-certify or accept their retirement before then." }, null, 2) + "\n", { mode: 0o600, flag: "wx" });
  return { notAfter, created: true };
}

function derive(seedHex: string, purpose: string): Buffer {
  return Buffer.from(hkdfSync("sha256", Buffer.from(seedHex, "hex"), Buffer.from("mithridate.keys/1"), Buffer.from(purpose), 32));
}

export interface PublicKeyInfo { purpose: string; public_key_hex: string; key_id: string; current: boolean; not_after?: string | null; not_before?: string | null }

export interface KeyRingOptions {
  /**
   * The legacy certificate key: before security round 5 the root seed itself signed certificates, so the
   * root seed's public key is trusted for the certificates it already issued, until `notAfter` (null: no
   * end date). undefined: not trusted at all (a deployment installed after round 5 never used it).
   */
  legacyCertificate?: { notAfter: string | null };
}

export class KeyRing {
  /**
   * Certificate-only signing seed (hex): an HKDF child of the root seed that signs nothing but
   * certificates. This is the only secret handed to a response worker; the root seed never leaves the
   * main process (round 5, N15).
   */
  readonly certificateSeed: string;
  /** Approval signing seed (hex), used through the engine's issueApproval. */
  readonly approvalSeed: string;
  readonly certificatePublic: string;
  readonly approvalPublic: string;
  readonly ledgerPublic: string;
  readonly trusted: TrustedKey[];
  private readonly ledgerKey: KeyObject;
  private readonly canarySalt: Buffer;
  private readonly keyRowSecret: Buffer;
  /** The root seed's own public key (the legacy certificate key). */
  readonly legacyPublic: string;

  constructor(seedHex: string, trusted: TrustedKey[] = [], opts: KeyRingOptions = {}) {
    this.certificateSeed = derive(seedHex, "certificate/1").toString("hex");
    this.approvalSeed = derive(seedHex, "approval/1").toString("hex");
    const ledgerSeed = derive(seedHex, "ledger/1").toString("hex");
    this.ledgerKey = privateKey(ledgerSeed);
    this.canarySalt = derive(seedHex, "canary-group/1");
    this.keyRowSecret = derive(seedHex, "key-row/1");
    this.certificatePublic = publicKeyHexOf(this.certificateSeed);
    this.approvalPublic = publicKeyHexOf(this.approvalSeed);
    this.ledgerPublic = publicKeyHexOf(ledgerSeed);
    const legacy = publicKeyHexOf(seedHex);
    this.legacyPublic = legacy;
    this.trusted = opts.legacyCertificate ? [...trusted, { publicKey: legacy, keyId: keyIdOf(legacy), purpose: "certificate", notAfter: opts.legacyCertificate.notAfter }] : [...trusted];
  }

  /** Public keys accepted for certificates: the current one, then trusted ones still in their window. */
  certificateKeys(now = Date.now()): string[] {
    return [this.certificatePublic, ...this.trusted.filter((t) => t.purpose === "certificate" && inWindow(t, now)).map((t) => t.publicKey)];
  }

  /**
   * The legacy certificate key's window, set or read after the ring is built (the service reconciles the file on
   * the keys volume with the ledger's record of it before it starts). `null` removes the key. The window can only
   * be made shorter by a caller that holds a ledger record: see `Service.reconcileLegacyWindow`.
   */
  legacyWindow(): { notAfter: string | null } | null {
    const t = this.trusted.find((x) => x.publicKey === this.legacyPublic && x.purpose === "certificate");
    return t ? { notAfter: t.notAfter } : null;
  }

  setLegacyWindow(w: { notAfter: string | null } | null): void {
    const i = this.trusted.findIndex((x) => x.publicKey === this.legacyPublic && x.purpose === "certificate");
    if (i >= 0) this.trusted.splice(i, 1);
    if (w) this.trusted.push({ publicKey: this.legacyPublic, keyId: keyIdOf(this.legacyPublic), purpose: "certificate", notAfter: w.notAfter });
  }

  /** True when `pub` is the legacy key and its window ended (a certificate it signed can still be verified, to retire or re-certify it). */
  isExpiredLegacy(pub: string, now = Date.now()): boolean {
    return pub === this.legacyPublic && !this.certificateKeys(now).includes(pub);
  }

  /** Keyed MAC (HMAC-SHA256) over a key row's identity (security pass 5, F3): a row nobody holding the seed wrote has none. */
  keyRowMac(message: string): string {
    return createHmac("sha256", this.keyRowSecret).update(message, "utf8").digest("hex");
  }

  ledgerKeys(now = Date.now()): string[] {
    return [this.ledgerPublic, ...this.trusted.filter((t) => t.purpose === "ledger" && inWindow(t, now)).map((t) => t.publicKey)];
  }

  approvalKeys(now = Date.now()): string[] {
    return [this.approvalPublic, ...this.trusted.filter((t) => t.purpose === "approval" && inWindow(t, now)).map((t) => t.publicKey)];
  }

  signLedger(message: string): string {
    return sign(null, Buffer.from(message, "utf8"), this.ledgerKey).toString("hex");
  }

  /** Keyed hash (HMAC-SHA256) for canary host selection in [0, 1): not guessable without the deployment key. */
  canaryBucket(host: string): number {
    const h = createHmac("sha256", this.canarySalt).update(host).digest();
    return h.readUInt32BE(0) / 0x1_0000_0000;
  }

  get canarySaltId(): string {
    return createHash("sha256").update(this.canarySalt).digest("hex").slice(0, 12);
  }

  publicKeys(): PublicKeyInfo[] {
    const out: PublicKeyInfo[] = [
      { purpose: "certificate", public_key_hex: this.certificatePublic, key_id: keyIdOf(this.certificatePublic), current: true },
      { purpose: "approval", public_key_hex: this.approvalPublic, key_id: keyIdOf(this.approvalPublic), current: true },
      { purpose: "ledger", public_key_hex: this.ledgerPublic, key_id: keyIdOf(this.ledgerPublic), current: true },
    ];
    for (const t of this.trusted) out.push({ purpose: t.purpose, public_key_hex: t.publicKey, key_id: t.keyId, current: false, not_after: t.notAfter, not_before: t.notBefore ?? null });
    return out;
  }
}
