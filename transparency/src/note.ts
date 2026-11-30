// C2SP signed-note (https://c2sp.org/signed-note): text, a blank line, then one signature line per
// signer: "— <name> <base64(keyhash[4] || signature)>". Ed25519 signers use key type 0x01; the
// witness cosignature type (C2SP tlog-cosignature, "cosignature/v1") uses key type 0x04.
import { ed25519 } from "@noble/curves/ed25519.js";
import { b64decode, b64encode, bytesToHex, bytesToUtf8, concat, equalBytes, hexToBytes, readU64be, sha256Bytes, u64be, utf8ToBytes } from "./bytes.ts";

export const SIG_TYPE_ED25519 = 0x01;
export const SIG_TYPE_COSIGNATURE_V1 = 0x04;
const EM_DASH = "—";

/** A key name may not contain whitespace or a plus sign, and may not be empty. */
export function assertKeyName(name: string): void {
  if (!name || /[\s+]/u.test(name)) throw new Error("key name must be non-empty with no spaces or plus signs");
}

/** First 4 bytes of SHA-256(name || "\n" || type || public key). */
export function keyHash(name: string, sigType: number, publicKey: Uint8Array): Uint8Array {
  return sha256Bytes(concat(utf8ToBytes(name + "\n"), new Uint8Array([sigType]), publicKey)).slice(0, 4);
}

export interface NoteVerifier {
  name: string;
  keyHash: Uint8Array;
  sigType: number;
  publicKey: Uint8Array;
  /** Check a signature (the bytes after the 4-byte key hash) over the note text. Returns extra fields on success. */
  verify(text: string, sig: Uint8Array): { ok: boolean; timestamp?: number };
}

/** Verifier-key string: "<name>+<hex key hash>+<base64(type || public key)>" (note's vkey format). */
export function formatVkey(name: string, sigType: number, publicKey: Uint8Array): string {
  assertKeyName(name);
  return `${name}+${bytesToHex(keyHash(name, sigType, publicKey))}+${b64encode(concat(new Uint8Array([sigType]), publicKey))}`;
}

export function parseVkey(vkey: string): NoteVerifier {
  const v = vkey.trim();
  const i1 = v.indexOf("+");
  const i2 = i1 < 0 ? -1 : v.indexOf("+", i1 + 1);
  if (i2 < 0) throw new Error("malformed verifier key");
  const name = v.slice(0, i1);
  const hex = v.slice(i1 + 1, i2);
  const b64 = v.slice(i2 + 1);
  assertKeyName(name);
  const raw = b64decode(b64);
  const sigType = raw[0];
  const pub = raw.slice(1);
  if (pub.length !== 32 || (sigType !== SIG_TYPE_ED25519 && sigType !== SIG_TYPE_COSIGNATURE_V1)) throw new Error("unsupported key type in verifier key");
  const h = keyHash(name, sigType, pub);
  if (bytesToHex(h) !== hex.toLowerCase()) throw new Error("verifier key hash does not match its key");
  return makeVerifier(name, sigType, pub);
}

export function makeVerifier(name: string, sigType: number, publicKey: Uint8Array): NoteVerifier {
  assertKeyName(name);
  return {
    name, sigType, publicKey, keyHash: keyHash(name, sigType, publicKey),
    verify(text, sig) {
      try {
        if (sigType === SIG_TYPE_ED25519) {
          return { ok: sig.length === 64 && ed25519.verify(sig, utf8ToBytes(text), publicKey, { zip215: false }) };
        }
        if (sig.length !== 72) return { ok: false };
        const ts = readU64be(sig.slice(0, 8));
        if (ts > BigInt(Number.MAX_SAFE_INTEGER)) return { ok: false };
        const ok = ed25519.verify(sig.slice(8), cosignatureMessage(text, Number(ts)), publicKey, { zip215: false });
        return ok ? { ok: true, timestamp: Number(ts) } : { ok: false };
      } catch { return { ok: false }; }
    },
  };
}

/** The bytes a witness signs: "cosignature/v1\ntime <t>\n" followed by the checkpoint text. */
export function cosignatureMessage(checkpointText: string, timestamp: number): Uint8Array {
  return utf8ToBytes(`cosignature/v1\ntime ${timestamp}\n${checkpointText}`);
}

export interface NoteSigner {
  name: string;
  sigType: number;
  publicKey: Uint8Array;
  /** Produce the base64-decoded payload after the key hash. */
  sign(text: string): Uint8Array;
}

export function ed25519Signer(name: string, secretKey: Uint8Array): NoteSigner {
  assertKeyName(name);
  const pub = ed25519.getPublicKey(secretKey);
  return { name, sigType: SIG_TYPE_ED25519, publicKey: pub, sign: (text) => ed25519.sign(utf8ToBytes(text), secretKey) };
}

export function cosignerSigner(name: string, secretKey: Uint8Array, now: () => number = () => Math.floor(Date.now() / 1000)): NoteSigner {
  assertKeyName(name);
  const pub = ed25519.getPublicKey(secretKey);
  return {
    name, sigType: SIG_TYPE_COSIGNATURE_V1, publicKey: pub,
    sign: (text) => {
      const ts = now();
      return concat(u64be(ts), ed25519.sign(cosignatureMessage(text, ts), secretKey));
    },
  };
}

export function signatureLine(signer: NoteSigner, text: string): string {
  const sig = signer.sign(text);
  return `${EM_DASH} ${signer.name} ${b64encode(concat(keyHash(signer.name, signer.sigType, signer.publicKey), sig))}\n`;
}

function checkText(text: string): void {
  if (!text.endsWith("\n")) throw new Error("note text must end in a newline");
  if (text.includes("\u0000")) throw new Error("note text must not contain NUL");
}

/** Sign `text` (which must end in a newline) with each signer; returns the note as a string. */
export function signNote(text: string, signers: NoteSigner[]): string {
  checkText(text);
  if (signers.length === 0) throw new Error("a note needs at least one signature");
  return text + "\n" + signers.map((s) => signatureLine(s, text)).join("");
}

/** Add more signature lines to an existing note (used by witnesses). Does not verify the existing ones. */
export function addSignatures(note: string, signers: NoteSigner[]): string {
  const { text } = splitNote(note);
  return note + signers.map((s) => signatureLine(s, text)).join("");
}

export interface RawSignature { name: string; keyHash: Uint8Array; payload: Uint8Array }

export function splitNote(note: string): { text: string; signatures: RawSignature[] } {
  const i = note.lastIndexOf("\n\n");
  if (i < 0) throw new Error("malformed note: no blank line before signatures");
  const text = note.slice(0, i + 1);
  const sigBlock = note.slice(i + 2);
  if (!sigBlock.endsWith("\n")) throw new Error("malformed note: signature block must end in a newline");
  const signatures: RawSignature[] = [];
  for (const line of sigBlock.slice(0, -1).split("\n")) {
    if (!line.startsWith(EM_DASH + " ")) throw new Error("malformed note: bad signature line");
    const rest = line.slice(2);
    const sp = rest.lastIndexOf(" ");
    if (sp <= 0) throw new Error("malformed note: bad signature line");
    const name = rest.slice(0, sp);
    const raw = b64decode(rest.slice(sp + 1));
    if (raw.length < 5) throw new Error("malformed note: signature too short");
    signatures.push({ name, keyHash: raw.slice(0, 4), payload: raw.slice(4) });
  }
  if (signatures.length === 0) throw new Error("malformed note: no signatures");
  checkText(text);
  return { text, signatures };
}

export interface VerifiedSignature { name: string; sigType: number; timestamp?: number }
export interface OpenedNote {
  text: string;
  /** Signatures that verified against a supplied verifier. */
  verified: VerifiedSignature[];
  /** Signature lines naming nobody we know, or failing to verify (never trusted). */
  unverified: { name: string; reason: string }[];
}

/**
 * Open a note: verify every signature line for which a verifier is known. A line whose name and key
 * hash match a verifier but whose signature is wrong is a hard error, as in note.Open.
 * Throws if no signature verifies.
 */
export function openNote(note: string, verifiers: NoteVerifier[]): OpenedNote {
  const { text, signatures } = splitNote(note);
  const verified: VerifiedSignature[] = [];
  const unverified: { name: string; reason: string }[] = [];
  const seen = new Set<string>();
  for (const s of signatures) {
    const v = verifiers.find((x) => x.name === s.name && equalBytes(x.keyHash, s.keyHash));
    if (!v) { unverified.push({ name: s.name, reason: "unknown signer" }); continue; }
    const r = v.verify(text, s.payload);
    if (!r.ok) throw new Error(`invalid signature for key ${s.name}`);
    const id = `${v.name}:${bytesToHex(v.keyHash)}`;
    if (seen.has(id)) continue;
    seen.add(id);
    verified.push({ name: v.name, sigType: v.sigType, ...(r.timestamp !== undefined ? { timestamp: r.timestamp } : {}) });
  }
  if (verified.length === 0) throw new Error("no verifiable signatures on the note");
  return { text, verified, unverified };
}

export { hexToBytes, bytesToUtf8 };
