/**
 * A software ES256 authenticator for tests: registration with `none` attestation and assertions with a counter and the
 * user-present and user-verified flags, exactly the bytes a browser would pass to the service. No library: a small CBOR encoder,
 * node:crypto for the key and the signatures.
 */
import { createHash, generateKeyPairSync, randomBytes, sign, type KeyObject } from "node:crypto";

const b64u = (b: Uint8Array | Buffer) => Buffer.from(b).toString("base64url");
const sha = (b: Uint8Array | Buffer | string) => createHash("sha256").update(b).digest();

function cborUint(major: number, n: number): Buffer {
  if (n < 24) return Buffer.from([(major << 5) | n]);
  if (n < 256) return Buffer.from([(major << 5) | 24, n]);
  if (n < 65536) return Buffer.from([(major << 5) | 25, n >> 8, n & 255]);
  throw new Error("cbor: too large for the test encoder");
}
type Cbor = number | string | Buffer | Map<Cbor, Cbor>;
function cbor(v: Cbor): Buffer {
  if (typeof v === "number") return v >= 0 ? cborUint(0, v) : cborUint(1, -1 - v);
  if (typeof v === "string") { const b = Buffer.from(v); return Buffer.concat([cborUint(3, b.length), b]); }
  if (Buffer.isBuffer(v)) return Buffer.concat([cborUint(2, v.length), v]);
  return Buffer.concat([cborUint(5, v.size), ...[...v.entries()].flatMap(([k, x]) => [cbor(k), cbor(x)])]);
}

export interface SoftOptions { userVerified?: boolean; userPresent?: boolean }

export class SoftAuthenticator {
  readonly credentialId = randomBytes(32);
  counter = 0;
  userVerified: boolean;
  userPresent: boolean;
  /** The BE flag (bit 3): a synced, multi-device credential. A credential's value never changes; flipping it is what a probe does. */
  backupEligible = false;
  /** The BS flag (bit 4): the credential is backed up now. Only valid with the BE flag; unlike BE it may change. */
  backedUp = false;
  private readonly priv: KeyObject;
  private readonly pub: KeyObject;

  constructor(opts: SoftOptions = {}) {
    const { privateKey, publicKey } = generateKeyPairSync("ec", { namedCurve: "P-256" });
    this.priv = privateKey;
    this.pub = publicKey;
    this.userVerified = opts.userVerified ?? true;
    this.userPresent = opts.userPresent ?? true;
  }

  get id(): string { return b64u(this.credentialId); }

  private flags(extra = 0): number { return (this.userPresent ? 0x01 : 0) | (this.userVerified ? 0x04 : 0) | (this.backupEligible ? 0x08 : 0) | (this.backedUp ? 0x10 : 0) | extra; }

  private clientData(type: string, challenge: string, origin: string): Buffer {
    return Buffer.from(JSON.stringify({ type, challenge, origin, crossOrigin: false }));
  }

  /** The registration response for options the service produced. */
  register(options: { challenge: string; rp: { id: string } }, origin: string): Record<string, unknown> {
    const jwk = this.pub.export({ format: "jwk" }) as { x: string; y: string };
    const cose = cbor(new Map<Cbor, Cbor>([[1, 2], [3, -7], [-1, 1], [-2, Buffer.from(jwk.x, "base64url")], [-3, Buffer.from(jwk.y, "base64url")]]));
    const counter = Buffer.alloc(4);
    counter.writeUInt32BE(this.counter);
    const idLen = Buffer.alloc(2);
    idLen.writeUInt16BE(this.credentialId.length);
    const authData = Buffer.concat([sha(options.rp.id), Buffer.from([this.flags(0x40)]), counter, Buffer.alloc(16), idLen, this.credentialId, cose]);
    const attestationObject = cbor(new Map<Cbor, Cbor>([["fmt", "none"], ["attStmt", new Map()], ["authData", authData]]));
    return {
      id: this.id, rawId: this.id, type: "public-key", clientExtensionResults: {}, authenticatorAttachment: "platform",
      response: { clientDataJSON: b64u(this.clientData("webauthn.create", options.challenge, origin)), attestationObject: b64u(attestationObject), transports: ["internal"] },
    };
  }

  /** An assertion for request options. `bump: false` repeats the counter (a cloned authenticator); a negative `counterTo` goes backwards. */
  assert(options: { challenge: string; rpId?: string }, origin: string, rpId = "localhost", opts: { bump?: boolean; counterTo?: number } = {}): Record<string, unknown> {
    if (opts.counterTo !== undefined) this.counter = opts.counterTo;
    else if (opts.bump !== false) this.counter++;
    const counter = Buffer.alloc(4);
    counter.writeUInt32BE(this.counter);
    const authData = Buffer.concat([sha(rpId), Buffer.from([this.flags()]), counter]);
    const clientDataJSON = this.clientData("webauthn.get", options.challenge, origin);
    const signature = sign("sha256", Buffer.concat([authData, sha(clientDataJSON)]), this.priv);
    return {
      id: this.id, rawId: this.id, type: "public-key", clientExtensionResults: {}, authenticatorAttachment: "platform",
      response: { clientDataJSON: b64u(clientDataJSON), authenticatorData: b64u(authData), signature: b64u(signature) },
    };
  }
}
