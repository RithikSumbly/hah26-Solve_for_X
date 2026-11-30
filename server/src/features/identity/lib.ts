/** Small helpers for the identity feature: tokens, hashing, cookies, person names, the password hash. */
import { createHash, randomBytes, scrypt, timingSafeEqual } from "node:crypto";

export const sha256hex = (s: string): string => createHash("sha256").update(s).digest("hex");
export const b64url = (b: Uint8Array | Buffer): string => Buffer.from(b).toString("base64url");
export const token = (bytes = 32): string => randomBytes(bytes).toString("base64url");
export const id = (prefix: string): string => `${prefix}_${randomBytes(6).toString("hex")}`;
export const nowIso = (): string => new Date().toISOString();
export const plus = (s: number, from = Date.now()): string => new Date(from + s * 1000).toISOString();

/** Same folding the core applies to person identities (NFKC, trimmed, lower case), then the core's allowed characters. */
export const normalizePerson = (s: string): string => s.normalize("NFKC").trim().toLowerCase();
export const PERSON = /^[a-z0-9][a-z0-9._@-]{0,127}$/;

export const ROLES = ["viewer", "analyst", "approver", "admin"] as const;
export type PersonRole = (typeof ROLES)[number];
export const isRole = (s: unknown): s is PersonRole => typeof s === "string" && (ROLES as readonly string[]).includes(s);

export function safeEqual(a: string, b: string): boolean {
  const x = Buffer.from(a);
  const y = Buffer.from(b);
  return x.length === y.length && timingSafeEqual(x, y);
}

/** The CSRF token is derived from the session token, so nothing extra is stored and a page reload can ask for it again. */
export const csrfOf = (sessionToken: string): string => b64url(createHash("sha256").update(`mithridate.csrf/1|${sessionToken}`).digest());

export function readCookie(header: string | undefined, name: string): string | null {
  if (!header) return null;
  for (const part of header.split(";")) {
    const i = part.indexOf("=");
    if (i < 0) continue;
    if (part.slice(0, i).trim() === name) {
      const v = part.slice(i + 1).trim();
      return v && v.length <= 200 ? v : null;
    }
  }
  return null;
}

export function sessionCookie(name: string, value: string, maxAgeS: number, secure: boolean): string {
  return `${name}=${value}; Path=/; HttpOnly; SameSite=Strict${secure ? "; Secure" : ""}; Max-Age=${Math.max(0, Math.floor(maxAgeS))}`;
}
export const expiredCookie = (name: string, secure: boolean): string => sessionCookie(name, "", 0, secure);

const SCRYPT = { N: 16384, r: 8, p: 1, maxmem: 64 * 1024 * 1024 };
const derive = (pw: string, salt: Buffer): Promise<Buffer> => new Promise((res, rej) => scrypt(pw, salt, 32, SCRYPT, (e, k) => (e ? rej(e) : res(k))));
export async function hashPassword(pw: string): Promise<string> {
  const salt = randomBytes(16);
  return `scrypt$${salt.toString("hex")}$${(await derive(pw, salt)).toString("hex")}`;
}
export async function checkPassword(pw: string, stored: string | null): Promise<boolean> {
  // Unknown account or no password: still spend the same work, so the answer time does not name the account.
  const parts = (stored ?? "scrypt$00000000000000000000000000000000$00").split("$");
  const salt = Buffer.from(parts[1] ?? "", "hex");
  const want = Buffer.from(parts[2] ?? "", "hex");
  const got = await derive(pw, salt.length ? salt : Buffer.alloc(16));
  return !!stored && want.length === got.length && timingSafeEqual(want, got);
}

/** Loopback host names only: demo mode and the derived localhost relying party need one. */
export const isLoopbackHost = (h: string): boolean => h === "127.0.0.1" || h === "::1" || h === "localhost";
