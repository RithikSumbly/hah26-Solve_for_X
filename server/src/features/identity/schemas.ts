/** JSON schemas shared by the identity routes. Every response lists its properties (the seam refuses a bare object). */
export type Schema = Record<string, unknown>;

export const str: Schema = { type: "string" };
export const num: Schema = { type: "integer" };
export const bool: Schema = { type: "boolean" };
export const nstr: Schema = { type: ["string", "null"] };
export const strs: Schema = { type: "array", items: { type: "string" } };
/** A WebAuthn object (options or a browser response): its fields are the standard's, not ours. */
export const webauthn: Schema = { type: "object", additionalProperties: true };

export const obj = (properties: Record<string, Schema>, required: string[] = Object.keys(properties)): Schema => ({ type: "object", additionalProperties: false, required, properties });
export const arr = (items: Schema): Schema => ({ type: "array", items });
export const body = obj;
export const bodyOpt = (properties: Record<string, Schema>, required: string[] = []): Schema => obj(properties, required);

/** What a successful sign-in returns. The session token itself is only ever in the cookie. */
export const signedIn = obj({ person: str, role: str, csrf: str, method: str, expires: str, idle_expires: str, demo: bool });
export const ok = obj({ ok: bool });

export const personItem = obj({
  person: str, display: str, role: str, tags: strs, status: str, automation: bool, passkeys: num, sessions: num, last_signin: nstr, created_at: str,
});
export const errorShape = obj({ error: obj({ code: str, message: str, request_id: str }) });
