/** The only file that imports the WebAuthn library, so the rest of the feature works with plain strings and objects. */
import { generateAuthenticationOptions, generateRegistrationOptions, verifyAuthenticationResponse, verifyRegistrationResponse } from "@simplewebauthn/server";
import { createHash } from "node:crypto";
import { b64url } from "./lib.ts";

type Json = Record<string, unknown>;
export interface Rp { id: string; name: string; origins: string[] }
export interface Stored { credId: string; publicKey: string; signCount: number; transports: string[]; /** null: not recorded yet (a passkey made before the flag was kept). */ backupEligible?: boolean | null; /** The last backed-up (BS) bit seen; null: none recorded yet. */ backupState?: boolean | null }

export const loginOptions = (rp: Rp, challenge?: Uint8Array, allow?: Stored[]): Promise<Json> =>
  generateAuthenticationOptions({
    rpID: rp.id, userVerification: "required", timeout: 60_000,
    ...(challenge ? { challenge: challenge as never } : {}),
    ...(allow ? { allowCredentials: allow.map((c) => ({ id: c.credId, transports: c.transports })) } : {}),
  }) as unknown as Promise<Json>;

export const registrationOptions = (rp: Rp, person: string, display: string, exclude: Stored[]): Promise<Json> =>
  generateRegistrationOptions({
    rpName: rp.name, rpID: rp.id, userName: person, userDisplayName: display || person,
    userID: createHash("sha256").update(`mithridate.user/1|${person}`).digest(),
    attestationType: "none", timeout: 60_000,
    authenticatorSelection: { residentKey: "required", userVerification: "required" },
    excludeCredentials: exclude.map((c) => ({ id: c.credId, transports: c.transports })),
  }) as unknown as Promise<Json>;

export async function verifyRegistration(rp: Rp, response: Json, challenge: string): Promise<{ ok: true; credId: string; publicKey: string; signCount: number; transports: string[]; backupEligible: boolean; backupState: boolean } | { ok: false; why: string }> {
  try {
    const v = await verifyRegistrationResponse({ response: response as never, expectedChallenge: challenge, expectedOrigin: rp.origins, expectedRPID: rp.id, requireUserVerification: true });
    if (!v.verified || !v.registrationInfo) return { ok: false, why: "not verified" };
    const c = v.registrationInfo.credential;
    return { ok: true, credId: c.id, publicKey: b64url(c.publicKey), signCount: c.counter, transports: (c.transports ?? []) as string[], backupEligible: v.registrationInfo.credentialDeviceType === "multiDevice", backupState: !!v.registrationInfo.credentialBackedUp };
  } catch (e) {
    return { ok: false, why: (e as Error).message.slice(0, 160) };
  }
}

export async function verifyAssertion(rp: Rp, response: Json, challenge: string, cred: Stored): Promise<{ ok: true; newCounter: number; backupEligible: boolean; backupState: boolean } | { ok: false; why: string }> {
  try {
    const v = await verifyAuthenticationResponse({
      response: response as never, expectedChallenge: challenge, expectedOrigin: rp.origins, expectedRPID: rp.id, requireUserVerification: true,
      credential: { id: cred.credId, publicKey: Buffer.from(cred.publicKey, "base64url"), counter: cred.signCount, transports: cred.transports as never },
    });
    if (!v.verified || !v.authenticationInfo.userVerified) return { ok: false, why: "not verified" };
    // The backup-eligible flag of a credential never changes (WebAuthn level 3): a flip means a different kind of authenticator answered.
    const eligible = v.authenticationInfo.credentialDeviceType === "multiDevice";
    if (cred.backupEligible !== null && cred.backupEligible !== undefined && cred.backupEligible !== eligible) return { ok: false, why: "the passkey's backup eligibility changed since it was registered" };
    return { ok: true, newCounter: v.authenticationInfo.newCounter, backupEligible: eligible, backupState: !!v.authenticationInfo.credentialBackedUp };
  } catch (e) {
    return { ok: false, why: (e as Error).message.slice(0, 160) };
  }
}
