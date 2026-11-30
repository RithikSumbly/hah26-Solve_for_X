import { describe, expect, it } from "vitest";
import { generateKeyPair } from "../src/cert/index.ts";
import { issueApproval, newRingState, pause, pin, promote, rollback, offerVersion } from "../src/cert/rings.ts";
import { validateProposal } from "../src/proposers/model.ts";
import { fixtureIncident } from "./fixtures/corpus.ts";

const v1 = { sha256: "a".repeat(64), yaml: "v1", certificateSha256: null };
const v2 = { sha256: "b".repeat(64), yaml: "v2", certificateSha256: null };

describe("rings", () => {
  it("shadow needs a passing gate; enforce needs a signed, unexpired approval for this exact version", () => {
    const approver = generateKeyPair();
    let s = newRingState("rule-1", v1);
    expect(() => promote(s, { by: "engine", gateVerdict: "reject" })).toThrow(/gate/);
    s = promote(s, { by: "engine", gateVerdict: "shadow" }).state;
    s = promote(s, { by: "engine" }).state;
    expect(s.ring).toBe("canary");
    expect(() => promote(s, { by: "engine" })).toThrow(/approval/);
    const now = new Date("2026-01-01T00:00:00Z");
    const ok = issueApproval(approver.secretKey, { approver: "Fixture Approver", ticket: "CHG-1", ruleId: "rule-1", ruleSha256: v1.sha256, ring: "enforce", issuedAt: now.toISOString(), expiresAt: "2026-01-02T00:00:00Z" });
    expect(() => promote(s, { by: "human", approval: ok, now, trustedApprovers: [] })).toThrow(/not trusted/);
    const wrongVersion = issueApproval(approver.secretKey, { ...ok, ruleSha256: v2.sha256 });
    expect(() => promote(s, { by: "human", approval: wrongVersion, now, trustedApprovers: [approver.publicKey] })).toThrow(/different rule version/);
    const tampered = { ...ok, ticket: "CHG-2" };
    expect(() => promote(s, { by: "human", approval: tampered, now, trustedApprovers: [approver.publicKey] })).toThrow(/signature/);
    expect(() => promote(s, { by: "human", approval: ok, now: new Date("2026-01-03T00:00:00Z"), trustedApprovers: [approver.publicKey] })).toThrow(/expired/);
    const t = promote(s, { by: "human", approval: ok, now, trustedApprovers: [approver.publicKey] });
    expect(t.to).toBe("enforce");
    expect(t.needsHuman).toBe(true);
  });

  it("pause and pin block promotion; rollback returns to the last version that reached shadow", () => {
    let s = promote(newRingState("rule-1", v1), { by: "engine", gateVerdict: "shadow" }).state;
    expect(() => promote(pause(s), { by: "engine" })).toThrow(/paused/);
    s = pin(s, v1.sha256);
    expect(() => offerVersion(s, v2, "engine")).toThrow(/pinned/);
    s = { ...s, pinned: null };
    s = offerVersion(s, v2, "engine");
    s = promote(s, { by: "engine", gateVerdict: "shadow" }).state;
    const back = rollback(s, "human");
    expect(back.state.current.sha256).toBe(v1.sha256);
    expect(back.state.ring).toBe("shadow");
  });
});

describe("model proposals are checked by code", () => {
  it("rejects any value that does not appear in the incident", () => {
    const seeds = fixtureIncident();
    expect("genome" in validateProposal({ atoms: [{ field: "CommandLine", modifier: "contains", value: "-nop" }, { field: "ParentImage", modifier: "endswith", value: "WINWORD.EXE" }] }, seeds)).toBe(true);
    const bad = validateProposal({ atoms: [{ field: "CommandLine", modifier: "contains", value: "mimikatz" }] }, seeds);
    expect(bad).toMatchObject({ reason: expect.stringMatching(/not present in the incident/) });
    expect(validateProposal({ atoms: [{ field: "Hashes", modifier: "contains", value: "x" }] }, seeds)).toMatchObject({ reason: expect.stringMatching(/not allowed/) });
  });
});
