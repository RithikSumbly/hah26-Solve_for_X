// Release rings: proposed -> shadow -> canary -> enforce, with pause, pinning and one-click
// rollback. Shadow records matches with alerting off. Enforce needs a human approval token bound
// to the exact rule hash. Containment is only ever recommended, with its blast radius.
import { ed25519 } from "@noble/curves/ed25519.js";
import type { ProcEvent, Ring } from "../types.ts";
import { bytesToHex, canonicalJson, hexToBytes, utf8ToBytes } from "../util/hash.ts";
import { exeName, fmtInt } from "../util/text.ts";

export interface RuleVersion {
  sha256: string;
  yaml: string;
  certificateSha256: string | null;
}

export interface RingHistoryEntry {
  at: string;
  from: Ring;
  to: Ring;
  sha256: string;
  by: string;
  reason: string;
}

export interface RingState {
  ruleId: string;
  ring: Ring;
  current: RuleVersion;
  /** Versions that reached at least shadow, newest last: the rollback stack. */
  versions: RuleVersion[];
  paused: boolean;
  pinned: string | null;
  history: RingHistoryEntry[];
}

export interface ApprovalToken {
  approver: string;
  ticket: string;
  ruleId: string;
  ruleSha256: string;
  ring: "enforce";
  issuedAt: string;
  expiresAt: string;
  /** Ed25519 signature by the approver's key over the canonical token without this field. */
  signature: string;
  approverKey: string;
}

export interface RingTransition {
  state: RingState;
  from: Ring;
  to: Ring;
  needsHuman: boolean;
}

const ORDER: Ring[] = ["proposed", "shadow", "canary", "enforce"];

export function newRingState(ruleId: string, version: RuleVersion): RingState {
  return { ruleId, ring: "proposed", current: version, versions: [], paused: false, pinned: null, history: [] };
}

function move(s: RingState, to: Ring, by: string, reason: string, at: string): RingTransition {
  const from = s.ring;
  const next: RingState = {
    ...s,
    ring: to,
    versions: to !== "proposed" && to !== "retired" && !s.versions.some((v) => v.sha256 === s.current.sha256) ? [...s.versions, s.current] : s.versions,
    history: [...s.history, { at, from, to, sha256: s.current.sha256, by, reason }],
  };
  return { state: next, from, to, needsHuman: to === "enforce" };
}

export function issueApproval(secretKey: string, t: Omit<ApprovalToken, "signature" | "approverKey">): ApprovalToken {
  const sk = hexToBytes(secretKey);
  const approverKey = bytesToHex(ed25519.getPublicKey(sk));
  const unsigned = { ...t, approverKey };
  return { ...unsigned, signature: bytesToHex(ed25519.sign(utf8ToBytes(canonicalJson(unsigned)), sk)) };
}

export function checkApproval(tok: ApprovalToken | undefined, s: RingState, now: Date, trustedApprovers: readonly string[]): string | null {
  if (!tok) return "enforce needs a human approval token";
  if (!tok.approver.trim() || !tok.ticket.trim()) return "the approval names no approver or change ticket";
  if (tok.ring !== "enforce") return "the approval is not for enforce";
  if (tok.ruleId !== s.ruleId || tok.ruleSha256 !== s.current.sha256) return "the approval is for a different rule version";
  if (Date.parse(tok.expiresAt) <= now.getTime()) return "the approval has expired";
  if (!trustedApprovers.includes(tok.approverKey)) return "the approver's key is not trusted";
  const { signature, ...unsigned } = tok;
  try {
    if (!ed25519.verify(hexToBytes(signature), utf8ToBytes(canonicalJson(unsigned)), hexToBytes(tok.approverKey))) return "the approval signature does not verify";
  } catch {
    return "the approval signature is malformed";
  }
  return null;
}

export interface PromoteOptions {
  by: string;
  now?: Date;
  approval?: ApprovalToken;
  trustedApprovers?: readonly string[];
  /** Gate verdict for the current version: promotion out of proposed needs "shadow". */
  gateVerdict?: "shadow" | "reject" | "known";
}

/** Promote one ring. Throws with the reason when the move is not allowed. */
export function promote(s: RingState, opts: PromoteOptions): RingTransition {
  const now = opts.now ?? new Date();
  if (s.paused) throw new Error("promotion is paused for this rule");
  if (s.ring === "retired") throw new Error("the rule is retired");
  const i = ORDER.indexOf(s.ring);
  if (i < 0 || i === ORDER.length - 1) throw new Error(`no ring above ${s.ring}`);
  const to = ORDER[i + 1]!;
  if (s.pinned && s.pinned !== s.current.sha256) throw new Error("a different version is pinned");
  if (to === "shadow" && opts.gateVerdict !== "shadow") throw new Error(`the gate verdict is ${opts.gateVerdict ?? "missing"}, not shadow`);
  if (to === "enforce") {
    const why = checkApproval(opts.approval, s, now, opts.trustedApprovers ?? []);
    if (why) throw new Error(why);
  }
  const reason = to === "enforce" ? `approved by ${opts.approval!.approver}, ticket ${opts.approval!.ticket}` : to === "shadow" ? "gate passed" : "shadow dwell complete";
  return move(s, to, opts.by, reason, now.toISOString());
}

export function pause(s: RingState): RingState {
  return { ...s, paused: true };
}

export function resume(s: RingState): RingState {
  return { ...s, paused: false };
}

export function pin(s: RingState, sha256: string): RingState {
  if (!s.versions.some((v) => v.sha256 === sha256) && s.current.sha256 !== sha256) throw new Error("unknown version");
  return { ...s, pinned: sha256 };
}

export function unpin(s: RingState): RingState {
  return { ...s, pinned: null };
}

/** Offer a new version: it starts again at proposed unless a different version is pinned. */
export function offerVersion(s: RingState, v: RuleVersion, by: string, now = new Date()): RingState {
  if (s.pinned && s.pinned !== v.sha256) throw new Error("a different version is pinned");
  return { ...s, current: v, ring: "proposed", history: [...s.history, { at: now.toISOString(), from: s.ring, to: "proposed", sha256: v.sha256, by, reason: "new version offered" }] };
}

/** One-click rollback: back to the previous version that reached shadow, or off if there is none. */
export function rollback(s: RingState, by: string, now = new Date()): RingTransition {
  const prior = s.versions.filter((v) => v.sha256 !== s.current.sha256);
  const last = prior[prior.length - 1];
  const at = now.toISOString();
  if (!last) {
    const t = move(s, "retired", by, "rolled back; no earlier version", at);
    return t;
  }
  const from = s.ring;
  const state: RingState = {
    ...s,
    current: last,
    ring: "shadow",
    history: [...s.history, { at, from, to: "shadow", sha256: last.sha256, by, reason: `rolled back to ${last.sha256.slice(0, 12)}` }],
  };
  return { state, from, to: "shadow", needsHuman: false };
}

export interface Containment {
  action: string;
  target: string;
  blastRadius: { benignEvents: number; benignHosts: number; share: number; basis: string };
  requiresHuman: true;
  rationale: string;
}

/** Containment recommendations with blast radius, computed from benign training events. Never executed. */
export function recommendContainment(incident: ProcEvent, self: readonly ProcEvent[], ruleSelfHits: number): Containment[] {
  const img = exeName(incident.Image);
  const sameImage = self.filter((e) => exeName(e.Image) === img);
  const hosts = new Set(sameImage.map((e) => e.Computer ?? e._source));
  const n = self.length || 1;
  return [
    {
      action: "Kill the process tree",
      target: `${img} (pid ${incident.ProcessId ?? "unknown"}) on ${incident.Computer ?? "the incident host"}`,
      blastRadius: { benignEvents: 0, benignHosts: 1, share: 0, basis: "one process tree on one host" },
      requiresHuman: true,
      rationale: "Stops this instance only. Nothing else on the host is touched.",
    },
    {
      action: "Block executions that match the rule",
      target: "every host in the ring",
      blastRadius: { benignEvents: ruleSelfHits, benignHosts: 0, share: ruleSelfHits / n, basis: `${fmtInt(ruleSelfHits)} of ${fmtInt(self.length)} benign training events match the rule` },
      requiresHuman: true,
      rationale: "Blocks only what the certified rule matches.",
    },
    {
      action: `Block ${img} outright`,
      target: "every host in the ring",
      blastRadius: { benignEvents: sameImage.length, benignHosts: hosts.size, share: sameImage.length / n, basis: `${fmtInt(sameImage.length)} benign training events on ${hosts.size} hosts ran ${img}` },
      requiresHuman: true,
      rationale: sameImage.length > 0 ? "Wide: normal activity uses this program." : "No benign event used this program, but blocking a program is still a human call.",
    },
    {
      action: "Isolate the host",
      target: incident.Computer ?? "the incident host",
      blastRadius: { benignEvents: 0, benignHosts: 1, share: 0, basis: "all network activity of one host" },
      requiresHuman: true,
      rationale: "Last resort while the incident is investigated.",
    },
  ];
}
