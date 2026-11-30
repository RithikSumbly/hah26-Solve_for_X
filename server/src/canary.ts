/**
 * Canary host group. A rule in the canary ring alerts only for events from hosts in this group and
 * runs as shadow (recorded, not alerted) for every other host. The group is configured per deployment:
 * a list of Computer names, a share of hosts chosen by a keyed hash of the short host name, or both.
 * The hash key is derived from the deployment's signing seed, so membership is stable across restarts
 * and cannot be predicted from outside. The definition in force is recorded on each rule when it is
 * promoted to canary (and in the ledger), and that recorded definition is what the rule is held to.
 */
import { createHash } from "node:crypto";
import { Lru } from "./limits.ts";
import type { KeyRing } from "./signing.ts";

export interface CanaryDefinition {
  hosts: string[];
  percent: number;
  /** Identifies the hash key (not the key itself), so a change of key is visible. */
  salt_id: string;
  sha256: string;
}

/** Host name as compared: NFKC, invisible and format characters and whitespace removed, lower case (N12). */
export function normalizeHost(computer: string): string {
  return computer.normalize("NFKC").replace(/[\p{Cf}\p{Cc}\p{Z}\s]/gu, "").toLowerCase();
}

/** A host name this service can compare: DNS-style labels only. Anything else is treated as inside the group. */
const HOSTNAME = /^[a-z0-9_]([a-z0-9_-]{0,62})(\.[a-z0-9_]([a-z0-9_-]{0,62}))*\.?$/;

/** True when the name can be compared (DNS-style labels after normalisation); anything else is not counted as canary traffic. */
export function isComparableHost(computer: string): boolean {
  const full = normalizeHost(computer);
  return !!full && HOSTNAME.test(full);
}

export function shortHost(computer: string): string {
  return normalizeHost(computer).split(".")[0] ?? "";
}

export function canaryDefinition(hosts: string[], percent: number, keys: KeyRing): CanaryDefinition {
  const list = [...new Set(hosts.map((h) => normalizeHost(h)).filter(Boolean))].sort();
  const p = Math.max(0, Math.min(100, percent));
  const body = { hosts: list, percent: p, salt_id: keys.canarySaltId };
  return { ...body, sha256: createHash("sha256").update(JSON.stringify(body)).digest("hex") };
}

export function definitionIsEmpty(d: CanaryDefinition): boolean {
  return d.hosts.length === 0 && d.percent === 0;
}

export function describeDefinition(d: CanaryDefinition): string {
  const parts: string[] = [];
  if (d.hosts.length) parts.push(`${d.hosts.length} named host${d.hosts.length === 1 ? "" : "s"}`);
  if (d.percent > 0) parts.push(`${d.percent}% of hosts by keyed hash`);
  return parts.join(" plus ") || "no hosts";
}

export class CanaryMembership {
  private cache = new Lru<string, boolean>(20_000);
  private readonly keys: KeyRing;

  constructor(keys: KeyRing) {
    this.keys = keys;
  }

  /**
   * Is this Computer in the group defined by `d`? The name is normalised first, so an invisible or
   * fullwidth character cannot move a canary host out of the group. A missing or malformed Computer
   * counts as inside the group (it alerts): sensor text that cannot be compared never silences a rule.
   */
  contains(d: CanaryDefinition, computer: string | undefined): boolean {
    if (typeof computer !== "string") return !definitionIsEmpty(d);
    const full = normalizeHost(computer);
    if (!full || !HOSTNAME.test(full)) return !definitionIsEmpty(d);
    const key = `${d.sha256}|${full}`;
    const hit = this.cache.get(key);
    if (hit !== undefined) return hit;
    const short = shortHost(full);
    const inList = d.hosts.includes(full) || d.hosts.includes(short);
    const inShare = d.percent > 0 && this.keys.canaryBucket(short) * 100 < d.percent;
    const v = inList || inShare;
    this.cache.set(key, v);
    return v;
  }
}
