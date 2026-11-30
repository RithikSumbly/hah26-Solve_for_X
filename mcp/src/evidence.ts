// Turns the service's rule and certificate records into compact views. Numbers and engine enums go in the safe
// part; anything that can carry attacker text (titles, YAML, hosts, check details) goes under `untrusted`.
import { EVENTS_MAX, LIST_MAX, Trunc, YAML_MAX, arr, num, obj, str } from "./util.ts";

const SAFE_ID = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/;
const SAFE_ENUM = /^[a-z][a-z0-9_ -]{0,31}$/;
export const safeId = (x: unknown): string | null => (typeof x === "string" && SAFE_ID.test(x) ? x : null);
export const safeEnum = (x: unknown): string | null => (typeof x === "string" && SAFE_ENUM.test(x) ? x : null);

export function evidenceOf(cert: unknown) {
  const body = obj(obj(cert).body);
  const m = obj(body.metrics);
  const hold = obj(m.holdout);
  const all = obj(obj(m.mutants).all);
  const held = obj(obj(m.mutants).heldOut);
  const sig = obj(m.sigmahq);
  return {
    verdict: safeEnum(obj(body.gate).verdict),
    holdout: { events: num(hold.events), false_positives: num(hold.hits), per10k: num(hold.per10k), upper95: num(hold.upper95), upper95_method: safeEnum(hold.upper95Method) },
    variants: { tested: num(all.tested), caught: num(all.caught), recall: num(all.recall) },
    held_out_family: { family: safeEnum(obj(body.seeds).heldOutFamily), tested: num(held.tested), caught: num(held.caught), recall: num(held.recall) },
    sigmahq: { rules: num(sig.rules), variant_recall: num(sig.mutantRecall), variants_caught: num(sig.mutantsCaught), coverage_delta: num(sig.coverageDelta) },
    incident_events: { total: num(obj(m.incidentEvents).total), caught: num(obj(m.incidentEvents).caught) },
    signed_by_key: safeId(obj(cert).keyId),
    time: str(body.time) && /^[0-9T:.\-Z+]{10,40}$/.test(String(body.time)) ? String(body.time) : null,
  };
}

function numericMap(x: unknown): Record<string, number> {
  const out: Record<string, number> = {};
  for (const [k, v] of Object.entries(obj(x)).slice(0, LIST_MAX)) if (typeof v === "number" && Number.isFinite(v) && /^[A-Za-z0-9_.:-]{1,64}$/.test(k)) out[k] = v;
  return out;
}

const ISO = /^[0-9T:.\-Z+]{10,40}$/;
const iso = (x: unknown) => (typeof x === "string" && ISO.test(x) ? x : null);
export function retrohuntView(rh: Record<string, unknown>) {
  return {
    status: safeEnum(rh.status),
    events_scanned: num(rh.events_scanned),
    hits: { total: num(obj(rh.hits).total), seed_incident: num(obj(rh.hits).seed_incident), self_outside_seed: num(obj(rh.hits).self_outside_seed), by_disposition: numericMap(obj(rh.hits).by_disposition) },
    first_hit_at: iso(rh.first_hit_at),
    last_hit_at: iso(rh.last_hit_at),
    duration_ms: num(rh.duration_ms),
    blocks_promotion: rh.blocks_promotion === true,
  };
}

export function ruleView(r: Record<string, unknown>, t: Trunc, detail: boolean) {
  const cert = obj(r.certificate);
  const body = obj(cert.body);
  const gate = obj(body.gate);
  const rh = obj(r.retrohunt);
  const safe: Record<string, unknown> = {
    id: safeId(r.id),
    ring: safeEnum(r.ring),
    paused: r.paused === true,
    pinned: r.pinned === true,
    retired: r.retired === true,
    version: num(r.version),
    created_at: str(r.created_at) && /^[0-9T:.\-Z+]{10,40}$/.test(String(r.created_at)) ? r.created_at : null,
    response_id: safeId(r.response_id),
    certificate_id: safeId(r.certificate_id),
    certificate_verified: r.certificate_verified === true,
    integrity: safeEnum(r.integrity),
    rule_sha256: typeof r.rule_sha256 === "string" && /^[0-9a-f]{64}$/.test(r.rule_sha256) ? r.rule_sha256 : null,
    evidence: evidenceOf(cert),
    hits: numericMap(r.hits),
  };
  const un: Record<string, unknown> = { title: t.str(`rule ${String(r.id)}.title`, r.title, 300) };
  if (detail) {
    safe.gate_checks = t.list("gate checks", arr(gate.checks), LIST_MAX).map((c) => {
      const o = obj(c);
      return { name: safeEnum(o.name), pass: o.pass === true };
    });
    un.gate_check_details = t.list("gate check details", arr(gate.checks), LIST_MAX).map((c) => ({ value: t.str("check.value", obj(c).value, 120), threshold: t.str("check.threshold", obj(c).threshold, 120), detail: t.str("check.detail", obj(c).detail, 400) }));
    un.gate_reasons = t.list("gate reasons", arr(gate.reasons), 10).map((x) => t.str("gate reason", x, 400));
    un.certificate_check = t.str("certificate_check", r.certificate_check, 300);
    un.sigma_yaml = t.str(`rule ${String(r.id)}.yaml`, obj(body.rule).yaml, YAML_MAX);
    un.canary_group = t.deep("canary_group", r.canary_group);
    safe.retrohunt = r.retrohunt ? retrohuntView(rh) : null;
    un.recent_hit_hosts = t.list("hit hosts", arr(obj(rh.hosts).top), EVENTS_MAX).map((h) => ({ host: t.str("host", obj(h).host, 200), hits: num(obj(h).hits) }));
  }
  return { safe, untrusted: un };
}
