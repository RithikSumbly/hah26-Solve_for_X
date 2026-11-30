/** Facts derived from what the service returns, shared by the pages. Nothing here is invented: a missing value stays missing. */
import { esc, fmt, ringOf, short, personOf, cap } from "./ui.ts";

/** The behaviour name main.ts derives from a rule's conditions, when it has one. */
let behaviour: (r: any) => string = (r) => String(r?.title ?? "");
export function useBehaviour(fn: (r: any) => string) { behaviour = fn; }
export const behaviourOf = (r: any) => behaviour(r);

export const ringWord = (r: any) => (r?.retired ? "retired" : ringOf(r));
export const isHeld = (r: any) => !!(r && !r.retired && (r.paused || r.pinned || (r.integrity && r.integrity !== "ok")));

export interface Proof {
  certified: boolean | null;
  certCheck: string;
  dose: { tested: number; caught: number; recall: number | null; held: { family: string; tested: number; caught: number; recall: number | null } | null } | null;
  self: { events: number; hits: number; upper95: number | null; method: string } | null;
  coverage: { delta: number; onlyCandidate: number; both: number; onlySigmahq: number; neither: number; mutantRecall: number | null; rules: number } | null;
  cost: { share: number } | null;
  checks: any[];
  verdict: string;
}

/** A rule's proof, read from its signed certificate body as the service returned it. */
export function proofOf(r: any): Proof {
  const b = r?.certificate?.body;
  const m = b?.metrics ?? {};
  const mut = m.mutants;
  const held = (mut?.perFamily ?? []).find((f: any) => f.heldOut && f.applicable);
  const hold = m.holdout;
  const sg = m.sigmahq;
  return {
    certified: r?.certificate_verified ?? null,
    certCheck: r?.certificate_check ?? "",
    dose: mut?.all ? { tested: mut.all.tested, caught: mut.all.caught, recall: mut.all.recall ?? null, held: held ? { family: held.family, tested: held.tested, caught: held.caught, recall: held.recall ?? null } : null } : null,
    self: hold ? { events: hold.events, hits: hold.hits, upper95: hold.upper95 ?? null, method: hold.upper95Method ?? "" } : null,
    coverage: sg ? { delta: sg.coverageDelta ?? 0, onlyCandidate: sg.onlyCandidate ?? 0, both: sg.both ?? 0, onlySigmahq: sg.onlySigmahq ?? 0, neither: sg.neither ?? 0, mutantRecall: sg.mutantRecall ?? null, rules: sg.rules ?? 0 } : null,
    cost: m.cost ? { share: m.cost.share } : null,
    checks: b?.gate?.checks ?? [],
    verdict: b?.gate?.verdict ?? "",
  };
}

/** ATT&CK techniques a rule records: the certificate's incident technique, and any attack.tNNNN tag in the rule text. Never inferred. */
export function techniquesOf(r: any): string[] {
  const out = new Set<string>();
  const t = r?.certificate?.body?.incident?.technique;
  if (t) out.add(String(t).toUpperCase());
  const yaml = String(r?.certificate?.body?.rule?.yaml ?? "");
  for (const m of yaml.matchAll(/attack\.(t\d{4}(?:\.\d{3})?)/gi)) out.add(m[1]!.toUpperCase());
  return [...out];
}

/** Who approved a rule to enforce: presented approvals the person with approver rights issued, from the approvals list. */
export function approversOf(S: any, ruleId: string): { approver: string; usedBy: string; at: string }[] {
  const list: any[] = S.approvalsAll?.list ?? [];
  return list.filter((a) => a.rule_id === ruleId && a.status === "used").map((a) => ({ approver: personOf(a.approver), usedBy: personOf(a.used_by ?? ""), at: a.used_at ?? a.issued_at }));
}

export interface Held { say: string; what: string }
/** What stops promotion or analysis until a person looks: the ledger chain, the migration record, each rule's state and certificate, quarantined events. */
export function integrityItems(S: any, time: (iso: string) => string, titleOf: (r: any) => string): Held[] {
  const out: Held[] = [];
  const sentence = (s: string) => { const t = cap(String(s ?? "").trim()); return /[.!?]$/.test(t) ? t : `${t}.`; };
  const c = S.status?.ledger?.chain;
  if (S.verify && !S.verify.ok && !(c && c.ok === false)) out.push({ say: `Held. The ledger does not verify from entry ${S.verify.first_bad}.`, what: `${sentence(S.verify.reason ?? "")} Checked ${time(S.verify.checked_at)}. Promotions wait until an operator restores the ledger or accepts the break.` });
  if (c && c.ok === false) out.push({ say: `Held. The ledger chain breaks at entry ${c.first_bad}.`, what: `${sentence(c.reason ?? "")} Every promotion waits until an operator restores the ledger or accepts the break.` });
  if (S.status?.ledger?.migration?.problem) out.push({ say: "Held. The migration record is not trusted.", what: sentence(S.status.ledger.migration.problem) });
  for (const r of S.rules) {
    if (r.integrity && r.integrity !== "ok") out.push({ say: "Held. Its state is not the one the ledger records.", what: `${titleOf(r)} (${r.id}). ${sentence(r.integrity_reason ?? r.integrity)}` });
    else if (r.certificate_verified === false && /state/.test(r.certificate_check ?? "")) out.push({ say: "Held. Its state is not the one the ledger records.", what: `${titleOf(r)} (${r.id}). ${sentence(r.certificate_check ?? "")}` });
    else if (r.certificate_verified === false) out.push({ say: "Held. Its certificate does not cover the stored rule.", what: `${titleOf(r)} (${r.id}). ${sentence(r.certificate_check ?? "")}` });
  }
  for (const e of S.quarantined ?? []) out.push({ say: "Quarantined. Analysis ran past its budget.", what: `Event ${e.id}, received ${time(e.received_at)}. Held as a finding, never filed as normal.` });
  return out;
}

/** The first line of a person's work on a rule: what the machine cannot do for it. */
export function needsNext(r: any, S: any): { who: string; what: string } | null {
  if (r.retired) return { who: "approver", what: "Restore it to shadow, or leave it retired." };
  const ring = ringWord(r);
  if (ring === "shadow") return { who: "analyst", what: "Read the shadow record, then move it to canary with a reason." };
  if (ring === "canary") {
    const open = (S.approvalsAll?.list ?? []).filter((a: any) => a.rule_id === r.id && a.status === "issued");
    return open.length
      ? { who: "analyst", what: "Present the approval that is already issued; it works once and expires." }
      : { who: "approver", what: "Approve enforce. It must be someone other than the person who moved it to canary." };
  }
  return null;
}

export const proofLine = (p: Proof) => {
  const bits: string[] = [];
  if (p.dose) bits.push(`${fmt(p.dose.caught)} of ${fmt(p.dose.tested)} variants`);
  if (p.self) bits.push(`${fmt(p.self.hits)} of ${fmt(p.self.events)} normal events`);
  return bits.join(", ");
};

export { esc, short };
