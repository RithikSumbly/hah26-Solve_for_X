// The immune proposer: deterministic, seeded combinations of two to four antigen atoms, each
// combination anchored on at least one high-specificity atom (one that never fires on self).
import type { Atom, Genome, ProcEvent } from "../types.ts";
import { canonicalGenomeKey } from "../sigma/render.ts";
import { isAnchorAtom, preferRobustIdentity, seedPrograms } from "../antigen.ts";
import type { Proposal, Proposer, ProposerInput } from "./types.ts";

/**
 * Atoms that bind every seed event and are not common in self. Identity is OriginalFileName
 * rather than Image when it binds every seed: it survives a rename (round 3, an a priori choice).
 */
export function eligibleAtoms(atoms: readonly Atom[]): Atom[] {
  return preferRobustIdentity(atoms).filter((a) => a.seedHits === a.seedTotal && a.selfFreq < 0.5);
}

/**
 * Anchors are general command-line behaviour atoms (a switch, verb, cmdlet, registry target or
 * encoded structure) that never fire on self. Program identity (Image, OriginalFileName, the
 * program's name in the line), launch context (the parent) and generic syntax cannot anchor a
 * rule, and an instance string of this run never can (round 3: before, an instance or a parent
 * could anchor when nothing else was silent on self).
 */
export function anchorAtoms(atoms: readonly Atom[], seeds: readonly ProcEvent[] = []): Atom[] {
  const programs = seedPrograms(seeds);
  // A mismatch atom names a program too, but as a masquerade (the file is not what the PE says), which is behaviour.
  const cand = atoms.filter((a) => isAnchorAtom(a) && (a.source === "mismatch" || !programs.has(a.value.toLowerCase())));
  const high = cand.filter((a) => a.specificity === "high");
  if (high.length > 0) return high;
  // No anchor is silent on self: the rarest few, so selection can still combine them with others.
  return cand.slice().sort((a, b) => a.selfFreq - b.selfFreq).slice(0, 5);
}

export function genomeOf(atoms: readonly Atom[]): Genome {
  return { clauses: atoms.map((a) => ({ genes: [{ field: a.field, modifiers: a.modifiers, values: [a.value] }] })) };
}

export function immuneProposer(): Proposer {
  return {
    name: "immune",
    id: "immune",
    promptSha256: null,
    async propose(input: ProposerInput): Promise<Proposal[]> {
      const pool = eligibleAtoms(input.atoms);
      const anchors = anchorAtoms(pool, input.seeds);
      if (anchors.length === 0) return [];
      const out: Proposal[] = [];
      const seen = new Set<string>();
      // A renamed binary is a complete detection by itself (a selection and a filter in Sigma).
      for (const a of anchors.filter((x) => x.source === "mismatch")) {
        const genome = genomeOf([a]);
        seen.add(canonicalGenomeKey(genome));
        out.push({ genome, note: `renamed binary: OriginalFileName ${JSON.stringify(a.value)} on an Image of another name` });
      }
      for (let attempt = 0; attempt < input.count * 20 && out.length < input.count; attempt++) {
        const k = 2 + input.rng.int(3);
        const anchor = input.rng.pick(anchors);
        const picked: Atom[] = [anchor];
        const rest = input.rng.shuffle(pool.filter((a) => a.id !== anchor.id));
        for (const a of rest) {
          if (picked.length >= k) break;
          // Do not stack two atoms where one contains the other on the same field (no new information).
          if (picked.some((p) => p.field === a.field && (p.value.toLowerCase().includes(a.value.toLowerCase()) || a.value.toLowerCase().includes(p.value.toLowerCase())))) continue;
          picked.push(a);
        }
        if (picked.length < 2) continue;
        const genome = genomeOf(picked);
        const key = canonicalGenomeKey(genome);
        if (seen.has(key)) continue;
        seen.add(key);
        out.push({ genome, note: `combination of ${picked.length} atoms anchored on ${anchor.field} ${JSON.stringify(anchor.value)}` });
      }
      return out;
    },
  };
}
