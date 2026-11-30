// Process trees (round 3). An incident is a tree of processes, not a list of events: Sysmon links
// every process to its parent by ProcessGuid and ParentProcessGuid. A detection that misses a
// cmd.exe /c wrapper but catches the program the wrapper starts has still seen the incident, one
// process later. Coverage is therefore reported per tree as well as per event, for SigmaHQ and for
// the bred rules alike. Browser-safe.
import type { ProcEvent } from "./types.ts";

export interface ProcessTree {
  /** Id of the root event (the event whose parent is not in the set). */
  root: string;
  /** Events of the tree, root first, then breadth first. */
  events: ProcEvent[];
}

const guidOf = (e: ProcEvent) => (e.ProcessGuid ?? "").toLowerCase();
const parentGuidOf = (e: ProcEvent) => (e.ParentProcessGuid ?? "").toLowerCase();

/** Children of each event within the set, by ProcessGuid links (an event without a guid has none). */
export function childIndex(events: readonly ProcEvent[]): Map<string, ProcEvent[]> {
  const byGuid = new Map<string, ProcEvent>();
  for (const e of events) {
    const g = guidOf(e);
    if (g && !byGuid.has(g)) byGuid.set(g, e);
  }
  const children = new Map<string, ProcEvent[]>();
  for (const e of events) {
    const p = byGuid.get(parentGuidOf(e));
    if (!p || p === e) continue;
    const list = children.get(p.id) ?? [];
    list.push(e);
    children.set(p.id, list);
  }
  return children;
}

/** Split events into process trees (connected by ProcessGuid and ParentProcessGuid within the set). */
export function processTrees(events: readonly ProcEvent[]): ProcessTree[] {
  const byGuid = new Map<string, ProcEvent>();
  for (const e of events) {
    const g = guidOf(e);
    if (g && !byGuid.has(g)) byGuid.set(g, e);
  }
  const children = childIndex(events);
  const parentOf = (e: ProcEvent): ProcEvent | null => {
    const p = byGuid.get(parentGuidOf(e));
    return p && p !== e ? p : null;
  };
  const seen = new Set<string>();
  const trees: ProcessTree[] = [];
  for (const e of events) {
    // Climb to the root (bounded, in case of a guid cycle in malformed data).
    let root = e;
    for (let hops = 0; hops < 64; hops++) {
      const p = parentOf(root);
      if (!p) break;
      root = p;
    }
    if (seen.has(root.id)) continue;
    const out: ProcEvent[] = [];
    const queue = [root];
    while (queue.length > 0) {
      const x = queue.shift()!;
      if (seen.has(x.id)) continue;
      seen.add(x.id);
      out.push(x);
      for (const c of children.get(x.id) ?? []) queue.push(c);
    }
    trees.push({ root: root.id, events: out });
  }
  // Events reached only through a cycle were never a root: give each its own tree.
  for (const e of events) if (!seen.has(e.id)) trees.push({ root: e.id, events: [e] });
  return trees;
}

export interface TreeCoverage {
  events: number;
  caught: number;
  trees: number;
  /** Trees with at least one caught event. */
  treesCovered: number;
  /** Every tree has a caught event. */
  fullyCovered: boolean;
  /** Missed events with a caught descendant (child, grandchild or further). */
  missedWithCaughtDescendant: number;
  /** Missed events with a caught child or grandchild (depth two, the review's measure). */
  missedWithCaughtChildOrGrandchild: number;
  /** Missed events whose whole tree has no caught event. */
  missedInUncoveredTrees: number;
}

/** Event and tree coverage of a detector over a set of events. */
export function treeCoverage(events: readonly ProcEvent[], caught: (e: ProcEvent) => boolean): TreeCoverage {
  const hit = new Map(events.map((e) => [e.id, caught(e)]));
  const children = childIndex(events);
  const trees = processTrees(events);
  const descends = (e: ProcEvent, maxDepth: number): boolean => {
    let frontier = children.get(e.id) ?? [];
    const visited = new Set<string>([e.id]);
    for (let d = 1; d <= maxDepth && frontier.length > 0; d++) {
      const next: ProcEvent[] = [];
      for (const c of frontier) {
        if (visited.has(c.id)) continue;
        visited.add(c.id);
        if (hit.get(c.id)) return true;
        next.push(...(children.get(c.id) ?? []));
      }
      frontier = next;
    }
    return false;
  };
  const covered = new Set<string>();
  for (const t of trees) if (t.events.some((e) => hit.get(e.id))) for (const e of t.events) covered.add(e.id);
  let missedDesc = 0;
  let missedDesc2 = 0;
  let missedUncovered = 0;
  for (const e of events) {
    if (hit.get(e.id)) continue;
    if (descends(e, 64)) missedDesc++;
    if (descends(e, 2)) missedDesc2++;
    if (!covered.has(e.id)) missedUncovered++;
  }
  const treesCovered = trees.filter((t) => t.events.some((e) => hit.get(e.id))).length;
  return {
    events: events.length,
    caught: [...hit.values()].filter(Boolean).length,
    trees: trees.length,
    treesCovered,
    fullyCovered: treesCovered === trees.length,
    missedWithCaughtDescendant: missedDesc,
    missedWithCaughtChildOrGrandchild: missedDesc2,
    missedInUncoveredTrees: missedUncovered,
  };
}
