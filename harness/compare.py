#!/usr/bin/env python3
"""Diff two evaluator outputs of the same shape (parity.py output, or any {rule_id: [event ids]} / {"matches": {...}} file).

Usage:  uv run compare.py REFERENCE.json CANDIDATE.json [--max 20]
Exit status: 0 identical on the rules both evaluated; 1 differences; 2 usage error.
Reports: per-rule symmetric differences of matched event ids, rules only one side evaluated, and
rules the reference could not convert (so the candidate must also refuse them: 'no silent support')."""
import argparse, json, sys


def load(p):
    d = json.load(open(p))
    m = d["matches"] if "matches" in d and isinstance(d["matches"], dict) else d
    refused = {x["rule_id"] for x in d.get("unconverted", [])} | {x["rule_id"] for x in d.get("unevaluable", [])} if isinstance(d, dict) and "matches" in d else set()
    return {k: set(v) for k, v in m.items()}, refused


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("reference"); ap.add_argument("candidate"); ap.add_argument("--max", type=int, default=20)
    a = ap.parse_args()
    ref, ref_refused = load(a.reference)
    cand, cand_refused = load(a.candidate)
    both = sorted(set(ref) & set(cand))
    diffs = []
    for r in both:
        miss, extra = ref[r] - cand[r], cand[r] - ref[r]
        if miss or extra:
            diffs.append((r, sorted(miss), sorted(extra)))
    only_ref = sorted(set(ref) - set(cand) - cand_refused)
    only_cand = sorted(set(cand) - set(ref) - ref_refused)
    silently_supported = sorted(set(cand) & ref_refused)   # reference refused, candidate evaluated: needs a human look
    agree = len(both) - len(diffs)
    print(f"rules compared: {len(both)}  identical: {agree}  different: {len(diffs)}")
    print(f"only in reference (candidate neither ran nor refused): {len(only_ref)}")
    print(f"only in candidate (reference did not run it): {len(only_cand)}   of which reference refused it: {len(silently_supported)}")
    tot_ref = sum(len(ref[r]) for r in both); tot_c = sum(len(cand[r]) for r in both)
    print(f"matched events (rules in both): reference {tot_ref}, candidate {tot_c}")
    for r, miss, extra in diffs[: a.max]:
        print(f"  DIFF {r}: missing_in_candidate={len(miss)} extra_in_candidate={len(extra)} e.g. {miss[:2]} {extra[:2]}")
    for r in only_ref[: a.max]:
        print(f"  ONLY-REF {r}")
    for r in silently_supported[: a.max]:
        print(f"  CAND-RAN-REFUSED {r}")
    return 0 if not diffs and not only_ref and not silently_supported else 1


if __name__ == "__main__":
    sys.exit(main())
