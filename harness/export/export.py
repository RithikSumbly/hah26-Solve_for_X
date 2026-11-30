#!/usr/bin/env python3
"""Mithridate rule export CLI (pySigma). JSON on stdout, human summary on stderr.

  uv run export.py export  RULES(dir|file) [--targets a,b] [--out file.json] [--sample N --seed S]
  uv run export.py parity  RULES(dir|file)... [--engine-dir ../../engine] [--corpus ../../data/corpus] [--out-dir out] [--targets ...]
  uv run export.py targets             backends, pipelines and installed versions
  uv run export.py selftest            the field table equals what the pipelines emit

Exit status: 0 success (rules a backend cannot express are reported in the JSON, not an error), 2 usage or load error,
3 selftest failed.
"""
import argparse
import hashlib
import json
import random
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from mithexport.parity import load_rules, run_engine, run_parity  # noqa: E402
from mithexport.schemas import FIELD_MAP, OCSF, SYSMON_FIELDS, selftest  # noqa: E402
from mithexport.targets import TARGETS, convert, versions  # noqa: E402

SCHEMA = "mithridate.export/1"


def target_list(arg):
    ts = list(TARGETS) if not arg else [t.strip() for t in arg.split(",")]
    bad = [t for t in ts if t not in TARGETS]
    if bad:
        print(f"unknown target(s) {bad}; known: {list(TARGETS)}", file=sys.stderr)
        sys.exit(2)
    return ts


def cmd_targets(a):
    out = {"schema": SCHEMA, "versions": versions(),
           "targets": {k: {"language": v["language"], "backend": v["backend"].__name__, "output_format": v["fmt"],
                           "pipeline": getattr(v["pipeline"], "__name__", "composed"), "packages": v["packages"], "note": v["note"]}
                       for k, v in TARGETS.items()}}
    print(json.dumps(out, indent=1))
    return 0


def cmd_export(a):
    rules = load_rules(a.rules)
    if not rules:
        print(f"no Sigma rules found under {a.rules}", file=sys.stderr)
        return 2
    if a.sample:
        rules = random.Random(a.seed).sample(rules, min(a.sample, len(rules)))
    targets = target_list(a.targets)
    out_rules, counts = [], {t: {"exported": 0, "not_expressible": 0} for t in targets}
    for rid, d, src in rules:
        r = {"rule_id": rid, "title": (d or {}).get("title"), "file": src, "targets": {}}
        for t in targets:
            q, err = convert(d, t) if d else (None, src)
            if q is None:
                r["targets"][t] = {"status": "not_expressible", "reason": err}
                counts[t]["not_expressible"] += 1
            else:
                r["targets"][t] = {"status": "exported", "query": q, "sha256": hashlib.sha256(q.encode()).hexdigest()}
                counts[t]["exported"] += 1
        out_rules.append(r)
    doc = {"schema": SCHEMA, "versions": versions(), "targets": {t: {"language": TARGETS[t]["language"], "note": TARGETS[t]["note"]} for t in targets},
           "counts": counts, "rules": out_rules}
    text = json.dumps(doc, indent=1)
    if a.out:
        Path(a.out).parent.mkdir(parents=True, exist_ok=True)
        Path(a.out).write_text(text)
    else:
        print(text)
    print(f"exported {len(rules)} rules: " + "; ".join(f"{t} {c['exported']} ok, {c['not_expressible']} not expressible" for t, c in counts.items()),
          file=sys.stderr)
    return 0


MATRIX_ORDER = ["identical", "identical_zero", "identical_if_normalised", "differs", "not_expressible", "not_checked"]


def markdown(res, meta):
    ts = list(res["summary"])
    L = ["# Round-trip parity matrix", "",
         f"Rules: {len(res['rows'])}. Corpus events: {res['events']}. Reference: the engine's own `match` on the same events. "
         "The exported query is parsed back into an AST and evaluated offline on the corpus mapped to the target's field names. "
         "No vendor product was run.", "",
         "Statuses: `identical` = same event ids as the engine, at least one hit; `identical_zero` = same ids, none (weak evidence: the query at least does not over-match); "
         "`identical_if_normalised` = differs under the documented vendor semantics (case, LIKE escapes, anchored regex) but equals the engine when read with Sigma's intended semantics, "
         "so correct only if the index normalises as the pipeline assumes; `differs` = different ids even under the intended reading; "
         "`not_expressible` = the pySigma backend refused the rule; `not_checked` = outside the emulated subset (reason in parity.json).", "",
         "| target | " + " | ".join(MATRIX_ORDER) + " |", "|---|" + "---|" * len(MATRIX_ORDER)]
    for t in ts:
        s = res["summary"][t]
        L.append(f"| {t} ({TARGETS[t]['language'].replace('|', '/')}) | " + " | ".join(str(s.get(k, 0)) for k in MATRIX_ORDER) + " |")
    L += ["", "## Negative control (does the checker notice a wrong query?)", "",
          "For every rule/target cell that was `identical` with at least one hit, every literal and regex in the parsed query was prefixed with `QQ`; the checker must then report different hits.", "",
          "| target | mutated | detected | hits unchanged |", "|---|---|---|---|"]
    for t, n in res["negative_control"].items():
        L.append(f"| {t} | {n['mutated']} | {n['detected']} | {n['unchanged_hits']} |")
    L += ["", "## Versions", "", "| package | version |", "|---|---|"] + [f"| {k} | {v} |" for k, v in meta["versions"].items()]
    # reasons
    import collections
    why = collections.Counter()
    for r in res["rows"]:
        for t, c in r["cells"].items():
            if c["status"] in ("not_expressible", "not_checked"):
                why[(t, c["status"], c["reason"].split(":")[0] + ": " + (c["reason"].split(":", 1)[1].strip()[:110] if ":" in c["reason"] else ""))] += 1
    L += ["", "## Why cells are not_expressible or not_checked", "", "| target | status | reason | rules |", "|---|---|---|---|"]
    for (t, st, why_), n in sorted(why.items(), key=lambda x: (x[0][0], -x[1])):
        L.append(f"| {t} | {st} | {why_.replace('|', '/')} | {n} |")
    diff = [(r["rule_id"], r["title"], t, c) for r in res["rows"] for t, c in r["cells"].items() if c["status"] == "differs"]
    L += ["", f"## Differing cells ({len(diff)})", ""]
    for rid, title, t, c in diff[:60]:
        L.append(f"- `{rid}` {title} on {t}: engine {c['engine_hits']} hits, query strict {c['query_hits_strict']}, intended {c['query_hits_intended']}; "
                 f"extra {c['extra_in_query']}, missing {c['missing_from_query']}; examples extra {c['examples_extra']} missing {c['examples_missing']}")
    return "\n".join(L) + "\n"


def cmd_parity(a):
    rules = [r for p in a.rules for r in load_rules(p)]
    if not rules:
        print(f"no Sigma rules found under {a.rules}", file=sys.stderr)
        return 2
    if a.sample:
        rules = random.Random(a.seed).sample(rules, min(a.sample, len(rules)))
    eng = {}
    for rp in a.rules:
        try:
            eng.update(run_engine(a.engine_dir, rp, a.corpus)["matches"])
        except Exception as ex:  # noqa: BLE001
            print(f"engine run failed for {rp}: {ex}", file=sys.stderr)
            return 2
    res = run_parity(rules, eng, a.corpus, target_list(a.targets), progress=None)
    def _rel(p):
        # Record paths relative to the repository so outputs never carry the build machine's home folder.
        # The parity subcommand passes a list of rule paths, so lists are mapped item by item.
        import os
        if isinstance(p, (list, tuple)):
            return [_rel(x) for x in p]
        if not isinstance(p, str):
            return p
        root = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", ".."))
        ap = os.path.abspath(p)
        return os.path.relpath(ap, root) if ap.startswith(root + os.sep) else p
    meta = {"schema": SCHEMA, "versions": versions(), "rules_path": _rel(a.rules), "corpus": _rel(a.corpus),
            "semantics": {"strict": "documented product behaviour as modelled (KQL contains/startswith/endswith/=~ case-insensitive and == case-sensitive; SPL text compare case-insensitive; "
                                    "Elastic keyword fields case-sensitive except fields ending .caseless which are lowercase-normalised; ES|QL LIKE and Lucene regex semantics; "
                                    "Lucene-family regex anchored to the whole value)",
                          "intended": "Sigma meaning: text matches case-insensitive, regex unanchored and case-sensitive, backslash literal in ES|QL LIKE",
                          "regex": "Python re is the stand-in for PCRE (SPL), RE2 (KQL) and Lucene regex (Elastic); cells using it carry regex_standin",
                          "missing": "an absent or empty field is treated as null in every target, as in the engine"},
            "not_run": "no Splunk, Defender, Sentinel or Elasticsearch instance (and no Kusto emulator) was available offline; every result is from this repository's own evaluators"}
    out = {**meta, **res}
    if a.out_dir:
        d = Path(a.out_dir); d.mkdir(parents=True, exist_ok=True)
        (d / "parity.json").write_text(json.dumps(out, indent=1))
        (d / "parity.md").write_text(markdown(res, meta))
    else:
        print(json.dumps(out, indent=1))
    print("parity: " + "; ".join(f"{t} " + ",".join(f"{k}={v}" for k, v in sorted(s.items())) for t, s in res["summary"].items()), file=sys.stderr)
    return 0


def cmd_selftest(a):
    bad = selftest()
    print(json.dumps({"ok": not bad, "mismatches": bad, "fields": SYSMON_FIELDS}, indent=1))
    return 0 if not bad else 3


def main():
    ap = argparse.ArgumentParser(prog="export.py")
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("export"); s.add_argument("rules"); s.add_argument("--targets"); s.add_argument("--out")
    s.add_argument("--sample", type=int); s.add_argument("--seed", type=int, default=1); s.set_defaults(fn=cmd_export)
    s = sub.add_parser("parity"); s.add_argument("rules", nargs="+"); s.add_argument("--targets"); s.add_argument("--out-dir")
    s.add_argument("--engine-dir", default=str(Path(__file__).resolve().parents[2] / "engine"))
    s.add_argument("--corpus", default=str(Path(__file__).resolve().parents[2] / "data" / "corpus"))
    s.add_argument("--sample", type=int); s.add_argument("--seed", type=int, default=1); s.set_defaults(fn=cmd_parity)
    sub.add_parser("targets").set_defaults(fn=cmd_targets)
    sub.add_parser("selftest").set_defaults(fn=cmd_selftest)
    a = ap.parse_args()
    return a.fn(a)


if __name__ == "__main__":
    sys.exit(main())
