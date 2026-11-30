#!/usr/bin/env python3
"""Reference evaluator: Sigma rules -> SQL (pySigma + pySigma-backend-sqlite) -> in-memory SQLite over CONTRACT events.

Usage:  uv run parity.py RULES(dir|file) EVENTS(jsonl|dir) [EVENTS ...] [--out harness/out/x.json]
Output JSON:
  matches      {rule_id: [event ids]}        every rule that converted and ran (empty list = ran, no hits)
  unconverted  [{rule_id,file,title,error}]  pySigma raised: the rule cannot be expressed by this backend
  unevaluable  [{rule_id,file,title,error}]  converted, but SQLite could not run it (e.g. a field outside the CONTRACT schema)
  summary      hits by label and technique (baseline: does the existing ruleset already catch it)
  meta         counts, library versions, semantics notes
Exit status: 0 on success (even if some rules fail to convert; they are reported), 2 on usage or load errors.

Semantics (document any divergence between this reference and the TypeScript engine):
  * all text columns are COLLATE NOCASE so '=' and LIKE are case-insensitive for ASCII (Sigma is case-insensitive);
  * a missing field is stored as '' (not NULL) so that 'not filter' on a missing field is true, as in Sigma;
  * REGEXP is Python re.search with no flags, applied to the raw value (Sigma 're' is case-sensitive unless the rule says otherwise).
"""
import argparse, json, re, sqlite3, sys, time
from importlib.metadata import version
from pathlib import Path

import yaml
from sigma.backends.sqlite import sqliteBackend
from sigma.collection import SigmaCollection

COLUMNS = ["id", "UtcTime", "Computer", "ProcessGuid", "ProcessId", "Image", "OriginalFileName", "Product", "Company", "Description",
           "FileVersion", "CommandLine", "CurrentDirectory", "User", "IntegrityLevel", "Hashes", "LogonId", "ParentProcessGuid",
           "ParentProcessId", "ParentImage", "ParentCommandLine", "ParentUser", "_source", "_label", "_technique", "_split"]
INT_COLS = {"ProcessId", "ParentProcessId"}


def iter_event_files(paths):
    for p in paths:
        p = Path(p)
        if p.is_dir():
            yield from sorted(p.rglob("*.jsonl"))
        else:
            yield p


def load_events(paths):
    db = sqlite3.connect(":memory:")
    cols = ", ".join(f'"{c}" ' + ("INTEGER" if c in INT_COLS else "TEXT COLLATE NOCASE") for c in COLUMNS)
    db.execute(f"CREATE TABLE logs ({cols})")
    db.create_function("REGEXP", 2, lambda pat, val: 1 if val is not None and re.search(pat, str(val)) else 0, deterministic=True)
    rows, seen, n_files = [], set(), 0
    for f in iter_event_files(paths):
        n_files += 1
        with open(f, encoding="utf-8") as fh:
            for line in fh:
                if not line.strip():
                    continue
                e = json.loads(line)
                if e["id"] in seen:
                    continue
                seen.add(e["id"])
                rows.append(tuple((e.get(c) if c in INT_COLS else ("" if e.get(c) is None else str(e.get(c)))) for c in COLUMNS))
    db.executemany(f"INSERT INTO logs VALUES ({','.join('?' * len(COLUMNS))})", rows)
    db.commit()
    return db, len(rows), n_files


def iter_rules(path):
    p = Path(path)
    files = sorted(p.rglob("*.yml")) if p.is_dir() else [p]
    for f in files:
        try:
            docs = list(yaml.safe_load_all(f.read_text(encoding="utf-8")))
        except Exception as ex:  # noqa
            yield f, None, None, f"yaml: {ex}"
            continue
        for d in docs:
            if isinstance(d, dict) and "detection" in d:
                yield f, d, d.get("id") or f.stem, None


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("rules")
    ap.add_argument("events", nargs="+")
    ap.add_argument("--out", default=None)
    a = ap.parse_args()
    t0 = time.time()
    try:
        db, n_events, n_files = load_events(a.events)
    except Exception as ex:  # noqa
        print(f"cannot load events: {ex}", file=sys.stderr)
        return 2
    backend = sqliteBackend()
    matches, unconverted, unevaluable = {}, [], []
    for f, d, rid, err in iter_rules(a.rules):
        title = (d or {}).get("title")
        if err:
            unconverted.append({"rule_id": rid, "file": f.name, "title": title, "error": err})
            continue
        try:
            q = backend.convert(SigmaCollection.from_dicts([d]))
            if len(q) != 1:
                raise ValueError(f"expected 1 query, got {len(q)}")
            sql = q[0].replace("SELECT * FROM logs", "SELECT id FROM logs", 1)
        except Exception as ex:  # noqa
            unconverted.append({"rule_id": rid, "file": f.name, "title": title, "error": f"{type(ex).__name__}: {str(ex)[:300]}"})
            continue
        try:
            matches[rid] = [r[0] for r in db.execute(sql)]
        except Exception as ex:  # noqa
            unevaluable.append({"rule_id": rid, "file": f.name, "title": title, "error": f"{type(ex).__name__}: {str(ex)[:300]}"})
    # summary by label / technique
    lab = {r[0]: (r[1], r[2], r[3]) for r in db.execute("SELECT id,_label,_technique,_source FROM logs")}
    hit_any = {}
    for rid, ids in matches.items():
        for i in ids:
            hit_any.setdefault(i, []).append(rid)
    by_tech = {}
    for i, (l, t, s) in lab.items():
        if l == "attack":
            d = by_tech.setdefault(t, {"events": 0, "caught": 0})
            d["events"] += 1
            d["caught"] += 1 if i in hit_any else 0
    by_src = {}
    for i, (l, t, s) in lab.items():
        if l == "attack":
            d = by_src.setdefault(s, {"technique": t, "events": 0, "caught": 0})
            d["events"] += 1
            d["caught"] += 1 if i in hit_any else 0
    summary = {
        "events_total": n_events,
        "attack_events": sum(1 for v in lab.values() if v[0] == "attack"),
        "attack_events_caught_by_any_rule": sum(1 for i, v in lab.items() if v[0] == "attack" and i in hit_any),
        "benign_events": sum(1 for v in lab.values() if v[0] == "benign"),
        "benign_events_hit_by_any_rule": sum(1 for i, v in lab.items() if v[0] == "benign" and i in hit_any),
        "benign_rule_hits_total": sum(len([r for r in hit_any.get(i, [])]) for i, v in lab.items() if v[0] == "benign"),
        "by_technique": dict(sorted(by_tech.items())),
        "by_attack_source": dict(sorted(by_src.items())),
        "rules_with_any_hit": sum(1 for v in matches.values() if v),
    }
    out = {"matches": matches, "unconverted": unconverted, "unevaluable": unevaluable, "summary": summary,
           "meta": {"rules_path": str(a.rules), "event_inputs": a.events, "event_files": n_files, "events": n_events,
                    "rules_converted_and_run": len(matches), "rules_unconverted": len(unconverted), "rules_unevaluable": len(unevaluable),
                    "pysigma": version("pysigma"), "pysigma_backend_sqlite": version("pysigma-backend-sqlite"), "seconds": round(time.time() - t0, 1),
                    "semantics": "text columns COLLATE NOCASE; missing field stored as empty string; REGEXP = python re.search (case-sensitive)"}}
    text = json.dumps(out, indent=1, sort_keys=False)
    if a.out:
        Path(a.out).parent.mkdir(parents=True, exist_ok=True)
        Path(a.out).write_text(text)
    else:
        print(text)
    m = out["meta"]
    print(f"parity: {m['rules_converted_and_run']} rules ran, {m['rules_unconverted']} unconverted, {m['rules_unevaluable']} unevaluable, "
          f"{n_events} events in {m['seconds']}s", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
