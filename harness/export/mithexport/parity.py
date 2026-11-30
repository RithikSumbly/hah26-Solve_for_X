"""Round-trip parity: evaluate each exported query, offline, on the corpus mapped to that target's schema, and compare the matching
event ids with the engine's own matches for the same rule."""
import collections
import json
import re
import subprocess
import time
from pathlib import Path

import yaml

from . import parsers
from .parsers import Unsupported
from .qast import Table, evaluate, mask_ids, mutate_ast, pyre
from .schemas import load_events, map_event
from .targets import TARGETS, convert

LANG_PARSER = {"splunk_spl": parsers.parse_spl, "kql_xdr": parsers.parse_kql, "kql_sentinel_asim": parsers.parse_kql,
               "es_lucene": parsers.parse_lucene, "es_esql": parsers.parse_esql, "es_eql": parsers.parse_eql}
DIALECT = {"splunk_spl": "spl", "kql_xdr": "kql", "kql_sentinel_asim": "kql", "es_lucene": "lucene", "es_esql": "esql", "es_eql": "eql"}
# regex engines we do not have offline: Python re stands in. Named so every cell that depends on it says so.
REGEX_STANDIN = {"splunk_spl": "PCRE", "kql_xdr": "RE2", "kql_sentinel_asim": "RE2", "es_lucene": "Lucene regex (anchored)",
                 "es_esql": "Lucene regex (anchored)", "es_eql": "Lucene regex (anchored)"}


def load_rules(path):
    p = Path(path)
    files = sorted(p.rglob("*.yml")) + sorted(p.rglob("*.yaml")) if p.is_dir() else [p]
    out = []
    for f in files:
        try:
            for d in yaml.safe_load_all(f.read_text(encoding="utf-8")):
                if isinstance(d, dict) and "detection" in d:
                    out.append((str(d.get("id") or f.stem), d, f.name))
        except Exception as ex:  # noqa: BLE001
            out.append((f.stem, None, f"{f.name}: yaml error {ex}"))
    return out


def run_engine(engine_dir, rules_path, corpus_dir):
    """Engine CLI `match`; returns {rule_id: [event ids]}."""
    tmp = Path(engine_dir) / "out" / f".match-{abs(hash(str(rules_path)))}.json"
    r = subprocess.run(["node", "src/cli/main.ts", "match", "--rules", str(Path(rules_path).resolve()), "--events", str(Path(corpus_dir).resolve()),
                        "--out", str(tmp)], cwd=engine_dir, capture_output=True, text=True)
    if r.returncode != 0:
        raise RuntimeError(f"engine match failed: {r.stderr[-400:]}")
    d = json.loads(tmp.read_text())
    tmp.unlink()
    return d


def classify(engine_ids, strict_ids, intended_ids):
    e, s, i = set(engine_ids), set(strict_ids), set(intended_ids)
    if s == e:
        return ("identical" if e else "identical_zero"), len(s - e), len(e - s)
    if i == e:
        return "identical_if_normalised", len(s - e), len(e - s)
    return "differs", len(i - e), len(e - i)


def build_tables(events):
    tabs = {}
    for t in TARGETS:
        rows = [map_event(t, e) for e in events]
        caseless = {k for k in rows[0] if k.endswith(".caseless")} if t.startswith("es_") else set()
        tabs[t] = Table(rows, caseless)
    return tabs


def add_derived(table, derived):
    for kind, name, src, rx in derived:
        if kind == "rex":
            crx = pyre(rx)

            def fn(tb, src=src, crx=crx, name=name):
                out = {}
                for v, mask in tb.col(src).items():
                    m = crx.search(v)
                    if m and m.group(name):
                        out[m.group(name)] = out.get(m.group(name), 0) | mask
                return out
            table.register_derived(name, fn)
        else:  # flag: eval X=if(isnotnull(src),"true","false")
            def fn(tb, src=src):
                pres = tb.present(src)
                return {"true": pres, "false": tb.all & ~pres}
            table.register_derived(name, fn)


def evaluate_query(target, query, table):
    """Returns (strict_mask, intended_mask, ast). Raises Unsupported when the query is outside the emulated subset."""
    parsed = LANG_PARSER[target](query)
    if target == "splunk_spl":
        ast, derived = parsed
        add_derived(table, derived)
    else:
        ast = parsed
    d = DIALECT[target]
    return evaluate(ast, table, "strict", d), evaluate(ast, table, "intended", d), ast


def run_parity(rules, engine_matches, corpus_dir, targets=None, negative_control=True, progress=None):
    t0 = time.time()
    events = load_events(corpus_dir)
    ids = [e["id"] for e in events]
    tabs = build_tables(events)
    targets = targets or list(TARGETS)
    rows, summary = [], {t: collections.Counter() for t in targets}
    neg = {t: {"mutated": 0, "detected": 0, "unchanged_hits": 0} for t in targets}
    for rid, d, src in rules:
        row = {"rule_id": rid, "title": (d or {}).get("title"), "file": src, "engine_hits": None, "cells": {}}
        eng = engine_matches.get(rid)
        row["engine_hits"] = None if eng is None else len(eng)
        for t in targets:
            cell = {}
            q, err = convert(d, t) if d else (None, "yaml error")
            if q is None:
                cell = {"status": "not_expressible", "reason": err}
            elif eng is None:
                cell = {"status": "not_checked", "reason": "the engine did not compile this rule, so there is no reference match set"}
            else:
                try:
                    tab = tabs[t]
                    sm, im, ast = evaluate_query(t, q, tab)
                    s_ids, i_ids = mask_ids(sm, ids), mask_ids(im, ids)
                    status, extra, missing = classify(eng, s_ids, i_ids)
                    cell = {"status": status, "engine_hits": len(set(eng)), "query_hits_strict": len(s_ids), "query_hits_intended": len(i_ids)}
                    if status in ("identical_if_normalised", "differs"):
                        e = set(eng)
                        ref = i_ids if status == "differs" else s_ids
                        cell["extra_in_query"] = len(set(ref) - e)
                        cell["missing_from_query"] = len(e - set(ref))
                        cell["examples_extra"] = sorted(set(ref) - e)[:3]
                        cell["examples_missing"] = sorted(e - set(ref))[:3]
                    if re.search(r"regex|rlike|rex field", q, re.I) or "/" in q and t == "es_lucene":
                        cell["regex_standin"] = REGEX_STANDIN[t]
                    if negative_control and eng and status == "identical":
                        neg[t]["mutated"] += 1
                        mm = evaluate(mutate_ast(ast), tab, "strict", DIALECT[t])
                        if mask_ids(mm, ids) != s_ids:
                            neg[t]["detected"] += 1
                        else:
                            neg[t]["unchanged_hits"] += 1
                except Unsupported as ex:
                    cell = {"status": "not_checked", "reason": f"outside the emulated query subset: {ex}"}
                except Exception as ex:  # noqa: BLE001
                    cell = {"status": "not_checked", "reason": f"evaluator error {type(ex).__name__}: {str(ex)[:200]}"}
            row["cells"][t] = cell
            summary[t][cell["status"]] += 1
        rows.append(row)
        if progress:
            progress(len(rows))
    return {"rows": rows, "summary": {t: dict(c) for t, c in summary.items()}, "negative_control": neg, "events": len(events),
            "seconds": round(time.time() - t0, 1)}
