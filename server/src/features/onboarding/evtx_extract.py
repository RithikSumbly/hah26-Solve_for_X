"""Sandboxed EVTX reader for the onboarding feature.

Usage: evtx_extract.py <data/lib dir> <input.evtx> <output.jsonl>

Reuses the existing parser module data/lib/benign_extract.py (`flat`) and the evtx library. Writes one JSON line per Sysmon
EID 1 or Security 4688 record (EventData fields plus EventID, Computer, _provider and UtcTime) and prints one JSON summary
line on stdout: records read, kept, every other event ID with its count, and a parse error when the file is cut short.
The input is read, never executed. No network.
"""
import json
import sys

sys.path.insert(0, sys.argv[1])
from benign_extract import flat  # noqa: E402
from evtx import PyEvtxParser  # noqa: E402

KEEP_IDS = {1, 4688}


def main(src, dst):
    other, total, kept, error = {}, 0, 0, None
    it = iter(PyEvtxParser(src).records_json())
    with open(dst, "w", encoding="utf-8", newline="\n") as f:
        while True:
            try:
                r = next(it)
            except StopIteration:
                break
            except Exception as e:  # a damaged chunk ends the read; what was read so far stands
                error = f"{type(e).__name__}: {str(e)[:200]}"
                break
            total += 1
            try:
                ev = json.loads(r["data"])["Event"]
                eid = ev["System"]["EventID"]
                if isinstance(eid, dict):
                    eid = eid.get("#text")
                eid = int(eid)
            except Exception:
                other["unreadable"] = other.get("unreadable", 0) + 1
                continue
            if eid not in KEEP_IDS:
                other[str(eid)] = other.get(str(eid), 0) + 1
                continue
            d = flat(ev)
            d["EventID"] = eid
            prov = ev["System"].get("Provider")
            d["_provider"] = (prov.get("#attributes", {}).get("Name") if isinstance(prov, dict) else prov)
            st = (ev["System"].get("TimeCreated") or {}).get("#attributes", {}).get("SystemTime")
            if st and not d.get("UtcTime"):
                d["UtcTime"] = st
            f.write(json.dumps(d, ensure_ascii=False, separators=(",", ":")) + "\n")
            kept += 1
    print(json.dumps({"total": total, "kept": kept, "other": other, "error": error}))


if __name__ == "__main__":
    main(sys.argv[2], sys.argv[3])
