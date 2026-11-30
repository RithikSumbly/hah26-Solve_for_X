"""Extract Sysmon EID1 from evtx-baseline EVTX files into raw per-host jsonl (pre-dedupe)."""
import json, sys
from evtx import PyEvtxParser

def flat(ev):
    ed = ev.get("EventData") or {}
    out = {k: (v if not isinstance(v, dict) else v.get("#text")) for k, v in ed.items()}
    out["Computer"] = ev["System"].get("Computer")
    return out

def run(src, dst):
    n = 0
    with open(dst, "w", encoding="utf-8") as f:
        for r in PyEvtxParser(src).records_json():
            ev = json.loads(r["data"])["Event"]
            eid = ev["System"]["EventID"]
            if isinstance(eid, dict):
                eid = eid.get("#text")
            if eid != 1:
                continue
            f.write(json.dumps(flat(ev), ensure_ascii=False) + "\n")
            n += 1
    return n

if __name__ == "__main__":
    print(sys.argv[1], run(sys.argv[1], sys.argv[2]))
