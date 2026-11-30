"""Shared helpers for the Mithridate data build: schema normalisation, hashing, parsers."""
import hashlib, html, json, re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent  # data/
RAW = ROOT / "raw"
CORPUS = ROOT / "corpus"

KEEP = ["UtcTime", "Computer", "ProcessGuid", "ProcessId", "Image", "OriginalFileName", "Product", "Company",
        "Description", "FileVersion", "CommandLine", "CurrentDirectory", "User", "IntegrityLevel", "Hashes",
        "LogonId", "ParentProcessGuid", "ParentProcessId", "ParentImage", "ParentCommandLine", "ParentUser"]
INTS = {"ProcessId", "ParentProcessId"}


def sha256_file(p):
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for b in iter(lambda: f.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()


def event_id(source, ordinal):
    return hashlib.sha256(f"{source}:{ordinal}".encode()).hexdigest()[:16]


def normalise(raw, source, ordinal, label, technique=None, split=None):
    """raw: dict of Sysmon EID1 EventData fields (+Computer). Returns CONTRACT ProcEvent dict."""
    e = {"id": event_id(source, ordinal)}
    for k in KEEP:
        v = raw.get(k)
        if v is None or v == "":
            continue
        if k in INTS:
            try:
                v = int(v)
            except (TypeError, ValueError):
                continue
        e[k] = v
    e.setdefault("Image", raw.get("Image", ""))
    e.setdefault("CommandLine", raw.get("CommandLine", ""))
    e["_source"] = source
    e["_label"] = label
    if technique:
        e["_technique"] = technique
    if split:
        e["_split"] = split
    return e


def write_jsonl(path, events):
    path.parent.mkdir(parents=True, exist_ok=True)
    n = 0
    with open(path, "w", encoding="utf-8", newline="\n") as f:
        for e in events:
            f.write(json.dumps(e, ensure_ascii=False, separators=(",", ":")) + "\n")
            n += 1
    return n


def read_jsonl(path):
    with open(path, encoding="utf-8") as f:
        for line in f:
            if line.strip():
                yield json.loads(line)


# ---- Splunk attack_data XmlWinEventLog parser ----
_EV = re.compile(r"<Event [^>]*>.*?</Event>", re.S)
_DATA = re.compile(r"<Data Name='([^']*)'>(.*?)</Data>", re.S)


def splunk_eid1(path):
    """Yield (ordinal, raw dict) for every Sysmon EID 1 event in a Splunk XML log. ordinal counts EID1 events."""
    buf, n = [], 0
    with open(path, "r", encoding="utf-8", errors="replace") as f:
        for line in f:
            buf.append(line)
            if "</Event>" in line:
                text = "".join(buf)
                buf = []
                for m in _EV.finditer(text):
                    x = m.group(0)
                    if "<EventID>1</EventID>" not in x or "Sysmon" not in x[:400]:
                        continue
                    d = {k: html.unescape(v) for k, v in _DATA.findall(x)}
                    c = re.search(r"<Computer>(.*?)</Computer>", x)
                    d["Computer"] = c.group(1) if c else None
                    yield n, d
                    n += 1


def otrf_eid1(path_json):
    """Yield (ordinal, raw dict) for Sysmon EID1 events in an OTRF/Mordor JSON-lines file."""
    n = 0
    with open(path_json, encoding="utf-8", errors="replace") as f:
        for line in f:
            try:
                d = json.loads(line)
            except ValueError:
                continue
            if d.get("EventID") == 1 and "Sysmon" in str(d.get("Channel", "")):
                d["Computer"] = d.get("Hostname")
                yield n, d
                n += 1
