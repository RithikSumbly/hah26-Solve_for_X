# Reference for the linre differential tests: Python re.search, the semantics of pySigma's sqlite
# backend (harness/parity.py). Reads [{"source", "flags", "texts"}] as JSON on stdin and writes,
# per regex, either {"error": message} or {"hits": [bool, ...]}.
import json, re, sys

FLAGS = {"i": re.IGNORECASE, "m": re.MULTILINE, "s": re.DOTALL}
out = []
for job in json.load(sys.stdin):
    f = 0
    for c in job["flags"]:
        f |= FLAGS[c]
    try:
        rx = re.compile(job["source"], f)
    except re.error as e:
        out.append({"error": str(e)})
        continue
    out.append({"hits": [rx.search(t) is not None for t in job["texts"]]})
json.dump(out, sys.stdout)
