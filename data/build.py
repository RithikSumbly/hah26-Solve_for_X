#!/usr/bin/env python3
"""Rebuild the Mithridate corpus from public sources.   Usage (from data/):  uv run build.py [--skip-fetch]
Stages: fetch -> benign -> attacks -> background -> rules -> web -> manifest.
Nothing is synthesised: every event is a row parsed from a published log. Selection rules are in lib/specs.py."""
import gzip, hashlib, json, os, random, re, shutil, subprocess, sys, tarfile, urllib.request, zipfile, collections, datetime
from pathlib import Path
from multiprocessing import Pool

sys.path.insert(0, str(Path(__file__).parent / "lib"))
from common import *  # noqa
import specs as S
from benign_extract import run as extract_evtx

SKIP_FETCH = "--skip-fetch" in sys.argv
RAWD = RAW
(RAWD / "splunk_files").mkdir(parents=True, exist_ok=True)
MANIFEST = {"generated_utc": datetime.datetime.now(datetime.UTC).strftime("%Y-%m-%dT%H:%M:%SZ"), "files": {}, "sources": {}, "notes": []}
SYN = re.compile(S.SYNTHETIC_ROW_RE, re.I)


def sh(*a, **k):
    subprocess.run(a, check=True, **k)


# ------------------------------------------------------------------ fetch
def fetch():
    # evtx-baseline (Apache-2.0)
    d = RAW / "evtxbase"; d.mkdir(exist_ok=True)
    tgz = d / "all-evtx.tgz"
    if not tgz.exists():
        print("downloading evtx-baseline all-evtx.tgz (621 MB)")
        sh("curl", "-sfL", "-o", str(tgz), S.EVTX_BASELINE_URL)
    if not (d / "x").exists() and not all((RAW / "evtx_eid1" / f"{h[0]}.jsonl").exists() for h in S.BENIGN_HOSTS):
        (d / "x").mkdir()
        with tarfile.open(tgz) as t:
            t.extractall(d / "x", filter="data")
    # splunk attack_data files (Apache-2.0) via LFS media URLs
    for tech, slug, kind, path, *_ in S.ATTACKS:
        if kind != "splunk":
            continue
        out = RAW / "splunk_files" / path.replace("/", "__")
        if not out.exists() or out.stat().st_size == 0:
            sh("curl", "-sfL", "-o", str(out), S.SPLUNK_RAW + "datasets/attack_techniques/" + path)
    # OTRF Security-Datasets (MIT)
    if not (RAW / "otrf").exists():
        env = dict(os.environ, GIT_LFS_SKIP_SMUDGE="1")
        sh("git", "clone", "--depth", "1", S.OTRF_REPO + ".git", str(RAW / "otrf"), env=env)
    # licences
    lic = CORPUS / "LICENSES"; lic.mkdir(parents=True, exist_ok=True)
    for name, url in [("splunk-attack_data-Apache-2.0.txt", "https://raw.githubusercontent.com/splunk/attack_data/master/LICENSE"),
                      ("NextronSystems-evtx-baseline-Apache-2.0.txt", "https://raw.githubusercontent.com/NextronSystems/evtx-baseline/master/LICENSE")]:
        if not (lic / name).exists():
            sh("curl", "-sfL", "-o", str(lic / name), url)
    shutil.copy(RAW / "otrf" / "LICENSE", lic / "OTRF-Security-Datasets-MIT.txt")
    # sigma rules
    sg = RAW / "sigma"
    if not sg.exists():
        sh("git", "clone", "--depth", "1", "--filter=blob:none", "--sparse", S.SIGMA_REPO + ".git", str(sg))
        sh("git", "-C", str(sg), "sparse-checkout", "set", "rules/windows/process_creation")


# ------------------------------------------------------------------ benign
def _extract(args):
    d, = args
    src = RAW / "evtxbase" / "x" / d / "Microsoft-Windows-Sysmon%4Operational.evtx"
    dst = RAW / "evtx_eid1" / f"{d}.jsonl"
    dst.parent.mkdir(exist_ok=True)
    if not dst.exists():
        extract_evtx(str(src), str(dst))
    return d


def benign():
    global ARCHIVE_SHA
    ARCHIVE_SHA = sha256_file(RAW / "evtxbase" / "all-evtx.tgz")
    with Pool(4) as p:
        p.map(_extract, [(h[0],) for h in S.BENIGN_HOSTS])
    out = {"train": [], "holdout": []}
    stats = {}
    for d, split, desc in S.BENIGN_HOSTS:
        src_id = f"evtx-baseline:{d}"
        seen, order = {}, []
        n_raw = 0
        for ordinal, line in enumerate(open(RAW / "evtx_eid1" / f"{d}.jsonl", encoding="utf-8")):
            n_raw += 1
            r = json.loads(line)
            k = tuple(r.get(f) for f in S.BENIGN_DEDUPE_KEY)
            if k in seen:
                seen[k]["_count"] += 1
                continue
            e = normalise(r, src_id, ordinal, "benign", split=split)
            e["_count"] = 1
            seen[k] = e
            order.append(e)
        out[split].extend(order)
        stats[d] = {"split": split, "desc": desc, "raw_eid1": n_raw, "unique": len(order),
                    "first": min(e["UtcTime"] for e in order), "last": max(e["UtcTime"] for e in order),
                    "computers": sorted({e.get("Computer", "") for e in order}),
                    "with_OriginalFileName": sum(1 for e in order if e.get("OriginalFileName"))}
        MANIFEST["sources"][src_id] = {"url": S.EVTX_BASELINE_REPO, "release": S.EVTX_BASELINE_URL, "licence": "Apache-2.0", "host": d, "archive_sha256": ARCHIVE_SHA, **stats[d]}
    for split in ("train", "holdout"):
        p = CORPUS / f"benign.{split}.jsonl"
        n = write_jsonl(p, out[split])
        MANIFEST["files"][f"benign.{split}.jsonl"] = {
            "kind": "benign", "split": split, "ship": True, "events": n, "events_with_repeat_counts": sum(e["_count"] for e in out[split]),
            "sha256": sha256_file(p), "source_url": S.EVTX_BASELINE_URL, "licence": "Apache-2.0 (NextronSystems/evtx-baseline; donated lab hosts, see data/README.md)",
            "hosts": [h for h, s, _ in S.BENIGN_HOSTS if s == split],
            "label_derivation": "label benign by provenance: Sysmon EID1 from clean-install goodware EVTX captured with install of normal software plus basic user interaction. No attack was run on these hosts per the donor README. Not verified event by event.",
            "dedupe": "exact duplicates on " + ",".join(S.BENIGN_DEDUPE_KEY) + " collapsed per host; first occurrence kept; extra field _count holds the number of raw occurrences",
            "caveats": ["lab and VM captures lasting 1 to 9 hours each, not production traffic; do not claim a production false-positive rate",
                        "host-level split: holdout hosts are different machines and OS builds from train hosts",
                        "installer and admin activity (msiexec, powershell, sc, reg) is present and can trip broad rules; that is real benign behaviour, kept on purpose",
                        "unique events only are kept, so n here is the number of distinct behaviours, a conservative n for the 3/n bound"]}
    MANIFEST["benign_stats"] = stats
    print({k: len(v) for k, v in out.items()})
    return out


# ------------------------------------------------------------------ attacks
def is_masq(r):
    img = r.get("Image", "").lower()
    base = img.rsplit("\\", 1)[-1]
    orig = (r.get("OriginalFileName") or "").lower()
    if img.startswith(S.SYSTEM_PREFIXES):
        return False
    if orig in S.MASQ_ORIG and base != orig:
        return True
    return base in S.MASQ_NAMES


def load_rows(kind, path):
    if kind == "splunk":
        f = RAW / "splunk_files" / path.replace("/", "__")
        return list(splunk_eid1(f)), S.SPLUNK_RAW + "datasets/attack_techniques/" + path, f
    base = RAW / "otrf" / "datasets" / "atomic" / "windows" / path
    xd = RAW / "otrf_x" / path.replace("/", "__")
    if not xd.exists():
        xd.mkdir(parents=True)
        with zipfile.ZipFile(base) as z:
            z.extractall(xd)
    rows = []
    for jf in sorted(xd.rglob("*.json")):
        rows.extend(otrf_eid1(jf))
    rows = [(i, r) for i, (_, r) in enumerate(rows)]
    rel = "datasets/atomic/windows/" + path
    return rows, f"{S.OTRF_REPO}/blob/master/{rel}", base


def attacks():
    shutil.rmtree(CORPUS / "attacks", ignore_errors=True)
    CORPUS.joinpath("attacks").mkdir(parents=True, exist_ok=True)
    background = []
    for tech, slug, kind, path, rx, ex, note in S.ATTACKS:
        if kind == "splunk" and path in S.SPLUNK_QUARANTINE:
            continue
        rows, url, local = load_rows(kind, path)
        src_id = ("splunk:" if kind == "splunk" else "otrf:") + path
        cre = re.compile(rx) if rx != "MASQ" else None
        xre = re.compile(ex) if ex else None
        sel, dropped_syn = [], 0
        for ordinal, r in rows:
            blob = " ".join(str(v) for v in r.values())
            if SYN.search(blob):
                dropped_syn += 1
                continue
            text = r.get("Image", "") + " " + r.get("CommandLine", "") + " " + r.get("ParentImage", "")
            hit = is_masq(r) if cre is None else bool(cre.search(r.get("Image", "") + " " + r.get("CommandLine", "")))
            if hit and xre and xre.search(text):
                hit = False
            if hit:
                sel.append(normalise(r, src_id, ordinal, "attack", technique=tech))
            else:
                background.append(normalise(r, src_id, ordinal, "unknown"))
        sel.sort(key=lambda e: e["UtcTime"])
        fn = f"attacks/{tech}__{slug}.jsonl"
        p = CORPUS / fn
        n = write_jsonl(p, sel)
        lic = "Apache-2.0" if kind == "splunk" else "MIT"
        MANIFEST["files"][fn] = {
            "kind": "attack", "technique": tech, "ship": True, "events": n, "sha256": sha256_file(p),
            "source_url": url, "licence": lic + (" (splunk/attack_data)" if kind == "splunk" else " (OTRF/Security-Datasets)"),
            "source_id": src_id, "source_eid1_rows": len(rows), "dropped_synthetic_rows": dropped_syn,
            "label_derivation": ("Sysmon EID1 rows from the source log kept when Image+CommandLine match regex " + repr(rx) +
                                 (" and not " + repr(ex) if ex else "") + ". " + note +
                                 ". All other EID1 rows of the file are discarded from the attack file."),
            "caveats": ["lab telemetry from scripted tests (Atomic Red Team / Empire / Covenant), not real intrusions",
                        "evidence regex can include benign setup commands that name the same binary and can miss child processes that do not name it",
                        "technique tag comes from the dataset folder, not from per-event analyst review",
                        "later rows in this file might still be lab noise if a command line happens to match; events within one file share a host and a few minutes of clock"],
        }
        MANIFEST["sources"][src_id] = {"url": url, "licence": lic, "sha256_local_file": sha256_file(local) if Path(local).is_file() else None}
        print(f"{fn}: {n} / {len(rows)}")
    for q, why in S.SPLUNK_QUARANTINE.items():
        MANIFEST["notes"].append(f"QUARANTINED splunk/attack_data datasets/attack_techniques/{q}: {why}")
    MANIFEST["notes"].append("DROPPED synthetic-looking rows (regex " + S.SYNTHETIC_ROW_RE + "): e.g. two T1197 rows dated 2026-11-11 with example.invalid in the Splunk file, which postdate the lab captures of 2021")
    return background


def background_pool(background):
    seen, out = set(), []
    for e in background:
        k = tuple(e.get(f) for f in S.BENIGN_DEDUPE_KEY)
        if k in seen:
            continue
        seen.add(k)
        e = dict(e); e["_label"] = "unknown"
        out.append(e)
    p = CORPUS / "unknown.background.jsonl"
    n = write_jsonl(p, out)
    MANIFEST["files"]["unknown.background.jsonl"] = {
        "kind": "unknown", "ship": False, "events": n, "sha256": sha256_file(p),
        "source_url": "multiple (splunk/attack_data and OTRF/Security-Datasets files listed under attacks)", "licence": "Apache-2.0 / MIT",
        "label_derivation": "EID1 rows from the attack source files that did NOT match the technique evidence regex, deduped on " + ",".join(S.BENIGN_DEDUPE_KEY),
        "caveats": ["CONTAMINATED: lab hosts that were running attacks at the time; rows can be attack, test harness or Splunk forwarder noise. Label is unknown on purpose.",
                    "never use as benign holdout or in a false-positive count; optional extra diversity for a novelty baseline only",
                    "not shipped to the browser"]}
    print("background", n)


# ------------------------------------------------------------------ rules
def rules():
    dst = ROOT / "rules" / "sigmahq"; dst.mkdir(parents=True, exist_ok=True)
    src = RAW / "sigma" / "rules" / "windows" / "process_creation"
    for f in src.glob("*.yml"):
        shutil.copy(f, dst / f.name)
    commit = subprocess.run(["git", "-C", str(RAW / "sigma"), "rev-parse", "HEAD"], capture_output=True, text=True).stdout.strip()
    (dst / "ATTRIBUTION.md").write_text(
        "# SigmaHQ process_creation rules\n\nSource: https://github.com/SigmaHQ/sigma (rules/windows/process_creation), commit %s.\n"
        "Licence: Detection Rule License (DRL) 1.1, https://github.com/SigmaHQ/Detection-Rule-License . See LICENSE-DRL-1.1.txt.\n"
        "Each rule keeps its original author and reference fields. Copyright remains with the rule authors.\n" % commit)
    shutil.copy(RAW / "sigma" / "LICENSE", dst / "LICENSE-DRL-1.1.txt")
    MANIFEST["rules"] = {"path": "data/rules/sigmahq", "count": len(list(dst.glob("*.yml"))), "commit": commit, "licence": "DRL 1.1"}


# ------------------------------------------------------------------ web
def web(seed=20261129, cap=5000):
    W = ROOT / "corpus-web"; shutil.rmtree(W, ignore_errors=True); W.mkdir()
    rnd = random.Random(seed)
    wm = {"seed": seed, "cap_per_benign_file": cap, "files": {}, "note": "only ship:true sources; sampled with random.Random(seed).sample, original order kept"}

    def sample(name, src_name, ship_src):
        evs = list(read_jsonl(CORPUS / src_name))
        idx = sorted(rnd.sample(range(len(evs)), min(cap, len(evs))))
        p = W / name
        n = write_jsonl(p, [evs[i] for i in idx])
        wm["files"][name] = {"from": src_name, "full_events": len(evs), "events": n, "sha256": sha256_file(p), "gzip_bytes": len(gzip.compress(p.read_bytes(), 9)), "sampled": n < len(evs)}

    assert MANIFEST["files"]["benign.train.jsonl"]["ship"] and MANIFEST["files"]["benign.holdout.jsonl"]["ship"]
    sample("benign.self.sample.jsonl", "benign.train.jsonl", True)
    sample("benign.holdout.sample.jsonl", "benign.holdout.jsonl", True)
    (W / "attacks").mkdir(exist_ok=True)
    for fn, m in MANIFEST["files"].items():
        if m["kind"] == "attack" and m["ship"]:
            shutil.copy(CORPUS / fn, W / fn)
            p = W / fn
            wm["files"][fn] = {"from": fn, "full_events": m["events"], "events": m["events"], "sha256": sha256_file(p), "gzip_bytes": len(gzip.compress(p.read_bytes(), 9)), "sampled": False}
    wm["total_gzip_bytes"] = sum(v["gzip_bytes"] for v in wm["files"].values())
    wm["total_raw_bytes"] = sum((W / k).stat().st_size for k in wm["files"])
    (W / "manifest.json").write_text(json.dumps(wm, indent=2))
    print("corpus-web gzip bytes", wm["total_gzip_bytes"])


def main():
    if not SKIP_FETCH:
        fetch()
    benign()
    bg = attacks()
    background_pool(bg)
    rules()
    web()
    MANIFEST["totals"] = {"benign_train": MANIFEST["files"]["benign.train.jsonl"]["events"], "benign_holdout": MANIFEST["files"]["benign.holdout.jsonl"]["events"],
                          "attack_files": sum(1 for m in MANIFEST["files"].values() if m["kind"] == "attack"),
                          "attack_events": sum(m["events"] for m in MANIFEST["files"].values() if m["kind"] == "attack"),
                          "attack_techniques": sorted({m["technique"] for m in MANIFEST["files"].values() if m["kind"] == "attack"})}
    MANIFEST["rejected_sources"] = [
        {"name": "WinLOLBIN-GT (Zenodo 20533434, CC-BY-4.0)", "reason": "Opened the 500-row benign sample. Rows are generated: LOLBAS catalogue commands with fabricated hosts (CONTOSO), templated rationale text, implausible parent/child pairs (Visio.exe /help from excel.exe, rcsi.exe from services.exe). Not captured telemetry. Rejected to honour the no-synthetic rule."},
        {"name": "Zenodo 24288523 cross-platform ransomware benign runs (CC-BY-4.0)", "reason": "Sysmon process tree per run is about 5 KB of one scripted workload on one VM; not worth 2 GB."},
        {"name": "COMISET (Zenodo 15375146)", "reason": "31 GB single deflate stream of Elastic JSON from real student hosts; no Sysmon EID1 in the first 97 MB; not downloadable selectively."},
        {"name": "EVTX-ATTACK-SAMPLES (GPL-3.0)", "reason": "Not used in this build. If used later it must be ship:false."}]
    (CORPUS / "manifest.json").write_text(json.dumps(MANIFEST, indent=2, ensure_ascii=False))
    print(json.dumps(MANIFEST["totals"], indent=1))


if __name__ == "__main__":
    main()
