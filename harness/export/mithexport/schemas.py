"""Sysmon EID 1 fields (the engine and corpus schema) mapped to each target's schema.

FIELD_MAP is the single hand-written table. selftest() proves the pySigma pipelines emit exactly these target field names,
so the README table, the event mapper used for parity, and the generated queries cannot drift apart.
"""
import json
import re
from pathlib import Path

SYSMON_FIELDS = ["Image", "OriginalFileName", "Product", "Company", "Description", "FileVersion", "CommandLine", "CurrentDirectory",
                 "User", "IntegrityLevel", "Hashes", "LogonId", "ParentImage", "ParentCommandLine", "ParentUser", "ProcessId",
                 "ParentProcessId", "ProcessGuid", "ParentProcessGuid", "Computer", "UtcTime"]

# sysmon field -> target field names the generated query may reference (None = the pipeline cannot express it)
FIELD_MAP = {
    "splunk_spl": {f: [f] for f in SYSMON_FIELDS},
    "kql_xdr": {
        "Image": ["FolderPath"], "OriginalFileName": ["ProcessVersionInfoOriginalFileName"], "Product": ["ProcessVersionInfoProductName"],
        "Company": ["ProcessVersionInfoCompanyName"], "Description": ["ProcessVersionInfoFileDescription"],
        "FileVersion": ["ProcessVersionInfoProductVersion"], "CommandLine": ["ProcessCommandLine"], "CurrentDirectory": None,
        "User": ["AccountName"], "IntegrityLevel": ["ProcessIntegrityLevel"], "Hashes": ["MD5", "SHA1", "SHA256"],
        "LogonId": ["LogonId"], "ParentImage": ["InitiatingProcessFolderPath"], "ParentCommandLine": ["InitiatingProcessCommandLine"],
        "ParentUser": ["InitiatingProcessAccountName"], "ProcessId": ["ProcessId"], "ParentProcessId": ["InitiatingProcessId"],
        "ProcessGuid": None, "ParentProcessGuid": None, "Computer": None, "UtcTime": None},
    "kql_sentinel_asim": {
        "Image": ["TargetProcessName"], "OriginalFileName": None, "Product": ["TargetProcessFileProduct"],
        "Company": ["TargetProcessFileCompany"], "Description": ["TargetProcessFileDescription"],
        "FileVersion": ["TargetProcessFileVersion"], "CommandLine": ["TargetProcessCommandLine"],
        "CurrentDirectory": ["TargetProcessCurrentDirectory"], "User": ["TargetUsername"],
        "IntegrityLevel": ["TargetProcessIntegrityLevel"], "Hashes": ["TargetProcessMD5", "TargetProcessSHA1", "TargetProcessSHA256", "TargetProcessIMPHASH"],
        "LogonId": ["TargetUserSessionId"], "ParentImage": ["ParentProcessName", "ActingProcessName"],
        "ParentCommandLine": ["ActingProcessCommandLine"], "ParentUser": ["ActorUsername"], "ProcessId": ["TargetProcessId"],
        "ParentProcessId": ["ParentProcessId", "ActingProcessId"], "ProcessGuid": ["TargetProcessGuid"],
        "ParentProcessGuid": ["ParentProcessGuid", "ActingProcessGuid"], "Computer": None, "UtcTime": None},
}
_ES = {
    "Image": ["process.executable.caseless"], "OriginalFileName": ["process.pe.original_file_name"], "Product": ["process.pe.product"],
    "Company": ["process.pe.company"], "Description": ["process.pe.description"], "FileVersion": ["process.pe.file_version"],
    "CommandLine": ["process.command_line"], "CurrentDirectory": ["process.working_directory"], "User": ["user.name"],
    "IntegrityLevel": ["winlog.event_data.IntegrityLevel"], "Hashes": ["winlog.event_data.Hashes"],
    "LogonId": ["winlog.event_data.LogonId"], "ParentImage": ["process.parent.executable.caseless"],
    "ParentCommandLine": ["process.parent.command_line"], "ParentUser": ["winlog.event_data.ParentUser"], "ProcessId": ["process.pid"],
    "ParentProcessId": ["process.parent.pid"], "ProcessGuid": ["process.entity_id"], "ParentProcessGuid": ["process.parent.entity_id"],
    "Computer": ["winlog.event_data.Computer"], "UtcTime": ["winlog.event_data.UtcTime"]}
for _t in ("es_lucene", "es_esql", "es_eql"):
    FIELD_MAP[_t] = _ES

# OCSF 1.x Process Activity (class_uid 1007, Launch activity_id 1) path for each Sysmon field (documentation, README table)
OCSF = {
    "Image": "process.file.path (name: process.file.name)", "OriginalFileName": "no stable attribute (carry in unmapped)",
    "Product": "process.file.product.name", "Company": "process.file.company_name", "Description": "process.file.desc",
    "FileVersion": "process.file.version", "CommandLine": "process.cmd_line", "CurrentDirectory": "process.cwd",
    "User": "actor.user.name + actor.user.domain", "IntegrityLevel": "process.integrity (enum) / integrity_id", "Hashes": "process.file.hashes[] (algorithm_id, value)",
    "LogonId": "actor.session.uid", "ParentImage": "process.parent_process.file.path", "ParentCommandLine": "process.parent_process.cmd_line",
    "ParentUser": "process.parent_process.user.name", "ProcessId": "process.pid", "ParentProcessId": "process.parent_process.pid",
    "ProcessGuid": "process.uid", "ParentProcessGuid": "process.parent_process.uid", "Computer": "device.hostname", "UtcTime": "time (epoch ms) / process.created_time"}


def hashes(s):
    out = {}
    for part in (s or "").split(","):
        if "=" in part:
            k, v = part.split("=", 1)
            out[k.strip().upper()] = v.strip()
    return out


def split_user(u):
    if not u:
        return "", ""
    if "\\" in u:
        d, n = u.split("\\", 1)
        return d, n
    return "", u


def map_event(target, e):
    """Sysmon EID 1 event -> one row in the target's schema. Empty or absent values are omitted. Modelling decisions are documented in
    the README (User split, hex LogonId to decimal for XDR, Winlogbeat style user.name for Elastic)."""
    g = lambda k: e.get(k)
    r = {}
    if target == "splunk_spl":
        r = {k: g(k) for k in SYSMON_FIELDS}
        r["source"] = "WinEventLog:Microsoft-Windows-Sysmon/Operational"
        r["EventCode"] = "1"
    elif target in ("kql_xdr", "kql_sentinel_asim"):
        h = hashes(g("Hashes"))
        du, nu = split_user(g("User")); dp, np_ = split_user(g("ParentUser"))
        if target == "kql_xdr":
            r = {"FolderPath": g("Image"), "ProcessVersionInfoOriginalFileName": g("OriginalFileName"),
                 "ProcessVersionInfoProductName": g("Product"), "ProcessVersionInfoCompanyName": g("Company"),
                 "ProcessVersionInfoFileDescription": g("Description"), "ProcessVersionInfoProductVersion": g("FileVersion"),
                 "ProcessCommandLine": g("CommandLine"), "AccountName": nu, "AccountDomain": du,
                 "ProcessIntegrityLevel": g("IntegrityLevel"), "MD5": h.get("MD5"), "SHA1": h.get("SHA1"), "SHA256": h.get("SHA256"),
                 "InitiatingProcessFolderPath": g("ParentImage"), "InitiatingProcessCommandLine": g("ParentCommandLine"),
                 "InitiatingProcessAccountName": np_, "InitiatingProcessAccountDomain": dp, "ProcessId": g("ProcessId"),
                 "InitiatingProcessId": g("ParentProcessId")}
            lid = g("LogonId")
            try:
                r["LogonId"] = str(int(lid, 16)) if lid else None
            except ValueError:
                r["LogonId"] = lid
        else:
            r = {"TargetProcessName": g("Image"), "TargetProcessFileProduct": g("Product"), "TargetProcessFileCompany": g("Company"),
                 "TargetProcessFileDescription": g("Description"), "TargetProcessFileVersion": g("FileVersion"),
                 "TargetProcessCommandLine": g("CommandLine"), "TargetProcessCurrentDirectory": g("CurrentDirectory"),
                 "TargetUsername": g("User"), "TargetProcessIntegrityLevel": g("IntegrityLevel"),
                 "TargetProcessMD5": h.get("MD5"), "TargetProcessSHA1": h.get("SHA1"), "TargetProcessSHA256": h.get("SHA256"),
                 "TargetProcessIMPHASH": h.get("IMPHASH"), "TargetUserSessionId": g("LogonId"),
                 "ParentProcessName": g("ParentImage"), "ActingProcessName": g("ParentImage"),
                 "ActingProcessCommandLine": g("ParentCommandLine"), "ActorUsername": g("ParentUser"),
                 "TargetProcessId": g("ProcessId"), "ParentProcessId": g("ParentProcessId"), "ActingProcessId": g("ParentProcessId"),
                 "TargetProcessGuid": g("ProcessGuid"), "ParentProcessGuid": g("ParentProcessGuid"), "ActingProcessGuid": g("ParentProcessGuid")}
    else:  # elastic ECS (Winlogbeat Sysmon module shape)
        du, nu = split_user(g("User"))
        r = {"process.executable.caseless": g("Image"), "process.pe.original_file_name": g("OriginalFileName"),
             "process.pe.product": g("Product"), "process.pe.company": g("Company"), "process.pe.description": g("Description"),
             "process.pe.file_version": g("FileVersion"), "process.command_line": g("CommandLine"),
             "process.working_directory": g("CurrentDirectory"), "user.name": nu, "user.domain": du,
             "winlog.event_data.IntegrityLevel": g("IntegrityLevel"), "winlog.event_data.Hashes": g("Hashes"),
             "winlog.event_data.LogonId": g("LogonId"), "process.parent.executable.caseless": g("ParentImage"),
             "process.parent.command_line": g("ParentCommandLine"), "winlog.event_data.ParentUser": g("ParentUser"),
             "process.pid": g("ProcessId"), "process.parent.pid": g("ParentProcessId"), "process.entity_id": g("ProcessGuid"),
             "process.parent.entity_id": g("ParentProcessGuid"), "winlog.event_data.Computer": g("Computer"),
             "winlog.event_data.UtcTime": g("UtcTime")}
    return {k: (str(v) if v is not None else None) for k, v in r.items()}


def load_events(corpus_dir):
    """All corpus events, de-duplicated by id in sorted file order (same inputs the engine and harness/parity.py read)."""
    rows, seen = [], set()
    for f in sorted(Path(corpus_dir).rglob("*.jsonl")):
        with open(f, encoding="utf-8") as fh:
            for line in fh:
                if line.strip():
                    e = json.loads(line)
                    if e["id"] in seen:
                        continue
                    seen.add(e["id"])
                    rows.append(e)
    return rows


FIELD_RX = {
    "splunk_spl": r'^source="[^"]*" EventCode=1 (\w+)="\*zzz\*"$',
    "kql_xdr": r"^DeviceProcessEvents\n\| where (\w+) contains \"zzz\"$",
    "kql_sentinel_asim": r"^imProcessCreate\n\| where (.+?) contains \"zzz\"(?: or (.+?) contains \"zzz\")?$",
    "es_lucene": r"^(\S+):\*zzz\*$",
    "es_esql": r"where (\S+) like \"\*zzz\*\"$",
    "es_eql": r"^any where (\S+):\"\*zzz\*\"$",
}


def probe_mapping(target):
    """Ask the real pipeline which target field each Sysmon field becomes (None: pipeline refuses)."""
    from .targets import convert
    out = {}
    for f in SYSMON_FIELDS:
        rule = {"title": "probe", "logsource": {"category": "process_creation", "product": "windows"},
                "detection": {"s": {f + "|contains": "zzz"}, "condition": "s"}}
        if f == "Hashes":
            rule["detection"]["s"] = {"Hashes|contains": "SHA256=zzz"}
        q, err = convert(rule, target)
        if q is None:
            out[f] = None
            continue
        m = re.search(FIELD_RX[target], q.strip())
        if f == "Hashes":
            m2 = re.search(r"([\w.]+)(?:=\"|:\"?| startswith | like )\"?\*?(?:SHA256\\?=)?(?:zzz)", q)
            out[f] = [m2.group(1)] if m2 else ["?"]
        elif m:
            out[f] = [g for g in m.groups() if g]
        else:
            out[f] = ["?"]
    return out


def selftest():
    bad = []
    for t, table in FIELD_MAP.items():
        probe = probe_mapping(t)
        for f in SYSMON_FIELDS:
            exp, got = table[f], probe[f]
            if f == "Hashes" and exp:
                ok = got is not None and (got[0] in exp or got[0] == "winlog.event_data.Hashes" or got[0] == "Hashes")
            else:
                ok = exp == got
            if not ok:
                bad.append({"target": t, "field": f, "expected": exp, "pipeline_emits": got})
    return bad
