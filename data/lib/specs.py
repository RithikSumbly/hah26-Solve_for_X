"""Attack and benign source specifications. Every selection rule is explicit here and copied into manifest.json."""

SPLUNK_RAW = "https://media.githubusercontent.com/media/splunk/attack_data/master/"
SPLUNK_REPO = "https://github.com/splunk/attack_data"
OTRF_REPO = "https://github.com/OTRF/Security-Datasets"
EVTX_BASELINE_URL = "https://github.com/NextronSystems/evtx-baseline/releases/download/v0.8.5/all-evtx.tgz"
EVTX_BASELINE_REPO = "https://github.com/NextronSystems/evtx-baseline"
SIGMA_REPO = "https://github.com/SigmaHQ/sigma"

# Benign hosts: (directory inside all-evtx.tgz, split, description). Split by whole host so holdout is unseen machines.
BENIGN_HOSTS = [
    ("Logs_Client", "train", "Windows 10 client (donated by phantinuss, Feb 2022)"),
    ("Logs_Win11", "train", "Windows 11 client (donated by frack113, Mar 2022)"),
    ("win2022-0-20348-azure", "train", "Windows Server 2022 Azure VM (donated by Neo23x0, Sep 2022)"),
    ("win7-x86", "train", "Windows 7 x86 (donated by pH-T, Apr 2022)"),
    ("Logs_Win11_2023", "holdout", "Windows 11 dev eval VM (donated by nasbench, Nov 2023)"),
    ("Win2022-AD", "holdout", "Windows Server 2022 Active Directory DC (donated by frack113, Apr 2022)"),
    ("win2022-evtx", "holdout", "Windows Server 2022 (donated by Neo23x0, Apr 2022)"),
]
BENIGN_DEDUPE_KEY = ["Image", "CommandLine", "ParentImage", "ParentCommandLine", "User", "IntegrityLevel", "CurrentDirectory"]

# Splunk files that are known to contain fabricated (placeholder) rows. Quarantined, never used.
SPLUNK_QUARANTINE = {
    "T1059.001/msix_powershell/windows-sysmon.log":
        "rows use placeholder hosts (DESKTOP-ABC123.contoso.local), placeholder hashes (SHA1=1A2B3C4D...) and placeholder GUIDs; not real telemetry",
}
# Row-level synthetic markers: any row whose fields match is dropped from attacks and background.
SYNTHETIC_ROW_RE = r"example\.invalid|contoso\.local|1A2B3C4D5E6F|a1b2c3d4-e5f6-7890"

D = "(?i)"
# (technique, slug, source kind, source path, evidence regex on "Image CommandLine", exclude regex or None, note)
# Splunk paths are relative to datasets/attack_techniques/. OTRF paths relative to datasets/atomic/windows/.
ATTACKS = [
    ("T1059.001", "encoded-powershell", "splunk", "T1059.001/encoded_powershell/windows-sysmon.log",
     D + r"powershell.*\s[-/](e|ec|en|enc|enco|encod|encode|encoded|encodedc\w*)\s+[A-Za-z0-9+/=]{20,}", None,
     "powershell with -enc and a base64 payload"),
    ("T1059.001", "download-cradle", "splunk", "T1059.001/atomic_red_team/windows-sysmon.log",
     D + r"DownloadString|DownloadFile|Net\.WebClient|Invoke-WebRequest|\biwr\b|FromBase64String|ServerXmlHttp|Net\.Sockets", D + r"Install-Atomic|invoke-atomicredteam|Test-Path C:\\AtomicRedTea",
     "powershell download cradles and in-memory script execution; excludes Atomic Red Team installer commands"),
    ("T1059.001", "encoded-hidden-powershell", "splunk", "T1059.001/hidden_powershell/windows-sysmon.log",
     D + r"powershell.*(-encodedcommand|\s-enc\s|-window\w*\s+-?hidden)", None,
     "powershell -EncodedCommand / hidden window, plus cmd /C wrapper rows whose command line carries the same"),
    ("T1059.001", "obfuscated-powershell", "splunk", "T1059.001/obfuscated_powershell/windows-sysmon.log",
     D + r"powershell.*(-encodedcommand|\)\.replace\(|\[char\]|-join)", None,
     "Invoke-Obfuscation style command lines: -EncodedCommand, .Replace, [char], -join"),
    ("T1218.011", "rundll32-mshtml-and-dll", "splunk", "T1218.011/atomic_red_team/windows-sysmon.log",
     D + r"rundll32", None, "any process whose image or command line names rundll32 (includes the cmd.exe /c wrapper)"),
    ("T1218.005", "mshta", "splunk", "T1218.005/atomic_red_team/windows-sysmon.log",
     D + r"mshta", None, "any process whose image or command line names mshta"),
    ("T1218.010", "regsvr32-scrobj", "splunk", "T1218.010/atomic_red_team/windows-sysmon.log",
     D + r"regsvr32", None, "any process whose image or command line names regsvr32 (incl. renamed notregsvr32)"),
    ("T1105", "certutil-urlcache", "splunk", "T1105/atomic_red_team/windows-sysmon.log",
     D + r"certutil[^\n]*(urlcache|verifyctl|/url)", None, "certutil download variants (incl. Unicode dash variants)"),
    ("T1140", "certutil-decode", "splunk", "T1140/atomic_red_team/windows-sysmon.log",
     D + r"certutil", None, "certutil encode/decode"),
    ("T1047", "wmic-atomics", "splunk", "T1047/atomic_red_team/windows-sysmon.log",
     D + r"wmic", D + r"amazon-ssm-agent", "any wmic process (includes discovery wmic); excludes calls whose parent is the lab SSM agent"),
    ("T1053.005", "schtasks-create", "splunk", "T1053.005/atomic_red_team/windows-sysmon.log",
     D + r"schtasks", None, "any schtasks process (create, delete, change)"),
    ("T1003.001", "lsass-dump", "splunk", "T1003.001/atomic_red_team/windows-sysmon.log",
     D + r"comsvcs|procdump|mimikatz|sekurlsa|lsass[._]?(dump|\.dmp|-c)|-ma\s+lsass", D + r"Install-Atomic|Test-Path C:\\AtomicRedTea|Invoke-WebRequest|^C:\\Windows\\System32\\lsass\.exe ",
     "LSASS dump via comsvcs MiniDump, procdump, mimikatz minidump"),
    ("T1070.001", "wevtutil-clear", "splunk", "T1070.001/atomic_red_team/windows-sysmon.log",
     D + r"wevtutil|Clear-EventLog|Remove-EventLog", None, "event log clearing"),
    ("T1490", "shadow-copy-delete", "splunk", "T1490/atomic_red_team/windows-sysmon.log",
     D + r"vssadmin|shadowcopy|wbadmin|bcdedit", None, "inhibit system recovery: vssadmin, wmic shadowcopy, wbadmin, bcdedit"),
    ("T1562.001", "defender-tamper", "splunk", "T1562.001/defender_exclusion_sysmon/sysmon.log",
     D + r"MpPreference", None, "Add-MpPreference/Set-MpPreference exclusions"),
    ("T1562.001", "defender-disable-atomics", "splunk", "T1562.001/atomic_red_team/windows-sysmon.log",
     D + r"MpPreference|windefend|Windows Defender|sc\s+(stop|config)|DisableAntiSpyware|MpCmdRun", D + r"Install-Atomic|Test-Path C:\\AtomicRedTea",
     "defender and security tool disabling via sc, reg, schtasks, powershell"),
    ("T1548.002", "uac-bypass-fodhelper-eventvwr", "splunk", "T1548.002/atomic_red_team/windows-sysmon.log",
     D + r"fodhelper|eventvwr|ComputerDefaults|sdclt|ms-settings|mscfile", None, "auto-elevating binaries and their hijacked registry keys"),
    ("T1197", "bitsadmin", "splunk", "T1197/atomic_red_team/windows-sysmon.log",
     D + r"bitsadmin|BitsTransfer", None, "BITS jobs; two 2026-dated rows with example.invalid dropped as synthetic"),
    ("T1036.003", "renamed-system-binary", "splunk", "T1036.003/atomic_red_team/windows-sysmon.log",
     "MASQ", None, "OriginalFileName is a system interpreter/LOLBin but Image is outside System32/SysWOW64/Program Files; or a system process name run from a user-writable path"),
    # OTRF (Mordor) lab captures; EID1 only, evidence regex narrows to the technique.
    ("T1003.001", "otrf-comsvcs-minidump", "otrf", "credential_access/host/psh_lsass_memory_dump_comsvcs.zip",
     D + r"comsvcs", None, "OTRF SDWIN-201018195009; rundll32 comsvcs.dll MiniDump"),
    ("T1197", "otrf-bitsadmin-download", "otrf", "defense_evasion/host/cmd_bitsadmin_download_psh_script.zip",
     D + r"bitsadmin", None, "OTRF SDWIN-201023023651"),
    ("T1548.002", "otrf-fodhelper", "otrf", "privilege_escalation/host/empire_uac_shellapi_fodhelper.zip",
     D + r"fodhelper|ms-settings", None, "OTRF SDWIN-200904032946 Empire fodhelper UAC bypass"),
    ("T1218.005", "otrf-mshta-vbscript-hta", "otrf", "defense_evasion/host/cmd_mshta_vbscript_execute_psh.zip",
     D + r"mshta", None, "OTRF SDWIN-201022025808"),
    ("T1218.005", "otrf-mshta-javascript-sct", "otrf", "defense_evasion/host/cmd_mshta_javascript_getobject_sct.zip",
     D + r"mshta", None, "OTRF SDWIN-201022022144"),
    ("T1218.010", "otrf-regsvr32-sct", "otrf", "defense_evasion/host/empire_launcher_sct_regsvr32.zip",
     D + r"regsvr32|scrobj", None, "OTRF SDWIN-200721232741 Empire regsvr32 launcher"),
    ("T1218.003", "otrf-cmstp-uac", "otrf", "defense_evasion/host/psh_cmstp_execution_bypassuac.zip",
     D + r"cmstp", None, "OTRF SDWIN-201022015432"),
    ("T1053.005", "otrf-empire-schtasks", "otrf", "persistence/host/empire_schtasks_creation_execution_elevated_user.zip",
     D + r"schtasks", None, "OTRF SDWIN-200921175806"),
    ("T1047", "otrf-wmic-xsl", "otrf", "defense_evasion/host/wmic_remote_xsl_jscript.zip",
     D + r"wmic", None, "OTRF SDWIN-201017061100 (T1220 XSL via wmic; process-creation shape is wmic /format:)"),
]

MASQ_ORIG = {"cmd.exe", "powershell.exe", "wscript.exe", "cscript.exe", "regsvr32.exe", "rundll32.exe", "mshta.exe",
             "certutil.exe", "wmic.exe", "schtasks.exe", "msbuild.exe", "installutil.exe"}
MASQ_NAMES = {"svchost.exe", "lsass.exe", "lsm.exe", "taskhostw.exe", "csrss.exe", "services.exe", "winlogon.exe", "explorer.exe", "notepad.exe"}
SYSTEM_PREFIXES = ("c:\\windows\\system32\\", "c:\\windows\\syswow64\\", "c:\\windows\\winsxs\\", "c:\\program files\\", "c:\\program files (x86)\\")

# Splunk files used for the 'unknown' background pool (contaminated: lab hosts that also ran attacks). Same files as attacks.
