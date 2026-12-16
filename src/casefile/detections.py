"""Deterministic detection rules. They tell the investigator where to look; they don't decide the case.

Each rule returns (rule_id, technique, why) for an event, or None. Rules are deliberately simple and
transparent; the investigation (pivoting, correlation, timeline) is what separates the real intrusion
from distractors that trip the same rules (e.g. an admin's encoded PowerShell).
"""

from __future__ import annotations

import re
from collections import defaultdict
from typing import Any

from .evidence import EvidenceStore, parse_ts

OFFICE = {"winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe"}
SHELLS = {"powershell.exe", "cmd.exe", "wscript.exe", "cscript.exe", "mshta.exe", "rundll32.exe"}
ENCODED = re.compile(r"\s-(e|enc|encodedcommand)\s", re.IGNORECASE)
MACRO_EXT = (".docm", ".xlsm", ".pptm", ".js", ".hta", ".iso", ".lnk")
USER_WRITABLE_EXE = re.compile(r"\\(appdata|temp|programdata|downloads)\\[^\\]+\.(exe|dll|scr)$", re.IGNORECASE)
ARCHIVERS = {"rar.exe", "7z.exe", "7za.exe", "winrar.exe"}
SANCTIONED_UPLOAD = (".sharepoint.com", ".office365.com", ".microsoft.com")

Hit = tuple[str, str, str]


def _lower(v: Any) -> str:
    return str(v or "").lower()


def rules(ev: dict[str, Any]) -> list[Hit]:
    a, proc, parent, cmd = ev["action"], _lower(ev.get("process")), _lower(ev.get("parent")), ev.get("cmdline") or ""
    hits: list[Hit] = []
    if a == "email_received" and str(ev.get("attachment") or "").lower().endswith(MACRO_EXT):
        hits.append(
            ("MAIL-ATTACH", "T1566.001", f"macro-capable attachment {ev['attachment']} from {ev.get('sender')}")
        )
    if a == "file_open" and str(ev.get("file") or "").lower().endswith(MACRO_EXT):
        hits.append(("FILE-MACRO-OPEN", "T1204.002", f"user opened {ev['file']}"))
    if a == "process_start" and parent in OFFICE and proc in SHELLS:
        hits.append(("PROC-OFFICE-SHELL", "T1204.002", f"{parent} spawned {proc}"))
    if a == "process_start" and proc in {"powershell.exe", "pwsh.exe"} and ENCODED.search(f" {cmd} "):
        hits.append(("PROC-ENC-PS", "T1059.001", "encoded PowerShell command line"))
    if a == "file_create" and USER_WRITABLE_EXE.search(str(ev.get("file") or "")):
        hits.append(("FILE-EXE-USERDIR", "T1105", f"executable written to user-writable path {ev['file']}"))
    if (
        a == "http_request"
        and str(ev.get("url", "")).startswith("http://")
        and str(ev.get("url", "")).endswith((".ps1", ".exe", ".dll", ".hta"))
    ):
        hits.append(("NET-PAYLOAD-HTTP", "T1105", f"payload fetched over plain HTTP: {ev['url']}"))
    if a == "scheduled_task_create":
        hits.append(("PERSIST-SCHTASK", "T1053.005", "scheduled task created"))
    if a == "process_access" and _lower(ev.get("target_process")) == "lsass.exe":
        hits.append(("CRED-LSASS", "T1003.001", f"{proc} opened a handle to lsass.exe"))
    if a == "logon_success" and ev.get("logon_type") == 10 and str(ev.get("user", "")).startswith(("adm.", "svc")):
        hits.append(("AUTH-PRIV-RDP", "T1021.001", f"RDP logon by privileged/service account {ev['user']}"))
    if a == "process_start" and proc in ARCHIVERS and re.search(r"\s-hp\S*", cmd):
        hits.append(("COLL-ARCHIVE-PW", "T1560.001", "password-protected archive created"))
    if (
        a == "http_request"
        and (ev.get("bytes_out") or 0) > 500_000_000
        and not str(ev.get("domain", "")).endswith(SANCTIONED_UPLOAD)
    ):
        hits.append(("EXFIL-LARGE-UPLOAD", "T1567.002", f"{ev['bytes_out'] / 1e9:.2f} GB uploaded to {ev['domain']}"))
    if a == "process_start" and proc == "wevtutil.exe" and " cl " in f" {cmd.lower()} ":
        hits.append(("EVADE-LOG-CLEAR", "T1070.001", "event log cleared"))
    return hits


def beacons(store: EvidenceStore, min_count: int = 10, max_jitter_s: float = 5.0) -> dict[tuple[str, str], list[str]]:
    """Periodic outbound connections (same host/process/destination, near-constant interval): C2 heartbeat."""
    groups: dict[tuple[str, str, str], list[dict]] = defaultdict(list)
    for e in store.events:
        if e["action"] == "network_connect" and e.get("dst_ip"):
            groups[(e["host"], e.get("process", ""), e["dst_ip"])].append(e)
    out = {}
    for (host, _proc, dst), evs in groups.items():
        if len(evs) < min_count:
            continue
        ts = sorted(parse_ts(e["ts"]).timestamp() for e in evs)
        gaps = [b - a for a, b in zip(ts, ts[1:], strict=False)]
        mean = sum(gaps) / len(gaps)
        if mean > 0 and max(abs(g - mean) for g in gaps) <= max_jitter_s:
            out[(host, dst)] = [e["event_id"] for e in evs]
    return out


def scan(store: EvidenceStore) -> dict[str, list[Hit]]:
    """event_id → rule hits, including beacon detection."""
    hits = {e["event_id"]: rules(e) for e in store.events}
    for (host, dst), ids in beacons(store).items():
        for i in ids:
            hits[i].append(("C2-BEACON", "T1071.001", f"periodic beaconing from {host} to {dst}"))
    return {k: v for k, v in hits.items() if v}
