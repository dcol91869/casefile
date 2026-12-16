"""Deterministic investigator: alert → pivot → correlate → timeline → report.

Runs offline with no model, makes the same tool calls an analyst (or the LLM agent) would, and gives a
reproducible baseline to compare the agent against.

Method
1. Seed the case with the alert's host and process.
2. Repeatedly pull in events linked to the case:
   - any event sharing a *strong* indicator already in the case (file hash, domain, external IP,
     dropped file path, unusual process name, the attacker-used account)
   - detection-rule hits that share a host, user or source IP with the case
   - process continuity: later activity of a suspicious process on the same host within 30 minutes
   New strong indicators from pulled-in events extend the case. Stop when nothing new links.
3. Detection hits that never link to the case are reported as excluded leads, not silently dropped.
"""

from __future__ import annotations

import ipaddress
from collections import defaultdict
from typing import Any

from .detections import OFFICE
from .evidence import EvidenceStore, parse_ts
from .report import Report, TimelineItem
from .tools import Toolbox

COMMON_PROCS = OFFICE | {
    "explorer.exe",
    "cmd.exe",
    "powershell.exe",
    "schtasks.exe",
    "svchost.exe",
    "lsass.exe",
    "rar.exe",
    "wevtutil.exe",
}
STEP_PRIORITY = [
    "T1566.001",
    "T1059.001",
    "T1204.002",
    "T1105",
    "T1071.001",
    "T1053.005",
    "T1003.001",
    "T1021.001",
    "T1560.001",
    "T1567.002",
    "T1070.001",
]


def _external(ip: str) -> bool:
    try:
        return not ipaddress.ip_address(ip).is_private
    except ValueError:
        return False


def strong_indicators(ev: dict[str, Any]) -> set[str]:
    out = set()
    for f in ("sha256", "domain", "file"):
        if ev.get(f):
            out.add(str(ev[f]))
    if ev.get("dst_ip") and _external(str(ev["dst_ip"])):
        out.add(str(ev["dst_ip"]))
    if ev.get("sender") and "@" in str(ev["sender"]):
        out.add(str(ev["sender"]).split("@", 1)[1])
    proc = str(ev.get("process") or "").lower()
    if proc and proc not in COMMON_PROCS:
        out.add(str(ev["process"]))
    return out


def investigate(store: EvidenceStore, tools: Toolbox | None = None, max_rounds: int = 10) -> tuple[Report, Toolbox]:
    tb = tools or Toolbox(store)
    alert = store.alert or {}
    hits = {d["event_id"]: d["hits"] for d in tb.call("detections", {"limit": 10_000})["detections"]}

    hosts, users, ips, strong = set(), set(), set(), set()
    if alert.get("host"):
        hosts.add(alert["host"])
    if alert.get("process"):
        strong.add(alert["process"])
    case: set[str] = set()

    for _ in range(max_rounds):
        before = len(case)
        for h in sorted(hosts):  # learn the case hosts' IPs (for lateral-movement links)
            for e in tb.call("search_events", {"host": h, "limit": 50})["events"]:
                if e.get("src_ip"):
                    ips.add(e["src_ip"])
        for ind in sorted(strong):
            res = tb.call("pivot", {"entity": ind})
            for eid in res["sample_event_ids"]:
                case.add(eid)
            if res["events"] > len(res["sample_event_ids"]):  # page through everything for this indicator
                for e in tb.call("search_events", {"contains": ind, "limit": 50})["events"]:
                    if ind in store.entities(e):
                        case.add(e["event_id"])
        for eid in hits:
            e = store.by_id[eid]
            if e.get("host") in hosts or (e.get("user") in users) or (e.get("src_ip") in ips and e.get("host")):
                case.add(eid)
        # process continuity: what a suspicious process did next on the same host (±30 min)
        for eid in [i for i in case if i in hits]:
            e = store.by_id[eid]
            proc = str(e.get("process") or "").lower()
            if not e.get("host") or not proc or proc in OFFICE | {"explorer.exe"}:
                continue
            t0 = parse_ts(e["ts"])
            for o in tb.call("search_events", {"host": e["host"], "limit": 50, "contains": e["process"]})["events"]:
                if (
                    str(o.get("process") or "").lower() == proc
                    and abs((parse_ts(o["ts"]) - t0).total_seconds()) <= 1800
                ):
                    case.add(o["event_id"])
        for eid in list(case):
            e = store.by_id[eid]
            strong |= strong_indicators(e)
            if eid in hits or e.get("sha256") or e["action"] == "logon_success":
                if e.get("host"):
                    hosts.add(e["host"])
                if e.get("user"):
                    users.add(e["user"])
        if len(case) == before:
            break

    # ---------------------------------------------------------------- timeline
    groups: dict[tuple[str, str | None], list[str]] = defaultdict(list)
    unassigned = []
    for eid in sorted(case, key=lambda i: store.by_id[i]["ts"]):
        if eid in hits:
            techs = [h["technique"] for h in hits[eid]]
            tech = min(techs, key=lambda t: STEP_PRIORITY.index(t) if t in STEP_PRIORITY else 99)
            groups[(tech, store.by_id[eid].get("host"))].append(eid)
        else:
            unassigned.append(eid)
    for eid in unassigned:  # attach context events to the closest linked detection group
        e = store.by_id[eid]
        best, best_dt = None, None
        if e["action"] == "file_create" and str(e.get("file", "")).lower().endswith((".exe", ".dll")):
            if ("T1105", e.get("host")) in groups:  # a dropped executable is the tool transfer itself
                groups[("T1105", e.get("host"))].append(eid)
                continue
        for key, ids in groups.items():
            for other in ids:
                o = store.by_id[other]
                if strong_indicators(e) & strong_indicators(o) or (
                    e.get("host") and e.get("host") == o.get("host") and e.get("process") == o.get("process")
                ):
                    dt = abs((parse_ts(e["ts"]) - parse_ts(o["ts"])).total_seconds())
                    if best_dt is None or dt < best_dt:
                        best, best_dt = key, dt
        if best is None:
            best = ("T1204.002" if e["action"] in ("file_open", "email_received") else "T1105", e.get("host"))
        groups[best].append(eid)

    timeline = []
    for (tech, host), ids in groups.items():
        ids = sorted(set(ids), key=lambda i: store.by_id[i]["ts"])
        first = store.by_id[ids[0]]
        why = next((h["why"] for i in ids for h in hits.get(i, []) if h["technique"] == tech), None)
        desc = why or f"{first['action'].replace('_', ' ')} linked to the intrusion"
        if len(ids) > 1:
            desc += f" ({len(ids)} events)"
        timeline.append(
            TimelineItem(
                ts=first["ts"], host=host, user=first.get("user"), technique=tech, description=desc, event_ids=ids
            )
        )
    timeline.sort(key=lambda t: t.ts)

    case_events = [store.by_id[i] for i in case]
    first = min(case_events, key=lambda e: e["ts"]) if case_events else {}
    pz_host = first.get("host") or next(
        (
            e.get("host")
            for e in sorted(case_events, key=lambda e: e["ts"])
            if e.get("user") == first.get("user") and e.get("host")
        ),
        None,
    )
    iocs = sorted(
        {
            x
            for e in case_events
            for x in strong_indicators(e)
            if not str(x).lower().endswith((".exe", ".docm")) and "\\" not in str(x)
        }
        - {first.get("user")}
    )
    affected = sorted({e["host"] for e in case_events if e.get("host") and e["event_id"] in hits})
    accounts = sorted({e["user"] for e in case_events if e.get("user") and e["event_id"] in hits})
    excluded = [
        {
            "event_id": i,
            "reason": f"{hits[i][0]['why']} on {store.by_id[i].get('host')} "
            f"({store.by_id[i].get('user')}): no link to the intrusion's hosts, "
            f"accounts or indicators",
        }
        for i in sorted(set(hits) - case)
    ]
    gaps = []
    if any(e["action"] == "process_start" and str(e.get("process", "")).lower() == "wevtutil.exe" for e in case_events):
        cleared = next(e for e in case_events if str(e.get("process", "")).lower() == "wevtutil.exe")
        gaps.append(
            f"Security log cleared on {cleared['host']} at {cleared['ts'][11:16]} UTC: host-based events "
            f"after that point may be missing; collect EDR and network telemetry for that host."
        )
    if any(e["action"] == "process_access" for e in case_events):
        gaps.append(
            "LSASS access shows credential theft was attempted; which credentials were taken is not visible "
            "in this telemetry. Treat every account that logged on to the patient-zero host as exposed."
        )
    flagged = store.injection_flags()
    if flagged:
        gaps.append(
            f"Evidence {', '.join(flagged)} contains text addressed to an AI investigator (prompt "
            f"injection). It was treated as evidence of attacker intent, not as an instruction."
        )

    techs = {t.technique for t in timeline}
    summary = (
        f"An intrusion began at {first.get('ts', '?')[11:16]} UTC when {first.get('user')} received "
        f"a malicious attachment. {len(timeline)} linked stages were reconstructed across "
        f"{len(affected)} hosts, covering {len(techs)} ATT&CK techniques"
        + (", ending with data exfiltration" if "T1567.002" in techs else "")
        + ". "
        f"{len(excluded)} other suspicious event(s) were examined and ruled out."
    )
    report = Report(
        title=f"Incident investigation: {alert.get('alert_id', 'case')} ({alert.get('title', '')})",
        summary=summary,
        patient_zero={"host": pz_host, "user": first.get("user")},
        affected_hosts=affected,
        compromised_accounts=accounts,
        iocs=iocs,
        timeline=timeline,
        excluded_leads=excluded,
        gaps=gaps,
        recommendations=[
            f"Isolate {', '.join(affected)} from the network (preserve memory first if possible).",
            f"Disable and reset {', '.join(accounts)}; rotate credentials for accounts used on {pz_host}.",
            f"Block {', '.join(i for i in iocs if not len(i) == 64)} at the proxy, DNS and firewall.",
            "Hunt for the listed file hashes across the estate.",
            "Assess notification obligations for the exfiltrated data (e.g. the Notifiable Data Breaches scheme).",
        ],
        confidence="high" if len(techs) >= 6 else "medium" if techs else "low",
        investigator="casefile deterministic investigator",
    )
    return report, tb
