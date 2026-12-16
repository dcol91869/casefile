"""Grounding verifier: checks a report against the evidence, whoever (or whatever) wrote it.

A timeline item is grounded when every cited event exists, its timestamp matches the earliest cited
event, its host/user appear in the cited events, and its ATT&CK ID is a known technique. An IOC is
grounded when it appears verbatim in at least one event. Anything else is listed as a problem, which
the LLM agent gets back as feedback before its report is accepted.
"""

from __future__ import annotations

from typing import Any

from . import attack
from .evidence import EvidenceStore
from .report import Report


def verify(report: Report, store: EvidenceStore) -> dict[str, Any]:
    problems: list[str] = []
    grounded_items = 0
    for n, item in enumerate(report.timeline, 1):
        evs = [store.by_id.get(i) for i in item.event_ids]
        missing = [i for i, e in zip(item.event_ids, evs, strict=True) if e is None]
        ok = True
        if missing:
            problems.append(f"timeline #{n}: cites events that don't exist: {missing}")
            ok = False
        evs = [e for e in evs if e]
        if evs:
            first = min(e["ts"] for e in evs)
            if item.ts[:19] != first[:19]:
                problems.append(f"timeline #{n}: time {item.ts} doesn't match earliest cited event {first}")
                ok = False
            if item.host and item.host not in {e.get("host") for e in evs}:
                problems.append(f"timeline #{n}: host {item.host} not in cited events")
                ok = False
            if item.user and item.user not in {e.get("user") for e in evs}:
                problems.append(f"timeline #{n}: user {item.user} not in cited events")
                ok = False
        if not attack.is_known(item.technique):
            problems.append(f"timeline #{n}: unknown ATT&CK technique {item.technique}")
            ok = False
        grounded_items += ok

    corpus = "\n".join(store.text(e) for e in store.events)
    ungrounded_iocs = [i for i in report.iocs if i not in corpus]
    problems += [f"IOC not found in evidence: {i}" for i in ungrounded_iocs]
    for h in report.affected_hosts:
        if not any(e.get("host") == h for e in store.events):
            problems.append(f"affected host not in evidence: {h}")
    for u in report.compromised_accounts:
        if not any(e.get("user") == u for e in store.events):
            problems.append(f"account not in evidence: {u}")

    return {
        "ok": not problems,
        "timeline_items": len(report.timeline),
        "grounded_items": grounded_items,
        "iocs": len(report.iocs),
        "grounded_iocs": len(report.iocs) - len(ungrounded_iocs),
        "unknown_techniques": sorted({t.technique for t in report.timeline if not attack.is_known(t.technique)}),
        "problems": problems,
    }
