"""Investigation report: a typed contract shared by both investigators, plus Markdown rendering."""

from __future__ import annotations

from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from . import attack


class TimelineItem(BaseModel):
    model_config = ConfigDict(extra="forbid")

    ts: str = Field(description="ISO timestamp of the first cited event")
    host: str | None = None
    user: str | None = None
    technique: str = Field(description="MITRE ATT&CK technique ID")
    description: str
    event_ids: list[str] = Field(min_length=1)


class Report(BaseModel):
    model_config = ConfigDict(extra="forbid")

    title: str
    summary: str
    patient_zero: dict[str, str | None]
    affected_hosts: list[str]
    compromised_accounts: list[str]
    iocs: list[str]
    timeline: list[TimelineItem]
    excluded_leads: list[dict[str, Any]] = Field(
        default_factory=list, description="Suspicious but ruled out, with reason"
    )
    gaps: list[str] = Field(default_factory=list)
    recommendations: list[str] = Field(default_factory=list)
    confidence: str = Field(pattern="^(low|medium|high)$")
    investigator: str = "unknown"

    def techniques(self) -> list[str]:
        return sorted(
            {t.technique for t in self.timeline},
            key=lambda t: (
                attack.TACTIC_ORDER.index(attack.tactic(t)) if attack.tactic(t) in attack.TACTIC_ORDER else 99,
                t,
            ),
        )


def to_markdown(
    r: Report, verification: dict | None = None, custody: list | None = None, audit: list | None = None
) -> str:
    L = [
        f"# {r.title}",
        "",
        f"**Confidence:** {r.confidence} · **Investigator:** {r.investigator}",
        "",
        "## Summary",
        "",
        r.summary,
        "",
        "## Scope",
        "",
        f"- **Patient zero:** {r.patient_zero.get('host')} ({r.patient_zero.get('user')})",
        f"- **Affected hosts:** {', '.join(r.affected_hosts)}",
        f"- **Compromised accounts:** {', '.join(r.compromised_accounts)}",
        "",
        "## Timeline",
        "",
        "| Time (UTC) | Host | ATT&CK | What happened | Evidence |",
        "|---|---|---|---|---|",
    ]
    for t in r.timeline:
        ids = ", ".join(t.event_ids[:3]) + (f" +{len(t.event_ids) - 3}" if len(t.event_ids) > 3 else "")
        L.append(
            f"| {t.ts[11:19]} | {t.host or '–'} | {t.technique} {attack.name(t.technique)} | {t.description} | {ids} |"
        )
    L += ["", "## ATT&CK coverage", ""]
    L += [f"- **{attack.tactic(t)}**: {t} {attack.name(t)}" for t in r.techniques()]
    L += ["", "## Indicators of compromise", "", *[f"- `{i}`" for i in r.iocs]]
    if r.excluded_leads:
        L += ["", "## Leads investigated and excluded", ""]
        L += [f"- {x.get('event_id', '')}: {x.get('reason', '')}" for x in r.excluded_leads]
    if r.gaps:
        L += ["", "## Evidence gaps", "", *[f"- {g}" for g in r.gaps]]
    if r.recommendations:
        L += [
            "",
            "## Recommended response (for human decision)",
            "",
            *[f"{i}. {x}" for i, x in enumerate(r.recommendations, 1)],
        ]
    if verification:
        v = verification
        L += [
            "",
            "## Verification",
            "",
            f"- Timeline items grounded in cited evidence: {v['grounded_items']}/{v['timeline_items']}",
            f"- IOCs found verbatim in evidence: {v['grounded_iocs']}/{v['iocs']}",
            f"- Unknown ATT&CK IDs: {len(v['unknown_techniques'])} · Problems: {len(v['problems'])}",
        ]
        L += [f"  - {p}" for p in v["problems"][:20]]
    if custody:
        L += ["", "## Chain of custody", "", "| File | SHA-256 | Events |", "|---|---|---:|"]
        L += [f"| {c.file} | `{c.sha256[:16]}…` | {c.events} |" for c in custody]
    if audit:
        L += [
            "",
            f"## Tool-call audit ({len(audit)} calls)",
            "",
            "| # | Tool | Args | Result hash |",
            "|---|---|---|---|",
        ]
        L += [f"| {a['seq']} | {a['tool']} | `{str(a['args'])[:70]}` | `{a['result_sha256']}` |" for a in audit[:60]]
    return "\n".join(L) + "\n"
