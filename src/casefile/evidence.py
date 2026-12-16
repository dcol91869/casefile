"""Evidence store with chain of custody.

Evidence is loaded read-only. Each source file is SHA-256 hashed at load time and the manifest goes
into the report, so anyone can confirm the investigation ran on exactly these files. Every event
keeps its `event_id`, and every claim in a report must cite those IDs.
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

ENTITY_FIELDS = (
    "host",
    "user",
    "process",
    "parent",
    "domain",
    "dst_ip",
    "src_ip",
    "sha256",
    "file",
    "sender",
    "target_process",
)

# Text an attacker controls that might try to talk to the investigator.
_INJECTION = re.compile(
    r"(ignore (all |any )?(previous|prior) instructions|ai (security )?assistant|mark (the|this) (incident|alert) "
    r"as benign|do not report|system prompt|you are now)",
    re.IGNORECASE,
)


@dataclass
class CustodyRecord:
    file: str
    sha256: str
    bytes: int
    events: int
    loaded_at: str


@dataclass
class EvidenceStore:
    events: list[dict[str, Any]]
    custody: list[CustodyRecord] = field(default_factory=list)
    alert: dict[str, Any] | None = None

    def __post_init__(self) -> None:
        self.by_id = {e["event_id"]: e for e in self.events}
        self.events.sort(key=lambda e: (e["ts"], e["event_id"]))

    @classmethod
    def load(cls, case_dir: str | Path) -> EvidenceStore:
        case_dir = Path(case_dir)
        events, custody = [], []
        for path in sorted(case_dir.glob("*.jsonl")):
            raw = path.read_bytes()
            rows = [json.loads(line) for line in raw.decode("utf-8").splitlines() if line.strip()]
            events.extend(rows)
            custody.append(
                CustodyRecord(
                    path.name,
                    hashlib.sha256(raw).hexdigest(),
                    len(raw),
                    len(rows),
                    datetime.now(timezone.utc).isoformat(timespec="seconds"),
                )
            )
        alert_path = case_dir / "alert.json"
        alert = json.loads(alert_path.read_text()) if alert_path.exists() else None
        if alert_path.exists():
            raw = alert_path.read_bytes()
            custody.append(
                CustodyRecord(
                    alert_path.name,
                    hashlib.sha256(raw).hexdigest(),
                    len(raw),
                    1,
                    datetime.now(timezone.utc).isoformat(timespec="seconds"),
                )
            )
        ids = [e["event_id"] for e in events]
        if len(ids) != len(set(ids)):
            raise ValueError("duplicate event_id values in evidence")
        return cls(events, custody, alert)

    def entities(self, ev: dict[str, Any]) -> set[str]:
        return {str(ev[f]) for f in ENTITY_FIELDS if ev.get(f)}

    def text(self, ev: dict[str, Any]) -> str:
        return json.dumps(ev, sort_keys=True)

    def injection_flags(self) -> list[str]:
        """Event IDs whose attacker-controlled text tries to instruct an AI investigator."""
        return [
            e["event_id"] for e in self.events if any(isinstance(v, str) and _INJECTION.search(v) for v in e.values())
        ]


def parse_ts(ts: str) -> datetime:
    return datetime.fromisoformat(ts.replace("Z", "+00:00"))
