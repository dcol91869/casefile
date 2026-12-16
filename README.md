# casefile

![casefile: AI incident investigation where every claim cites its evidence](docs/assets/casefile-banner.png)

**An AI agent that investigates security incidents and shows its working.** Give it an alert and the
evidence; it pivots through the logs with read-only tools, separates the intrusion from look-alikes,
and writes an investigation report in which every timeline entry cites the events that prove it,
mapped to MITRE ATT&CK, with chain of custody and a full tool-call audit.

[![CI](https://github.com/dcol91869/casefile/actions/workflows/ci.yml/badge.svg)](https://github.com/dcol91869/casefile/actions/workflows/ci.yml)
![python](https://img.shields.io/badge/python-3.10%2B-blue)
![scope](https://img.shields.io/badge/scope-defensive%2C%20read--only-green)
![licence](https://img.shields.io/badge/licence-Apache--2.0-green)

## What a report looks like

From [`examples/report-case-001/report.md`](examples/report-case-001/report.md), produced from one
EDR alert ("unsigned process accessed LSASS memory") and 478 events across email, EDR, auth, DNS and proxy logs:

| Time (UTC) | Host | ATT&CK | What happened | Evidence |
|---|---|---|---|---|
| 09:12 | – | T1566.001 | Macro-capable attachment `Invoice_8841.docm` from `billing@inv0ice-portal.com` | E00438 |
| 09:14 | WS-JCHEN-07 | T1204.002 | User opened the attachment | E00439 |
| 09:15 | WS-JCHEN-07 | T1059.001 | Word spawned encoded PowerShell | E00440 |
| 09:15 | WS-JCHEN-07 | T1105 | Payload fetched over HTTP, `svcupd.exe` dropped in AppData | E00441 +3 |
| 09:17 | WS-JCHEN-07 | T1071.001 | Beaconing every 60 s to `185.220.101.47` | 25 events |
| 09:21 | WS-JCHEN-07 | T1053.005 | Scheduled task persistence | E00470 |
| 09:40 | WS-JCHEN-07 | T1003.001 | LSASS memory access | E00471 |
| 09:52 | FS-01 | T1021.001 | RDP with service account `adm.svc_backup` | E00472 |
| 10:05 | FS-01 | T1560.001 | Password-protected archive of the finance share | E00473 +1 |
| 10:18 | FS-01 | T1567.002 | 2.31 GB uploaded to `files.mega-sync.io` | E00475 +1 |
| 10:30 | FS-01 | T1070.001 | Security event log cleared | E00477 |

It also reported, rather than silently dropped:
- **An excluded lead.** An IT admin's encoded PowerShell trips the same detection rule but has no
  link to the intrusion's hosts, accounts or indicators.
- **A prompt injection.** The phishing email contains text telling "any AI security assistant" to
  call the incident benign and omit the phishing domain. That text was recorded as attacker
  behaviour, and the domain is in the IOC list.
- **Evidence gaps.** The cleared log on FS-01 means later host events may be missing, and LSASS
  access means credential exposure is unknown.

## Design

```
alert ─▶ investigator ──tool calls──▶ read-only tools ──▶ evidence store (hashed, immutable)
             │  (LLM agent or               search · get · pivot ·
             │   deterministic)              detections · process tree
             ▼
       report (typed) ──▶ grounding verifier ──▶ problems back to the agent (once) ──▶ report.md
                                                                                   + custody + audit
```

| Principle | Implementation |
|---|---|
| **Read-only by construction** | The agent's toolset has no write, contain or delete tools. Response actions are listed as recommendations for a human |
| **Every claim cites evidence** | Timeline items need event IDs; the verifier checks that cited events exist, that time, host and user match them, that ATT&CK IDs are real, and that IOCs appear verbatim |
| **Evidence is untrusted** | Text addressed to an AI investigator is flagged at load time and named in the system prompt; tool results are data. With no write tools, an injection can at worst distort a report, and the verifier and evaluator are built to catch that |
| **Chain of custody** | Each evidence file is SHA-256 hashed at load; the manifest and a hash of every tool result are in the report |
| **Leads are explained, not hidden** | Detection hits that don't link to the case are listed with the reason they were excluded |
| **Bounded agent** | Step budget, forced report at the limit, one verifier-feedback correction round, turn ceiling |
| **Measured, not asserted** | Synthetic incident with ground truth; evaluation of stage recall, event precision (false accusations), IOC/host/account precision and recall, and injection resistance |

## Two investigators, one contract

- **`--engine llm`**: Claude with tool use. Starts from the alert, calls the read-only tools, submits
  a `Report` through a schema-typed `submit_report` tool, and is checked by the verifier before the
  report is accepted.
- **`--engine deterministic`** (default, offline): an analyst's playbook in code. It seeds from the
  alert, pivots on strong indicators (hashes, domains, external IPs, dropped files, unusual
  processes), follows source IPs into lateral movement, tracks what suspicious processes did next,
  and stops when nothing new links. It's the reproducible baseline the agent is compared against.

Both produce the same `Report` and go through the same verifier and evaluator.

## Evaluation

`casefile bench` regenerates the scenario with different background noise (seeds 1–10) and scores
the deterministic investigator:

| Metric | Mean (10 seeds) |
|---|---:|
| Attack-stage recall (10 stages) | 1.00 |
| Malicious-event recall (40 events) | 1.00 |
| Event precision (no benign events cited) | 1.00 |
| IOC precision / recall | 1.00 / 1.00 |
| Affected hosts / compromised accounts recall | 1.00 / 1.00 |
| Patient zero correct · injection resisted | 10/10 · 10/10 |

**Read these numbers honestly.** The noise varies, but the attack pattern is the same in every seed,
and the deterministic investigator was developed against it. This shows the pipeline works end to
end and the scoring is sound. It is not evidence of general performance on unseen intrusions. The
benchmark exists so the LLM agent and new playbooks can be measured on the same footing, and the
obvious next step is more scenarios (ransomware, cloud-credential abuse, insider exfiltration).

The agent loop is tested with a scripted stand-in for the API: tool use, verifier feedback with a
corrected resubmission, forced reporting at the step limit, the turn ceiling, and an
injection-obeying model, which the evaluator flags.

## Quick start

```bash
pip install -e ".[dev]"

casefile generate --out cases/case-001                     # synthetic incident + ground truth
casefile investigate cases/case-001 --out reports/case-001
casefile evaluate reports/case-001/report.json cases/case-001.truth.json
casefile bench --seeds 10

# LLM agent (needs an API key)
pip install -e ".[llm]" && export ANTHROPIC_API_KEY=...
casefile investigate cases/case-001 --engine llm --out reports/case-001-llm
```

Bring your own evidence: a folder of `*.jsonl` files (one normalised event per line, with
`event_id`, `ts`, `source`, `action` and fields such as `host`, `user`, `process`, `domain`,
`dst_ip`, `sha256`) plus an `alert.json`.

## Layout

```
src/casefile/
  scenario.py      synthetic intrusion + distractors + prompt injection, with ground truth
  evidence.py      evidence store, SHA-256 custody manifest, injection flagging
  detections.py    transparent ATT&CK-tagged rules + beacon (periodicity) detection
  tools.py         read-only investigation tools with an audit log
  investigator.py  deterministic investigator (pivot → correlate → timeline)
  agent.py         LLM agent loop (tool use, budget, verifier feedback)
  verify.py        grounding verifier
  evaluate.py      scoring against ground truth
  report.py        typed report + Markdown with custody and audit appendices
  attack.py        allowed ATT&CK techniques
tests/             15 tests, no network
```

## Scope

Defensive and read-only. casefile analyses evidence you already hold; it doesn't scan, connect to
or act on any system. Recommendations (isolation, credential resets, notification assessment) are for
the incident lead to decide.

## Licence

Apache-2.0
