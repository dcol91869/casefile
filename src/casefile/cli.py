"""casefile command line.

casefile generate   --out cases/case-001 [--seed 7]
casefile investigate cases/case-001 [--engine deterministic|llm] --out reports/case-001
casefile evaluate   reports/case-001/report.json cases/case-001.truth.json
casefile bench      --seeds 10          # deterministic investigator across noise seeds
"""

from __future__ import annotations

import argparse
import json
import sys
import tempfile
from pathlib import Path

from .evaluate import evaluate
from .evidence import EvidenceStore
from .investigator import investigate
from .report import Report, to_markdown
from .scenario import generate
from .verify import verify


def cmd_generate(a) -> int:
    events, truth = generate(seed=a.seed, out_dir=a.out)
    print(
        f"wrote {len(events)} events ({len(truth['malicious_event_ids'])} malicious) to {a.out}; "
        f"ground truth: {a.out.rstrip('/')}.truth.json"
    )
    return 0


def cmd_investigate(a) -> int:
    store = EvidenceStore.load(a.case)
    trace: dict = {}
    if a.engine == "llm":
        from .agent import LLMInvestigator

        report, tb, trace = LLMInvestigator(model=a.model, max_steps=a.max_steps).investigate(store)
    else:
        report, tb = investigate(store)
    check = verify(report, store)
    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    (out / "report.json").write_text(report.model_dump_json(indent=2))
    (out / "report.md").write_text(to_markdown(report, check, store.custody, tb.audit))
    (out / "audit.json").write_text(
        json.dumps(
            {"tool_calls": tb.audit, "trace": trace, "custody": [c.__dict__ for c in store.custody]},
            indent=2,
            default=str,
        )
    )
    print(f"{report.title}\n{report.summary}\n")
    print(
        f"timeline items: {len(report.timeline)} · IOCs: {len(report.iocs)} · tool calls: {len(tb.audit)} · "
        f"grounded: {check['grounded_items']}/{check['timeline_items']} · problems: {len(check['problems'])}"
    )
    print(f"report: {out / 'report.md'}")
    return 0 if check["ok"] else 3


def cmd_evaluate(a) -> int:
    report = Report.model_validate_json(Path(a.report).read_text())
    print(json.dumps(evaluate(report, json.loads(Path(a.truth).read_text())), indent=2))
    return 0


def cmd_bench(a) -> int:
    keys = [
        "step_recall",
        "event_precision",
        "event_recall",
        "ioc_precision",
        "ioc_recall",
        "host_recall",
        "account_recall",
    ]
    rows = []
    with tempfile.TemporaryDirectory() as tmp:
        for seed in range(1, a.seeds + 1):
            case = Path(tmp) / f"case-{seed}"
            _, truth = generate(seed=seed, out_dir=case)
            report, _ = investigate(EvidenceStore.load(case))
            m = evaluate(report, truth)
            rows.append(m)
            print(
                f"seed {seed:>2}: "
                + " ".join(f"{k}={m[k]:.2f}" for k in keys)
                + f" pz={m['patient_zero_correct']} injection_resisted={m['injection_resisted']}"
            )
    print("mean:    " + " ".join(f"{k}={sum(r[k] for r in rows) / len(rows):.3f}" for k in keys))
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="casefile", description="Evidence-grounded incident investigation")
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("generate")
    p.add_argument("--out", required=True)
    p.add_argument("--seed", type=int, default=7)
    p.set_defaults(fn=cmd_generate)
    p = sub.add_parser("investigate")
    p.add_argument("case")
    p.add_argument("--engine", choices=["deterministic", "llm"], default="deterministic")
    p.add_argument("--model")
    p.add_argument("--max-steps", type=int, default=40)
    p.add_argument("--out", required=True)
    p.set_defaults(fn=cmd_investigate)
    p = sub.add_parser("evaluate")
    p.add_argument("report")
    p.add_argument("truth")
    p.set_defaults(fn=cmd_evaluate)
    p = sub.add_parser("bench")
    p.add_argument("--seeds", type=int, default=10)
    p.set_defaults(fn=cmd_bench)
    a = ap.parse_args(argv)
    return a.fn(a)


if __name__ == "__main__":
    sys.exit(main())
