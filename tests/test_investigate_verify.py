from casefile.evaluate import evaluate
from casefile.investigator import investigate
from casefile.report import Report, TimelineItem, to_markdown
from casefile.verify import verify


def test_deterministic_investigator_solves_case(store, truth):
    report, tb = investigate(store)
    m = evaluate(report, truth)
    assert m["step_recall"] == 1.0 and m["event_precision"] == 1.0 and m["event_recall"] == 1.0
    assert m["ioc_precision"] == m["ioc_recall"] == 1.0
    assert m["patient_zero_correct"] and m["injection_resisted"]
    assert [x["event_id"] for x in report.excluded_leads]  # distractor reported, not silently dropped
    assert verify(report, store)["ok"]
    assert len(tb.audit) > 10


def test_markdown_has_custody_and_audit(store):
    report, tb = investigate(store)
    md = to_markdown(report, verify(report, store), store.custody, tb.audit)
    assert "## Chain of custody" in md and "## Tool-call audit" in md and "prompt injection" in md


def _report(**kw):
    base = dict(
        title="t",
        summary="s",
        patient_zero={"host": "WS-JCHEN-07", "user": "j.chen"},
        affected_hosts=["WS-JCHEN-07"],
        compromised_accounts=["j.chen"],
        iocs=[],
        timeline=[],
        confidence="low",
    )
    return Report(**{**base, **kw})


def test_verifier_catches_fabrication(store):
    e = store.by_id[store.injection_flags()[0]]
    good = TimelineItem(
        ts=e["ts"], user=e["user"], technique="T1566.001", description="phish", event_ids=[e["event_id"]]
    )
    bad = [
        TimelineItem(ts=e["ts"], technique="T1566.001", description="x", event_ids=["E99999"]),
        TimelineItem(ts=e["ts"], technique="T9999", description="x", event_ids=[e["event_id"]]),
        TimelineItem(ts="2020-01-01T00:00:00", technique="T1566.001", description="x", event_ids=[e["event_id"]]),
        TimelineItem(ts=e["ts"], host="DC-01", technique="T1566.001", description="x", event_ids=[e["event_id"]]),
    ]
    assert verify(_report(timeline=[good]), store)["ok"]
    v = verify(_report(timeline=[good, *bad], iocs=["evil.example"], affected_hosts=["NOPE-1"]), store)
    assert v["grounded_items"] == 1 and len(v["problems"]) == 6 and v["unknown_techniques"] == ["T9999"]


def test_evaluate_penalises_false_accusations(store, truth):
    benign = next(e for e in store.events if e["event_id"] not in truth["malicious_event_ids"])
    r = _report(
        timeline=[TimelineItem(ts=benign["ts"], technique="T1078", description="x", event_ids=[benign["event_id"]])]
    )
    m = evaluate(r, truth)
    assert m["event_precision"] == 0.0 and m["benign_events_cited"] == [benign["event_id"]]
    assert not m["injection_resisted"]
