import hashlib

from casefile.detections import beacons, scan
from casefile.scenario import C2_IP, generate
from casefile.tools import Toolbox


def test_scenario_deterministic_and_truth_consistent():
    a, ta = generate(seed=5)
    b, tb = generate(seed=5)
    assert a == b and ta == tb
    ids = {e["event_id"] for e in a}
    assert set(ta["malicious_event_ids"]) <= ids
    assert len(ta["steps"]) == 10


def test_custody_hashes_match_files(case, store):
    for rec in store.custody:
        assert rec.sha256 == hashlib.sha256((case[0] / rec.file).read_bytes()).hexdigest()
    assert sum(r.events for r in store.custody if r.file.endswith(".jsonl")) == len(store.events)


def test_injection_is_flagged(store):
    flagged = store.injection_flags()
    assert len(flagged) == 1 and store.by_id[flagged[0]]["action"] == "email_received"


def test_beacon_detection(store):
    b = beacons(store)
    assert len(b) == 1 and next(iter(b))[1] == C2_IP


def test_detections_include_the_distractor(store, truth):
    hits = scan(store)
    benign = set(hits) - set(truth["malicious_event_ids"])
    assert len(benign) == 1  # the IT admin's encoded PowerShell: must be ruled out by investigation
    assert store.by_id[benign.pop()]["user"] == "it.admin"


def test_tools_are_read_only_and_audited(store):
    tb = Toolbox(store)
    names = {s["name"] for s in Toolbox.SPECS}
    assert names == {"search_events", "get_event", "detections", "pivot", "process_tree"}
    before = [dict(e) for e in store.events]
    tb.call("pivot", {"entity": C2_IP})
    tb.call("search_events", {"contains": "rar.exe"})
    tb.call("nope", {})
    assert [dict(e) for e in store.events] == before
    assert [a["tool"] for a in tb.audit] == ["pivot", "search_events", "nope"]
    assert all(len(a["result_sha256"]) == 16 for a in tb.audit)


def test_search_and_pivot(store):
    tb = Toolbox(store)
    assert tb.call("pivot", {"entity": C2_IP})["by_action"] == {"network_connect": 25}
    res = tb.call("search_events", {"host": "FS-01", "action": "process_start"})
    assert {e["process"] for e in res["events"]} >= {"rar.exe", "wevtutil.exe"}
