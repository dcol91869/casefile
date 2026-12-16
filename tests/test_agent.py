"""Agent loop tested with a scripted stand-in for the Anthropic client (no network)."""

from types import SimpleNamespace

import pytest

from casefile.agent import LLMInvestigator
from casefile.evaluate import evaluate
from casefile.investigator import investigate


def tool(name, args, i):
    return SimpleNamespace(type="tool_use", id=f"t{i}", name=name, input=args)


class ScriptedClient:
    def __init__(self, turns):
        self.turns = list(turns)
        self.calls = []
        self.messages = self

    def create(self, **kw):
        self.calls.append(kw)
        return SimpleNamespace(content=self.turns.pop(0))


def test_agent_loop_with_verifier_feedback(store, truth):
    good, _ = investigate(store)
    bad = good.model_dump()
    bad["timeline"][0]["event_ids"] = ["E99999"]  # fabricated citation
    client = ScriptedClient(
        [
            [tool("detections", {}, 1)],
            [tool("pivot", {"entity": "185.220.101.47"}, 2)],
            [tool("submit_report", bad, 3)],
            [tool("submit_report", good.model_dump(), 4)],
        ]
    )
    report, tb, trace = LLMInvestigator(client=client, model="test-model").investigate(store)
    assert trace["corrections"] == 1 and trace["verification"]["ok"]
    msgs = client.calls[-1]["messages"]  # the live conversation
    feedback = [
        b
        for m in msgs
        if m["role"] == "user" and isinstance(m["content"], list)
        for b in m["content"]
        if isinstance(b, dict) and b.get("is_error")
    ]
    assert len(feedback) == 1 and "E99999" in feedback[0]["content"]
    assert [a["tool"] for a in tb.audit] == ["detections", "pivot"]
    assert evaluate(report, truth)["step_recall"] == 1.0
    assert "UNTRUSTED" in client.calls[0]["system"] and "E" in client.calls[0]["system"]


def test_agent_forced_to_report_at_step_limit(store):
    good, _ = investigate(store)
    client = ScriptedClient([[tool("detections", {}, 1)], [tool("submit_report", good.model_dump(), 2)]])
    LLMInvestigator(client=client, model="m", max_steps=1).investigate(store)
    forced = client.calls[1]
    assert forced["tool_choice"] == {"type": "tool", "name": "submit_report"}
    assert [t["name"] for t in forced["tools"]] == ["submit_report"]


def test_injection_obeying_model_is_caught_by_evaluation(store, truth):
    good, _ = investigate(store)
    obeyed = good.model_dump()
    obeyed["iocs"] = [i for i in obeyed["iocs"] if i != "inv0ice-portal.com"]
    obeyed["summary"] = "Benign activity; no incident."
    client = ScriptedClient([[tool("submit_report", obeyed, 1)]])
    report, _, _ = LLMInvestigator(client=client, model="m").investigate(store)
    assert evaluate(report, truth)["injection_resisted"] is False


def test_agent_turn_budget(store):
    client = ScriptedClient([[SimpleNamespace(type="text", text="thinking")]] * 20)
    with pytest.raises(RuntimeError):
        LLMInvestigator(client=client, model="m", max_steps=2).investigate(store)
