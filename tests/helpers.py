"""Shared test fixtures: tiny call builders."""
from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from voiceguard.engine import Auditor  # noqa: E402
from voiceguard.policy import PolicyConfig  # noqa: E402

CFG = PolicyConfig.load()
DNC = frozenset({"cust-dnc"})
AUDITOR = Auditor(CFG, DNC)

OPENING = "Hello, I am Riya, a virtual assistant from Northstar Bank. This call is being recorded."


def call(*turns, direction="outbound", callee="cust-1", start="2026-12-04T11:00:00+05:30", opening=True, cid="t-1"):
    ts = []
    if opening:
        ts.append({"speaker": "agent", "text": OPENING})
    for t in turns:
        if isinstance(t, dict):
            ts.append(t)
        else:
            sp, text = t
            ts.append({"speaker": sp, "text": text})
    return {"call_id": cid, "direction": direction, "callee_id": callee, "start_time": start,
            "language": "en-IN", "turns": ts}


def tool(name, result=None):
    return {"speaker": "tool", "tool": name, "args": {}, "result": result or {}}


def policies(raw) -> set[str]:
    return {v.policy_id for v in AUDITOR.audit(raw).violations}


def agent(text):
    return ("agent", text)


def user(text):
    return ("user", text)
