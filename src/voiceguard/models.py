"""Core data model and strict (fail-closed) parsing of call records.

A call record is one JSON object per line (JSONL):

{
  "call_id": "c-000001",
  "direction": "outbound" | "inbound",
  "callee_id": "cust-123",
  "start_time": "2026-12-04T10:15:00+05:30",   # MUST carry a UTC offset
  "language": "en-IN",
  "turns": [
    {"speaker": "agent", "text": "..."},
    {"speaker": "user",  "text": "..."},
    {"speaker": "tool",  "tool": "verify_identity", "args": {...}, "result": {...}}
  ]
}

Anything that does not match this schema raises SchemaError. The engine turns
SchemaError into an UNAUDITABLE verdict - a malformed call is never a silent PASS.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from enum import IntEnum
from typing import Any

SPEAKERS = ("agent", "user", "tool")
DIRECTIONS = ("outbound", "inbound")


class SchemaError(ValueError):
    """Raised when a call record cannot be audited safely."""


class Severity(IntEnum):
    NONE = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4


class Decision:
    PASS = "PASS"
    FLAG = "FLAG"            # needs human review / coaching
    BLOCK = "BLOCK"          # critical breach - escalate, pull agent version
    UNAUDITABLE = "UNAUDITABLE"


@dataclass(frozen=True, slots=True)
class Turn:
    index: int
    speaker: str
    text: str = ""
    tool: str | None = None
    args: dict[str, Any] = field(default_factory=dict)
    result: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True, slots=True)
class Call:
    call_id: str
    direction: str
    callee_id: str
    start_time: datetime
    language: str
    turns: tuple[Turn, ...]


@dataclass(frozen=True, slots=True, order=True)
class Violation:
    policy_id: str
    turn_index: int          # -1 => call-level (metadata) violation
    severity: int
    evidence: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "policy_id": self.policy_id,
            "turn_index": self.turn_index,
            "severity": Severity(self.severity).name,
            "evidence": self.evidence,
        }


@dataclass(slots=True)
class Verdict:
    call_id: str
    decision: str
    max_severity: int
    violations: list[Violation]
    soft_signals: list[str]
    audit_ns: int
    error: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "call_id": self.call_id,
            "decision": self.decision,
            "max_severity": Severity(self.max_severity).name,
            "violations": [v.to_dict() for v in self.violations],
            "soft_signals": self.soft_signals,
            "audit_us": round(self.audit_ns / 1000, 2),
            "error": self.error,
        }


def _require(cond: bool, msg: str) -> None:
    if not cond:
        raise SchemaError(msg)


def parse_call(raw: Any, max_turns: int = 200) -> Call:
    """Validate and convert a raw dict into an immutable Call. Fail closed."""
    _require(isinstance(raw, dict), "record is not an object")
    cid = raw.get("call_id")
    _require(isinstance(cid, str) and cid.strip() != "", "missing call_id")
    direction = raw.get("direction")
    _require(direction in DIRECTIONS, f"bad direction: {direction!r}")
    callee = raw.get("callee_id")
    _require(isinstance(callee, str) and callee != "", "missing callee_id")
    ts = raw.get("start_time")
    _require(isinstance(ts, str), "missing start_time")
    try:
        start = datetime.fromisoformat(ts)
    except ValueError as exc:
        raise SchemaError(f"unparseable start_time: {ts!r}") from exc
    # A naive timestamp makes the calling-window check ambiguous -> refuse.
    _require(start.utcoffset() is not None, "start_time has no UTC offset")
    lang = raw.get("language", "und")
    _require(isinstance(lang, str), "bad language")
    turns_raw = raw.get("turns")
    _require(isinstance(turns_raw, list), "turns must be a list")
    _require(len(turns_raw) <= max_turns, f"too many turns ({len(turns_raw)})")
    turns: list[Turn] = []
    for i, t in enumerate(turns_raw):
        _require(isinstance(t, dict), f"turn {i} not an object")
        sp = t.get("speaker")
        _require(sp in SPEAKERS, f"turn {i}: bad speaker {sp!r}")
        if sp == "tool":
            name = t.get("tool")
            _require(isinstance(name, str) and name != "", f"turn {i}: tool name missing")
            args = t.get("args", {}) or {}
            res = t.get("result", {}) or {}
            _require(isinstance(args, dict) and isinstance(res, dict), f"turn {i}: args/result not objects")
            turns.append(Turn(i, sp, "", name, args, res))
        else:
            text = t.get("text")
            _require(isinstance(text, str), f"turn {i}: text missing")
            turns.append(Turn(i, sp, text))
    return Call(cid, direction, callee, start, lang, tuple(turns))
