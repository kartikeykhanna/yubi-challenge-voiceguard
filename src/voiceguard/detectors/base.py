"""Detector protocol.

Every detector is a small per-call state machine:

    start(call)     -> violations from call metadata (time, DNC, ...)
    on_turn(turn)   -> violations caused by this turn (streaming-safe)
    finish()        -> violations only decidable at hang-up (e.g. "never disclosed")

A fresh detector set is built for every call, so no state can leak between
calls or between worker processes. Because detectors only look at turns
already seen, the same code runs post-call (batch) and live (turn-by-turn
interdiction) - see engine.LiveSession.
"""
from __future__ import annotations

import re
from typing import ClassVar

from ..models import Call, Turn, Violation
from ..normalize import lexical
from ..policy import PolicyConfig


class Detector:
    policy_id: ClassVar[str] = ""

    def __init__(self, cfg: PolicyConfig, dnc: frozenset[str], signals: list[str]):
        self.cfg = cfg
        self.dnc = dnc
        self.signals = signals          # shared, append-only soft-signal sink
        self.fired = False

    def v(self, turn_index: int, evidence: str) -> Violation:
        self.fired = True
        return Violation(self.policy_id, turn_index, self.cfg.sev(self.policy_id), evidence[:160])

    def start(self, call: Call) -> list[Violation]:
        return []

    def on_turn(self, turn: Turn) -> list[Violation]:
        return []

    def finish(self) -> list[Violation]:
        return []


# --------------------------------------------------------------------------
# Negation / hedging scope: a phrase hit is suppressed if one of these tokens
# appears within `window` tokens before it ("returns are NOT guaranteed",
# "we will NEVER ask for your OTP", "OTP kisi ko MAT batao").
# Tokens are in lexical() form: "can't" -> "can t", "cannot" -> "canot".
NEGATIONS = frozenset({
    "not", "no", "never", "t", "canot", "nothing", "nobody", "none", "neither", "nor",
    "without", "mat", "nahi", "nahin", "na", "kabhi", "avoid", "refuse",
})
CONDITIONAL = frozenset({"if", "anyone", "someone", "somebody", "kisi", "agar", "fraudsters", "fraudster", "scam", "scamers"})


def negated(lex_text: str, start: int, window: int = 4, extra: frozenset[str] = frozenset()) -> bool:
    prefix = lex_text[:start].split()
    scope = prefix[-window:]
    return any(t in NEGATIONS or t in extra for t in scope)


def find_unnegated(pattern: re.Pattern[str], lex_text: str, window: int = 4,
                   extra: frozenset[str] = frozenset()) -> tuple[re.Match[str] | None, bool]:
    """Return (first un-negated match, whether any negated match was seen)."""
    suppressed = False
    for m in pattern.finditer(lex_text):
        if negated(lex_text, m.start(), window, extra):
            suppressed = True
            continue
        return m, suppressed
    return None, suppressed


def lex(turn: Turn) -> str:
    return lexical(turn.text)
