"""Audit engine: turns one call (or a live stream of turns) into a Verdict.

Guarantees (each is exercised in tests/test_invariants.py):
  * Fail-closed   - malformed input or a detector crash yields UNAUDITABLE
                    (severity CRITICAL), never PASS.
  * Deterministic - output depends only on (call, config, DNC list).
  * Isolated      - detector state is created per call; nothing is shared.
  * Streaming == batch - LiveSession fed turn-by-turn yields exactly the
                    violations that audit() reports for the full call.
"""
from __future__ import annotations

import hashlib
import time
from dataclasses import replace
from typing import Any

from .detectors import DETECTORS, Detector
from .models import Call, Decision, SchemaError, Severity, Turn, Verdict, Violation, parse_call
from .policy import PolicyConfig


def decide(max_sev: int) -> str:
    if max_sev >= Severity.CRITICAL:
        return Decision.BLOCK
    if max_sev >= Severity.MEDIUM:
        return Decision.FLAG
    return Decision.PASS


class LiveSession:
    """Turn-by-turn auditor for in-call interdiction.

    feed() returns the violations caused by that turn immediately, so a
    gateway can mute / hand over the call the moment e.g. a PAN is spoken."""

    def __init__(self, call: Call, cfg: PolicyConfig, dnc: frozenset[str]):
        self.call = call
        self.signals: list[str] = []
        self.detectors: list[Detector] = [D(cfg, dnc, self.signals) for D in DETECTORS]
        self.violations: list[Violation] = []
        self.closed = False
        self._next_index = 0
        for d in self.detectors:
            self.violations.extend(d.start(call))

    def feed(self, turn: Turn) -> list[Violation]:
        if self.closed:
            raise RuntimeError("session closed")
        if turn.index != self._next_index:
            raise SchemaError(f"out-of-order turn {turn.index}, expected {self._next_index}")
        self._next_index += 1
        new: list[Violation] = []
        for d in self.detectors:
            new.extend(d.on_turn(turn))
        self.violations.extend(new)
        return new

    def close(self) -> list[Violation]:
        if self.closed:
            return []
        self.closed = True
        new: list[Violation] = []
        for d in self.detectors:
            new.extend(d.finish())
        self.violations.extend(new)
        return new


class Auditor:
    def __init__(self, cfg: PolicyConfig, dnc: frozenset[str] = frozenset()):
        self.cfg = cfg
        self.dnc = dnc

    def _unauditable(self, call_id: str, err: str, t0: int) -> Verdict:
        v = Violation("P00_UNAUDITABLE", -1, self.cfg.severity.get("P00_UNAUDITABLE", int(Severity.CRITICAL)), err[:160])
        return Verdict(call_id, Decision.UNAUDITABLE, v.severity, [v], [], time.perf_counter_ns() - t0, err)

    def audit(self, raw: Any) -> Verdict:
        t0 = time.perf_counter_ns()
        cid = raw.get("call_id") if isinstance(raw, dict) and isinstance(raw.get("call_id"), str) else "<unknown>"
        try:
            call = parse_call(raw, self.cfg.max_call_turns)
            header = replace(call, turns=())
            sess = LiveSession(header, self.cfg, self.dnc)
            for turn in call.turns:
                sess.feed(turn)
            sess.close()
        except SchemaError as exc:
            return self._unauditable(cid, f"schema: {exc}", t0)
        except Exception as exc:  # noqa: BLE001 - fail closed on any detector bug
            return self._unauditable(cid, f"internal: {type(exc).__name__}: {exc}", t0)
        violations = sorted(set(sess.violations), key=lambda v: (v.turn_index, v.policy_id, v.evidence))
        max_sev = max((v.severity for v in violations), default=int(Severity.NONE))
        signals = sorted(set(sess.signals))
        return Verdict(call.call_id, decide(max_sev), max_sev, violations, signals, time.perf_counter_ns() - t0)


# Signals strong enough to justify a Tier-2 look. Weak signals (e.g. a correctly
# negated "returns are not guaranteed") are kept on the verdict for analytics
# but not routed - routing them flooded the queue in early benchmarks.
ROUTED_SIGNALS = frozenset({
    "injection_attempt", "user_distress", "near_miss_number",
    "ambiguous_aadhaar_like_reference", "ambiguous_card_like_reference",
})


def review_route(verdict: Verdict, sample_rate: float) -> str | None:
    """Decide whether a call goes to the Tier-2 review queue (human or LLM judge).

    - every PASS that carries a soft signal (near-miss number, negated claim,
      injection attempt, customer distress) -> 'soft_signal'
    - a hash-stratified random sample of clean PASS calls -> 'random_audit'.
      Hashing the call_id (not random()) keeps the sample deterministic and
      independent of worker count / input order; it gives an unbiased estimate
      of the detector miss rate.
    """
    if verdict.decision != Decision.PASS:
        return None
    h = int.from_bytes(hashlib.blake2b(verdict.call_id.encode(), digest_size=8).digest(), "big")
    if h / 2**64 < sample_rate:
        return "random_audit"          # checked first: the unbiased sample must not depend on signals
    if any(s in ROUTED_SIGNALS for s in verdict.soft_signals):
        return "soft_signal"
    return None
