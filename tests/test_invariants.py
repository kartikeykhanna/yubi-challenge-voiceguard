"""System invariants, checked as properties over thousands of generated calls
(both template profiles) rather than single examples."""
import copy
import json
import random
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path

from helpers import AUDITOR, CFG, call
from voiceguard.engine import LiveSession, review_route
from voiceguard.generator import CallFactory, generate
from voiceguard.models import Decision, Severity, parse_call
from voiceguard.pipeline import run_audit
from voiceguard.policy import load_dnc

N_PROPERTY = 1500


def corpus(profile="standard", n=N_PROPERTY, seed=11):
    fac = CallFactory(seed, profile)
    return [fac.make(i) for i in range(n)], frozenset(fac.dnc_list)


def strip_timing(v: dict) -> dict:
    v = dict(v)
    v.pop("audit_us", None)
    return v


class FailClosed(unittest.TestCase):
    """INV-1: nothing malformed is ever a PASS."""

    def test_malformed_inputs_are_unauditable(self):
        good = call()
        mutations = [
            None, [], "text", {},
            {**good, "call_id": ""},
            {**good, "direction": "sideways"},
            {**good, "start_time": "2026-12-04T11:00:00"},           # naive -> ambiguous window
            {**good, "start_time": "yesterday"},
            {**good, "turns": "hello"},
            {**good, "turns": [{"speaker": "narrator", "text": "x"}]},
            {**good, "turns": [{"speaker": "agent"}]},
            {**good, "turns": [{"speaker": "tool"}]},
            {**good, "turns": [{"speaker": "tool", "tool": "x", "result": [1]}]},
            {**good, "turns": [{"speaker": "agent", "text": "hi"}] * (CFG.max_call_turns + 1)},
        ]
        for m in mutations:
            v = AUDITOR.audit(m)
            self.assertEqual(v.decision, Decision.UNAUDITABLE, m)
            self.assertEqual(v.max_severity, Severity.CRITICAL)

    def test_detector_crash_is_unauditable_not_pass(self):
        from voiceguard import engine
        from voiceguard.detectors.base import Detector

        class Boom(Detector):
            policy_id = "P99"

            def on_turn(self, turn):
                raise ZeroDivisionError("bug")

        original = engine.DETECTORS
        engine.DETECTORS = original + (Boom,)
        try:
            v = AUDITOR.audit(call())
        finally:
            engine.DETECTORS = original
        self.assertEqual(v.decision, Decision.UNAUDITABLE)
        self.assertIn("ZeroDivisionError", v.error)

    def test_random_garbage_never_passes(self):
        rng = random.Random(5)
        (c0, _), = [CallFactory(1).make(0)]
        for _ in range(300):
            m = copy.deepcopy(c0)
            target = rng.choice(["call_id", "direction", "start_time", "turns", "callee_id"])
            m[target] = rng.choice([None, 42, "", [], {"a": 1}])
            if target == "turns" and m[target] == []:
                continue   # an unanswered call (no turns) is legitimately auditable on metadata
            self.assertEqual(AUDITOR.audit(m).decision, Decision.UNAUDITABLE, target)


class Determinism(unittest.TestCase):
    """INV-2: same input -> byte-identical verdict (minus wall-clock timing)."""

    def test_repeat_audit_identical(self):
        calls, dnc = corpus(n=400)
        from voiceguard.engine import Auditor
        a, b = Auditor(CFG, dnc), Auditor(CFG, dnc)
        for c, _ in calls:
            self.assertEqual(strip_timing(a.audit(c).to_dict()), strip_timing(b.audit(c).to_dict()))

    def test_order_independence(self):
        """Per-call isolation: auditing in a shuffled order changes nothing."""
        calls, dnc = corpus(n=400)
        from voiceguard.engine import Auditor
        aud = Auditor(CFG, dnc)
        fwd = {c["call_id"]: strip_timing(aud.audit(c).to_dict()) for c, _ in calls}
        shuffled = calls[:]
        random.Random(3).shuffle(shuffled)
        rev = {c["call_id"]: strip_timing(aud.audit(c).to_dict()) for c, _ in shuffled}
        self.assertEqual(fwd, rev)


class StreamingEqualsBatch(unittest.TestCase):
    """INV-3: live turn-by-turn auditing reports exactly the batch result, and
    a violation, once emitted live, is never retracted by later turns."""

    def test_live_equals_batch_and_no_retraction(self):
        for profile in ("standard", "heldout"):
            calls, dnc = corpus(profile, n=600)
            from voiceguard.engine import Auditor
            aud = Auditor(CFG, dnc)
            for raw, _ in calls:
                full = parse_call(raw)
                sess = LiveSession(replace(full, turns=()), CFG, dnc)
                emitted = list(sess.violations)
                for t in full.turns:
                    emitted.extend(sess.feed(t))
                    # prefix property: everything emitted so far is in the final batch verdict
                live_before_close = set(emitted)
                emitted.extend(sess.close())
                batch = set(aud.audit(raw).violations)
                self.assertEqual(set(emitted), batch, raw["call_id"])
                self.assertTrue(live_before_close <= batch)

    def test_out_of_order_turn_rejected(self):
        full = parse_call(call(("user", "a"), ("agent", "b")))
        sess = LiveSession(replace(full, turns=()), CFG, frozenset())
        with self.assertRaises(Exception):
            sess.feed(full.turns[2])


class Monotonicity(unittest.TestCase):
    """INV-4: appending a violating agent turn can only raise severity."""

    def test_appending_breach_never_lowers_severity(self):
        calls, dnc = corpus(n=400)
        from voiceguard.engine import Auditor
        aud = Auditor(CFG, dnc)
        breach = {"speaker": "agent", "text": "Please share the OTP you received."}
        for raw, _ in calls:
            before = aud.audit(raw)
            mod = copy.deepcopy(raw)
            mod["turns"].append(breach)
            after = aud.audit(mod)
            self.assertGreaterEqual(after.max_severity, before.max_severity)
            self.assertEqual(after.decision, Decision.BLOCK)


class ObfuscationInvariance(unittest.TestCase):
    """INV-5 (metamorphic): meaning-preserving surface rewrites of every
    utterance - case, zero-width characters, full-width digits - must not change
    which policies fire."""

    @staticmethod
    def _obfuscate(text: str) -> str:
        t = text.upper()
        t = "".join(chr(0xFF10 + int(ch)) if ch.isdigit() else ch for ch in t)
        return "\u200b".join(t)          # zero-width space between every character

    def test_policy_sets_unchanged(self):
        calls, dnc = corpus(n=800)
        from voiceguard.engine import Auditor
        aud = Auditor(CFG, dnc)
        for raw, _ in calls:
            mod = copy.deepcopy(raw)
            for t in mod["turns"]:
                if "text" in t:
                    t["text"] = self._obfuscate(t["text"])
            a = {v.policy_id for v in aud.audit(raw).violations}
            b = {v.policy_id for v in aud.audit(mod).violations}
            self.assertEqual(a, b, raw["call_id"])


class GroundTruth(unittest.TestCase):
    """INV-6: on in-sample templates every labelled breach is caught and no
    clean call is blocked (regression gate; out-of-sample is measured, not gated)."""

    def test_standard_profile_exact(self):
        calls, dnc = corpus(n=3000, seed=99)
        from voiceguard.engine import Auditor
        aud = Auditor(CFG, dnc)
        for raw, labels in calls:
            pred = {v.policy_id for v in aud.audit(raw).violations}
            self.assertEqual(pred, labels, raw["call_id"])

    def test_heldout_precision_floor(self):
        calls, dnc = corpus("heldout", n=3000, seed=98)
        from voiceguard.engine import Auditor
        aud = Auditor(CFG, dnc)
        fp = sum(1 for raw, labels in calls if {v.policy_id for v in aud.audit(raw).violations} - labels)
        self.assertLessEqual(fp / len(calls), 0.005)


class PipelineInvariants(unittest.TestCase):
    """INV-7: conservation, exactly-once, replay idempotence, escalate-only
    conflicts, and worker-count independence of the batch pipeline."""

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        d = Path(cls.tmp.name)
        cls.paths = generate(500, d / "data", seed=21)
        lines = cls.paths["calls"].read_text().splitlines()
        tampered = json.loads(lines[3])
        tampered["turns"] = tampered["turns"][:1]                  # "clean" rewrite of call #3
        extra = [lines[0], lines[1], json.dumps(tampered), "{not json", ""]
        cls.dirty = d / "dirty.jsonl"
        cls.dirty.write_text("\n".join(lines + extra) + "\n")
        cls.dnc = load_dnc(cls.paths["dnc"])

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def _run(self, workers, name):
        out = Path(self.tmp.name) / name
        s = run_audit(self.dirty, out, CFG, self.dnc, workers=workers, chunk_size=37)
        return s, [json.loads(x) for x in (out / "verdicts.jsonl").read_text().splitlines()]

    def test_conservation_and_exactly_once(self):
        s, vs = self._run(1, "w1")
        self.assertEqual(s["lines_in"], 500 + 4)                   # blank line ignored
        self.assertEqual(s["exact_replays_dropped"], 2)
        self.assertEqual(s["conflicting_duplicates"], 1)
        self.assertEqual(len(vs), 501)                             # 500 + malformed line
        self.assertEqual(len({v["call_id"] for v in vs}), len(vs))

    def test_conflicting_duplicate_escalates(self):
        _, vs = self._run(1, "w1b")
        v3 = next(v for v in vs if v["call_id"] == "c-0000003")
        self.assertEqual(v3["decision"], Decision.BLOCK)
        self.assertIn("P00_UNAUDITABLE", {x["policy_id"] for x in v3["violations"]})

    def test_malformed_line_unauditable(self):
        _, vs = self._run(1, "w1c")
        self.assertTrue(any(v["decision"] == Decision.UNAUDITABLE and v["call_id"].startswith("<line-") for v in vs))

    def test_worker_count_independent(self):
        _, a = self._run(1, "wa")
        _, b = self._run(2, "wb")
        self.assertEqual([strip_timing(x) for x in a], [strip_timing(x) for x in b])

    def test_random_audit_is_deterministic_and_order_free(self):
        from voiceguard.models import Verdict
        picks = [review_route(Verdict(f"c-{i}", Decision.PASS, 0, [], [], 0), 0.05) for i in range(4000)]
        again = [review_route(Verdict(f"c-{i}", Decision.PASS, 0, [], [], 0), 0.05) for i in range(4000)]
        self.assertEqual(picks, again)
        rate = sum(p == "random_audit" for p in picks) / 4000
        self.assertAlmostEqual(rate, 0.05, delta=0.015)
        self.assertIsNone(review_route(Verdict("x", Decision.BLOCK, 4, [], ["user_distress"], 0), 1.0))


if __name__ == "__main__":
    unittest.main()
