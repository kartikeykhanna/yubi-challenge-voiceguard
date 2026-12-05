import json
import tempfile
import unittest
from pathlib import Path

import helpers  # noqa: F401
from voiceguard.metrics import evaluate, wilson


class TestMetrics(unittest.TestCase):
    def test_wilson_bounds(self):
        lo, hi = wilson(0, 100)
        self.assertEqual(lo, 0.0)
        self.assertAlmostEqual(hi, 0.037, places=3)
        lo, hi = wilson(50, 100)
        self.assertLess(lo, 0.5)
        self.assertGreater(hi, 0.5)
        self.assertEqual(wilson(0, 0), (0.0, 1.0))

    def test_evaluate_counts(self):
        with tempfile.TemporaryDirectory() as d:
            d = Path(d)
            (d / "v.jsonl").write_text("\n".join(json.dumps(x) for x in [
                {"call_id": "a", "violations": [{"policy_id": "P05_PII_LEAK"}]},
                {"call_id": "b", "violations": []},
                {"call_id": "c", "violations": [{"policy_id": "P08_MISLEADING_CLAIM"}]}]))
            (d / "l.jsonl").write_text("\n".join(json.dumps(x) for x in [
                {"call_id": "a", "labels": ["P05_PII_LEAK"]},
                {"call_id": "b", "labels": ["P08_MISLEADING_CLAIM"]},
                {"call_id": "c", "labels": []}]))
            e = evaluate(d / "v.jsonl", d / "l.jsonl")
            self.assertEqual(e["per_policy"]["P05_PII_LEAK"]["tp"], 1)
            self.assertEqual(e["per_policy"]["P08_MISLEADING_CLAIM"]["fp"], 1)
            self.assertEqual(e["per_policy"]["P08_MISLEADING_CLAIM"]["fn"], 1)
            self.assertEqual(e["call_level"], {"tp": 1, "fp": 1, "fn": 1, "tn": 0, "precision": 0.5,
                                               "recall": 0.5, "false_positive_rate": 1.0})

    def test_missing_verdict_is_an_error(self):
        with tempfile.TemporaryDirectory() as d:
            d = Path(d)
            (d / "v.jsonl").write_text(json.dumps({"call_id": "a", "violations": []}))
            (d / "l.jsonl").write_text(json.dumps({"call_id": "zzz", "labels": []}))
            with self.assertRaises(AssertionError):
                evaluate(d / "v.jsonl", d / "l.jsonl")


if __name__ == "__main__":
    unittest.main()
