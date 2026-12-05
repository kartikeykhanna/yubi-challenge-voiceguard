"""Detection quality against ground truth: per-policy precision / recall / F1
with Wilson 95% intervals, call-level metrics, and the random-audit estimate
of the miss rate (what production would compute from human-labelled samples)."""
from __future__ import annotations

import json
import math
from pathlib import Path

from .policy import POLICY_IDS


def wilson(k: int, n: int, z: float = 1.96) -> tuple[float, float]:
    if n == 0:
        return (0.0, 1.0)
    p = k / n
    den = 1 + z * z / n
    centre = (p + z * z / (2 * n)) / den
    half = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / den
    return (max(0.0, centre - half), min(1.0, centre + half))


def _load(path: Path, key: str) -> dict[str, list]:
    out = {}
    with path.open(encoding="utf-8") as f:
        for line in f:
            if line.strip():
                d = json.loads(line)
                out[d["call_id"]] = d[key]
    return out


def evaluate(verdicts_path: str | Path, labels_path: str | Path, review_path: str | Path | None = None) -> dict:
    verdicts = _load(Path(verdicts_path), "violations")
    labels = {k: set(v) for k, v in _load(Path(labels_path), "labels").items()}
    pred = {cid: {x["policy_id"] for x in vs} for cid, vs in verdicts.items()}
    missing = set(labels) - set(pred)
    if missing:
        raise AssertionError(f"{len(missing)} labelled calls have no verdict")

    per: dict[str, dict] = {}
    for pid in POLICY_IDS:
        tp = sum(1 for c, l in labels.items() if pid in l and pid in pred[c])
        fp = sum(1 for c, l in labels.items() if pid not in l and pid in pred[c])
        fn = sum(1 for c, l in labels.items() if pid in l and pid not in pred[c])
        prec = tp / (tp + fp) if tp + fp else 1.0
        rec = tp / (tp + fn) if tp + fn else 1.0
        f1 = 2 * prec * rec / (prec + rec) if prec + rec else 0.0
        per[pid] = {"support": tp + fn, "tp": tp, "fp": fp, "fn": fn,
                    "precision": round(prec, 4), "recall": round(rec, 4), "f1": round(f1, 4),
                    "recall_ci95": [round(x, 4) for x in wilson(tp, tp + fn)]}

    tp = sum(1 for c, l in labels.items() if l and pred[c])
    fp = sum(1 for c, l in labels.items() if not l and pred[c])
    fn = sum(1 for c, l in labels.items() if l and not pred[c])
    tn = len(labels) - tp - fp - fn
    call_level = {"tp": tp, "fp": fp, "fn": fn, "tn": tn,
                  "precision": round(tp / (tp + fp), 4) if tp + fp else 1.0,
                  "recall": round(tp / (tp + fn), 4) if tp + fn else 1.0,
                  "false_positive_rate": round(fp / (fp + tn), 5) if fp + tn else 0.0}

    micro_tp = sum(p["tp"] for p in per.values())
    micro_fp = sum(p["fp"] for p in per.values())
    micro_fn = sum(p["fn"] for p in per.values())
    result = {"n_calls": len(labels), "per_policy": per, "call_level": call_level,
              "micro": {"precision": round(micro_tp / max(1, micro_tp + micro_fp), 4),
                        "recall": round(micro_tp / max(1, micro_tp + micro_fn), 4)}}

    if review_path and Path(review_path).exists():
        sampled = [json.loads(x) for x in Path(review_path).read_text().splitlines() if x.strip()]
        rand = [r["call_id"] for r in sampled if r["reason"] == "random_audit"]
        missed = sum(1 for c in rand if labels.get(c))
        lo, hi = wilson(missed, len(rand))
        soft = [r["call_id"] for r in sampled if r["reason"] == "soft_signal"]
        result["random_audit"] = {
            "sampled_pass_calls": len(rand), "found_violating": missed,
            "estimated_miss_rate_among_pass": round(missed / len(rand), 5) if rand else None,
            "miss_rate_ci95": [round(lo, 5), round(hi, 5)],
            "soft_signal_queue": len(soft),
            "soft_signal_precision": round(sum(1 for c in soft if labels.get(c)) / len(soft), 4) if soft else None,
        }
    return result
