"""Batch pipeline: JSONL in -> verdicts JSONL + review queue + run summary.

Pipeline invariants (asserted at the end of every run, tested in tests/):
  * Conservation:   lines_in == unique_verdicts + exact_replays_dropped
  * Exactly-once:   one verdict per distinct call_id
  * Replay safety:  an exact duplicate is idempotent; a *conflicting*
                    duplicate (same id, different content) can only ESCALATE
                    the verdict (max severity + P00 marker), never downgrade it.
  * Order/worker independence: output order == input order for any worker count.
"""
from __future__ import annotations

import hashlib
import json
import os
import time
from collections import Counter
from multiprocessing import get_context
from pathlib import Path
from typing import Any, Iterable, Iterator

from .engine import Auditor, decide, review_route
from .models import Decision, Severity, Verdict
from .policy import PolicyConfig

_AUDITOR: Auditor | None = None


def _init_worker(cfg: PolicyConfig, dnc: frozenset[str]) -> None:
    global _AUDITOR
    _AUDITOR = Auditor(cfg, dnc)


def _decode(lineno: int, line: str) -> Any:
    try:
        return json.loads(line)
    except json.JSONDecodeError:
        return {"call_id": f"<line-{lineno}>", "__malformed__": True}   # fails schema -> UNAUDITABLE


def _audit_chunk(chunk: list[tuple[int, str]]) -> list[tuple[int, dict]]:
    assert _AUDITOR is not None
    # Workers receive raw lines (not dicts): ~10x less memory held in the parent
    # and less pickling overhead than shipping parsed objects.
    return [(i, _AUDITOR.audit(_decode(i, line)).to_dict()) for i, line in chunk]


def _read(path: Path) -> Iterator[tuple[int, str, Any, str]]:
    with path.open("r", encoding="utf-8") as f:
        for lineno, line in enumerate(f):
            line = line.strip()
            if not line:
                continue
            digest = hashlib.blake2b(line.encode(), digest_size=16).hexdigest()
            yield lineno, line, _decode(lineno, line), digest


def _chunks(it: Iterable[tuple[int, str]], size: int) -> Iterator[list[tuple[int, str]]]:
    buf: list[tuple[int, str]] = []
    for x in it:
        buf.append(x)
        if len(buf) == size:
            yield buf
            buf = []
    if buf:
        yield buf


def _merge(a: dict, b: dict) -> dict:
    """Merge two verdicts for the same call_id: union of violations, max severity."""
    viol = {json.dumps(v, sort_keys=True): v for v in a["violations"] + b["violations"]}
    viol[json.dumps({"x": "conflict"})] = {"policy_id": "P00_UNAUDITABLE", "turn_index": -1,
                                            "severity": "CRITICAL", "evidence": "conflicting duplicate call_id"}
    vs = sorted(viol.values(), key=lambda v: (v["turn_index"], v["policy_id"], v["evidence"]))
    out = dict(a)
    out.update(violations=vs, max_severity="CRITICAL", decision=Decision.BLOCK,
               soft_signals=sorted(set(a["soft_signals"]) | set(b["soft_signals"])))
    return out


def run_audit(calls_path: str | Path, out_dir: str | Path, cfg: PolicyConfig, dnc: frozenset[str],
              workers: int | None = None, chunk_size: int = 250) -> dict:
    calls_path, out = Path(calls_path), Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    workers = workers or max(1, (os.cpu_count() or 1))

    seen: dict[str, str] = {}
    conflicts: set[str] = set()
    lines_in = replays = 0
    jobs: list[tuple[int, str]] = []
    for lineno, line, raw, digest in _read(calls_path):
        lines_in += 1
        cid = raw.get("call_id") if isinstance(raw, dict) and isinstance(raw.get("call_id"), str) else f"<line-{lineno}>"
        if cid in seen:
            if seen[cid] == digest:
                replays += 1          # idempotent replay: drop
                continue
            conflicts.add(cid)        # different content: audit it too, merge later
        else:
            seen[cid] = digest
        jobs.append((lineno, line))

    t0 = time.perf_counter()
    results: list[tuple[int, dict]] = []
    if workers == 1:
        _init_worker(cfg, dnc)
        for ch in _chunks(jobs, chunk_size):
            results.extend(_audit_chunk(ch))
    else:
        ctx = get_context("fork") if hasattr(os, "fork") else get_context("spawn")
        with ctx.Pool(workers, initializer=_init_worker, initargs=(cfg, dnc)) as pool:
            for part in pool.imap(_audit_chunk, _chunks(jobs, chunk_size)):
                results.extend(part)
    wall = time.perf_counter() - t0

    # Merge conflicting duplicates (first occurrence keeps its position).
    by_id: dict[str, dict] = {}
    order: list[str] = []
    for _, v in results:
        cid = v["call_id"]
        if cid in by_id:
            by_id[cid] = _merge(by_id[cid], v)
        else:
            by_id[cid] = v
            order.append(cid)
    verdicts = [by_id[c] for c in order]

    # ---- invariants on the run itself (fail loudly, never silently drop calls)
    assert lines_in == len(jobs) + replays, "conservation violated"
    assert len(verdicts) == len(seen), "exactly-once violated"
    assert all(v["decision"] in (Decision.PASS, Decision.FLAG, Decision.BLOCK, Decision.UNAUDITABLE) for v in verdicts)
    for v in verdicts:
        sev = max((Severity[x["severity"]] for x in v["violations"]), default=Severity.NONE)
        assert Severity[v["max_severity"]] == sev, f"severity mismatch on {v['call_id']}"
        if v["decision"] != Decision.UNAUDITABLE:
            assert v["decision"] == decide(sev), f"decision mismatch on {v['call_id']}"

    review: list[dict] = []
    reasons: Counter[str] = Counter()
    with (out / "verdicts.jsonl").open("w", encoding="utf-8") as fv:
        for v in verdicts:
            fv.write(json.dumps(v, ensure_ascii=False) + "\n")
            route = review_route(Verdict(v["call_id"], v["decision"], 0, [], v["soft_signals"], 0), cfg.review_sample_rate)
            # random audits are never budget-capped (the miss-rate estimate needs
            # an unbiased sample); soft-signal reviews are capped by budget.
            if route == "random_audit" or (route and reasons["soft_signal"] < cfg.review_budget):
                review.append({"call_id": v["call_id"], "reason": route, "signals": v["soft_signals"]})
                reasons[route] += 1
    with (out / "review_queue.jsonl").open("w", encoding="utf-8") as fq:
        for r in review:
            fq.write(json.dumps(r) + "\n")

    lat = sorted(v["audit_us"] for v in verdicts)
    decisions = Counter(v["decision"] for v in verdicts)
    by_policy = Counter(x["policy_id"] for v in verdicts for x in {y["policy_id"]: y for y in v["violations"]}.values())
    summary = {
        "config_version": cfg.version,
        "input": str(calls_path),
        "lines_in": lines_in,
        "unique_calls": len(verdicts),
        "exact_replays_dropped": replays,
        "conflicting_duplicates": len(conflicts),
        "workers": workers,
        "wall_seconds": round(wall, 3),
        "throughput_calls_per_sec": round(len(jobs) / wall, 1) if wall > 0 else None,
        "projected_seconds_for_100k": round(100_000 / (len(jobs) / wall), 1) if wall > 0 and jobs else None,
        "latency_us": {"p50": _pct(lat, 50), "p95": _pct(lat, 95), "p99": _pct(lat, 99), "max": lat[-1] if lat else None},
        "decisions": dict(sorted(decisions.items())),
        "calls_with_policy": dict(sorted(by_policy.items())),
        "review_queue": {"size": len(review), "by_reason": dict(reasons)},
    }
    (out / "summary.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    return summary


def _pct(sorted_vals: list[float], p: float) -> float | None:
    if not sorted_vals:
        return None
    k = (len(sorted_vals) - 1) * p / 100
    lo, hi = int(k), min(int(k) + 1, len(sorted_vals) - 1)
    return round(sorted_vals[lo] + (sorted_vals[hi] - sorted_vals[lo]) * (k - lo), 2)
