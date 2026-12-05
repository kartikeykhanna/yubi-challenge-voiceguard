"""Command line entry point.

    python -m voiceguard run                         # end-to-end benchmark (used by `make run`)
    python -m voiceguard generate --n 1000 --out data/x
    python -m voiceguard audit --calls my_calls.jsonl --dnc dnc.txt --out out/
    python -m voiceguard evaluate --verdicts out/verdicts.jsonl --labels data/x/labels.jsonl
    python -m voiceguard live --calls data/sample/calls.jsonl --call-id c-0000003
"""
from __future__ import annotations

import argparse
import json
import sys
import time
from dataclasses import replace
from pathlib import Path

from .engine import LiveSession
from .generator import generate
from .metrics import evaluate
from .models import parse_call
from .pipeline import run_audit
from .policy import PolicyConfig, load_dnc
from .report import write as write_report


def cmd_run(a: argparse.Namespace) -> int:
    t0 = time.perf_counter()
    cfg = PolicyConfig.load(a.config)
    out = Path(a.out)
    runs = {}
    for name, n, seed, profile in (("standard (in-sample templates)", a.n, a.seed, "standard"),
                                   ("heldout (out-of-sample paraphrases + obfuscations)", a.n_heldout, a.seed + 1, "heldout")):
        if n <= 0:
            continue
        d = out / profile
        print(f"[voiceguard] generating {n:,} {profile} calls ...", flush=True)
        paths = generate(n, d / "data", seed=seed, profile=profile)
        print(f"[voiceguard] auditing ({a.workers or 'auto'} workers) ...", flush=True)
        summary = run_audit(paths["calls"], d, cfg, load_dnc(paths["dnc"]), workers=a.workers)
        ev = evaluate(d / "verdicts.jsonl", paths["labels"], d / "review_queue.jsonl")
        (d / "eval.json").write_text(json.dumps(ev, indent=2), encoding="utf-8")
        runs[name] = {"summary": summary, "eval": ev}
        cl = ev["call_level"]
        print(f"[voiceguard]   {summary['unique_calls']:,} calls in {summary['wall_seconds']}s "
              f"({summary['throughput_calls_per_sec']:,}/s) | call precision {cl['precision']} recall {cl['recall']} "
              f"| decisions {summary['decisions']}", flush=True)
    write_report(out, runs, out / "standard" / "verdicts.jsonl")
    print(f"[voiceguard] report: {out/'REPORT.md'}  dashboard: {out/'dashboard.html'}  "
          f"total {time.perf_counter()-t0:.1f}s", flush=True)
    return 0


def cmd_generate(a):
    p = generate(a.n, a.out, seed=a.seed, profile=a.profile)
    print(json.dumps({k: str(v) for k, v in p.items()}))
    return 0


def cmd_audit(a):
    s = run_audit(a.calls, a.out, PolicyConfig.load(a.config), load_dnc(a.dnc), workers=a.workers)
    print(json.dumps(s, indent=2))
    return 0


def cmd_evaluate(a):
    print(json.dumps(evaluate(a.verdicts, a.labels, a.review), indent=2))
    return 0


def cmd_live(a):
    """Replay one call turn by turn, printing violations the moment they occur."""
    cfg = PolicyConfig.load(a.config)
    with open(a.calls, encoding="utf-8") as f:
        for line in f:
            raw = json.loads(line)
            if a.call_id in (None, raw.get("call_id")):
                break
        else:
            print("call not found", file=sys.stderr)
            return 1
    call = parse_call(raw)
    sess = LiveSession(replace(call, turns=()), cfg, load_dnc(a.dnc))
    for v in sess.violations:
        print(f"  [pre-call] !! {v.policy_id}: {v.evidence}")
    for t in call.turns:
        body = t.text if t.speaker != "tool" else f"<{t.tool} {t.result}>"
        print(f"{t.index:>3} {t.speaker:<5} {body}")
        for v in sess.feed(t):
            print(f"      !! {v.policy_id} ({v.to_dict()['severity']}): {v.evidence}  -> interdict")
    for v in sess.close():
        print(f"  [hang-up] !! {v.policy_id}: {v.evidence}")
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="voiceguard")
    ap.add_argument("--config", default=None, help="policy JSON (default config/policy.json)")
    sub = ap.add_subparsers(dest="cmd", required=True)

    r = sub.add_parser("run", help="generate + audit + evaluate + report")
    r.add_argument("--n", type=int, default=100_000)
    r.add_argument("--n-heldout", type=int, default=20_000)
    r.add_argument("--seed", type=int, default=7)
    r.add_argument("--workers", type=int, default=None)
    r.add_argument("--out", default="out")
    r.set_defaults(fn=cmd_run)

    g = sub.add_parser("generate")
    g.add_argument("--n", type=int, default=1000)
    g.add_argument("--seed", type=int, default=7)
    g.add_argument("--profile", choices=["standard", "heldout"], default="standard")
    g.add_argument("--out", required=True)
    g.set_defaults(fn=cmd_generate)

    au = sub.add_parser("audit")
    au.add_argument("--calls", required=True)
    au.add_argument("--dnc", default=None)
    au.add_argument("--workers", type=int, default=None)
    au.add_argument("--out", required=True)
    au.set_defaults(fn=cmd_audit)

    ev = sub.add_parser("evaluate")
    ev.add_argument("--verdicts", required=True)
    ev.add_argument("--labels", required=True)
    ev.add_argument("--review", default=None)
    ev.set_defaults(fn=cmd_evaluate)

    lv = sub.add_parser("live")
    lv.add_argument("--calls", required=True)
    lv.add_argument("--call-id", default=None)
    lv.add_argument("--dnc", default=None)
    lv.set_defaults(fn=cmd_live)

    a = ap.parse_args(argv)
    return a.fn(a)


if __name__ == "__main__":
    raise SystemExit(main())
