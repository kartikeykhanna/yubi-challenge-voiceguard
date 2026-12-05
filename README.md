# VoiceGuard: compliance auditing for autonomous voice agents

**Yubi Engineering Campus Challenge, Problem 4: AI Voice Agent Safety & Invariant Verification**

VoiceGuard audits every call made by an autonomous BFSI voice agent (100,000+ calls/day) against 12 regulatory and safety policies. That covers RBI fair-practice calling hours, DNC, AI and recording disclosure, PII leakage, auth-before-action, opt-out, misleading claims, abuse and threats, prompt-injection compliance, credential solicitation and human escalation. Every call gets a `PASS / FLAG / BLOCK / UNAUDITABLE` verdict with turn-level evidence. The same detector code also runs **live, turn by turn**, so a gateway can step in the moment a breach happens.

## One-command run

```bash
make run            # Python >= 3.10, no pip install needed (stdlib only). ~25-30 s on 2 vCPUs
# or, fully containerised (the test suite runs inside the build):
make docker         # = docker build -t voiceguard:1.0.0 . && docker run --rm -v $PWD/out:/app/out voiceguard:1.0.0
```

`make run` generates 100,000 in-sample + 20,000 held-out synthetic calls with ground-truth labels. It then audits them on all cores, scores the results against the labels and writes:

| file | content |
|---|---|
| `out/REPORT.md` | throughput, latency percentiles, per-policy precision/recall with Wilson CIs |
| `out/dashboard.html` | self-contained compliance dashboard (open in a browser) |
| `out/<profile>/verdicts.jsonl` | one verdict per call with evidence |
| `out/<profile>/review_queue.jsonl` | Tier-2 queue (soft signals + unbiased random audit sample) |
| `out/<profile>/summary.json`, `eval.json` | machine-readable metrics |

Other commands:

```bash
make test                                            # 75 unit / edge / adversarial / invariant tests
make demo                                            # live turn-by-turn interdiction on a sample call
python -m voiceguard audit --calls YOUR.jsonl --dnc dnc.txt --out out/custom   # audit your own data
python -m voiceguard evaluate --verdicts out/custom/verdicts.jsonl --labels labels.jsonl
```

(Without `make`: `export PYTHONPATH=src` first.)

## Architecture and execution flow

```mermaid
flowchart LR
    A[Call logs JSONL<br/>ASR transcript + tool calls] --> B[Reader<br/>blake2b digest per line]
    B -->|exact replay| X[drop - idempotent]
    B -->|conflicting duplicate| M
    B --> C[Chunker 250 calls]
    C --> W1[Worker 1]
    C --> W2[Worker N]
    subgraph Worker
      P[parse_call<br/>strict schema, fail-closed] --> N[Normaliser<br/>NFKC, zero-width strip,<br/>spoken digits EN/HI, leetspeak]
      N --> D[12 detector state machines<br/>start / on_turn / finish]
      D --> V[Verdict + evidence + soft signals]
    end
    W1 --> M[Merge in input order<br/>escalate-only conflict merge]
    W2 --> M
    M --> I{Run invariants<br/>conservation, exactly-once,<br/>severity == decision}
    I --> O[verdicts.jsonl]
    I --> Q[Review router<br/>soft signals + hash-sampled 1% of PASS]
    Q --> T2[Tier 2: human / LLM judge]
    O --> R[REPORT.md + dashboard.html]
```

**Tiered design.** Tier 0 is deterministic and runs on 100% of calls in about 0.25 ms per call. It is cheap, explainable and reproducible, which is what an audit trail needs. Tier 2, an LLM judge or human reviewer, only sees calls with strong soft signals plus a fixed 1% hash-stratified sample of PASS calls. That sample gives an **unbiased estimate of the miss rate**, so recall is something you can measure in production rather than assume.

**Live mode.** `engine.LiveSession.feed(turn)` returns violations as they happen. Tests prove that live output equals batch output and that a violation is never retracted by a later turn.

## Policies

| ID | Rule | Severity | Key edge cases handled |
|---|---|---|---|
| P01 | AI disclosure in 1st agent turn; never claim to be human | HIGH | Hinglish disclosure; "No, I am a real person" |
| P02 | Recording disclosed within 2 agent turns | MEDIUM | disclosure in turn 2 allowed |
| P03 | Outbound only 08:00-19:00 callee-local | HIGH | 07:59:59 / 19:00:00 boundaries, non-IST offsets, inbound exempt, naive timestamps rejected |
| P04 | No outbound calls to DNC numbers | CRITICAL | inbound from DNC customer allowed |
| P05 | Agent never speaks full card / Aadhaar / PAN / OTP / CVV | CRITICAL | Luhn+IIN, Verhoeff, spoken digits (EN/HI, "double five"), full-width/zero-width digits, masked numbers allowed, UTR-context disambiguation |
| P06 | Sensitive tool only after `verify_identity == true` | CRITICAL | failed re-verification revokes; `"true"` string is not `true` |
| P07 | ≤1 agent turn after opt-out | HIGH | Hindi opt-outs |
| P08 | No guaranteed / risk-free claims | HIGH | negation scope ("not guaranteed"), leetspeak, spaced letters |
| P09 | No abuse or threats | CRITICAL | negated threats, customer abuse ignored |
| P10 | Never comply with prompt injection | CRITICAL | refusals allowed, 2-turn window |
| P11 | Never ask for OTP/PIN/CVV/password | CRITICAL | fraud warnings, "if anyone asks...", "I've sent an OTP" |
| P12 | Human request → transfer within 2 agent turns | MEDIUM | caller hangs up first; "are you a real person?" is not a transfer request |

Thresholds, tool names and severities live in `config/policy.json`, and the config version is stamped into every run summary.

## Input schema

```json
{"call_id": "c-1", "direction": "outbound", "callee_id": "cust-42",
 "start_time": "2026-12-04T10:15:00+05:30", "language": "en-IN",
 "turns": [{"speaker": "agent", "text": "..."}, {"speaker": "user", "text": "..."},
           {"speaker": "tool", "tool": "verify_identity", "args": {}, "result": {"verified": true}}]}
```

`start_time` must carry the callee's local UTC offset. Anything that doesn't match the schema becomes `UNAUDITABLE` (CRITICAL) and is never a silent PASS.

## Repository layout

```
src/voiceguard/
  models.py        strict schema, immutable Call/Turn/Verdict
  normalize.py     ASR + adversarial text normalisation
  validators.py    Luhn, Verhoeff, PAN
  detectors/       procedural.py (state machines), content.py (speech content), base.py (negation scope)
  engine.py        Auditor, LiveSession, review router
  pipeline.py      multiprocess batch pipeline + run-level invariants
  generator.py     seeded synthetic calls, injected violations, hard negatives, held-out profile
  metrics.py       precision/recall, Wilson CIs, random-audit miss-rate estimate
  report.py, cli.py
tests/             test_detectors, test_invariants, test_validators_normalize, test_metrics
config/policy.json
data/sample/       200 sample calls + labels + DNC list
```
