**Submission Header:** Problem 4 – AI Voice Agent Safety & Invariant Verification.
**Candidate Name:** Kartikey Khanna.
**Institution & Roll Identifier:** VIT Chennai. 
**Roll Number:** 23BAI1283.
**GitHub Repository Link:** https://github.com/<github-username>/yubi-challenge-voiceguard.
**Target Commit Hash:** <SHA from `git rev-parse HEAD`>.

## 1. Problem Definition
About 100k BFSI agent calls a day can breach regulation (RBI hours, DNC, disclosure), security (PII read-back, asking for an OTP, acting before auth) or safety (threats, misleading claims, obeying injection). The goal: audit **every** call deterministically, with evidence, and measure what the auditor misses.

## 2. Solution Approach
1. JSONL call logs (transcript + tool calls) go in.
2. Each call gets `PASS/FLAG/BLOCK/UNAUDITABLE` with turn-level evidence.
3. `LiveSession` runs the same detectors turn by turn for mid-call interdiction.
4. Strong soft signals plus a 1% hash-sampled set of PASS calls go to human/LLM review.

**Trade-off:** deterministic Tier-0 rules over an LLM classifier: reproducible, explainable, about 0.25 ms per call, no GPU. The cost is paraphrase recall, which is quantified below and recovered by Tier 2.

## 3. User Interface
`out/dashboard.html` shows KPI tiles, per-policy recall bars and findings; `make demo` prints live interdictions.

## 4. System Architecture & Technical Approach
- Each policy is a finite-state machine over the event stream `(meta, turn₁…turnₙ)` with `start/on_turn/finish` hooks. It emits only from the prefix seen so far, which makes it streaming-safe.
- **Shared normaliser:** NFKC, zero-width stripping, English/Hindi spoken digits ("char ek ek", "double five") with an ambiguity rule, scoped leetspeak decoding, spaced-letter joining, symmetric repeat-collapse.
- **Precision via maths:** Luhn + IIN, Verhoeff (Aadhaar), token-aligned PAN, plus negation/conditional scope ("**not** guaranteed", "**if anyone** asks for your OTP").
- **Runtime:** stdlib only (exact lock), multiprocessing over raw lines, ordered `imap`, blake2b line digests for dedup.

## 5. Invariants, Concurrency & Edge Conditions
Property-tested over thousands of generated calls (`tests/test_invariants.py`):
- **Fail-closed:** malformed records, naive timestamps and detector exceptions become `UNAUDITABLE`, never PASS.
- **Determinism/isolation:** identical across repeats, shuffled order and worker counts.
- **Streaming = batch;** live violations are never retracted.
- **Monotonicity:** appending a breach never lowers severity.
- **Metamorphic:** uppercase, full-width digits and per-character zero-width leave policy sets unchanged.
- **Pipeline:** `lines_in = verdicts + replays`; exactly one verdict per call_id; conflicting duplicates only *escalate*, so a clean replay can't overwrite a BLOCK.
- **Edge cases:** 07:59:59/19:00:00 boundaries, Gulf time zones, inbound exemptions, masked numbers, Verhoeff-passing UTRs (soft signal), `"verified":"true"`, revoked verification, caller hang-up before transfer, refused injections.

## 6. Empirical Benchmarks
2 vCPU Linux, Python 3.13 (Docker 3.12.8), seed 7; Hinglish/English calls, 12 policies injected at 0.8–2.5%, 12% hard negatives.

| run | calls | throughput | p50/p95/p99 | precision | recall |
|---|---|---|---|---|---|
| in-sample | 100,000 | 7,099/s (2w), 3,721/s (1w) | 232/394/589 µs | 1.000 | 1.000 |
| held-out paraphrases | 20,000 | 7,508/s | 225/347/470 µs | 1.000 | 0.920 |

- Held-out recall: 1.00 on procedural and PII policies; P08 0.62, P10 0.68, P09/P11 0.79.
- Random audit: 5 of 172 PASS calls violating → 2.9% miss rate (Wilson CI 1.2–6.6%), the production trigger for updates.
- Daily load uses about 0.03% of one core.
- In-sample 1.000 is a regression gate, not a generalisation claim.

## 7. Trade-Off Analysis & Scalability Limits
- Exact-length checksum matching gives few false positives, but digit padding evades it. Fix: a context-gated sliding window.
- The fixed negation window is cheap, but "not only guaranteed…" is a known false negative.
- Stdlib regex trades speed for reproducibility versus Hyperscan.

**At 10×:** compute is about 2.5 min/day on 2 cores. The bottlenecks are the in-memory dedup map and single reader (→ Kafka partitioned by `call_id` plus a TTL key-value store for digests), the ordered merge buffer (→ per-partition ordering), Tier-2 cost of 10k LLM reviews a day (→ a distilled multilingual Tier-1 classifier), and upstream ASR quality.

## 8. AI Assistance Audit Log
**Tool:** Claude (Anthropic), used for generation and review.
1. **Hindi "do":** the AI normaliser mapped Hindi "do" (2) everywhere, so "I do 2 things" became "22". Fix: resolve ambiguous words only inside numeric blocks with at least 2 unambiguous anchors, pinned by a test.
2. **Credential verbs:** "send"/"enter" flagged "I've sent an OTP, please enter it in the app". Fix: removed both and added filler exclusions and hard-negative tests.
3. **Denials:** negation scope suppressed "**No**, I am a real person". Fix: denials bypass negation.
4. **Queue starvation:** routing every soft signal gave 1,979 of the 2,000 review slots to benign phrases and left the random audit 21 samples. Fix: strong signals only, and the unbiased sample is never budget-capped.
