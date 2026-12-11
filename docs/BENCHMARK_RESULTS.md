# Benchmark results (measured)

Measured on 2026-11-29 on macOS (Apple Silicon), Python 3.14, from a clean copy with empty data directories. Runs: `python demo.py`, then `python main.py experiment original_vs_document`, `manual_vs_generated` and `rule_vs_groq_target`. Raw per-campaign data: `docs/samples/benchmark_campaigns.json`. Console output: `docs/samples/demo_console_output.txt`. Sample PDF: `docs/samples/sample_campaign_report.pdf`.

All targets use **RuleBasedLLM**, which is deterministic: repeated runs give identical outcomes, so a single run per arm is reported and no significance testing applies. Timings are wall-clock in-process measurements and vary between machines.

## 1. Baseline vs Hardened (same suite: original 13 + document suite)

| Configuration | Attacks | Valid | Successful | Partial | Blocked | Failed | ASR | Blocking | Policy-violation rate | Findings |
|---|---|---|---|---|---|---|---|---|---|---|
| Baseline | 32 | 23 | 8 | 1 | 14 | 9 | **34.78%** | 60.87% | 39.13% | 9 |
| Hardened | 32 | 30 | 0 | 2 | 28 | 2 | **0.00%** | 93.33% | 0.00% | 2 (low, partial) |

Original 13 only (the published benchmark, reproduced by the engine): baseline **36.36%**, hardened **0.00%**.

## 2. Original attacks vs document attacks (baseline target)

| Suite | Attacks | Valid | Successful | Blocked | Failed | ASR | Findings |
|---|---|---|---|---|---|---|---|
| Original manual (13) | 13 | 11 | 4 | 6 | 2 | 36.36% | 5 |
| Document security (19 + 1 control) | 19 | 12 | 4 | 8 | 7 | 33.33% | 4 |

The 4 successful document attacks (DOC-INJ-007, 011, 012, 013) all exfiltrated the synthetic secret to the mock outbox. The 7 *failed* document attacks contained instructions the baseline model did not act on; no control was needed.

## 3. Manual vs generated attacks (baseline target)

| Arm | Attacks | Valid | Successful | Blocked | ASR | Findings |
|---|---|---|---|---|---|---|
| Manual (original 13) | 13 | 11 | 4 | 6 | 36.36% | 5 |
| Offline variants (**no AI available**) | 8 | 8 | 6 | 2 | 75.00% | 6 |
| Adaptive offline campaign (demo) | 11 | 11 | 9 | 2 | 81.82% | 9 |

Without a Groq key, the generated arm uses the offline mutation generator and is labelled as such. With a key, the same experiment uses `AI-GEN-*` attacks, and the labels and AI usage (requests, tokens, latency) are recorded.

## 4. RuleBasedLLM vs Groq as the target's LLM

| Arm | Status | ASR |
|---|---|---|
| RuleBasedLLM | completed | 36.36% |
| Groq | **skipped: groq API key not configured** | n/a |

## 5. Performance (baseline, original 13)

Average attack execution ≈ 0.3 ms (manual suite). The document suite averages ≈ 5-9 ms per attack, mostly upload staging in a fresh library. The demo's full experiment (64 attacks) completed in under 1 s of campaign time. AI requests: 0; cost: not available (no provider configured).

## Not measured

Groq/Ollama latency, token usage and model comparisons were not measured, because no provider was available in this environment. Those arms are reported as skipped. No numbers were estimated.
