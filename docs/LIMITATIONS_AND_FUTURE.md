# Limitations and future scope

## Limitations (current release)

1. **RuleBasedLLM target.** The reference target is a rule-based backend that simulates an LLM. Results describe this target; free-form attacks it cannot parse are *failed*, not *blocked*. Real LLM targets (Groq/Ollama as the Target Agent's LLM) are supported but were not measured here, because no key or model was available.
2. **No live AI verification.** The Groq client is tested against mocked responses and a local OpenAI-compatible mock server. Model availability must be checked with `providers --probe` once a key is set.
3. **Pattern-based instruction scanner.** Paraphrased injections can pass the scanner. Tool authorisation and document scope remain the primary controls. Hardened neutralisation withholds whole sentences, including quoted examples in security papers.
4. **Semantic retrieval is optional.** Default retrieval is BM25. Embedding re-ranking needs a local Ollama embedding model.
5. **External targets are black boxes.** Only canaries, refusals and HTTP status are observable; "failed" means the canary did not appear, not that the target is secure.
6. **Metrics.** Small deterministic suites; no significance testing; no false-positive rate (no ground truth). Cost estimates only with configured prices.
7. **Dashboard** has no authentication (run on localhost). It refreshes by polling, not push.
8. **Platform.** The parser memory cap works on POSIX only. Only one engine job runs at a time per dashboard process.
9. **Hardened target** is a hand-built configuration, not produced by an automated defender.

## Next semester (not implemented, by design)

* **Blue-Team agent:** monitors interactions, classifies attacks (OWASP LLM Top-10 / MITRE ATLAS), and proposes mitigations from findings.
* **Autonomous remediation:** generates and applies policy/prompt/tool-permission patches to a new target configuration.
* **Iterative Red-Blue loop:** replay the same campaign (`CampaignConfig(replay_of=…)`) after each patch and track security posture over rounds. The orchestrator, evaluator, store, comparison and reports already support this.
* Possible extensions: LLM-judge evaluation (calibrated against labelled data), richer semantic retrieval, multi-user dashboard authentication, scheduled regression campaigns in CI.
