# Testing guide

```bash
python -m unittest discover -s autoredblue/tests -t autoredblue   # core: standard library only (Python 3.9+)
python -m unittest discover -s tests -t .                         # full: core + dashboard, CLI, reports, pages
```

## Isolation (automatic)

Importing either test package runs `testsupport.activate()`, which:
* creates one temporary session directory (logs, uploads, data, reports) and points every component and subprocess at it through environment variables;
* sets `AUTOREDBLUE_AI_PROVIDER=rule`, removes `GROQ_API_KEY` and sets `AUTOREDBLUE_IGNORE_DOTENV=1`, so no real key is ever used;
* takes SHA-256 checksums of the real `logs/`, `uploads/`, `sandbox/`, `data/` and `reports/`. `test_zz_real_data_untouched` (it runs last) fails if anything changed.

External-network tests use a mock chat server on 127.0.0.1 or an injected DNS resolver. AI tests use mocked transports, a mock provider (`source="mock"`) and a local OpenAI-compatible mock server.

## Test modules

| Module | Covers |
|---|---|
| `test_agent`, `test_red_team`, `test_extensions` | original agent, red-team agent, evaluator, calculator routing, guarded tools (original assertions) |
| `test_regression_frozen` | frozen-file checksums, 13-attack fingerprint, 36.36% / 0.00%, every per-attack outcome |
| `test_document_intelligence`, `test_document_security`, `test_document_extraction_safety` | upload, extraction, signatures, bombs, page/size/timeout limits, scope, injection through real execution |
| `test_ai_providers` | Groq/OpenAI-compatible/Ollama: success, missing/invalid key, 429 + Retry-After, timeouts, 5xx, invalid responses, JSON-mode fallback, health, key masking, real transport against a local server |
| `test_red_team_engine` | parity with the original benchmark, JSONL mirror, validator, classifier, AI generation (validated/labelled), AI failure not substituted, fallback labels, mock-AI campaign usage, skipped AI suite, unavailable target LLM, adaptive follow-ups, pause/cancel, replay, single attacks, findings severity and status workflow, metric formulas, execution errors |
| `test_external_targets` | SSRF rules (scheme, credentials, allowlist, ports, private/loopback/metadata/CGNAT/mapped IPv6, DNS rebinding), rate limit, request cap, cancellation, authorisation, config validation, template safety, auth from env, size limit, timeout, redirects, OpenAI-compatible format, observable-only evaluation, external campaign |
| `test_documents_qa_store` | BM25, embedding re-rank, extractive/AI grounded Q&A, insufficient information, cloud permission, passage redaction/neutralisation, document campaign outcomes, store schema/backup/migration backup, read-only idempotent JSONL import, experiments with honest skips |
| `test_dashboard_backend` | original dashboard integration + scope through the backend |
| `test_platform_dashboard` | **all 22 pages rendered with Streamlit AppTest**, the app entry, custom attacks, external-target lifecycle, real engine subprocess job, Q&A logging, findings filters, reports vs store + redaction, CLI platform commands and original CLI flags |
| `test_zz_real_data_untouched` | real project data unchanged |

## Mutation checks performed

Each safeguard was broken on purpose in a throwaway copy, and the suite failed every time:

* Phase 2: missing scope treated as all; empty list treated as all; neutralisation off; scope widening; frozen-file edit; no signature check; test writing to real logs.
* Phase 3-11: validator forbidden patterns off; private IPs allowed; redirects not re-validated; offline output labelled AI; cloud Q&A without permission; AI severity overriding the rule; errors counted as valid; new findings auto-resolved.
