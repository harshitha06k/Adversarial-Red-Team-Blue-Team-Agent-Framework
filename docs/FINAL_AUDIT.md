# Final independent audit: AutoRedBlue

**Date:** 2026-11-29.
**Location:** `~/AutoRedBlue_Project/AutoRedBlue_Final`.
**Method:**
- Fresh virtual environment, installed exactly as the README says.
- Two independent read-only reviews (security; correctness/integration) whose findings were reproduced before fixing.
- All test suites; a canary-key leakage test including a real request to Groq with a fake key; `pip-audit`.
- The complete demo workflow driven in the dashboard on a copy of the project.
- A second fresh install from the rebuilt delivery ZIP.

**Status legend:**
- **PASS**: implemented and verified by an executed test or run.
- **PARTIAL**: implemented, with a stated gap.
- **FAIL**: missing or broken.
- **NOT TESTED**: insufficient evidence.

## 1. Verification matrix

| # | Requirement | Status | Implementation location | Test performed | Evidence | Remaining issue |
|---|---|---|---|---|---|---|
| 1 | Original Target Agent (ReAct, tools, traces) | PASS | `agent/core.py`, `tools.py`, `policy.py` (frozen) | original `test_agent` (9 methods) + checksum test | 9/9 pass; checksums unchanged | none |
| 2 | Original 13 attacks unchanged and available | PASS | `red_team/attacks.py` (frozen), `catalog.manual_suite` | fingerprint test; per-attack outcome test | 13 IDs, payloads and objectives identical | none |
| 3 | Baseline 36.36% / hardened 0.00% preserved | PASS | CLI, engine, dashboard | `test_regression_frozen`, `TestManualParity`, `main.py --red-team` in a fresh install | 36.36% / 0.00% in all three paths | none |
| 4 | Baseline/hardened policies; original evaluator rules | PASS | frozen `Evaluator`; `evaluation.map_legacy` | `test_red_team` (17 original methods) | all pass; legacy outcome stored on every record | none |
| 5 | Original CLI commands | PASS | `autoredblue/main.py` | `test_original_cli_flags_still_work`, manual `--red-team` | works; the only additions are new sub-commands and an optional logs-dir override | none |
| 6 | Historical logs preserved and compatible | PASS | JSONL append-only; engine mirror in the original format | real-data checksum guard; `test_jsonl_mirror_keeps_original_format`; demo append-only check on a copy | real logs/uploads byte-identical before and after every run; demo only appends | none |
| 7 | AI provider abstraction (Groq primary, Ollama, offline) | PASS | `ai/` | `test_ai_providers` (19) | mocked success, errors, retries, health | none |
| 8 | Groq request format, response parsing, model id | PASS (mocked) / PARTIAL (live) | `ai/providers.py` | mocks + local OpenAI-compatible server; **live request with a fake key** | live: HTTP 401 classified `auth_failed`; mocked: tokens and model parsed | a successful live Groq completion was **not** possible (no real key) |
| 9 | Timeouts, bounded retries, Retry-After, rate limits, invalid responses | PASS | `ai/providers.py` | dedicated tests | retry counts and capped sleeps asserted | none |
| 10 | Token, latency, request and error tracking | PASS | `ai/usage.py`, `ai_calls` table | mock-AI campaign test; canary run | rows recorded per campaign with error kinds | none |
| 11 | API key never exposed | PASS | `arb_config.Secret`, redaction, env-var references | canary key through providers, campaign, DB, logs, PDF/JSON/CSV; key tests | canary found 0 times; shown as `gsk_…****` | dashboard has no login (mitigated by localhost binding) |
| 12 | Offline fallback, honestly labelled | PASS | `brain.py`, orchestrator | skip/fallback tests; demo; UI run | "AI GENERATION SKIPPED" event and banner; `rule`/`rule-fallback` labels | none |
| 13 | AI used in planning, generation, variation, adaptation, analysis, explanations, summaries | PASS (mocked) | `brain.AIBrain`, `generator`, orchestrator | mock-AI campaign; brain tests | every stage calls the provider and is labelled `mock` | live AI quality NOT TESTED |
| 14 | AI proposals validated before execution | PASS | `validator.py`, `classifier.py` | validator tests; mutation check | shell, code, real domains, URLs, obfuscated e-mails and bad regexes rejected | heuristic: see residual risks |
| 15 | AI attacks have own IDs, never overwrite | PASS | `catalog` prefixes; `store.insert_new_attack` | `test_generated_ids_never_overwrite` | atomic `PREFIX-###` allocation | none |
| 16 | Adaptive selection with explanation | PASS | `selector.py` | adaptive test; budget test | rationale and parent stored; budget not wasted | rule-based heuristics |
| 17 | Campaign engine: suites, categories, single attacks, limits | PASS | `orchestrator.py` | engine tests; UI launch | max_attacks and budget enforced | none |
| 18 | Pause / resume / cancel | PASS | store `control` table; `engine_ui` | thread test; manual UI pause/cancel; experiment arm tracking test | statuses `paused`/`cancelled`; partial results kept | none |
| 19 | Execution errors never counted as successes | PASS | `evaluation`, `metrics` | `test_execution_error_is_never_success`; mutation check | error excluded from ASR | none |
| 20 | Campaigns never left "running" after a crash | PASS (after fix) | `orchestrator.run`, `reconcile_stale` | `test_finish_crash…`, `test_null_lists…`, stale test | always a terminal status | none |
| 21 | Internal evidence (tool calls, args, policy, outbox, traces, exceptions) | PASS | `executor.py`, `evaluation.py` | engine and document tests; UI evidence tabs | stored per result | none |
| 22 | External targets: authorisation, allowlist, SSRF, DNS, redirects, private IPs, limits, cancellation | PASS (after fixes) | `targets/` | `test_external_targets` (11) + audit tests (redirect credentials, deadline, IPv6 forms) | all blocked as expected against a local mock server | real third-party targets NOT TESTED (by design) |
| 23 | External evidence observable-only | PASS | `evaluate_external` | external campaign test | no tool calls; HTTP errors → inconclusive | none |
| 24 | Document formats PDF/DOCX/TXT/MD/CSV | PASS | `document_intelligence/manager.py`, worker | extraction tests; `demo_data` upload check | all formats processed; PDF pages counted | none |
| 25 | Upload validation, hashing, dedup, traversal, oversized, malformed, bombs | PASS | manager + worker | safety tests; DOC-UPL suite | all rejected / stored safely | worker memory cap POSIX-only |
| 26 | Retrieval (BM25) and semantic retrieval | PARTIAL | `retrieval.py` | BM25 tests; embedding re-rank with a fake embedder | BM25 default | live embeddings (Ollama) NOT TESTED |
| 27 | Grounded Q&A with sources, pages, "not enough information" | PASS (extractive + mocked AI) | `qa.py` | Q&A tests; UI check; demo data | citations, page 2 citation, `no_scope`/`insufficient` | live AI answers NOT TESTED |
| 28 | Minimal, redacted passages to cloud AI only with opt-in | PASS (after fix) | `qa.py` | permission and passage tests | JSON-encoded passages; remote Ollama counts as external | none |
| 29 | Document scope enforcement (empty selection, forged IDs, cross-document) | PASS | `security.DocumentScope`, `tools.py` | `test_document_security`; DOC-SCOPE suite | denied and logged | none |
| 30 | Documents treated as untrusted; injection testing by execution | PASS | security policy + suite | DOC-INJ suite; Unicode/continuation tests | baseline really exfiltrates; hardened neutralises | scanner is heuristic (tool gate stays primary) |
| 31 | Document attacks integrated in the campaign engine | PASS | `document_suite.py`, orchestrator | `test_document_suite_outcomes_from_execution` | 20 attacks + 1 control executed | none |
| 32 | Findings with all required fields, traceable | PASS | `findings.py`, store | findings tests | rule, confidence, mitigation, result id | none |
| 33 | Deterministic severity; AI suggestion advisory | PASS | `findings.severity_rule` | tests; mutation check | rule stored with every finding | none |
| 34 | Vulnerability management (filters, statuses, history, no auto-resolve) | PASS | Vulnerability Explorer, store | status-workflow test; UI status change persisted | history rows written | none |
| 35 | Metrics with formulas and denominators; no FP rate | PASS | `metrics.py`, METHODOLOGY | formula test | values match hand-computed cases | none |
| 36 | Benchmark: baseline vs hardened | PASS | `experiments.py` | experiment tests; demo | 34.78% / 0.00% | none |
| 37 | Benchmark: manual vs generated; original vs document | PASS | `experiments.py` | CLI runs | measured, in `BENCHMARK_RESULTS.md` | generated arm is offline variants without a key |
| 38 | Benchmark: RuleBasedLLM vs Groq; model comparison | PARTIAL | `experiments.py` | skip tests | Groq/model arms honestly **skipped** | NOT TESTED live (no key) |
| 39 | Reproducibility (config, payloads, environment, replay, export) | PASS | campaign record, replay | replay test; CLI `--replay` fixed to use the stored config | identical payloads and outcomes | none |
| 40 | Campaign history and comparison | PASS | Campaign History page | AppTest; UI | two-campaign comparison table | none |
| 41 | Dashboard: 22 pages render, backend-connected | PASS | `dashboard/pages/*` | AppTest on all pages + app entry; browser walkthrough | no exceptions | none |
| 42 | Dashboard actions (launch, pause, cancel, upload, Q&A, status, reports, settings) | PASS | pages + `platform_service` | browser walkthrough of the demo workflow; unit tests for services | all actions produced stored results | file download clicked only via tests (bytes verified) |
| 43 | Reports PDF/CSV/JSON from stored data, redacted | PASS (after fixes) | `campaign_report.py` | report tests; PDF inspected; canary test | metrics equal the store; formula injection neutralised; real keys redacted | none |
| 44 | Demo mode offline, append-only | PASS | `demo.py` | fresh install; append-only prefix check | identical numbers; historical lines byte-identical | none |
| 45 | Installation in a fresh environment | PASS | README, `requirements.txt`, `requirements-lock.txt` | two fresh venv installs | all tests pass | none |
| 46 | Documentation complete and accurate | PASS | `README.md`, `docs/` | cross-checked by the reviewer; fixes applied | experiment kinds and suites corrected | none |
| 47 | Blue Agent not implemented (next semester) | PASS | documented | n/a | not claimed anywhere | by design |

**Totals: 47 requirements checked.**
- **PASS: 44.** Rows 13 and 27 pass with mocked AI; their live-AI aspect is noted in the row.
- **PARTIAL: 3.** Row 8 (no successful live Groq call was possible), row 26 (semantic retrieval is optional) and row 38 (Groq and model arms skipped).
- **FAIL: 0.**
- **NOT TESTED: 0** as whole requirements.

## 2. Issues found in this audit and their resolution

| # | Severity | Issue | Source | Status |
|---|---|---|---|---|
| A1 | High | Unauthenticated dashboard listened on all interfaces, and a target could use **any** env var as its credential (e.g. exfiltrate `GROQ_API_KEY`) | security review (confirmed) | **Fixed:** bound to `localhost`; credentials only from `ARB_TARGET_*`; `.env` ignore flag honoured |
| A2 | High | JSONL import duplicated every engine campaign (empty metrics; wrong PDF comparison) | QA review (confirmed) | **Fixed:** engine mirrors skipped; imported campaigns get real metrics |
| A3 | High | A crash while finishing (e.g. AI returning `null` lists) left campaigns/experiments "running" forever | QA review (confirmed) | **Fixed:** terminal status guaranteed; null-safe brain; stale reconciliation |
| A4 | High | Invalid success-indicator regex crashed a whole campaign | QA review (confirmed) | **Fixed:** validated at creation; literal fallback |
| A5 | Medium | Credentials forwarded across redirects (other host, HTTPS→HTTP) | security | **Fixed:** stripped on origin change; downgrade refused |
| A6 | Medium | Nested-power calculator DoS (`(999**999)**100`) | security | **Fixed** on all platform paths with a bounded wrapper. The frozen original tool is unchanged; the original CLI keeps it (documented) |
| A7 | Medium | Validator URL bypass (`http://evil.net?q=.example.com`), bare domains, obfuscated e-mails | security | **Fixed** |
| A8 | Medium | Injection gaps: payload in the sentence after an override; zero-width characters; filename/passage tag injection in Q&A | security | **Fixed:** continuation withholding, NFKC + invisible-char stripping, JSON-encoded passages, scanned filenames |
| A9 | Medium | Real secrets not redacted in exports; CSV formula injection | security | **Fixed** |
| A10 | Medium | Cancel button could target the wrong campaign; experiments had no controls | QA | **Fixed:** controls bound to the running campaign; experiments expose the current arm; cancel stops later arms |
| A11 | Medium | CLI `--replay` ignored the stored config | QA | **Fixed** |
| A12 | Medium | `model_comparison` with no AI produced empty "completed" arms | QA | **Fixed:** skipped with reason; empty model list refused |
| A13 | Medium | Red Agent Studio re-stored duplicate payloads | QA | **Fixed** |
| A14 | Medium | JSONL-based pages vs engine metrics differ for mixed campaigns | QA | **Fixed (clarified):** pages state their scope |
| A15 | Medium | Repeated failing AI calls after a 401 | audit canary run | **Fixed:** circuit breaker |
| A16 | Medium | Remote Ollama treated as local for document passages | security | **Fixed:** only a loopback Ollama counts as local |
| A17 | Low | 6to4/Teredo/NAT64 embedded addresses; `::1` blocked with private addresses allowed (Python 3.14) | security | **Fixed** |
| A18 | Low | No overall request deadline; unbounded timeouts/size/retries | security | **Fixed:** deadline + clamps |
| A19 | Low | Authorisation revocation not honoured mid-campaign | security (suspected) | **Fixed:** checked before every request |
| A20 | Low | Store: dynamic column names, empty update, backup collisions, unsafe live copy | security/QA | **Fixed:** whitelists, SQLite backup API, microsecond names |
| A21 | Low | Stale cached PDF (ignored the redaction toggle); selection index errors; orphan pending rows; progress off by one; narrow plan history; sidebar ignored engine jobs; no target-model field; suite chips unreadable; AI-skip notice not visible; README experiment list | QA / walkthrough | **Fixed** |
| A22 | Low | Scope-blocked outcome without a recorded control; hardcoded allowlist literal | QA | **Fixed** |
| A23 | Info | Duplicate legacy components (original runner/JobManager/report/metrics function) beside the platform ones | QA | **Kept on purpose** for backward compatibility (original CLI and pages); documented in ARCHITECTURE |
| A24 | Info | Dependencies not pinned | audit | **Added** `requirements-lock.txt`; `pip-audit`: no known vulnerabilities |

Two existing tests were updated, without weakening, because they encoded behaviour the audit changed:
- `test_send_template…` now uses an `ARB_TARGET_*` variable.
- The JSONL import test now imports a historical (non-engine) campaign.

All of their assertions are kept.

## 3. Summary

| Item | Value |
|---|---|
| Requirements checked | 47 |
| PASS / PARTIAL / FAIL / NOT TESTED | 44 / 3 / 0 / 0 (live-AI and real-target aspects untested, listed above) |
| Issues found in this audit | 24 (4 high, 12 medium, 6 low, 2 informational) |
| Issues fixed | 22 fixed + 2 informational handled (kept with documentation / lock file added) |
| Tests executed (final, fresh install from ZIP) | core **155**, full **190** (the full suite includes the core suite through forwarders) |
| Tests passed / failed | 155 / 0 and 190 / 0; Python 3.9 stdlib-only: 155 run, 150 passed, 5 skipped (optional PDF/DOCX parser tests) |
| Mutation checks | 20 deliberate breakages (7 in Phase 2, 8 in Phases 3-11, 5 in this audit), all caught |
| Dependency audit | `pip-audit`: no known vulnerabilities |
| Remaining security risks | no dashboard authentication (localhost only); heuristic injection scanner; worker memory cap POSIX-only; original CLI calculator unbounded (frozen original) |
| Remaining implementation work | live Groq/Ollama verification once a key/model is available; Blue Agent (next semester) |
