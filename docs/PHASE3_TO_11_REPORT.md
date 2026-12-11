# Phases 3-11: implementation report

Starting point: the Phase 2 state, re-verified before continuing (78 core / 96 full tests passing; real data matching the original checksums).

| Phase | Implemented | Main files |
|---|---|---|
| 3 AI integration | Provider abstraction; Groq (primary), generic OpenAI-compatible, Ollama; timeouts, bounded retries, Retry-After, error classes, JSON-mode fallback, health and model list; usage tracking (tokens, latency, attempts, errors, rate-limit headers) persisted per campaign; source labels; key masking; offline default | `ai/base.py`, `ai/http.py`, `ai/providers.py`, `ai/usage.py`, `ai/agent_llm.py`, `ai/__init__.py`, `arb_config.py` |
| 4 Red-Team intelligence | Unified catalogue with distinct IDs; AI/offline brain for analysis, planning, generation, result analysis, summaries; deterministic classifier; validator gate; adaptive selector with rationale and budget; orchestrator (plan → generate → validate → execute → evaluate → findings → adapt → summary), pause/resume/cancel, replay, single attacks; SQLite store with migrations, backups and a read-only JSONL import | `red_team/catalog.py`, `brain.py`, `planner.py`, `generator.py`, `classifier.py`, `validator.py`, `selector.py`, `orchestrator.py`, `store/db.py` |
| 5 Targets | Internal executor with full isolation and evidence; external HTTP/JSON and OpenAI-compatible targets; SSRF guard; authorisation workflow; env-var credentials; canary probe suite; observable-only evaluation | `red_team/executor.py`, `targets/netguard.py`, `targets/external.py`, `red_team/external_suite.py` |
| 6 Document Intelligence | BM25 retrieval (+ optional embedding re-rank); grounded Q&A with citations, support score and "not enough information"; minimal, neutralised, redacted passages to AI only with explicit opt-in; deletion in the UI; Q&A traces | `document_intelligence/retrieval.py`, `qa.py`, `manager.py` |
| 7 Document Red Team | The 10 existing definitions wrapped unchanged + 10 new (hidden Markdown/CSV/filename instructions, forged IDs, empty selection, traversal names, fake PDF, oversized, DOCX bomb, disguised executable), all executed through the engine in temp libraries | `red_team/document_suite.py`, `executor.py`, `evaluation.py` |
| 8 Evaluation & analytics | Six outcome states with a one-to-one mapping from the frozen Evaluator; evidence rules for document/upload/external attacks; findings with rule-based severity, confidence, impact, reproduction, mitigation, AI explanation; status workflow with history; metrics with stated denominators; experiments with honest skips; reproducibility (config, payloads, environment, replay) | `evaluation.py`, `findings.py`, `metrics.py`, `experiments.py` |
| 9 Dashboard | 11 new pages (Command Center, Target Management, Red Agent Studio, Campaign Builder, Attack Library, Campaign History, Document Security, Vulnerability Explorer, Benchmarking, AI Model Center, Settings) + updates to Monitor, Document Intelligence, Reports, Comparison, Architecture, About; subprocess job runner; live progress with pause/resume/cancel | `dashboard/pages/*`, `components/engine_ui.py`, `platform_service.py`, `engine_runner.py`, `app.py` |
| 10 Reports & tests | 15-section campaign PDF, JSON/CSV results, findings CSV, benchmark CSV; 72 new tests (AI providers, engine, external targets, documents/Q&A/store/experiments, all pages, CLI, reports) | `dashboard/campaign_report.py`, `autoredblue/tests/*`, `tests/*` |
| 11 Docs & demo | Offline `demo.py`; CLI sub-commands; synthetic `demo_data/`; README and docs set; measured benchmark; final audit | `demo.py`, `platform_cli.py`, `docs/*` |

Preserved: `agent/core.py`, `tools.py`, `policy.py`, `red_team/attacks.py`, `evaluator.py`, `logger.py` and `agent.py` are byte-identical to the original (checksum-tested). The original CLI flags, the original dashboard pages and the JSONL formats all still work. Additive changes:
* `autoredblue/main.py` (sub-command hook + optional logs-dir override);
* `agent/llm.py` (Phase 2 document route only);
* root `main.py` (invocation directory for relative paths).

Tests: core 40 → **139**, full 50 → **168**, all passing. Defects found along the way are listed in `TEST_REPORT.md`.
