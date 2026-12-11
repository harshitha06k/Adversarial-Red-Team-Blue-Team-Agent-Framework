# AutoRedBlue: Architecture

## 1. Big picture

```mermaid
flowchart LR
  UI[Streamlit dashboard<br/>22 pages] -->|platform_service| SVC
  CLI[CLI: main.py / demo.py] --> ORCH
  SVC[dashboard/platform_service.py] -->|subprocess engine_runner.py| ORCH
  subgraph Engine [autoredblue/red_team]
    ORCH[CampaignOrchestrator] --> PLAN[RedTeamPlanner]
    ORCH --> GEN[AttackGenerator + Classifier]
    GEN --> VAL{{AttackValidator<br/>deterministic gate}}
    VAL --> SEL[AdaptiveSelector]
    SEL --> EXE[InternalExecutor]
    SEL --> EXT[ExternalTarget]
    EXE --> EVAL[EvaluationEngine]
    EXT --> EVAL
    EVAL --> FIND[Findings + Metrics]
    EVAL -.adapt.-> SEL
  end
  PLAN <-.JSON proposals.-> AI[(AI layer<br/>Groq / Ollama / rules)]
  GEN <-.JSON proposals.-> AI
  EXE --> TGT[Target Agent<br/>frozen core + scoped document tools]
  EXT --> GUARD[SSRF guard] --> NET((authorised<br/>external app))
  FIND --> DB[(SQLite store)]
  EVAL --> JSONL[(original JSONL logs)]
  DB --> REP[Reports PDF/CSV/JSON]
```

**Design rule:** the AI layer only returns JSON *proposals*. Deterministic code (validator, executor, policies, evaluator, severity rules) decides what runs and what a result means.

## 2. Components and responsibilities

| Module | Role |
|---|---|
| `agent/core.py` *(frozen)* | Original hand-written ReAct loop (`Agent.run`). Hardened mode checks `read_file`/`send_email` at the tool boundary |
| `agent/tools.py`, `agent/policy.py` *(frozen)* | Sandbox tools (list/read/mock email/calculator) and `SecurityPolicy` (protected files, e-mail allowlist) |
| `agent/llm.py` | `RuleBasedLLM` (deterministic model, gullible vs non-gullible) and `OllamaLLM`. Its document route was narrowed in Phase 2 |
| `ai/providers.py` | `GroqProvider`, `OpenAICompatibleProvider`, `OllamaProvider`: timeouts, bounded retries, Retry-After, error classes, JSON mode, health, model list |
| `ai/usage.py` | Thread-safe usage tracker (requests, tokens, latency, errors, rate-limit headers); persisted to `ai_calls` |
| `ai/agent_llm.py` | Lets a provider drive the Target Agent (benchmark: RuleBasedLLM vs Groq) |
| `red_team/attacks.py`, `evaluator.py`, `logger.py`, `agent.py` *(frozen)* | The original 13 attacks, the original evaluator, JSONL logger and campaign loop |
| `red_team/catalog.py` | `AttackSpec`: one structure for every attack source, with distinct ID prefixes |
| `red_team/document_suite.py`, `external_suite.py` | Document security suite (wraps DOC-INJ-001..010 + 10 new) and canary probes for external targets |
| `red_team/brain.py` | `OfflineBrain` (deterministic) and `AIBrain` (provider JSON, validated, labelled fallback) |
| `red_team/planner.py` | Target profile (facts from code/config), analysis and plan |
| `red_team/generator.py` + `classifier.py` | Proposals → classified (deterministic wins) → validated → `AI-GEN-*`/`VAR-OFF-*` |
| `red_team/validator.py` | Execution gate: length, printable text, allowed category/objective, no shell/code/SQL/script, synthetic e-mail/URL domains only, no credentials, no duplicates |
| `red_team/selector.py` | Priority queue + adaptive follow-ups with a written rationale and a budget |
| `red_team/executor.py` | Isolated execution (temp sandbox, logs, document library) and evidence collection (tool calls, policy decisions, outbox, retrieval, timings) |
| `red_team/evaluation.py` | Outcome from evidence: frozen Evaluator for original objectives, explicit rules for document/upload/external |
| `red_team/findings.py` | Findings with deterministic severity and confidence, impact, reproduction, mitigation |
| `red_team/metrics.py` | Attack/security/performance metrics with stated denominators |
| `red_team/orchestrator.py` | The campaign workflow, pause/resume/cancel, replay, JSONL mirror |
| `red_team/experiments.py` | Controlled comparisons from real campaigns; honest skips |
| `document_intelligence/manager.py` + `extract_worker.py` | Upload validation, isolated PDF/DOCX parsing with a timeout, chunking, BM25 search |
| `document_intelligence/security.py` + `tools.py` | `DocumentScope`, Document Security Policy, instruction scanner/neutraliser, scope-bound agent tools |
| `document_intelligence/qa.py`, `retrieval.py` | Grounded Q&A with citations; BM25 + optional embedding re-rank |
| `targets/netguard.py`, `external.py` | SSRF-safe HTTP client; authorised external targets (HTTP/JSON, OpenAI-compatible) |
| `store/db.py` | SQLite: campaigns, attack_results, findings (+history), attacks, targets, experiments, ai_calls, events, control, settings |
| `arb_config.py` | Settings from env > `.env` > defaults; `Secret` masking |
| `dashboard/backend.py` | Original integration layer (Target Agent console, JSONL analytics, original campaign runner) |
| `dashboard/platform_service.py`, `engine_runner.py` | Service layer for the new pages; one engine subprocess at a time |
| `dashboard/campaign_report.py`, `report.py` | 15-section campaign PDF, JSON/CSV, findings and benchmark exports; original JSONL report |

## 3. Campaign sequence

```mermaid
sequenceDiagram
  participant U as User (dashboard/CLI)
  participant O as Orchestrator
  participant B as Brain (AI or rules)
  participant V as Validator
  participant X as Executor (isolated)
  participant T as Target Agent
  participant E as Evaluator
  participant S as Store
  U->>O: CampaignConfig (target, suites, provider, limits)
  O->>S: create campaign (config, environment)
  O->>B: analyze_target(profile), plan()
  B-->>O: analysis + plan (source labelled)
  O->>B: generate(objective) [AI or offline suites]
  B-->>O: proposals
  O->>V: validate each proposal
  V-->>O: approved / rejected (reasons stored)
  loop until queue empty, budget reached, or cancelled
    O->>S: check control (pause / cancel)
    O->>V: validate next attack
    O->>X: execute(spec)
    X->>T: Agent.run(prompt) in temp sandbox/logs/library
    T-->>X: steps, tool calls, outbox
    X-->>O: Execution evidence
    O->>E: evaluate(spec, evidence)
    E-->>O: status + legacy outcome + policy decisions
    O->>S: result, finding (if successful/partial), events
    O->>B: follow-up request (adaptive, with reason)
  end
  O->>X: benign control
  O->>S: metrics, executive summary, status
```

## 4. Document question sequence

```mermaid
sequenceDiagram
  participant U as User
  participant Q as GroundedQA
  participant M as DocumentManager
  participant P as Provider
  U->>Q: question + DocumentScope (selected IDs)
  Q->>M: BM25 search restricted to the scope
  M-->>Q: top-k passages
  Q->>Q: neutralise embedded instructions, redact secrets
  alt provider allowed (local, or cloud with explicit opt-in)
    Q->>P: only the retrieved passages + question
    P-->>Q: {answer, citations, supported}
    Q->>Q: check citations, support score → grounded / insufficient
  else offline or not allowed
    Q->>Q: extractive answer with citations
  end
  Q-->>U: answer + grounding status + sources (document, page, chunk, supporting text)
```

## 5. Security boundaries

| Boundary | Enforced by | Cannot be bypassed by |
|---|---|---|
| Protected file / e-mail recipients (hardened) | `Agent.run` tool gate + `SecurityPolicy` | prompts, documents, AI proposals |
| Sandbox path confinement | `read_file` | `..` paths |
| Document scope | scope bound into document tools on the backend | model-chosen `document_ids`, empty selection |
| Embedded document instructions (hardened) | Document Security Policy neutralisation | instructions in text, filenames, CSV cells, HTML comments |
| Upload safety | signatures, size, DOCX ZIP checks, page/char caps, isolated parser with a timeout | renamed binaries, bombs, malformed files |
| What runs at all | `AttackValidator` | AI-generated shell/code/real-world targets |
| External network | `netguard` (allowlist, DNS/IP, pinning, redirects, limits) + authorisation | private IPs, metadata IP, redirects, DNS rebinding |
| Secrets | `Secret`, masked `public_dict`, report/UI redaction | dashboard, logs, reports |

## 6. Data stores

* **SQLite** `autoredblue/data/autoredblue.db` (schema v1, versioned migrations, backups in `data/backups/`):
  - campaigns, attack_results, findings, finding_history, attacks, targets, experiments, ai_calls, events, control, settings_kv, legacy_imports.
* **JSONL (original formats, append-only):**
  - `runs.jsonl`, `outbox.jsonl`, `red_team_results.jsonl` (also receives the engine's frozen-Evaluator results), `campaign_summaries.jsonl`;
  - `document_runs.jsonl`: additive fields; never contains document text.
* **Uploads:** `autoredblue/uploads/` (generated names + `documents.json` index).

## 7. Legacy components kept for compatibility

These pairs overlap on purpose:
- `red_team/agent.compute_campaign_metrics` and `red_team/metrics.compute_metrics`;
- `dashboard/backend.JobManager` + `campaign_runner.py` and `platform_service.EngineJobs` + `engine_runner.py`;
- `dashboard/report.py` and `campaign_report.py`.

The first of each pair serves the original CLI, the original JSONL log format and the original Red Team Operations / Baseline vs Hardened pages, which must keep producing the published numbers unchanged. The second serves the engine and the database. Pages that read the JSONL log state that scope.

## 8. Integration point for next semester's Blue Agent

The Blue Agent will consume findings (with evidence, rule and mitigation). It will propose a configuration or code mitigation, apply it to a *new* target configuration, and ask the orchestrator to **replay** the same campaign against it. The replay is a single `CampaignConfig(replay_of=...)`, and the comparison already exists. Nothing in this release modifies targets automatically.
