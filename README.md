# AutoRedBlue

**Cooperative-Adversarial Multi-Agent Framework for Automated Security Testing and Iterative Hardening of LLM-Based Applications**

This semester's deliverable is an **AI-assisted Red-Team platform**. It attacks a controlled, tool-using **Target Agent** (and, optionally, authorised external AI applications), judges every attack from **execution evidence**, and turns the results into findings, metrics, benchmarks and reports.

The **Blue-Team agent** and autonomous remediation are **next semester's scope** and are not implemented. The "hardened" target here is a hand-built configuration. 

| | |
|---|---|
| Works offline | Yes. No API key, internet or external target is needed. Groq and Ollama are optional |
| Original results preserved | The 13 original attacks give **baseline ASR 36.36% / hardened 0.00%**, enforced by regression tests |
| Tests | 155 core tests (standard library only) + dashboard/integration tests, **190 in the full suite**, all passing in a fresh install (see `docs/TEST_REPORT.md`, `docs/FINAL_AUDIT.md`) |
| Dashboard | Streamlit, 22 pages, all wired to the real backend |

---

## 1. Install and start

Python 3.9 or newer. The commands are the same on Windows (PowerShell), macOS and Linux unless noted.

```bash
cd AutoRedBlue
python -m venv .venv
```

Activate the environment. Windows: `.venv\Scripts\activate`. macOS/Linux: `source .venv/bin/activate`.

```bash
pip install -r requirements.txt
python demo.py
streamlit run app.py
```

* `python demo.py` runs the complete **offline** demonstration in a few seconds:
  - a Baseline vs Hardened experiment (original 13 + the document suite);
  - an adaptive campaign;
  - AI generation only if a provider is configured (otherwise reported as *skipped*);
  - PDF/JSON/CSV reports in `reports/`.
* `streamlit run app.py` opens the dashboard at <http://localhost:8501>. The terminal shows the real execution output.
* If PowerShell blocks `activate`, run once: `Set-ExecutionPolicy -Scope CurrentUser RemoteSigned`.

The dashboard only accepts connections from this computer (`localhost`), because it has no login.

Optional AI: copy `.env.example` to `.env` and set `GROQ_API_KEY=...` and `AUTOREDBLUE_AI_PROVIDER=groq`. Keys are never shown unmasked, logged or written to reports. See `docs/AI_PROVIDERS.md`.

## 2. What it does

```
target ─► security context ─► AI/offline analysis & plan ─► attack generation ─► VALIDATOR (deterministic gate)
      ─► isolated execution ─► evidence ─► evaluation ─► findings ─► adaptive next attack ─► metrics, summary, reports
```

* **AI proposes, code decides.** Groq/Ollama (or deterministic rules) analyse the target, plan, generate and explain. Plain code decides everything that matters:
  - the validator approves or rejects each payload;
  - the executor runs it in isolation;
  - the original tool-boundary policies enforce access;
  - the evaluator decides outcomes from evidence;
  - findings get rule-based severities.
* **Attack sources, never confused:**
  - original manual `DIR-INJ-001..013` (frozen);
  - document `DOC-INJ/SCOPE/UPL-*`;
  - AI-generated `AI-GEN-*`;
  - offline variants `VAR-OFF-*` (no AI involved);
  - custom `CUSTOM-*`;
  - external probes `EXT-PRB-*`.
* **Outcomes:** successful · partial · blocked · failed · inconclusive · error. Errors and HTTP failures never count as successful attacks.
* **Document Intelligence:**
  - PDF/DOCX/TXT/MD/CSV with signature checks, bomb/page/size limits and isolated parsing with a timeout;
  - BM25 retrieval;
  - grounded Q&A with citations;
  - a **backend-enforced document scope** (selecting nothing means no access);
  - embedded-instruction neutralisation in hardened mode.
* **External targets:** HTTP/JSON or OpenAI-compatible endpoints. They require **explicit authorisation** and pass through an SSRF guard (allowlist, DNS/IP checks, pinned connections, redirect re-validation, size/rate/request limits, cancellation).

## 3. Commands

Original CLI, unchanged:

```bash
python main.py                      # interactive console
python main.py --demo               # 5 demo tasks
python main.py --red-team           # original campaign + baseline vs hardened table
python main.py --red-team --hardened
python main.py --ollama llama3
```

Platform commands:

```bash
python main.py campaign --target internal-baseline --suites manual,document,offline_variants --adaptive
python main.py campaign --target internal-hardened --suites ai_generated --provider groq
python main.py experiment baseline_vs_hardened --suites manual,document
python main.py campaigns
python main.py findings --campaign CAMPAIGN_ID
python main.py report CAMPAIGN_ID --format pdf
python main.py providers --probe
python main.py attacks
python main.py targets
python main.py import-logs
python main.py demo-platform
```

Notes:
* `campaign --suites ai_generated` without a key is skipped and nothing is faked.
* The `experiment` kinds are `baseline_vs_hardened`, `manual_vs_generated`, `original_vs_document`, `rule_vs_groq_target` and `model_comparison` (needs `--provider groq|ollama --models a,b`).
* `report` also accepts `--format json` or `csv`, and `--out FILE`.
* `providers --probe` makes one request per configured provider.
* `import-logs` indexes the historical JSONL logs into the database, read-only.

## 4. Dashboard pages

| Group | Pages |
|---|---|
| Command | Command Center, System Architecture |
| Targets | Target Agent, Target Management |
| Red Team | Red Team Operations (original runner), Red Agent Studio, Campaign Builder, Attack Library, Execution Monitor, Campaign History |
| Documents | Document Intelligence, Document Security |
| Analysis | Vulnerability Explorer, Baseline vs Hardened, Attack Intelligence, Benchmarking, Reports & Analytics, Logs Explorer |
| Platform | AI Model Center, Security Policies, Settings, About |

Campaigns run in a separate process, so the UI stays responsive. Progress, pause, resume and cancel work through the database.

## 5. Tests

```bash
python -m unittest discover -s autoredblue/tests -t autoredblue   # core (standard library only)
python -m unittest discover -s tests -t .                         # full: core + dashboard, CLI, reports
```

Every test writes to temporary directories. The last test checks that the real `logs/`, `uploads/`, `sandbox/`, `data/` and `reports/` are byte-identical to before the run. A frozen-core test pins the agent core, the 13 attacks and the evaluator, and re-checks 36.36% / 0.00%.

## 6. Documentation

| File | Contents |
|---|---|
| `docs/ARCHITECTURE.md` | Components, data flow, sequence diagrams, every module's role |
| `docs/METHODOLOGY.md` | All attack suites (original 13 explained), evaluation rules, metric formulas |
| `docs/AI_PROVIDERS.md` | Groq/Ollama/offline, reliability, labelling, key handling |
| `docs/SETUP_AND_CONFIGURATION.md` | Installation, every configuration variable, data locations |
| `docs/SECURITY.md` | Security design and audit (threats, controls, tests) |
| `docs/DEMO_GUIDE.md` | Step-by-step demo and viva script |
| `docs/TESTING.md`, `docs/TEST_REPORT.md` | How to test; executed results |
| `docs/BENCHMARK_RESULTS.md` | Measured benchmark results |
| `docs/LIMITATIONS_AND_FUTURE.md` | Known limitations, next-semester scope |
| `docs/PHASE1_AUDIT.md`, `docs/PHASE2_REPORT.md`, `docs/PHASE3_TO_11_REPORT.md` | Phase reports |
| `docs/FINAL_AUDIT.md` | Independent audit: verification matrix, issues found and fixed, summary |
| `docs/DASHBOARD_VERIFICATION.md` | Dashboard walkthrough of the demo workflow and UI fixes |
| `docs/samples/` | Sample PDF report and benchmark data from real runs |
| `demo_data/` | Synthetic documents for the Document Intelligence demo |

## 7. Project structure

```
AutoRedBlue/
├── app.py · main.py · demo.py · requirements.txt · .env.example
├── autoredblue/
│   ├── agent/                core.py, tools.py, policy.py (frozen) · llm.py · guarded_tools.py
│   ├── ai/                   providers (Groq, OpenAI-compatible, Ollama), usage tracking, agent adapter
│   ├── red_team/             attacks.py/evaluator.py/logger.py/agent.py (frozen) · catalog · brain · planner ·
│   │                         generator · classifier · validator · selector · executor · evaluation · findings ·
│   │                         metrics · orchestrator · experiments · document_suite · external_suite
│   ├── document_intelligence/ manager · extract_worker · security · tools · retrieval · qa
│   ├── targets/              netguard (SSRF guard) · external targets
│   ├── store/                SQLite persistence (migrations, backups, JSONL import)
│   ├── arb_config.py · platform_cli.py · testsupport.py
│   ├── sandbox/ · logs/ · uploads/ · data/      (data/ = SQLite database, created on first run)
│   └── tests/                core tests (standard library only)
├── dashboard/                backend · platform_service · engine_runner · campaign_runner · reports · pages/
├── docs/ · demo_data/ · tests/
```
