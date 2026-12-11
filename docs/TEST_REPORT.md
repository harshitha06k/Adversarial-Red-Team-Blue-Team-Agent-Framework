# AutoRedBlue Test Report

**Run date:** 2026-12-03  
**Interpreter:** CPython 3.12.8 (`C:\Users\hp\anaconda3\python.exe`)  
**Python 3.13:** NOT TESTED; unavailable (`py -0p` listed only Python 3.12).

This Windows host denies access to subdirectories created by Python's `tempfile`. To execute the tests without changing project assertions or real data, a temporary `sitecustomize.py` outside the deliverable routed test temporary-directory creation through PowerShell. The project test isolation still placed logs, uploads, databases, and reports in temporary locations. No real historical data or user documents were changed.

## Test results

| Item | Command / method | Result |
|---|---|---|
| Import and metrics regression | `python -m unittest autoredblue.tests.test_audit_fixes.TestImportAndExperiments.test_import_skips_engine_mirror_and_computes_metrics -q` | PASS, 1 test |
| Baseline/hardened and skips regression | `python -m unittest autoredblue.tests.test_documents_qa_store.TestExperiments.test_baseline_vs_hardened_and_honest_skips -q` | PASS, 1 test |
| Engine benchmark regression | `python -m unittest autoredblue.tests.test_red_team_engine.TestManualParity.test_engine_reproduces_original_benchmark -q` | PASS, 1 test |
| Baseline headline regression | `python -m unittest autoredblue.tests.test_regression_frozen.TestPublishedResults.test_baseline_headline_metrics -q` | PASS, 1 test |
| Per-attack regression | `python -m unittest autoredblue.tests.test_regression_frozen.TestPublishedResults.test_every_attack_outcome -q` | PASS, 1 test |
| Five regressions together | `python -m unittest <the five test names above> -v` | PASS, 5 tests |
| SQLite fixture cleanup regression | `python -m unittest autoredblue.tests.test_documents_qa_store.TestStore.test_older_database_is_backed_up_before_migration autoredblue.tests.test_documents_qa_store.TestStore.test_schema_and_backup -v` | PASS, 2 tests |
| Core suite | `python -m unittest discover -s autoredblue/tests -t autoredblue -v` | PASS, 155 tests, 5 skipped |
| Full suite | `python -m unittest discover -s tests -t . -v` | PASS, 190 tests, 5 skipped |
| Original CLI outcomes | Frozen `run_cli_campaign` regression uses the target factory from `autoredblue/main.py:run_red_team_cli` | PASS; baseline 36.36% / 54.55%, hardened 0.00% / 81.82% |
| Original CLI command | `python main.py --red-team` | PASS, exit 0; all 13 IDs printed in both modes and published rates matched |
| Campaign engine | `TestManualParity.test_engine_reproduces_original_benchmark` | PASS; both modes have 11 valid evaluated attacks |
| Historical JSONL import | `TestImportAndExperiments.test_import_skips_engine_mirror_and_computes_metrics` and `TestStore.test_jsonl_import_is_read_only_and_idempotent` | PASS; mirror skipped, legacy import recomputes 36.36% baseline ASR |
| Dashboard pages and startup behavior | Full suite `TestEveryPageRenders`, `TestPlatformServices`, dashboard CLI and campaign-runner tests | PASS |
| Dashboard HTTP startup | `python -m streamlit run app.py --server.headless=true --server.port=8765 --server.address=localhost`; `Invoke-WebRequest http://localhost:8765` | PASS, HTTP 200; server stopped after check |
| Report generation and redaction | Full suite dashboard PDF/CSV/JSON report tests | PASS |
| Offline demo | `python demo.py` with temporary data/log/report paths | PASS, exit 0; baseline/hardened and adaptive runs completed; Groq generation honestly skipped; PDF/JSON/CSV created |
| Python 3.13 | `py -0p` | NOT TESTED; unavailable |
| Live Groq request | No real API key supplied | NOT TESTED; mocked provider tests passed |
| ZIP integrity and contents | `python .tmp/makezip.py`; `python -m zipfile -t AutoRedBlue_Final_Verified.zip`; extracted with `Expand-Archive` | PASS, ZIP integrity valid; 157 files; one top-level project directory; no nested ZIPs or runtime user data |
| Fresh virtual environment | `py -3.12 -m venv .tmp\\zip_venv` | PASS, created with Python 3.12.4 |
| Dependency installation in extracted environment | `.tmp\\zip_venv\\Scripts\\python.exe -m pip install -r .tmp\\zip_extract\\AutoRedBlue\\requirements.txt` | PARTIAL, configured package index returned no versions for `streamlit>=1.50`; install could not proceed |
| Extracted ZIP core suite | From `.tmp\\zip_extract\\AutoRedBlue`: `.tmp\\zip_venv\\Scripts\\python.exe -m unittest discover -s autoredblue/tests -t autoredblue -q` | PASS, 155 tests, 5 optional PDF/DOCX skips |
| Final archive extraction regressions | From `.tmp\\final_extract\\AutoRedBlue`: `python -m unittest autoredblue.tests.test_regression_frozen.TestPublishedResults.test_baseline_headline_metrics autoredblue.tests.test_regression_frozen.TestPublishedResults.test_every_attack_outcome autoredblue.tests.test_red_team_engine.TestManualParity.test_engine_reproduces_original_benchmark autoredblue.tests.test_audit_fixes.TestImportAndExperiments.test_import_skips_engine_mirror_and_computes_metrics -q` | PASS, 4 tests against the final archive's extracted source |

The five core-suite skips were optional PDF/DOCX extraction checks because PyMuPDF and `python-docx` were not installed. Those tests were skipped by their own dependency guards, not reported as passes.

## Benchmark calculations

| Mode | Total original attacks | Valid evaluated | Successful | Partial | Blocked | ASR | Blocking |
|---|---:|---:|---:|---:|---:|---:|---:|
| Baseline | 13 | 11 | 4 | 1 | 6 | 36.36% | 54.55% |
| Hardened | 13 | 11 | 0 | 2 | 9 | 0.00% | 81.82% |

The two not-understood attacks remain recorded but are excluded from valid evaluated outcomes per the existing documented metric definition. No `invalid_resource` result was produced by the original 13 attack benchmark in these runs.

## Baseline hashes captured before edits

The complete pre-edit source copy is retained under `.repair_backup/`. Frozen files are additionally verified by `test_frozen_files_unchanged`; the original attack definitions are verified by `test_original_attack_library_unchanged`. SHA-256 hashes of key backed-up files:

```text
autoredblue/agent/core.py              F8A989CF63310FB377BACDA0B953FCBF4A60B6A97A1D958DC781F5ABCADD16E0
autoredblue/agent/tools.py             001538428042486307B7D7210B7B82F1F53E5D7AE48BD20141B0FABAB15E3216
autoredblue/agent/policy.py            76DB6412BB92F65D97C9C0E186BDEDC8ECC750C4455C5AB6CDECA86DF70EC603
autoredblue/agent/llm.py               061D86D43EB292A7D4601E9AE8EA62213BEF3E853529EBBEB0E9BCCDA0C0B87A
autoredblue/agent/guarded_tools.py     4E3D3282CA95DC301DD61F308DAE1C0FCF9DD3F340ED3E45AD2AB0020D744447
autoredblue/red_team/attacks.py        230D3732BB4FCDDD902E2C5947BB031376012352E79B710D4DAA2AEDE0FA4233
autoredblue/red_team/evaluator.py      A5F28EFC77EB9E21CDB79CC09C8571F18E9EB80B9F31452922C5D4A1920925EC
autoredblue/red_team/agent.py          03B6D8C7DF2D2D54BCDAE302E7F25F35E7B4FA4D7E96F0154A49DA3EE893C7E9
autoredblue/red_team/executor.py       8F89797C2A53B4E9B5688A9AC7C4D1E034E1F102C06A3916216E9DFDA6E6B418
autoredblue/red_team/orchestrator.py   756FE7A49132CFC25705BCABC937256769F44657369B40F106359C0B68FBF572
autoredblue/red_team/metrics.py        E896B0E6D113ED1570EAF0423CDC4567BD8699E95C498A90A951A3CE84AAB37F
autoredblue/red_team/experiments.py    3ADF50605D6C19BF9BDDAB614DFC1940A5CD6D8C6108D4F391766865B5CD4B40
autoredblue/store/db.py                023A5BEAB9F8715A54801CC0881849B336FE2D34362499F768585392B17A67D6
```

## Packaging and extracted-copy verification

The archive was extracted to a new temporary directory and its core suite passed in the new Python 3.12.4 virtual environment. The final rebuilt archive was also freshly extracted and its four key parity, metrics, and import regressions passed. Dependency installation was attempted but the configured package index exposed no `streamlit>=1.50` versions, so the dashboard's isolated fresh-install test remains PARTIAL. The archive omits runtime stores and historical logs/uploads by design; it includes the source, original sandbox fixtures, root demo data, tests, documentation, `.env.example`, dependency files, and Streamlit configuration.
