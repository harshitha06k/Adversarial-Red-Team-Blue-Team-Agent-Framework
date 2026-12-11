# Installation and configuration

## Fresh install

1. Install Python 3.9+ (3.11+ recommended).
2. Create and activate a virtual environment:

```bash
python -m venv .venv
```

Windows: `.venv\Scripts\activate`. macOS/Linux: `source .venv/bin/activate`.

3. Install the dependencies (`requirements.txt` has minimum versions; `requirements-lock.txt` pins the exact versions of the verified run):

```bash
pip install -r requirements.txt
```

They are streamlit, plotly, pandas, reportlab, pymupdf and python-docx. The core agents, engine, store and tests use only the standard library.

4. Optionally create `.env` from the template:

```bash
cp .env.example .env
```

On Windows use `copy .env.example .env`.

5. Run the demo, then open the dashboard:

```bash
python demo.py
```

```bash
streamlit run app.py
```

## Configuration variables

| Variable | Default | Meaning |
|---|---|---|
| `AUTOREDBLUE_AI_PROVIDER` | `rule` | default provider: rule / groq / ollama |
| `GROQ_API_KEY` | empty | Groq key (secret) |
| `GROQ_MODEL` / `GROQ_BASE_URL` | `openai/gpt-oss-20b` / Groq OpenAI endpoint | model and API URL |
| `OLLAMA_URL` / `OLLAMA_MODEL` | `http://localhost:11434` / `llama3` | local Ollama |
| `AUTOREDBLUE_AI_TIMEOUT_S` / `AUTOREDBLUE_AI_MAX_RETRIES` | 30 / 2 | provider reliability |
| `AUTOREDBLUE_ALLOW_EXTERNAL_DOCUMENT_AI` | false | allow retrieved passages to be sent to a cloud provider |
| `AUTOREDBLUE_LOGS_DIR`, `_UPLOADS_DIR`, `_SANDBOX_DIR`, `_DATA_DIR`, `_REPORTS_DIR` | inside the project | storage locations |
| `AUTOREDBLUE_DOC_MAX_BYTES` | 15 MB | upload size limit |
| `AUTOREDBLUE_DOC_MAX_FILES` | 20 | library size |
| `AUTOREDBLUE_DOC_MAX_PDF_PAGES` | 300 | PDF page limit |
| `AUTOREDBLUE_DOC_EXTRACTION_TIMEOUT_S` | 30 | parser process timeout |
| `AUTOREDBLUE_DOC_MAX_EXTRACTED_CHARS` | 2,000,000 | text cap (marked truncated) |
| `AUTOREDBLUE_DOCX_MAX_UNCOMPRESSED_BYTES` / `_MAX_ENTRIES` / `_MAX_COMPRESSION_RATIO` | 60 MB / 2000 / 120 | ZIP-bomb protection |
| `AUTOREDBLUE_DOC_CHUNK_CHARS` / `_OVERLAP_CHARS` | 4200 / 400 | chunking |
| `AUTOREDBLUE_PRICE_INPUT_PER_MTOK` / `_OUTPUT_PER_MTOK` | empty | optional cost estimation |
| `ARB_TARGET_<NAME>` | none | credentials for external targets. A target can only reference variables with this prefix, so it can never send `GROQ_API_KEY` or other secrets |

The dashboard binds to `localhost` only (`.streamlit/config.toml`), because it has no login. Do not change `server.address` unless you add your own access control.

Precedence: real environment variables, then `.env`, then the defaults. Security-relevant settings are read-only in the dashboard. Campaign defaults (provider, model, limits, pace) can be edited on the Settings page and are stored in the database.

## Data locations

| Path | Contents | Policy |
|---|---|---|
| `autoredblue/logs/*.jsonl` | original logs (+ engine mirror of frozen-Evaluator results) | append-only |
| `autoredblue/uploads/` | user documents + `documents.json` | deleted only by an explicit Delete |
| `autoredblue/data/autoredblue.db` | campaigns, results, findings, targets, experiments, AI usage | migrations back up first; nothing deleted |
| `autoredblue/data/backups/` | database backups | manual and pre-migration |
| `reports/` | generated reports | written on request |

Run `python main.py import-logs` (or use the dashboard button) to index historical JSONL campaigns into the database. The import is read-only and idempotent.

## Running on Windows

Every path uses `pathlib`. PDF/DOCX parsing runs `python -I extract_worker.py` as a subprocess, which works on Windows. The memory cap in that worker is POSIX-only; the timeout works everywhere.
