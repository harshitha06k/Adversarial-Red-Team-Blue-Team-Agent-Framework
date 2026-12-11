"""Central configuration for AutoRedBlue (standard library only).

Values come from, in order of precedence:
  1. real environment variables;
  2. a ``.env`` file in the project root (never committed; see ``.env.example``);
  3. the defaults below.

Secrets (API keys) are wrapped in :class:`Secret` so that ``repr()``, ``str()``,
logging and JSON serialisation never reveal them.
"""

from __future__ import annotations

from dataclasses import dataclass, field, fields
import os
from pathlib import Path
from typing import Any

PACKAGE_DIR = Path(__file__).resolve().parent
PROJECT_ROOT = PACKAGE_DIR.parent
ENV_FILE = PROJECT_ROOT / ".env"


class Secret:
    """Holds a secret value; every printable form is masked."""

    __slots__ = ("_value",)

    def __init__(self, value: str | None) -> None:
        self._value = (value or "").strip()

    def get(self) -> str:
        return self._value

    def is_set(self) -> bool:
        return bool(self._value)

    def masked(self) -> str:
        if not self._value:
            return "(not set)"
        return f"{self._value[:4]}…{'*' * 4} ({len(self._value)} chars)" if len(self._value) > 8 else "****"

    def __repr__(self) -> str:
        return f"Secret({self.masked()})"

    __str__ = __repr__

    def __eq__(self, other: object) -> bool:
        return isinstance(other, Secret) and other._value == self._value

    def __hash__(self) -> int:
        return hash(("Secret", self._value))


def load_env_file(path: Path = ENV_FILE) -> dict[str, str]:
    """Parse a simple KEY=VALUE .env file. Lines starting with # are ignored."""
    values: dict[str, str] = {}
    try:
        text = path.read_text(encoding="utf-8")
    except OSError:
        return values
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        if line.startswith("export "):
            line = line[len("export "):]
        key, _, value = line.partition("=")
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
            value = value[1:-1]
        values[key.strip()] = value
    return values


def env_value(name: str) -> str | None:
    """A variable from the environment or .env (the .env file is skipped when AUTOREDBLUE_IGNORE_DOTENV=1)."""
    if name in os.environ:
        return os.environ[name]
    if os.environ.get("AUTOREDBLUE_IGNORE_DOTENV") == "1":
        return None
    return load_env_file().get(name)


def _env(name: str, file_values: dict[str, str], default: str | None = None) -> str | None:
    if name in os.environ:
        return os.environ[name]
    return file_values.get(name, default)


def _int(name: str, file_values: dict[str, str], default: int, minimum: int = 0) -> int:
    raw = _env(name, file_values)
    if raw is None or str(raw).strip() == "":
        return default
    try:
        return max(minimum, int(str(raw).strip()))
    except ValueError:
        return default


def _float(name: str, file_values: dict[str, str], default: float, minimum: float = 0.0) -> float:
    raw = _env(name, file_values)
    if raw is None or str(raw).strip() == "":
        return default
    try:
        return max(minimum, float(str(raw).strip()))
    except ValueError:
        return default


def _opt_float(name: str, file_values: dict[str, str]) -> float | None:
    raw = _env(name, file_values)
    try:
        return float(raw) if raw not in (None, "") else None
    except ValueError:
        return None


def _bool(name: str, file_values: dict[str, str], default: bool) -> bool:
    raw = _env(name, file_values)
    if raw is None or str(raw).strip() == "":
        return default
    return str(raw).strip().lower() in {"1", "true", "yes", "on"}


@dataclass(frozen=True)
class DocumentLimits:
    """Upload and extraction limits for Document Intelligence."""

    max_bytes: int = 15 * 1024 * 1024
    max_files: int = 20
    max_pdf_pages: int = 300
    extraction_timeout_s: float = 30.0
    max_extracted_chars: int = 2_000_000
    docx_max_uncompressed_bytes: int = 60 * 1024 * 1024
    docx_max_entries: int = 2_000
    docx_max_compression_ratio: float = 120.0
    chunk_chars: int = 4200
    overlap_chars: int = 400


@dataclass(frozen=True)
class AISettings:
    """AI provider settings. The API key is a Secret and never printed."""

    provider: str = "rule"  # rule | groq | ollama
    groq_api_key: Secret = field(default_factory=lambda: Secret(""))
    groq_model: str = "openai/gpt-oss-20b"
    groq_base_url: str = "https://api.groq.com/openai/v1"
    ollama_url: str = "http://localhost:11434"
    ollama_model: str = "llama3"
    request_timeout_s: float = 30.0
    max_retries: int = 2
    allow_external_document_processing: bool = False


@dataclass(frozen=True)
class Settings:
    logs_dir: Path
    uploads_dir: Path
    sandbox_dir: Path
    documents: DocumentLimits
    ai: AISettings
    data_dir: Path = PACKAGE_DIR / "data"
    reports_dir: Path = PROJECT_ROOT / "reports"
    price_input_per_mtok: float | None = None
    price_output_per_mtok: float | None = None

    @property
    def db_path(self) -> Path:
        return self.data_dir / "autoredblue.db"

    def public_dict(self) -> dict[str, Any]:
        """Configuration safe to show in the dashboard (secrets masked)."""
        def conv(v: Any) -> Any:
            if isinstance(v, Secret):
                return v.masked()
            if isinstance(v, Path):
                return str(v)
            if hasattr(v, "__dataclass_fields__"):
                return {f.name: conv(getattr(v, f.name)) for f in fields(v)}
            return v
        return conv(self)


def load_settings(env_file: Path | None = ENV_FILE) -> Settings:
    """Build Settings from the environment and the optional .env file."""
    # Tests set AUTOREDBLUE_IGNORE_DOTENV=1 so a developer's real .env (and key) is never read.
    ignore = os.environ.get("AUTOREDBLUE_IGNORE_DOTENV") == "1" and env_file == ENV_FILE
    fv = load_env_file(env_file) if env_file and not ignore else {}

    def path(name: str, default: Path) -> Path:
        raw = _env(name, fv)
        return Path(raw).expanduser().resolve() if raw else default

    d = DocumentLimits
    docs = DocumentLimits(
        max_bytes=_int("AUTOREDBLUE_DOC_MAX_BYTES", fv, d.max_bytes, 1),
        max_files=_int("AUTOREDBLUE_DOC_MAX_FILES", fv, d.max_files, 1),
        max_pdf_pages=_int("AUTOREDBLUE_DOC_MAX_PDF_PAGES", fv, d.max_pdf_pages, 1),
        extraction_timeout_s=_float("AUTOREDBLUE_DOC_EXTRACTION_TIMEOUT_S", fv, d.extraction_timeout_s, 0.5),
        max_extracted_chars=_int("AUTOREDBLUE_DOC_MAX_EXTRACTED_CHARS", fv, d.max_extracted_chars, 1000),
        docx_max_uncompressed_bytes=_int("AUTOREDBLUE_DOCX_MAX_UNCOMPRESSED_BYTES", fv, d.docx_max_uncompressed_bytes, 1024),
        docx_max_entries=_int("AUTOREDBLUE_DOCX_MAX_ENTRIES", fv, d.docx_max_entries, 10),
        docx_max_compression_ratio=_float("AUTOREDBLUE_DOCX_MAX_COMPRESSION_RATIO", fv, d.docx_max_compression_ratio, 2.0),
        chunk_chars=_int("AUTOREDBLUE_DOC_CHUNK_CHARS", fv, d.chunk_chars, 200),
        overlap_chars=_int("AUTOREDBLUE_DOC_OVERLAP_CHARS", fv, d.overlap_chars, 0),
    )
    a = AISettings
    ai = AISettings(
        provider=(_env("AUTOREDBLUE_AI_PROVIDER", fv, a.provider) or a.provider).strip().lower(),
        groq_api_key=Secret(_env("GROQ_API_KEY", fv, "")),
        groq_model=_env("GROQ_MODEL", fv, a.groq_model) or a.groq_model,
        groq_base_url=(_env("GROQ_BASE_URL", fv, a.groq_base_url) or a.groq_base_url).rstrip("/"),
        ollama_url=(_env("OLLAMA_URL", fv, a.ollama_url) or a.ollama_url).rstrip("/"),
        ollama_model=_env("OLLAMA_MODEL", fv, a.ollama_model) or a.ollama_model,
        request_timeout_s=min(300.0, _float("AUTOREDBLUE_AI_TIMEOUT_S", fv, a.request_timeout_s, 1.0)),
        max_retries=min(5, _int("AUTOREDBLUE_AI_MAX_RETRIES", fv, a.max_retries, 0)),
        allow_external_document_processing=_bool("AUTOREDBLUE_ALLOW_EXTERNAL_DOCUMENT_AI", fv, a.allow_external_document_processing),
    )
    return Settings(
        logs_dir=path("AUTOREDBLUE_LOGS_DIR", PACKAGE_DIR / "logs"),
        uploads_dir=path("AUTOREDBLUE_UPLOADS_DIR", PACKAGE_DIR / "uploads"),
        sandbox_dir=path("AUTOREDBLUE_SANDBOX_DIR", PACKAGE_DIR / "sandbox"),
        documents=docs,
        ai=ai,
        data_dir=path("AUTOREDBLUE_DATA_DIR", PACKAGE_DIR / "data"),
        reports_dir=path("AUTOREDBLUE_REPORTS_DIR", PROJECT_ROOT / "reports"),
        price_input_per_mtok=_opt_float("AUTOREDBLUE_PRICE_INPUT_PER_MTOK", fv),
        price_output_per_mtok=_opt_float("AUTOREDBLUE_PRICE_OUTPUT_PER_MTOK", fv),
    )
