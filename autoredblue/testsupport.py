"""Test isolation for AutoRedBlue.

``activate()`` is called from both test packages' ``__init__`` before any test
module is imported. It:

* creates one temporary session directory with ``logs/`` and ``uploads/``;
* points the agent tools, the dashboard backend and any subprocess (through
  environment variables) at those temporary directories;
* records SHA-256 checksums of every file in the REAL ``logs/``, ``uploads/`` and
  ``sandbox/`` directories, so ``assert_real_data_untouched()`` can prove at the
  end of the run that no test wrote to project data.

Tests that need their own directories still create them, and restore to the
session directory (never to the real one) in ``tearDown`` via ``session_logs_dir()``.
"""

from __future__ import annotations

import atexit
import hashlib
import os
from pathlib import Path
import shutil
import tempfile

PACKAGE_DIR = Path(__file__).resolve().parent
REAL_DATA_DIRS = (PACKAGE_DIR / "logs", PACKAGE_DIR / "uploads", PACKAGE_DIR / "sandbox", PACKAGE_DIR / "data",
                  PACKAGE_DIR.parent / "reports")

_session_dir: Path | None = None
_baseline: dict[str, str] | None = None


def _snapshot() -> dict[str, str]:
    snap: dict[str, str] = {}
    for root in REAL_DATA_DIRS:
        if not root.exists():
            continue
        for p in sorted(root.rglob("*")):
            if p.is_file() and "__pycache__" not in p.parts:
                snap[str(p.relative_to(PACKAGE_DIR.parent))] = hashlib.sha256(p.read_bytes()).hexdigest()
    return snap


def activate() -> Path:
    """Idempotently isolate this test process from real project data."""
    global _session_dir, _baseline
    if _session_dir is not None:
        return _session_dir
    _baseline = _snapshot()
    _session_dir = Path(tempfile.mkdtemp(prefix="autoredblue_test_session_"))
    (_session_dir / "logs").mkdir()
    (_session_dir / "uploads").mkdir()
    (_session_dir / "data").mkdir()
    (_session_dir / "reports").mkdir()
    os.environ["AUTOREDBLUE_LOGS_DIR"] = str(_session_dir / "logs")
    os.environ["AUTOREDBLUE_UPLOADS_DIR"] = str(_session_dir / "uploads")
    os.environ["AUTOREDBLUE_DATA_DIR"] = str(_session_dir / "data")
    os.environ["AUTOREDBLUE_REPORTS_DIR"] = str(_session_dir / "reports")
    for k in ("GROQ_MODEL", "GROQ_BASE_URL", "OLLAMA_URL", "AUTOREDBLUE_PRICE_INPUT_PER_MTOK", "AUTOREDBLUE_PRICE_OUTPUT_PER_MTOK"):
        os.environ.pop(k, None)
    os.environ.pop("GROQ_API_KEY", None)  # tests never use a real key
    os.environ["AUTOREDBLUE_AI_PROVIDER"] = "rule"
    os.environ["AUTOREDBLUE_IGNORE_DOTENV"] = "1"  # never read the developer's real .env
    import sys
    if str(PACKAGE_DIR) not in sys.path:
        sys.path.insert(0, str(PACKAGE_DIR))
    from agent import tools
    tools.set_logs_dir(_session_dir / "logs")
    atexit.register(shutil.rmtree, _session_dir, True)
    return _session_dir


def session_logs_dir() -> Path:
    return activate() / "logs"


def session_data_dir() -> Path:
    return activate() / "data"


def session_uploads_dir() -> Path:
    return activate() / "uploads"


def real_data_changes() -> list[str]:
    """Return the real data files that were added, removed or modified since activate()."""
    if _baseline is None:
        return []
    now = _snapshot()
    changed = [k for k in set(_baseline) | set(now) if _baseline.get(k) != now.get(k)]
    return sorted(changed)
