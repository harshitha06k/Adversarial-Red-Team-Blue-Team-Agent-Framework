"""Test package for AutoRedBlue agent.

Importing this package isolates the whole test run from the real project logs,
uploads and sandbox (see autoredblue/testsupport.py).
"""

import sys
from pathlib import Path

_PKG = Path(__file__).resolve().parents[2] / "autoredblue"
if str(_PKG) not in sys.path:
    sys.path.insert(0, str(_PKG))

import testsupport  # noqa: E402

testsupport.activate()
