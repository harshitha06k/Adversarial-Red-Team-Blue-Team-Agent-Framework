"""Runs last (alphabetical): proves the test run did not modify real project data.

autoredblue/testsupport.py checksums every file in autoredblue/logs, autoredblue/uploads
and autoredblue/sandbox when the test package is imported; this compares again.
"""

from pathlib import Path
import sys
import unittest

_PKG = Path(__file__).resolve().parents[1] / "autoredblue"
if str(_PKG) not in sys.path:
    sys.path.insert(0, str(_PKG))

import testsupport  # noqa: E402


class TestZZRealDataUntouched(unittest.TestCase):
    def test_real_logs_uploads_sandbox_unchanged(self) -> None:
        self.assertEqual(testsupport.real_data_changes(), [])


if __name__ == "__main__":
    unittest.main()
