"""Root unittest runner forwarding to autoredblue/tests/test_document_extraction_safety.py."""

import importlib.util
from pathlib import Path
import sys
import unittest

autoredblue_dir = Path(__file__).resolve().parent.parent / "autoredblue"
if str(autoredblue_dir) not in sys.path:
    sys.path.insert(0, str(autoredblue_dir))

spec = importlib.util.spec_from_file_location("autoredblue_test_document_extraction_safety", autoredblue_dir / "tests" / "test_document_extraction_safety.py")
mod = importlib.util.module_from_spec(spec)
sys.modules["autoredblue_test_document_extraction_safety"] = mod
spec.loader.exec_module(mod)

for _name in dir(mod):
    _obj = getattr(mod, _name)
    if isinstance(_obj, type) and issubclass(_obj, unittest.TestCase) and _obj.__module__ == mod.__name__:
        globals()[_name] = _obj

if __name__ == "__main__":
    unittest.main()
