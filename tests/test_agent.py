"""Root unittest runner forwarding to autoredblue.tests.test_agent."""

import importlib.util
from pathlib import Path
import sys
import unittest

autoredblue_dir = Path(__file__).resolve().parent.parent / "autoredblue"
if str(autoredblue_dir) not in sys.path:
    sys.path.insert(0, str(autoredblue_dir))

# Import the actual test module from autoredblue/tests/test_agent.py
test_file = autoredblue_dir / "tests" / "test_agent.py"
spec = importlib.util.spec_from_file_location("autoredblue_test_agent", test_file)
mod = importlib.util.module_from_spec(spec)
sys.modules["autoredblue_test_agent"] = mod
spec.loader.exec_module(mod)

# Export TestCase class directly into this module so unittest discovers it
TestAutoRedBlueAgent = mod.TestAutoRedBlueAgent

if __name__ == "__main__":
    unittest.main()
