"""AutoRedBlue CLI - Root directory launcher."""

import os
import sys
from pathlib import Path

# Add autoredblue directory to path and switch working directory
autoredblue_dir = Path(__file__).resolve().parent / "autoredblue"
if str(autoredblue_dir) not in sys.path:
    sys.path.insert(0, str(autoredblue_dir))
os.environ.setdefault("AUTOREDBLUE_INVOCATION_CWD", os.getcwd())  # for relative CLI paths
os.chdir(autoredblue_dir)

from main import main

if __name__ == "__main__":
    main()

