#!/usr/bin/env python3
"""Run the verifier from a checkout without installing it:

    python verify.py photo.jpg
    python verify.py photo.jpg proof-package.json

Installed, the same command is ``onetime-verify``.
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent / "src"))

from onetime_verifier.cli import main

if __name__ == "__main__":
    raise SystemExit(main())
