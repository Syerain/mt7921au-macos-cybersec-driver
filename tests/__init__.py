"""Offline test suite.

Adds ``src/`` to ``sys.path`` so tests run from a checkout without installation:

    python -m unittest discover -s tests -t .
"""

from __future__ import annotations

import sys
from pathlib import Path

_ROOT = Path(__file__).resolve().parents[1]
_SRC = str(_ROOT / "src")
if _SRC not in sys.path:
    sys.path.insert(0, _SRC)
