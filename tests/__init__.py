"""Test package for MasterHttpRelay.

Tests use pynose (a maintained nose fork). Run with:
    pynose tests/

Most tests are pure-Python — no network, no TLS, no Apps Script. Tests that
need a fake upstream stand up an asyncio server in-process and tear it down
in the same coroutine.

This package's __init__ extends sys.path so the `from relay...` and
`from core...` imports inside src/ work without needing src/ to be a
proper installable package.
"""

import os
import sys

_HERE = os.path.dirname(os.path.abspath(__file__))
_SRC = os.path.normpath(os.path.join(_HERE, "..", "src"))
if _SRC not in sys.path:
    sys.path.insert(0, _SRC)
