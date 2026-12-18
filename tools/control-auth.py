#!/usr/bin/env python3
"""Thin CLI forwarding shell for tools.control_auth (ARCH-A3)."""
from __future__ import annotations

import argparse  # noqa: F401
from pathlib import Path as _Path
import sys as _sys

_HERE = _Path(__file__).resolve().parent
_ROOT = _HERE.parent if (_HERE / "control_auth.py").is_file() and _HERE.name == "tools" else _HERE
if str(_ROOT) not in _sys.path:
    _sys.path.insert(0, str(_ROOT))

HTPASSWD_PROGRAM = "/usr/bin/htpasswd"
_CANDIDATE_PREFIX = ".control-users.candidate."
_RECOVERY_PREFIX = ".control-users.recovery."

if (_HERE / "control_auth.py").is_file() and _HERE.name != "tools":
    from control_auth import *  # noqa: F401,F403
else:
    from tools.control_auth import *  # noqa: F401,F403

if __name__ == "__main__":
    _sys.exit(main())
