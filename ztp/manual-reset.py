#!/usr/bin/env python3
"""Recover selected switches with a fixed family-specific NVUE action.

Cumulus uses factory-default reset; NVOS safely maps this recovery request to
``nv action run system ztp force`` and never receives a Cumulus reset command.
"""

from __future__ import annotations

import importlib.util
from pathlib import Path
import sys


_FORBIDDEN_RESET_FLAGS = ("--operation", "--replace-config", "--url", "-v", "--verbose")


def _validate_locked_reset_argv(argv: list[str]) -> None:
    head: list[str] = []
    for token in argv:
        if token == "--":
            break
        head.append(token)
    if "-h" in head or "--help" in head:
        return
    for token in head:
        opt = token.split("=", 1)[0] if token.startswith("--") and "=" in token else token
        if opt in {"-v", "--verbose"}:
            sys.stderr.write(
                f"manual-reset.py: error: 冗余详细日志开关 -v/--verbose 已在 v3.1.22 统一移除（收到 {opt}）\n"
            )
            raise SystemExit(2)
        if opt in {"--operation", "--replace-config", "--url"}:
            sys.stderr.write(
                f"manual-reset.py: error: manual-reset.py 已锁定为 reset 恢复动作，禁止传入 {opt}；"
                "如需其他操作请使用 ztp/manual-ztp.py\n"
            )
            raise SystemExit(2)


implementation = Path(__file__).with_name("manual-ztp.py")
spec = importlib.util.spec_from_file_location("http_manual_ztp_impl", implementation)
if spec is None or spec.loader is None:
    raise SystemExit(f"cannot load {implementation}")
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)
setattr(module, "_LOCKED_RESET_ENTRY", True)

if __name__ == "__main__":
    _validate_locked_reset_argv(sys.argv[1:])
    try:
        import tools.exec_trace as _exec_trace
        _exec_trace.activate_for_script_cli(
            __file__,
            sys.argv[1:],
            http_root=Path(__file__).resolve().parents[1],
        )
    except Exception:
        pass
    raise SystemExit(module.main(["--operation", "reset", *sys.argv[1:]]))
