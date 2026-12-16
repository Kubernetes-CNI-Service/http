"""Native LOAD invocation facts, independent of storage or display."""
from datetime import timezone
import os
import sys


# Keep this separate from _build_parser: a future option is not automatically
# safe to store merely because argparse accepts it.
_RECORDABLE = frozenset({
    "--host-role", "--p2p-file", "--import-configs", "--p2p-legacy-columns",
    "--mini", "--dry-run", "--validation-only", "--no-upgrade", "--skip-infra",
    "--skip-doca", "--download-doca", "--skip-generate", "--update-passwords",
    "--start-services", "--start-ztp-monitor", "--ztp-monitor-interval",
    "--deployment-scope", "--air", "--prod", "--switch", "--ztp-monitor-scope",
    "--type", "--ssh-dir",
})


def capture(started_at):
    """Called before parsing or privilege checks; does no persistent writes."""
    try:
        cwd, problem = os.getcwd(), None
    except OSError as exc:
        cwd, problem = None, type(exc).__name__
    return {"cwd": cwd, "cwd_error": problem, "argv0": sys.argv[0],
            "executable": sys.executable, "uid": os.getuid(),
            "started_at_utc": started_at.astimezone(timezone.utc).isoformat(),
            "display_tz": started_at.tzname()}


def accepted_argv(tokens):
    """Call only after a successful parse. Keep exact tokens, or none."""
    for token in tokens:
        if token == "--":
            break  # argparse accepts only positional input beyond this point.
        if token.startswith("-") and token != "-" and token.partition("=")[0] not in _RECORDABLE:
            return None
    return list(tokens)
