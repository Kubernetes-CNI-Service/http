#!/usr/bin/env python3
"""Real-subprocess contract for one governed collection-cycle handoff.

This workflow deliberately stops at the persistence-free worker/collector seam.
Sequence allocation, immutable lifecycle records, launch records and high-water
witness behaviour have separate tests and are not assumed here.
"""

from __future__ import annotations

from contextlib import contextmanager
import hashlib
import fcntl
from contextlib import redirect_stderr
import io
import importlib.util
import json
import errno
import marshal
import os
from pathlib import Path
import pty
import py_compile
import select
import signal
import shutil
import stat
import subprocess
import sys
import sysconfig
import tempfile
import termios
import time
import unittest
from unittest import mock


ROOT = Path(__file__).resolve().parents[1]
TASK_RESULT_PREFIX = "[HTTP_ZTP_TASK_RESULT] "
RUN_TOKEN = "12345678123442348123456789abcdef"
SEQUENCE = 7
PROJECT_IDENTITY = "/project-fixture"
PROJECT_KEY = hashlib.sha256(PROJECT_IDENTITY.encode("utf-8")).hexdigest()


def bind_fixture_package(directory: Path, package) -> None:
    """Expose one known parent-runtime dependency, never its site directory."""
    name = package.__name__
    init = Path(package.__file__).resolve(strict=True)
    if name == "six" and init.name == "six.py" and init.is_file():
        (directory / "six.py").symlink_to(init)
        return
    if (name not in {"yaml", "xlsxwriter", "pandas", "numpy", "pytz", "dateutil",
                     "openpyxl", "et_xmlfile"} or init.name != "__init__.py"
            or init.parent.name != name or not init.is_file()):
        raise ValueError("unexpected fixture package")
    (directory / name).symlink_to(init.parent, target_is_directory=True)


def bind_fixture_yaml(directory: Path) -> None:
    import yaml
    bind_fixture_package(directory, yaml)


def run_workflow_process(argv, **kwargs):
    """Retain private child phase output without swallowing/relaxing a timeout."""
    try:
        return subprocess.run(argv, **kwargs)
    except subprocess.TimeoutExpired as exc:
        for field in ("stdout", "stderr"):
            data = getattr(exc, field) or ""
            if isinstance(data, bytes):
                data = data.decode("utf-8", errors="backslashreplace")
            print(f"COLLECTION_WORKFLOW_TIMEOUT_{field.upper()}\n" + data,
                  file=sys.stderr, flush=True)
        raise


EXPECTED_SLOTS = {
    "air": ("ethernet/air",),
    "prod": (
        "ethernet/prod",
        "infiniband/prod",
        "nvlink/prod",
    ),
    "all": (
        "ethernet/air",
        "ethernet/prod",
        "infiniband/prod",
        "nvlink/prod",
    ),
}


def canonical_bytes(value: object) -> bytes:
    return json.dumps(
        value, ensure_ascii=False, sort_keys=True, separators=(",", ":"),
    ).encode("utf-8")


def expected_identity(scope: str) -> dict:
    body = {
        "project_key": PROJECT_KEY,
        "run_token": RUN_TOKEN,
        "scope": scope,
        "sequence": SEQUENCE,
        "source": "switch_collection",
    }
    return {
        **body,
        "cycle_id": hashlib.sha256(canonical_bytes(body)).hexdigest(),
    }


BOUNDARY_BASH = r'''#!/usr/bin/env python3
from __future__ import annotations

import fcntl
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

PREFIX = "[HTTP_ZTP_TASK_RESULT] "

arguments = sys.argv[1:]
if not arguments or not arguments[0].endswith("/monitor/cron.sh"):
    os.execv("/bin/bash", ["bash", *arguments])

# The non-collecting plan is a real cron phase but is not a collection child.
# Run it without adding a second child-result trace; a timing mutant below
# changes the live source only after that phase has returned.
if "--emit-target-plan-fd" in arguments:
    planned = subprocess.run(
        ["/bin/bash", *arguments], stdout=subprocess.PIPE,
        stderr=subprocess.PIPE, pass_fds=tuple(
            int(arguments[arguments.index(flag) + 1])
            for flag in ("--worker-context-fd", "--emit-target-plan-fd",
                         "--preheld-lock-fd")
            if flag in arguments
        ), env=os.environ.copy(), check=False,
    )
    root = Path(arguments[0]).parent.parent.parent.resolve()
    control = json.loads((root / "fixture-control.json").read_text(encoding="utf-8"))
    if control.get("mode") in {"plan_extra_unbacked", "plan_static_ip_unbacked"} and \
            control.get("target_slot") == (
                "ethernet/air" if Path(arguments[0]).parent.parent.name == "ethernet"
                and "--air" in arguments else
                f"{Path(arguments[0]).parent.parent.name}/prod"
            ):
        descriptor = int(arguments[arguments.index("--emit-target-plan-fd") + 1])
        original = os.pread(descriptor, os.fstat(descriptor).st_size, 0)
        plan = json.loads(original)
        key = {"ethernet": "eth", "infiniband": "ib", "nvlink": "nv"}[
            Path(arguments[0]).parent.parent.name]
        if control["mode"] == "plan_extra_unbacked":
            plan[key].append("rogue-unbound|198.51.100.199")
        else:
            plan[key][0] = plan[key][0].replace("192.0.2.", "198.51.100.")
        replacement = (
            json.dumps(plan, ensure_ascii=False, sort_keys=True,
                       separators=(",", ":")) + "\n"
        ).encode("utf-8")
        os.ftruncate(descriptor, 0)
        os.pwrite(descriptor, replacement, 0)
    if control.get("mode") == "source_changed_after_plan":
        source = Path(arguments[0]).parent / {
            "ethernet": "eth.csv", "infiniband": "ib.csv", "nvlink": "nvsw.csv"
        }[Path(arguments[0]).parent.parent.name]
        source.write_text(source.read_text(encoding="utf-8").replace(
            "leaf-", "drift-"), encoding="utf-8")
    if control.get("mode") == "runtime_snapshot_changed_after_plan":
        descriptor = int(arguments[arguments.index("--worker-context-fd") + 1])
        frozen_context = json.loads(os.pread(descriptor,
            os.fstat(descriptor).st_size, 0))
        lease = Path(frozen_context["artifacts"]["input_inventory"]).with_suffix(".leases")
        lease.write_bytes(lease.read_bytes() + b"\nlate lease mutation\n")
    if control.get("mode") == "probe_lock_between_phases":
        lock_path = Path(arguments[0]).parent / "cron.lock"
        fd = os.open(lock_path, os.O_RDWR)
        try:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                blocked = False
                fcntl.flock(fd, fcntl.LOCK_UN)
            except BlockingIOError:
                blocked = True
        finally:
            os.close(fd)
        (root / "fixture-plan-lock.json").write_text(
            json.dumps({"blocked": blocked}), encoding="utf-8")
    sys.stdout.buffer.write(planned.stdout)
    sys.stderr.buffer.write(planned.stderr)
    raise SystemExit(planned.returncode)

invoked = Path(arguments[0])
root = invoked.parent.parent.parent.resolve()
control = json.loads((root / "fixture-control.json").read_text(encoding="utf-8"))
area = invoked.parent.parent.name
slot = "ethernet/air" if area == "ethernet" and "--air" in arguments else f"{area}/prod"
target = control.get("target_slot")
mutate = target is None or target == slot

context = None
child_arguments = list(arguments)
force_legacy = control.get("mode") in {
    "legacy_no_context", "mixed_nonempty", "zero_byte_evidence",
    "all_unreachable",
}
if "--worker-context-fd" in arguments and not force_legacy:
    position = arguments.index("--worker-context-fd")
    descriptor = int(arguments[position + 1])
    chunks = []
    while True:
        chunk = os.read(descriptor, 65536)
        if not chunk:
            break
        chunks.append(chunk)
    raw_context = b"".join(chunks)
    context = json.loads(raw_context)
    if mutate and control.get("mode") in {"plan_context_tamper", "plan_context_forged_digest"}:
        plan = context["target_plan"]
        key = {"ethernet": "eth", "infiniband": "ib", "nvlink": "nv"}[area]
        row = plan[key][0]
        plan[key][0] = row.replace("192.0.2.", "198.51.100.")
        if control["mode"] == "plan_context_forged_digest":
            context["target_plan_sha256"] = hashlib.sha256(
                json.dumps(plan, ensure_ascii=False, sort_keys=True,
                           separators=(",", ":")).encode("utf-8") + b"\n"
            ).hexdigest()
        raw_context = (
            json.dumps(context, ensure_ascii=False, sort_keys=True,
                       separators=(",", ":")) + "\n"
        ).encode("utf-8")
    # Preserve the full original (or deliberately mutated) byte image without
    # writing into a bounded pipe before the collection reader has started.
    # The real worker also hands cron an anonymous seekable context FD.
    with tempfile.TemporaryFile(mode="w+b") as rewritten_context:
        rewritten_context.write(raw_context)
        rewritten_context.flush()
        rewritten_context.seek(0)
        os.dup2(rewritten_context.fileno(), descriptor)
    pass_fds = (descriptor,)
else:
    pass_fds = ()
    if force_legacy and "--worker-context-fd" in arguments:
        position = child_arguments.index("--worker-context-fd")
        del child_arguments[position:position + 2]
if "--preheld-lock-fd" in arguments:
    pass_fds = (*pass_fds, int(arguments[arguments.index("--preheld-lock-fd") + 1]))

ordinary = []
skip = set()
for position, value in enumerate(arguments):
    if position in skip:
        continue
    if value in {"--worker-context-fd", "--preheld-lock-fd"} and position + 1 < len(arguments):
        skip.add(position + 1)
        continue
    ordinary.append(value)
trace = {
    "argv": ordinary,
    "context": context,
    "context_fd_present": "--worker-context-fd" in arguments and not force_legacy,
    "environment": dict(os.environ),
    "invoked_path": str(invoked),
    "resolved_path": str(invoked.resolve()),
    "source_slot": slot,
}
with (root / "fixture-trace.jsonl").open("a", encoding="utf-8") as stream:
    stream.write(json.dumps(trace, ensure_ascii=False, sort_keys=True) + "\n")

completed = subprocess.run(
    ["/bin/bash", *child_arguments], stdout=subprocess.PIPE,
    stderr=subprocess.PIPE, pass_fds=pass_fds, env=os.environ.copy(), check=False,
)
stdout = completed.stdout.decode("utf-8", errors="replace")
(root / "fixture-child-stdout.txt").write_text(stdout, encoding="utf-8")
stderr = completed.stderr.decode("utf-8", errors="replace")
(root / "fixture-child-stderr.txt").write_text(stderr, encoding="utf-8")
returncode = completed.returncode

def mutate_marker(transform):
    global stdout
    lines = stdout.splitlines()
    indexes = [index for index, line in enumerate(lines) if line.startswith(PREFIX)]
    if len(indexes) != 1:
        return
    index = indexes[0]
    payload = json.loads(lines[index][len(PREFIX):])
    replacement = transform(payload)
    lines[index] = PREFIX + json.dumps(replacement, ensure_ascii=False, separators=(",", ":"))
    stdout = "\n".join(lines) + ("\n" if completed.stdout.endswith(b"\n") else "")

mode = control.get("mode", "success")
if mode == "source_changed_after_freeze" and mutate:
    csv_name = {"ethernet": "eth.csv", "infiniband": "ib.csv",
                "nvlink": "nvsw.csv"}[area]
    source = invoked.parent / csv_name
    original = source.read_text(encoding="utf-8")
    source.write_text(original.replace("leaf-", "drift-"), encoding="utf-8")
if mutate:
    if mode == "missing_marker":
        stdout = "\n".join(
            line for line in stdout.splitlines() if not line.startswith(PREFIX)
        ) + "\n"
    elif mode == "duplicate_marker":
        marker = next((line for line in stdout.splitlines() if line.startswith(PREFIX)), "")
        stdout += marker + "\n"
    elif mode == "malformed_marker":
        stdout += PREFIX + "{malformed-json\n"
    elif mode == "duplicate_slot":
        mutate_marker(lambda payload: {**payload, "source_slot": control["duplicate_as"]})
    elif mode == "extra_slot":
        mutate_marker(lambda payload: {**payload, "source_slot": "rogue/prod"})
    elif mode == "wrong_source_slot":
        mutate_marker(lambda payload: {**payload, "source_slot": "ethernet/air"})
    elif mode == "wrong_run_token":
        mutate_marker(lambda payload: {
            **payload, "run_token": "ffeeddccbbaa49888776655443322110",
        })
    elif mode == "wrong_sequence":
        mutate_marker(lambda payload: {**payload, "sequence": payload["sequence"] + 1})
    elif mode == "wrong_project_key":
        mutate_marker(lambda payload: {**payload, "project_key": "0" * 64})
    elif mode == "wrong_scope":
        mutate_marker(lambda payload: {**payload, "scope": "air"})
    elif mode == "wrong_cycle_id":
        mutate_marker(lambda payload: {**payload, "cycle_id": "0" * 64})
    elif mode == "bad_evidence_sha":
        mutate_marker(lambda payload: {
            **payload, "evidence": {**payload["evidence"], "sha256": "A" * 64},
        })
    elif mode == "bad_envelope_size_bool":
        mutate_marker(lambda payload: {
            **payload, "envelope": {**payload["envelope"], "size_bytes": True},
        })
    elif mode == "bad_envelope_size_zero":
        mutate_marker(lambda payload: {
            **payload, "envelope": {**payload["envelope"], "size_bytes": 0},
        })
    elif mode == "bad_inventory_sha":
        mutate_marker(lambda payload: {
            **payload, "input_inventory_sha256": "c" * 63,
        })
    elif mode == "wrong_evidence_digest":
        mutate_marker(lambda payload: {
            **payload, "evidence": {**payload["evidence"], "sha256": "d" * 64},
        })
    elif mode == "wrong_envelope_size":
        mutate_marker(lambda payload: {
            **payload,
            "envelope": {
                **payload["envelope"],
                "size_bytes": payload["envelope"]["size_bytes"] + 1,
            },
        })
    elif mode == "wrong_inventory_digest":
        mutate_marker(lambda payload: {
            **payload, "input_inventory_sha256": "e" * 64,
        })
    elif mode == "missing_evidence_file" and context:
        Path(context["artifacts"]["evidence"]).unlink(missing_ok=True)
    elif mode == "submitted_complete_empty":
        mutate_marker(lambda payload: {**payload, "complete_empty": False})
    elif mode == "schema_v1":
        mutate_marker(lambda payload: {
            "schema_version": 1, "task": "switch_collection",
            "state": "success", "planned": 0, "succeeded": 0,
            "failed_count": 0, "failed_devices": [],
        })
    elif mode == "mixed_nonempty" and slot != control.get("empty_slot"):
        mutate_marker(lambda payload: {
            **payload, "state": "success", "planned": 1, "succeeded": 1,
            "failed_count": 0, "failed_devices": [],
        })
    elif mode == "unreachable":
        def unreachable_one(payload):
            payload.update({
                "state": "failed", "planned": 1, "succeeded": 0,
                "failed_count": 1,
                "failed_devices": [{
                    "hostname": "leaf-unreachable", "operation": "collection",
                    "reason": "fixture unreachable",
                }],
            })
            return payload
        mutate_marker(unreachable_one)
        returncode = 1
    elif mode == "success_payload_rc1":
        returncode = 1
    elif mode == "failed_payload_rc0":
        def failed(payload):
            payload.update({
                "state": "failed", "planned": 1, "succeeded": 0,
                "failed_count": 1,
                "failed_devices": [{
                    "hostname": "leaf-unreachable", "operation": "collection",
                    "reason": "fixture unreachable",
                }],
            })
            return payload
        mutate_marker(failed)
        returncode = 0
    elif mode == "all_unreachable":
        def unreachable(payload):
            payload.update({
                "state": "failed", "planned": 1, "succeeded": 0,
                "failed_count": 1,
                "failed_devices": [{
                    "hostname": "leaf-unreachable", "operation": "collection",
                    "reason": "fixture unreachable",
                }],
            })
            return payload
        mutate_marker(unreachable)
        returncode = 1
    elif mode == "zero_byte_evidence" and context:
        evidence = Path(context["artifacts"]["evidence"])
        evidence.write_bytes(b"")
        def zero_evidence(payload):
            payload["evidence"] = {
                "sha256": hashlib.sha256(b"").hexdigest(), "size_bytes": 0,
            }
            return payload
        mutate_marker(zero_evidence)

sys.stdout.write(stdout)
sys.stderr.write(stderr)
raise SystemExit(returncode)
'''


SHELL_SHIMS = r'''# Hermetic process-boundary shims; the copied cron.sh still runs in full.
mktemp() {
    if [[ "$OSTYPE" == darwin* && $# -eq 0 && -n "${FIXTURE_PRIVATE_TMP:-}" ]]; then
        command mktemp "$FIXTURE_PRIVATE_TMP/collector-item.XXXXXXXXXX"
    else
        command mktemp "$@"
    fi
}
flock() { return 0; }
ssh-keygen() { return 0; }
sleep() { return 0; }
ssh() {
    if [[ "${FIXTURE_SSH_MODE:-}" == "auth_failure" ]]; then
        printf 'Permission denied (publickey,password).\n' >&2
        return 255
    fi
    return 0
}
scp() {
    local last="${@: -1}"
    case "$last" in
        /*.info) mkdir -p "$(dirname "$last")"; printf 'fixture-info\n# Collect complete\n' > "$last" ;;
        /*.link) mkdir -p "$(dirname "$last")"; printf 'port,peer\n1,fixture\n' > "$last" ;;
    esac
    return 0
}
tar() {
    if [[ "${FIXTURE_TAR_MODE:-}" == "fail" ]]; then
        printf 'fixture archive write failure\n' >&2
        return 86
    fi
    command tar "$@"
}
export -f flock ssh-keygen sleep ssh scp tar
'''


ANALYZER_FIXTURE = r'''#!/usr/bin/env python3
import argparse
from pathlib import Path
p = argparse.ArgumentParser()
p.add_argument("--archive", type=Path, required=True)
p.add_argument("--dot", type=Path, required=True)
p.add_argument("--output-dir", type=Path, required=True)
a = p.parse_args()
name = a.archive.name
for suffix in (".tar.gz", ".tgz"):
    if name.lower().endswith(suffix):
        name = name[:-len(suffix)]
        break
(a.output_dir / f"{name}-ethernet-topology-validation.xlsx").write_bytes(b"xlsx")
'''


HTML_FIXTURE = r'''#!/usr/bin/env python3
import sys
print("fixture monitor.html generation failed", file=sys.stderr)
raise SystemExit(23)
'''


HTML_SUCCESS_FIXTURE = r'''#!/usr/bin/env python3
raise SystemExit(0)
'''


BOOTSTRAP = r'''from __future__ import annotations
import hashlib
import json
import os
from pathlib import Path
import runpy
import signal
import subprocess
import sys
import tempfile
import time

root = Path(sys.argv[1]).resolve()
scope = sys.argv[2]
mode = sys.argv[3]
target = sys.argv[4] or None
action = sys.argv[5] if len(sys.argv) > 5 else "direct"
project_identity = sys.argv[6] if len(sys.argv) > 6 else "/project-fixture"
if mode == "helper_failure":
    (root / "monitor/tools/collection_v2_emitter.py").write_text(
        "import sys\nraise SystemExit(77)\n", encoding="utf-8"
    )
sys.path.insert(0, str(root / "monitor"))
worker = runpy.run_path(str(root / "monitor/switch-collection-worker.py"))
original_interruptible = worker["run_interruptible"]
def observed_interruptible(command, cwd, timeout, **kwargs):
    started = time.monotonic()
    phase = "plan" if "--emit-target-plan-fd" in command else "collect"
    slot = Path(cwd).parent.name + "/" + ("air" if "--air" in command else "prod")
    print("COLLECTION_PHASE_START " + json.dumps({
        "phase": phase, "slot": slot, "timeout": timeout,
    }), file=sys.stderr, flush=True)
    try:
        result = original_interruptible(command, cwd, timeout, **kwargs)
    except BaseException as exc:
        print("COLLECTION_PHASE_EXCEPTION " + json.dumps({
            "phase": phase, "slot": slot, "elapsed": time.monotonic() - started,
            "exception": type(exc).__name__,
        }), file=sys.stderr, flush=True)
        raise
    print("COLLECTION_PHASE_END " + json.dumps({
        "phase": phase, "slot": slot, "elapsed": time.monotonic() - started,
        "returncode": result[0]["returncode"], "cancelled": result[1],
    }), file=sys.stderr, flush=True)
    return result
original_interruptible.__globals__["run_interruptible"] = observed_interruptible
required = ("run_collection_slots", "parse_collection_slot_result")
missing = [name for name in required if not callable(worker.get(name))]
if missing:
    raise AssertionError("worker must define B3 handoff API: " + ", ".join(missing))

body = {
    "project_key": hashlib.sha256(project_identity.encode("utf-8")).hexdigest(),
    "run_token": "12345678123442348123456789abcdef",
    "scope": scope,
    "sequence": 7,
    "source": "switch_collection",
}
body["cycle_id"] = hashlib.sha256(json.dumps(
    body, ensure_ascii=False, sort_keys=True, separators=(",", ":"),
).encode("utf-8")).hexdigest()
slots = {
    "air": ("ethernet/air",),
    "prod": ("ethernet/prod", "infiniband/prod", "nvlink/prod"),
    "all": ("ethernet/air", "ethernet/prod", "infiniband/prod", "nvlink/prod"),
}[scope]
bindings = {}
for slot in slots:
    stem = slot.replace("/", "-")
    cycle = (root / "monitor/status/collection-cycles"
             / body["project_key"] / scope / "switch_collection" / "artifacts"
             / f"{body['sequence']:020d}")
    area = cycle / stem
    inventory = cycle / "inputs" / f"{stem}.csv"
    bindings[slot] = {
        "evidence": str(area / "evidence-manifest.json"),
        "envelope": str(area / "identity-envelope.json"),
        "input_inventory": str(inventory),
    }
control = {"mode": mode}
if target:
    control["target_slot"] = target
if mode == "duplicate_slot":
    control["duplicate_as"] = "ethernet/prod"
if mode == "mixed_nonempty":
    control["empty_slot"] = "ethernet/prod"
(root / "fixture-control.json").write_text(
    json.dumps(control, sort_keys=True), encoding="utf-8",
)
try:
    if action in ("persisted", "sigkill"):
        coordinator = worker.get("run_collection_cycle_coordinator")
        if not callable(coordinator):
            raise AssertionError("worker must define run_collection_cycle_coordinator")
        status_dir = root / "monitor/status"
        with worker["CollectionGate"](
            project_identity, scope,
            collection_keys=worker["collection_keys_for_scope"](scope),
            status_dir=status_dir,
            enforce_cooldown=False,
            lane="collection",
        ) as gate:
            if not gate.decision.allowed:
                raise AssertionError("fixture collection gate was not allowed")
            if action == "persisted":
                result = coordinator(
                    gate,
                    artifact_bindings=bindings,
                    timeout=30,
                    lock_wait=0,
                )
            else:
                store = worker["CollectionCycleStore"](gate=gate)
                start = store.allocate_start()
                context = {
                    "identity": start,
                    "artifact_bindings": bindings,
                    "timeout": 10,
                    "lock_wait": 0,
                }
                with tempfile.TemporaryFile(mode="w+b") as context_file, \
                        tempfile.TemporaryFile(mode="w+b") as result_file:
                    context_file.write(worker["_canonical_json_line"](context))
                    context_file.flush()
                    context_file.seek(0)
                    argv = [
                        sys.executable,
                        str(root / "monitor/switch-collection-worker.py"),
                        "--internal-cycle",
                        "--internal-cycle-context-fd", str(context_file.fileno()),
                        "--internal-cycle-result-fd", str(result_file.fileno()),
                    ]
                    process = subprocess.Popen(
                        argv,
                        cwd=root,
                        stdin=subprocess.DEVNULL,
                        stdout=subprocess.PIPE,
                        stderr=subprocess.PIPE,
                        text=True,
                        pass_fds=(context_file.fileno(), result_file.fileno()),
                    )
                    ready = worker["_wait_for_collection_cycle_ready"](
                        process, result_file.fileno()
                    )
                    store.publish_launch(
                        start,
                        pid=process.pid,
                        boot_id=ready["boot_id"],
                        process_start_time=ready["process_start_time"],
                        argv=argv,
                        context=context,
                        credential_argv_positions=(),
                        credential_context_names=(),
                    )
                    try:
                        store.allocate_start(process_inspector=lambda _binding: "live")
                    except worker["CollectionCycleHoldError"] as exc:
                        live_hold = str(exc)
                    else:
                        raise AssertionError("live coordinator did not HOLD")
                    os.kill(process.pid, signal.SIGKILL)
                    process.wait(timeout=5)
                next_start = store.allocate_start(
                    process_inspector=worker["inspect_collection_cycle_process"]
                )
                result = {
                    "live_hold": live_hold,
                    "killed_returncode": process.returncode,
                    "next_start": next_start,
                }
        project_key = hashlib.sha256(project_identity.encode("utf-8")).hexdigest()
        cycle_root = (
            status_dir / "collection-cycles" / project_key / scope
            / "switch_collection"
        )
        records = {
            path.name: json.loads(path.read_text(encoding="utf-8"))
            for path in sorted((cycle_root / "records").glob("*.json"))
        }
        persisted = {
            "witness": json.loads(
                (cycle_root / "high-water.json").read_text(encoding="utf-8")
            ),
            "records": records,
            "parent_pid": __import__("os").getpid(),
        }
    else:
        result = worker["run_collection_slots"](
            body, artifact_bindings=bindings, timeout=10, lock_wait=0,
        )
except Exception as exc:
    print("__WORKFLOW_RESULT__" + json.dumps({
        "returned": False,
        "error_type": type(exc).__name__,
        "error": str(exc),
    }, sort_keys=True))
else:
    print("__WORKFLOW_RESULT__" + json.dumps({
        "returned": True,
        "result": result,
        "persisted": persisted if action in ("persisted", "sigkill") else None,
    }, ensure_ascii=False, sort_keys=True))
'''


# HO-7 expectations (written before the fixture change).  Every new HO-7 test
# fails with this marker while run_workflow still hands BOOTSTRAP no private
# stdlib pyc prefix.
HO7_PREFIX_MISSING = "HO7-RED-MARKER: BOOTSTRAP env has no private stdlib pyc prefix"


def ho7_pyc_source(prefix: Path, pyc: Path) -> Path:
    """Map ``<prefix>/<abs source dir>/<stem>.<cache_tag>.pyc`` back to its source."""
    suffix = "." + sys.implementation.cache_tag + ".pyc"
    if not pyc.name.endswith(suffix):
        raise AssertionError(f"not an unoptimised {suffix} file: {pyc}")
    return Path("/", pyc.parent.relative_to(prefix), pyc.name[:-len(suffix)] + ".py")


def ho7_prefix_pyc_path(prefix: Path, source: str) -> Path:
    """Where an interpreter given PYTHONPYCACHEPREFIX=prefix looks for ``source``."""
    origin = Path(source)
    return prefix / origin.parent.relative_to("/") / (
        origin.stem + "." + sys.implementation.cache_tag + ".pyc"
    )


def ho7_tree_digest(prefix: Path) -> dict[str, str]:
    """Literal inventory of a prefix: directories, regular-file SHA-256, others."""
    inventory = {}
    for directory, names, files in os.walk(prefix):
        for name in names + files:
            path = Path(directory, name)
            relative = path.relative_to(prefix).as_posix()
            metadata = path.lstat()
            if stat.S_ISREG(metadata.st_mode):
                inventory[relative] = hashlib.sha256(path.read_bytes()).hexdigest()
            elif stat.S_ISDIR(metadata.st_mode):
                inventory[relative] = "directory"
            else:
                inventory[relative] = "other:" + oct(stat.S_IFMT(metadata.st_mode))
    return inventory


# HO-7: one private, stdlib-only, CHECKED_HASH pyc namespace per run_workflow
# call.  The fixture env has no HOME, so without it every Python process of the
# chain compiles the same stdlib from source.  Top-level stdlib modules the
# chain imports; literal on purpose (reviewable, never derived from the code
# under test).  A module missing here only falls back to source compilation.
HANDOFF_STDLIB_PYC_MODULES = (
    "argparse", "collections", "contextlib", "copy", "csv", "ctypes", "dataclasses",
    "datetime", "fcntl", "fnmatch", "grp", "hashlib", "io", "ipaddress", "json", "math",
    "os", "pathlib", "posixpath", "re", "runpy", "secrets", "signal", "socket", "stat",
    "struct", "subprocess", "sys", "tempfile", "threading", "time", "traceback", "types",
    "typing", "uuid",
)
# Runs as: sys.executable -I -B -c HANDOFF_STDLIB_PYC_WARM PREFIX NAME...
# -I: no PYTHON* env, no user site, no cwd on sys.path; env is PATH only, so no
# HOME and no pyc namespace is read either.  -B: the imports write nothing.  It
# then compiles, from the current source bytes, CHECKED_HASH pycs ONLY for
# already-imported modules whose source lives in the stdlib directory (never
# site-packages or a project file).
HANDOFF_STDLIB_PYC_WARM = r'''
import importlib, importlib.util, os, py_compile, sys, sysconfig
prefix = sys.argv[1]
for name in sys.argv[2:]:
    importlib.import_module(name)
stdlib = os.path.realpath(sysconfig.get_paths()["stdlib"])
sys.pycache_prefix = prefix
written = 0
skipped = []
for module in list(sys.modules.values()):
    spec = getattr(module, "__spec__", None)
    origin = getattr(spec, "origin", None) if spec is not None else None
    if not isinstance(origin, str) or not origin.endswith(".py"):
        continue
    real = os.path.realpath(origin)
    if os.path.commonpath([real, stdlib]) != stdlib or (os.sep + "site-packages" + os.sep) in real:
        skipped.append(origin)
        continue
    py_compile.compile(
        origin, cfile=importlib.util.cache_from_source(origin), doraise=True,
        invalidation_mode=py_compile.PycInvalidationMode.CHECKED_HASH,
    )
    written += 1
print(written, len(skipped))
'''


def validated_stdlib_pyc_manifest(prefix: Path) -> dict[str, str]:
    """Check a prefix holds only current-stdlib CHECKED_HASH pycs; return its inventory.

    Nothing in the prefix is trusted because of where it came from: every entry
    must be a real directory or a regular unoptimised ``.pyc`` whose mapped
    source is a regular file in this interpreter's stdlib (outside
    site-packages), with this interpreter's magic, flags 0b11 (hash based,
    checked on every import) and the source hash of the source bytes as they
    are now.  The inventory (``ho7_tree_digest``) is what the run is bound to.
    """
    stdlib = os.path.realpath(sysconfig.get_paths()["stdlib"])
    inventory = ho7_tree_digest(prefix)
    pycs = 0
    for relative, kind in sorted(inventory.items()):
        if kind == "directory":
            continue
        if kind.startswith("other:"):
            raise AssertionError(f"non-regular entry in the private pyc prefix: {relative}")
        path = prefix / relative
        source = ho7_pyc_source(prefix, path)
        real_source = os.path.realpath(source)
        try:
            source_bytes = Path(real_source).read_bytes()
            regular = stat.S_ISREG(os.stat(real_source).st_mode)
        except OSError:
            regular = False
        if (
            os.path.commonpath([stdlib, real_source]) != stdlib
            or "site-packages" in Path(real_source).parts
            or not regular
        ):
            raise AssertionError(f"pyc outside the interpreter stdlib: {relative}")
        data = path.read_bytes()
        if (
            data[:4] != importlib.util.MAGIC_NUMBER
            or int.from_bytes(data[4:8], "little") != 0b11
            or data[8:16] != importlib.util.source_hash(source_bytes)
        ):
            raise AssertionError(
                f"not a checked-hash pyc of the current stdlib source: {relative}"
            )
        pycs += 1
    if not pycs:
        raise AssertionError("the private pyc prefix holds no stdlib pyc")
    return inventory


@contextmanager
def private_stdlib_pycache():
    """Yield a new owned 0700 prefix of validated current-stdlib CHECKED_HASH pycs.

    The prefix is a TemporaryDirectory under TMPDIR (never inside a fixture
    root, the repository or the runner's private cache) and is removed when
    the run returns or raises.  Chain children keep PYTHONDONTWRITEBYTECODE=1:
    they only read it, and each import re-checks the pyc against the current
    source bytes (PEP 552), not mtimes.  If the run returns normally, any
    change to the prefix inventory during the run fails the run closed.
    """
    with tempfile.TemporaryDirectory(prefix="handoff-stdlib-pyc-") as directory:
        prefix = Path(directory)
        metadata = prefix.lstat()
        if (
            not stat.S_ISDIR(metadata.st_mode) or metadata.st_uid != os.geteuid()
            or stat.S_IMODE(metadata.st_mode) != 0o700 or any(prefix.iterdir())
        ):
            raise AssertionError("private pyc prefix is not a new owned empty 0700 directory")
        warm = subprocess.run(
            [
                sys.executable, "-I", "-B", "-c", HANDOFF_STDLIB_PYC_WARM,
                directory, *HANDOFF_STDLIB_PYC_MODULES,
            ],
            cwd=directory,
            env={"PATH": "/usr/bin:/bin:/usr/sbin:/sbin"},
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=60,
            check=False,
        )
        if warm.returncode != 0:
            raise AssertionError("stdlib pyc warm failed: " + warm.stderr[-2000:])
        before = validated_stdlib_pyc_manifest(prefix)
        yield directory
        after = ho7_tree_digest(prefix)
        if after != before:
            changed = sorted(
                key for key in set(before) | set(after) if before.get(key) != after.get(key)
            )
            raise AssertionError(
                "private stdlib pyc prefix changed during the run: " + ", ".join(changed[:10])
            )


class CollectionCycleHandoffWorkflowTests(unittest.TestCase):
    def test_boundary_fixture_preserves_large_context_before_starting_reader(self):
        """Fixture handoff must not fill a pipe before any reader can run."""
        import shlex
        raw = canonical_bytes({"literal": "x" * (2 * 1024 * 1024)}) + b"\n"
        expected = {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            area = root / "ethernet/monitor"
            area.mkdir(parents=True)
            boundary = root / "boundary.py"
            boundary.write_text(BOUNDARY_BASH, encoding="utf-8")
            (root / "fixture-control.json").write_text(
                '{"mode":"success"}\n', encoding="utf-8")
            reader = root / "reader.py"
            reader.write_text(
                "import hashlib,json,os,sys\n"
                "fd=int(sys.argv[sys.argv.index('--worker-context-fd')+1])\n"
                "parts=[]\n"
                "while True:\n"
                "    chunk=os.read(fd,65536)\n"
                "    if not chunk: break\n"
                "    parts.append(chunk)\n"
                "raw=b''.join(parts)\n"
                "print(json.dumps({'bytes':len(raw),'sha256':hashlib.sha256(raw).hexdigest()}))\n",
                encoding="utf-8")
            cron = area / "cron.sh"
            cron.write_text(
                "#!/bin/bash\nexec " + shlex.quote(sys.executable) + " -B "
                + shlex.quote(str(reader)) + ' "$@"\n', encoding="utf-8")
            with tempfile.TemporaryFile(mode="w+b") as context:
                context.write(raw)
                context.flush()
                context.seek(0)
                process = subprocess.Popen(
                    [sys.executable, "-B", str(boundary), str(cron),
                     "--worker-context-fd", str(context.fileno())],
                    stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                    pass_fds=(context.fileno(),), start_new_session=True,
                    env={"PATH": "/usr/bin:/bin", "PYTHONDONTWRITEBYTECODE": "1", "TMPDIR": str(root)})
                try:
                    stdout, stderr = process.communicate(timeout=5)
                finally:
                    if process.poll() is None:
                        # This is only the session created by this test.
                        os.killpg(process.pid, signal.SIGKILL)
                        process.communicate(timeout=5)
                self.assertEqual(0, process.returncode, stderr)
                self.assertEqual(expected, json.loads(stdout))

    def test_real_collection_preserves_large_legal_context_and_original_identity(self):
        """JSON whitespace is legal; the real cron still sees identical fields."""
        needle = 'original_interruptible = worker["run_interruptible"]'
        self.assertEqual(1, BOOTSTRAP.count(needle))
        padding = '''original_json = worker["_canonical_json_line"]
def large_context_json(value):
    raw = original_json(value)
    if isinstance(value, dict) and "target_plan" in value and "artifacts" in value:
        return raw[:-1] + b" " * (2 * 1024 * 1024) + b"\\n"
    return raw
worker["run_collection_slots"].__globals__["_canonical_json_line"] = large_context_json
'''
        with tempfile.TemporaryDirectory() as directory, mock.patch(
                __name__ + ".BOOTSTRAP", BOOTSTRAP.replace(needle, padding + needle)):
            root = self.make_layout(directory)
            (root / "ethernet/monitor/eth.csv").write_text(
                "hostname,type,eth0_ip,eth0_mac\n"
                "AIR-Leaf01,air,192.0.2.10,02:00:00:00:00:10\n", encoding="utf-8")
            (root / "ztp/config/isc-dhcp-server/p2p-air.json").write_text(
                json.dumps({"content": {"nodes": {"AIR-Leaf01": {
                    "os": "cumulus-vx-5.16.4", "management_interfaces": {
                        "eth0": {"mac_address": "02:00:00:00:00:10"}}}}}}),
                encoding="utf-8")
            (root / "tools/lldp-analyze-tool/99-output-p2p/fixture-lldpq-air.dot").write_text(
                "digraph air_fixture {}\n", encoding="utf-8")
            completed, payload, traces = self.run_workflow(root, "air")
            self.assertEqual(0, completed.returncode, completed.stderr)
            self.assertIsNotNone(payload, completed.stdout)
            self.assertTrue(payload["returned"], payload)
            self.assertIsNotNone(payload["result"]["summary"],
                                 (payload, completed.stderr))
            self.assertTrue(payload["result"]["summary"]["qualifying"], payload)
            self.assertEqual(1, len(traces))
            self.assertEqual(expected_identity("air"), traces[0]["context"]["identity"])
            self.assertEqual("ethernet/air", traces[0]["context"]["source_slot"])
            self.assertEqual("accepted", payload["result"]["outcomes"][0]["outcome"])

    def test_fixture_child_python_is_bound_to_current_test_interpreter(self):
        with tempfile.TemporaryDirectory() as directory:
            root = self.make_layout(directory)
            probe = subprocess.run(
                ["/usr/bin/env", "python3", "-B", "-c",
                 "import json,os,sys,shutil; a=os.stat(sys.executable); b=os.stat(shutil.which('python3')); "
                 "print(json.dumps({'runtime':[a.st_dev,a.st_ino], 'launcher':[b.st_dev,b.st_ino]}))"],
                env=self._fixture_environment(root), text=True,
                capture_output=True, timeout=10, check=False,
            )
            self.assertEqual(0, probe.returncode, probe.stderr)
            expected = os.stat(sys.executable)
            identity = [expected.st_dev, expected.st_ino]
            observed = json.loads(probe.stdout)
            self.assertEqual(identity, observed["runtime"])
            self.assertEqual(identity, observed["launcher"], "do not depend on a different platform launcher")

    def test_fixture_environment_is_closed_and_current_runtime_bound_on_darwin(self):
        root = Path('/literal/private-fixture')
        expected = {
            'BASH_ENV': '/literal/private-fixture/fixture-bash-env.sh',
            'PATH': '/literal/private-fixture/fixture-bin:/usr/bin:/bin:/usr/sbin:/sbin',
            'PYTHONDONTWRITEBYTECODE': '1',
        }
        with mock.patch.object(sys, 'platform', 'darwin'):
            self.assertEqual({**expected, 'PYTHONEXECUTABLE': sys.executable},
                             self._fixture_environment(root))
        with mock.patch.object(sys, 'platform', 'linux'):
            self.assertEqual(expected, self._fixture_environment(root))

    def test_fixture_nested_python_alias_preserves_current_runtime_and_dependencies(self):
        import encodings
        import yaml
        # Parent originals are independent expected values, not a child
        # result copied back into assertions or a production success permit.
        def key(path):
            value = os.stat(path)
            return [value.st_dev, value.st_ino]
        expected = {
            'runtime': key(sys.executable), 'launcher': key(sys.executable),
            'prefix': sys.prefix, 'base_prefix': sys.base_prefix,
            'stdlib': key(encodings.__file__), 'yaml': key(yaml.__file__),
            'yaml_version': yaml.__version__,
            'binding_preserved': sys.platform == 'darwin',
        }
        snapshot = """import encodings,json,os,shutil,sys,yaml
def key(path):
 value=os.stat(path)
 return [value.st_dev,value.st_ino]
def record():
 return {'runtime':key(sys.executable),'launcher':key(shutil.which('python3')),
  'prefix':sys.prefix,'base_prefix':sys.base_prefix,'stdlib':key(encodings.__file__),
  'yaml':key(yaml.__file__),'yaml_version':yaml.__version__,
  'binding_preserved':os.environ.get('PYTHONEXECUTABLE')==sys.executable}
"""
        leaf = snapshot + "\nprint(json.dumps(record()))\n"
        first = snapshot + """import subprocess
child=subprocess.run(['/usr/bin/env','python3','-B','-c',sys.argv[1]],
 env=os.environ.copy(),text=True,capture_output=True,timeout=10,check=False)
print(json.dumps({'first':record(),'nested_status':child.returncode,
 'nested_stdout':child.stdout,'nested_stderr':child.stderr}))
"""
        with tempfile.TemporaryDirectory(prefix='http-owned-fixture-nested-launcher-') as directory:
            root = Path(directory)
            (root / 'fixture-bin').mkdir()
            (root / 'fixture-bin/python3').symlink_to(sys.executable)
            bind_fixture_yaml(root / 'fixture-bin')
            observed = subprocess.run(
                ['/usr/bin/env', 'python3', '-B', '-c', first, leaf],
                cwd=root / 'fixture-bin', env=self._fixture_environment(root), text=True,
                capture_output=True, timeout=15, check=False,
            )
            self.assertEqual(0, observed.returncode, observed.stderr)
            outer = json.loads(observed.stdout)
            self.assertEqual(expected, outer['first'])
            self.assertEqual(0, outer['nested_status'], outer['nested_stderr'])
            self.assertEqual(expected, json.loads(outer['nested_stdout']))

    def test_workflow_timeout_preserves_phase_streams_and_original_exception(self):
        with tempfile.TemporaryDirectory() as directory:
            root = self.make_layout(directory)
            error = subprocess.TimeoutExpired(
                ["private-fixture"], 30,
                output=b"child-started\n",
                stderr=b'COLLECTION_PHASE_START {"phase":"collect","slot":"infiniband/prod"}\n',
            )
            diagnostics = io.StringIO()
            # Intercept only the BOOTSTRAP launch (by argv signature); HO-7's private stdlib
            # pyc warm child and any other subprocess.run keep running for real.
            real_run = subprocess.run
            intercepted, intercepted_argv = [], []
            warm_signature = ["-I", "-B", "-c", HANDOFF_STDLIB_PYC_WARM]

            def bootstrap_times_out(command, *args, **kwargs):
                if isinstance(command, list) and command[1:4] == ["-B", "-c", BOOTSTRAP]:
                    intercepted.append(kwargs)
                    intercepted_argv.append(list(command))
                    raise error
                return real_run(command, *args, **kwargs)

            with mock.patch.object(subprocess, "run", side_effect=bootstrap_times_out) as run, \
                    redirect_stderr(diagnostics):
                with self.assertRaises(subprocess.TimeoutExpired) as caught:
                    self.run_workflow(root, "all", "mixed_nonempty")
            self.assertIs(error, caught.exception, "never replace or swallow the original timeout")
            warm_calls = [call for call in run.call_args_list
                          if call.args and list(call.args[0])[1:5] == warm_signature]
            self.assertEqual(1, len(warm_calls), "the HO-7 stdlib pyc warm child ran once")
            self.assertEqual([], [argv for argv in intercepted_argv if argv[1:5] == warm_signature],
                             "the HO-7 warm child must never be intercepted")
            self.assertEqual(110, run.call_args.kwargs["timeout"])
            self.assertEqual(["-B", "-c", BOOTSTRAP], run.call_args.args[0][1:4],
                             "the last observed call is the intercepted BOOTSTRAP launch")
            self.assertEqual(1, len(intercepted), "exactly one BOOTSTRAP launch is intercepted")
            self.assertEqual(110, intercepted[0]["timeout"])
            self.assertIn("COLLECTION_WORKFLOW_TIMEOUT_STDOUT\nchild-started\n", diagnostics.getvalue())
            self.assertIn('COLLECTION_PHASE_START {"phase":"collect","slot":"infiniband/prod"}', diagnostics.getvalue())
            self.assertIn("COLLECTION_WORKFLOW_TIMEOUT_STDERR", diagnostics.getvalue())

    def test_real_cron_target_plan_phase_has_no_collection_side_effects(self):
        """Planning binds targets without opening SSH or producing archives."""
        with tempfile.TemporaryDirectory() as directory:
            root = self.make_layout(directory)
            with tempfile.TemporaryFile(mode="w+b") as plan_file:
                completed = subprocess.run(
                    ["/bin/bash", str(root / "infiniband/monitor/cron.sh"),
                     "--type", "ib", "--emit-target-plan-fd",
                     str(plan_file.fileno())],
                    cwd=root / "infiniband/monitor", text=True,
                    capture_output=True, timeout=20,
                    pass_fds=(plan_file.fileno(),),
                    env=self._collector_environment(root),
                )
                plan_file.seek(0)
                plan = json.load(plan_file)
            self.assertEqual(0, completed.returncode, completed.stderr)
            self.assertEqual(["leaf-ib|192.0.2.11"], plan["ib"])
            self.assertEqual([], plan["eth"])
            self.assertFalse(list((root / "infiniband/monitor").rglob("*.tar.gz")))
            self.assertFalse(list((root / "infiniband/monitor").rglob("*.info")))

    def test_managed_cron_lock_remains_held_between_plan_and_full(self):
        with tempfile.TemporaryDirectory() as directory:
            root = self.make_layout(directory)
            completed, payload, _traces = self.run_workflow(
                root, "prod", "probe_lock_between_phases", "infiniband/prod"
            )
            probe = json.loads((root / "fixture-plan-lock.json").read_text(
                encoding="utf-8"))
        self.assertEqual(0, completed.returncode, completed.stderr)
        self.assertTrue(payload["returned"], payload)
        self.assertTrue(probe["blocked"], "another cron must not enter between phases")

    def test_persisted_fixture_budget_is_thirty_without_changing_other_inner_deadlines(self):
        """R611: inspect the actual embedded callsites, not a copied deadline oracle."""
        import ast

        tree = ast.parse(BOOTSTRAP)
        persisted = [node for node in ast.walk(tree) if isinstance(node, ast.If)
                     and isinstance(node.test, ast.Compare)
                     and isinstance(node.test.left, ast.Name) and node.test.left.id == "action"
                     and len(node.test.ops) == 1 and isinstance(node.test.ops[0], ast.Eq)
                     and len(node.test.comparators) == 1
                     and isinstance(node.test.comparators[0], ast.Constant)
                     and node.test.comparators[0].value == "persisted"]
        self.assertEqual(1, len(persisted), "the real persisted branch must be unique")
        coordinators = [node for node in ast.walk(persisted[0]) if isinstance(node, ast.Call)
                        and isinstance(node.func, ast.Name) and node.func.id == "coordinator"]
        self.assertEqual(1, len(coordinators), "observe the actual persisted coordinator call")
        slots = [node for node in ast.walk(tree) if isinstance(node, ast.Call)
                 and isinstance(node.func, ast.Subscript)
                 and isinstance(node.func.value, ast.Name) and node.func.value.id == "worker"
                 and isinstance(node.func.slice, ast.Constant)
                 and node.func.slice.value == "run_collection_slots"]
        self.assertEqual(1, len(slots), "the separate non-persisted slot call must stay unique")
        contexts = [node.value for node in ast.walk(tree) if isinstance(node, ast.Assign)
                    and any(isinstance(target, ast.Name) and target.id == "context"
                            for target in node.targets) and isinstance(node.value, ast.Dict)]
        self.assertEqual(1, len(contexts), "observe the existing sigkill context")
        context = {key.value: value for key, value in zip(contexts[0].keys, contexts[0].values)
                   if isinstance(key, ast.Constant)}
        expected = (
            ("persisted", {key.arg: key.value for key in coordinators[0].keywords}.get("timeout"), 30),
            ("non-persisted", {key.arg: key.value for key in slots[0].keywords}.get("timeout"), 10),
            ("sigkill", context.get("timeout"), 10),
        )
        for label, actual, seconds in expected:
            with self.subTest(branch=label):
                self.assertIsInstance(actual, ast.Constant)
                self.assertEqual(seconds, actual.value)

    def test_fixture_outer_deadline_preserves_scope_and_sigkill_contract(self):
        """Only the owner-approved outer wait varies; no collector is launched."""
        expected = (
            ("air", "direct", 30), ("prod", "direct", 90), ("all", "direct", 110),
            ("air", "persisted", 30), ("prod", "persisted", 90),
            ("all", "persisted", 110), ("air", "sigkill", 30),
            ("prod", "sigkill", 30), ("all", "sigkill", 30),
        )
        with tempfile.TemporaryDirectory() as directory, \
                mock.patch(__name__ + ".private_stdlib_pycache") as cache, \
                mock.patch.object(self, "_temporary_environment", return_value={}), \
                mock.patch.object(self, "_fixture_environment", return_value={}), \
                mock.patch(__name__ + ".run_workflow_process") as launch:
            cache.return_value.__enter__.return_value = directory
            launch.return_value = subprocess.CompletedProcess([], 0, "", "")
            for scope, action, seconds in expected:
                with self.subTest(scope=scope, action=action):
                    self.run_workflow(Path(directory), scope, action=action)
                    self.assertEqual(seconds, launch.call_args.kwargs["timeout"])
                    self.assertEqual(
                        [sys.executable, "-B", "-c", BOOTSTRAP, directory,
                         scope, "success", "", action],
                        launch.call_args.args[0],
                    )
            self.assertEqual(9, launch.call_count)

    def make_layout(self, directory: str) -> Path:
        root = Path(directory)
        private_tmp = root / "fixture-tmp"
        private_tmp.mkdir(mode=0o700)
        private_tmp.chmod(0o700)
        tools = root / "tools"
        monitor = root / "monitor"
        ethernet = root / "ethernet/monitor"
        infiniband = root / "infiniband/monitor"
        nvlink = root / "nvlink/monitor"
        for path in (tools, monitor, ethernet, infiniband, nvlink):
            path.mkdir(parents=True)
        # The copied worker imports project_contract from this fixture's tools.
        bind_fixture_yaml(tools)
        # Post-collect imports tools.project_contract from the project root.
        bind_fixture_yaml(root)
        # The IB cron's stdin Python parses the UFM VIP from the slot's cwd.
        bind_fixture_yaml(infiniband)
        shutil.copy2(ROOT / "tools/project_contract.py", tools / "project_contract.py")
        shutil.copy2(ROOT / "tools/project_pointer.py", tools / "project_pointer.py")
        # v3.1.2 WP-11: the worker imports the root-parent marker from the operator rule module
        shutil.copy2(ROOT / "tools/operator_identity.py", tools / "operator_identity.py")
        # the worker rotates its own log and cron.sh archives its data dirs through these modules
        for name in ("log_rotation.py", "collection_archive.py"):
            shutil.copy2(ROOT / "tools" / name, tools / name)
        # v3.1.7 H10 WP-7: the ztp inventory helpers import M4 by package name (guide 2.2 #10).
        shutil.copy2(ROOT / "tools/device_identity.py", tools / "device_identity.py")
        for name in ("cli_args.py", "devices_csv.py", "hostname_ranges.py", "credentials_fd.py"):
            shutil.copy2(ROOT / "tools" / name, tools / name)
        shutil.copy2(
            ROOT / "monitor/switch-collection-worker.py",
            monitor / "switch-collection-worker.py",
        )
        shutil.copy2(
            ROOT / "monitor/collector-cron.py",
            monitor / "collector-cron.py",
        )
        (monitor / "tools").mkdir()   # R-039: the shared monitor modules live in monitor/tools/
        shutil.copy2(
            ROOT / "monitor/tools/switch_collection_gate.py",
            monitor / "tools/switch_collection_gate.py",
        )
        shutil.copy2(
            ROOT / "monitor/tools/collection_v2_emitter.py",
            monitor / "tools/collection_v2_emitter.py",
        )
        shutil.copy2(
            ROOT / "monitor/tools/auto_schedule_contract.py",
            monitor / "tools/auto_schedule_contract.py",
        )
        # the emitter binds a successful UFM run of the cycle through this module (REQ7 R1); it replays
        # the report provenance with the shared reader
        shutil.copy2(ROOT / "monitor/tools/collection_ufm_run_binding.py",
                     monitor / "tools/collection_ufm_run_binding.py")
        for name in ("cron.sh", "post-collect.py", "sw-info.sh", "sw-link.sh"):
            shutil.copy2(ROOT / "ethernet/monitor" / name, ethernet / name)
        ztp = root / "ztp"
        (ztp / "tools").mkdir(parents=True)   # R-039: the shared ZTP modules live in ztp/tools/
        shutil.copy2(ROOT / "ztp/tools/dynamic_air_inventory.py",
                     ztp / "tools/dynamic_air_inventory.py")
        shutil.copy2(ROOT / "ztp/tools/dhcp_runtime_inventory.py",
                     ztp / "tools/dhcp_runtime_inventory.py")
        # the shared report-provenance reader of the UFM binding
        shutil.copy2(ROOT / "ztp/tools/ib_topology_provenance.py",
                     ztp / "tools/ib_topology_provenance.py")
        (root / "dhcpd.leases").write_text("", encoding="utf-8")
        (root / "dhcp-runtime.log").write_text("", encoding="utf-8")
        air_json = ztp / "config/isc-dhcp-server/p2p-air.json"
        air_json.parent.mkdir(parents=True)
        air_json.write_text('{"nodes":{}}\n', encoding="utf-8")
        fixture_bin = root / "fixture-bin"
        fixture_bin.mkdir()
        # The system launcher may happen to resolve the same framework today;
        # bind the private fixture to the tested entry point explicitly.
        (fixture_bin / "python3").symlink_to(sys.executable)
        (fixture_bin / "bash").write_text(BOUNDARY_BASH, encoding="utf-8")
        (fixture_bin / "bash").chmod(0o755)
        (root / "fixture-bash-env.sh").write_text(
            SHELL_SHIMS, encoding="utf-8",
        )
        analyzer_dir = root / "tools/lldp-analyze-tool"
        output_dir = analyzer_dir / "99-output-p2p"
        output_dir.mkdir(parents=True)
        (analyzer_dir / "analyze_lldp.py").write_text(
            ANALYZER_FIXTURE, encoding="utf-8",
        )
        (output_dir / "fixture-lldpq.dot").write_text(
            "digraph fixture {}\n", encoding="utf-8",
        )
        (monitor / "generate-monitor-html.py").write_text(
            HTML_SUCCESS_FIXTURE, encoding="utf-8",
        )
        (monitor / "generate-monitor-html.py").chmod(0o755)
        inventories = {
            ethernet: ("eth.csv", "leaf-eth,eth,192.0.2.10\n"),
            infiniband: ("ib.csv", "leaf-ib,ib,192.0.2.11\n"),
            nvlink: ("nvsw.csv", "leaf-nv,nvl,192.0.2.12\n"),
        }
        for area, (name, row) in inventories.items():
            (area / name).write_text(
                "hostname,type,eth0_ip\n" + row, encoding="utf-8",
            )
            # owner 2026-11-04 (R-016 §5.2): cron.sh reads <type>/publickey/mgmt-server.pub
            (area.parent / "publickey").mkdir()
            (area.parent / "publickey/mgmt-server.pub").write_text(
                "ssh-ed25519 AAAATEST workflow-fixture\n", encoding="utf-8",
            )
        for area in (infiniband, nvlink):
            (area / "cron.sh").symlink_to("../../ethernet/monitor/cron.sh")
            (area / "sw-info.sh").symlink_to("../../ethernet/monitor/sw-info.sh")
            (area / "sw-link.sh").symlink_to("../../ethernet/monitor/sw-link.sh")
        return root

    def run_workflow(
        self, root: Path, scope: str, mode: str = "success", target: str = "",
        action: str = "direct", *, project_identity: str | None = None,
    ) -> tuple[subprocess.CompletedProcess[str], dict | None, list[dict]]:
        trace = root / "fixture-trace.jsonl"
        trace.unlink(missing_ok=True)
        outer_timeout = (30 if action == "sigkill"
                         else {"prod": 90, "all": 110}.get(scope, 30))
        with private_stdlib_pycache() as stdlib_pycache:
            completed = run_workflow_process(
                [
                    sys.executable, "-B", "-c", BOOTSTRAP,
                    str(root), scope, mode, target, action,
                    *([project_identity] if project_identity is not None else []),
                ],
                text=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                timeout=outer_timeout,
                check=False,
                env={
                    **self._temporary_environment(root),
                    **self._fixture_environment(root),
                    "PYTHONPYCACHEPREFIX": stdlib_pycache,
                    "FIXTURE_TAR_MODE": "fail" if mode == "archive_failure" else "",
                    "DHCP_LEASES_FILE": str(root / "dhcpd.leases"),
                    "DHCP_RUNTIME_LOG_FILE": str(root / "dhcp-runtime.log"),
                },
            )
        payload = None
        for line in completed.stdout.splitlines():
            if line.startswith("__WORKFLOW_RESULT__"):
                payload = json.loads(line.removeprefix("__WORKFLOW_RESULT__"))
        traces = []
        if trace.is_file():
            traces = [
                json.loads(line) for line in trace.read_text(encoding="utf-8").splitlines()
                if line
            ]
            for item in traces:
                observed = {}
                context = item.get("context")
                if isinstance(context, dict):
                    for name, raw_path in context["artifacts"].items():
                        path = Path(raw_path)
                        if path.is_file():
                            content = path.read_bytes()
                            observed[name] = {
                                "sha256": hashlib.sha256(content).hexdigest(),
                                "size_bytes": len(content),
                            }
                        else:
                            observed[name] = None
                item["observed_artifacts"] = observed
        return completed, payload, traces

    def test_dedicated_coordinator_persists_launch_and_completion_before_return(self):
        with tempfile.TemporaryDirectory() as td:
            root = self.make_layout(td)
            completed, payload, _traces = self.run_workflow(
                root, "prod", action="persisted",
            )
            self.assertEqual(0, completed.returncode, completed.stderr)
            self.assertIsNotNone(payload)
            assert payload is not None
            self.assertTrue(payload["returned"], payload)
            result = payload["result"]
            self.assertIsNone(result["summary"])
            self.assertEqual(
                ["accepted", "accepted", "accepted"],
                [item["outcome"] for item in result["outcomes"]],
            )
            persisted = payload["persisted"]
            self.assertEqual({"high_water": 1}, persisted["witness"])
            records = persisted["records"]
            self.assertEqual(3, len(records))
            start = records["00000000000000000001.start.json"]
            launch = records["00000000000000000001.launch.json"]
            completion = records["00000000000000000001.completion.json"]
            self.assertEqual("start", start["kind"])
            self.assertEqual("launch", launch["kind"])
            self.assertEqual("completion", completion["kind"])
            self.assertNotEqual(persisted["parent_pid"], launch["pid"])
            self.assertEqual("cycle_completed", completion["outcome"])
            self.assertEqual(result, completion["run_result"])

    def test_sigkill_coordinator_holds_live_then_reconciles_crash_before_next_start(self):
        with tempfile.TemporaryDirectory() as td:
            root = self.make_layout(td)
            completed, payload, traces = self.run_workflow(
                root, "prod", action="sigkill",
            )
            self.assertEqual(0, completed.returncode, completed.stderr)
            self.assertIsNotNone(payload)
            assert payload is not None
            self.assertTrue(payload["returned"], payload)
            self.assertEqual("exact-token child live", payload["result"]["live_hold"])
            self.assertEqual(-signal.SIGKILL, payload["result"]["killed_returncode"])
            self.assertEqual(2, payload["result"]["next_start"]["sequence"])
            self.assertEqual([], traces)
            persisted = payload["persisted"]
            self.assertEqual({"high_water": 2}, persisted["witness"])
            records = persisted["records"]
            crashed = records["00000000000000000001.completion.json"]
            self.assertEqual("cycle_crashed", crashed["outcome"])
            self.assertIsNone(crashed["run_result"])
            self.assertIn("00000000000000000002.start.json", records)
            self.assertNotIn("00000000000000000002.launch.json", records)

    def assert_fail_closed(
        self, payload: dict | None, completed: subprocess.CompletedProcess[str],
        *, scope: str = "prod",
    ) -> None:
        self.assertEqual(0, completed.returncode, completed.stderr)
        self.assertIsNotNone(payload, completed.stdout)
        self.assertTrue(
            payload["returned"],
            "malformed child output must become a terminal worker result, not escape",
        )
        self.assertIsNone(payload["result"]["summary"])
        results = payload["result"].get("outcomes", [])
        self.assertEqual(
            list(EXPECTED_SLOTS[scope]),
            [item.get("source_slot") for item in results],
            "one terminal worker-owned outcome is required for every slot",
        )
        self.assertEqual(len(results), len({item["source_slot"] for item in results}))
        self.assertTrue(any(item["outcome"] != "accepted" for item in results))
        self.assertTrue(all(
            item["child_result"] is None
            for item in results if item["outcome"] != "accepted"
        ))

    @staticmethod
    def set_html_result(root: Path, *, success: bool) -> None:
        (root / "monitor/generate-monitor-html.py").write_text(
            HTML_SUCCESS_FIXTURE if success else HTML_FIXTURE,
            encoding="utf-8",
        )

    def test_prod_real_v1_handoff_is_ordered_persistable_and_nonqualifying(self):
        with tempfile.TemporaryDirectory() as directory:
            root = self.make_layout(directory)
            completed, payload, traces = self.run_workflow(
                root, "prod", "legacy_no_context"
            )

        self.assertEqual(0, completed.returncode, completed.stderr)
        self.assertIsNotNone(payload, completed.stdout)
        self.assertTrue(payload["returned"], payload)
        result = payload["result"]
        expected_slots = EXPECTED_SLOTS["prod"]
        self.assertEqual(list(expected_slots), [
            item["source_slot"] for item in result["outcomes"]
        ])
        identity = expected_identity("prod")
        self.assertEqual(identity, result["identity"])
        self.assertIsNone(
            result["summary"],
            "real v1 children are evidence-only and cannot qualify a cycle",
        )
        self.assertEqual(len(expected_slots), len(traces))
        for trace, slot in zip(traces, expected_slots):
            self.assertIsNone(trace["context"])
            self.assertFalse(trace["context_fd_present"])
            invoked = Path(trace["invoked_path"])
            expected_area = slot.split("/", 1)[0]
            self.assertEqual(
                Path(expected_area) / "monitor/cron.sh",
                invoked.relative_to(root.resolve()),
            )
            self.assertEqual(
                (root / "ethernet/monitor/cron.sh").resolve(),
                Path(trace["resolved_path"]),
            )
            argv_text = "\x00".join(trace["argv"])
            env_text = "\x00".join(
                f"{key}={value}" for key, value in trace["environment"].items()
            )
            for forbidden in (
                identity["run_token"], identity["project_key"], identity["cycle_id"],
            ):
                self.assertNotIn(forbidden, argv_text)
                self.assertNotIn(forbidden, env_text)
            for forbidden_name in (
                "--run-token", "--sequence", "--project-key", "--scope",
                "--cycle-id", "--worker-context-fd",
            ):
                self.assertNotIn(forbidden_name, trace["argv"])
        self.assertTrue(all(
            item["outcome"] == "accepted"
            and item["child_result"]["schema_version"] == 1
            for item in result["outcomes"]
        ))

    def test_managed_real_collectors_emit_run_bound_v2_evidence(self):
        """The worker and three real cron entrypoints must agree on one cycle.

        The fixture executes the actual worker and copied canonical cron.sh
        through Ethernet, InfiniBand and NVLink aliases.  SSH and hardware
        acquisition alone are shimmed; their output is not treated as a real
        device validation.  The frozen A4 contract requires the worker to
        provide an anonymous context FD and independently verify each v2
        sidecar and inventory before producing a summary.
        """
        with tempfile.TemporaryDirectory() as directory:
            root = self.make_layout(directory)
            completed, payload, traces = self.run_workflow(root, "prod")

        self.assertEqual(0, completed.returncode, completed.stderr)
        self.assertIsNotNone(payload, completed.stdout)
        assert payload is not None
        self.assertTrue(payload["returned"], payload)
        result = payload["result"]
        self.assertEqual(expected_identity("prod"), result["identity"])
        self.assertEqual(list(EXPECTED_SLOTS["prod"]), [
            item["source_slot"] for item in result["outcomes"]
        ])
        self.assertEqual(len(EXPECTED_SLOTS["prod"]), len(traces))
        self.assertTrue(all(trace["context_fd_present"] for trace in traces))
        self.assertTrue(all(
            trace["context"]["identity"] == expected_identity("prod")
            for trace in traces
        ))
        self.assertTrue(all(
            trace["context"].get("target_plan_sha256")
            == hashlib.sha256(canonical_bytes(
                trace["context"].get("target_plan")) + b"\n").hexdigest()
            for trace in traces
        ), "every full collector must consume one frozen pre-collection plan")
        self.assertTrue(all(
            item["outcome"] == "accepted"
            and item["child_result"]["schema_version"] == 2
            and item["child_result"]["source_slot"] == item["source_slot"]
            for item in result["outcomes"]
        ))
        self.assertIsNotNone(result["summary"])
        self.assertTrue(result["summary"]["qualifying"])

    def test_archive_failure_keeps_residual_source_but_publishes_no_v2_authority(self):
        """A failed tar must not turn a partial directory into artifact proof."""
        with tempfile.TemporaryDirectory() as directory:
            root = self.make_layout(directory)
            completed, payload, _traces = self.run_workflow(
                root, "prod", "archive_failure"
            )
            residual = list((root / "ethernet/monitor/eth-info").glob("*/"))
            sidecars = list((root / "monitor/status").rglob(
                "evidence-manifest.json"
            )) + list((root / "monitor/status").rglob("identity-envelope.json"))

        self.assertEqual(0, completed.returncode, completed.stderr)
        self.assertIsNotNone(payload, completed.stdout)
        assert payload is not None
        self.assertTrue(payload["returned"], payload)
        self.assertTrue(residual, "archive failure fixture must leave source data")
        self.assertEqual([], sidecars)
        self.assertIsNone(payload["result"]["summary"])
        self.assertTrue(all(
            item["outcome"] == "accepted"
            and item["child_result"]["schema_version"] == 1
            and item["child_result"]["state"] == "failed"
            for item in payload["result"]["outcomes"]
        ), payload["result"]["outcomes"])

    def test_helper_failure_keeps_v1_terminal_and_no_partial_sidecar(self):
        """A helper crash must not publish either half of v2 authority."""
        with tempfile.TemporaryDirectory() as directory:
            root = self.make_layout(directory)
            completed, payload, _traces = self.run_workflow(
                root, "prod", "helper_failure"
            )
            sidecars = list((root / "monitor/status").rglob(
                "evidence-manifest.json"
            )) + list((root / "monitor/status").rglob("identity-envelope.json"))

        self.assertEqual(0, completed.returncode, completed.stderr)
        self.assertIsNotNone(payload, completed.stdout)
        assert payload is not None
        self.assertTrue(payload["returned"], payload)
        self.assertEqual([], sidecars)
        self.assertIsNone(payload["result"]["summary"])
        self.assertTrue(all(
            item["outcome"] == "accepted"
            and item["child_result"]["schema_version"] == 1
            and item["child_result"]["state"] == "failed"
            for item in payload["result"]["outcomes"]
        ), payload["result"]["outcomes"])

    def test_live_source_change_after_worker_freeze_cannot_change_targets(self):
        """A post-freeze CSV rewrite cannot retarget this managed run."""
        with tempfile.TemporaryDirectory() as directory:
            root = self.make_layout(directory)
            completed, payload, traces = self.run_workflow(
                root, "prod", "source_changed_after_freeze", "infiniband/prod"
            )
            frozen = list((root / "monitor/status").rglob(
                "inputs/infiniband-prod.csv"
            ))
            self.assertEqual(1, len(frozen))
            self.assertIn(b"leaf-ib", frozen[0].read_bytes())
            self.assertIn(b"drift-ib", (
                root / "infiniband/monitor/ib.csv"
            ).read_bytes())
        self.assertEqual(0, completed.returncode, completed.stderr)
        self.assertTrue(payload["returned"], payload)
        self.assertTrue(any(trace["source_slot"] == "infiniband/prod"
                            and trace["context_fd_present"] for trace in traces))
        by_slot = {item["source_slot"]: item
                   for item in payload["result"]["outcomes"]}
        self.assertEqual("accepted", by_slot["infiniband/prod"]["outcome"])
        self.assertEqual(2, by_slot["infiniband/prod"]["child_result"]["schema_version"])
        self.assertTrue(payload["result"]["summary"]["qualifying"])

    def test_live_inventory_rewrite_between_plan_and_full_does_not_retarget(self):
        """The full collector consumes plan bytes, not the changed live CSV."""
        with tempfile.TemporaryDirectory() as directory:
            root = self.make_layout(directory)
            completed, payload, traces = self.run_workflow(
                root, "prod", "source_changed_after_plan", "infiniband/prod"
            )
            self.assertIn(b"drift-ib", (
                root / "infiniband/monitor/ib.csv"
            ).read_bytes())
            self.assertIn(b"leaf-ib", traces[1]["context"]["target_plan"]["ib"][0].encode())
        self.assertEqual(0, completed.returncode, completed.stderr)
        self.assertTrue(payload["returned"], payload)
        by_slot = {item["source_slot"]: item
                   for item in payload["result"]["outcomes"]}
        self.assertEqual("accepted", by_slot["infiniband/prod"]["outcome"])
        self.assertTrue(payload["result"]["summary"]["qualifying"])

    def test_plan_fd_tamper_and_forged_digest_cannot_qualify(self):
        for mode in ("plan_context_tamper", "plan_context_forged_digest"):
            with self.subTest(mode=mode), tempfile.TemporaryDirectory() as directory:
                root = self.make_layout(directory)
                completed, payload, _traces = self.run_workflow(
                    root, "prod", mode, "infiniband/prod"
                )
                self.assertEqual(0, completed.returncode, completed.stderr)
                self.assertTrue(payload["returned"], payload)
                by_slot = {item["source_slot"]: item
                           for item in payload["result"]["outcomes"]}
                self.assertNotEqual("accepted", by_slot["infiniband/prod"]["outcome"])
                self.assertIsNone(payload["result"]["summary"])

    def test_unbacked_planner_target_cannot_gain_v2_authority(self):
        """A canonical but provenance-free extra target is not qualifying."""
        with tempfile.TemporaryDirectory() as directory:
            root = self.make_layout(directory)
            completed, payload, _traces = self.run_workflow(
                root, "prod", "plan_extra_unbacked", "ethernet/prod"
            )
        self.assertEqual(0, completed.returncode, completed.stderr)
        self.assertTrue(payload["returned"], payload)
        by_slot = {item["source_slot"]: item
                   for item in payload["result"]["outcomes"]}
        self.assertNotEqual("accepted", by_slot["ethernet/prod"]["outcome"])
        self.assertIsNone(payload["result"]["summary"])

    def test_unbacked_static_ip_rewrite_cannot_gain_v2_authority(self):
        with tempfile.TemporaryDirectory() as directory:
            root = self.make_layout(directory)
            completed, payload, _traces = self.run_workflow(
                root, "prod", "plan_static_ip_unbacked", "infiniband/prod"
            )
        self.assertEqual(0, completed.returncode, completed.stderr)
        self.assertTrue(payload["returned"], payload)
        by_slot = {item["source_slot"]: item
                   for item in payload["result"]["outcomes"]}
        self.assertNotEqual("accepted", by_slot["infiniband/prod"]["outcome"])
        self.assertIsNone(payload["result"]["summary"])

    def test_runtime_snapshot_mutation_between_plan_and_full_fails_closed(self):
        with tempfile.TemporaryDirectory() as directory:
            root = self.make_layout(directory)
            completed, payload, _traces = self.run_workflow(
                root, "prod", "runtime_snapshot_changed_after_plan", "ethernet/prod"
            )
            frozen_lease = list((root / "monitor/status").rglob(
                "inputs/ethernet-prod.leases"))
            self.assertEqual(1, len(frozen_lease))
            self.assertIn(b"late lease mutation", frozen_lease[0].read_bytes())
        self.assertEqual(0, completed.returncode, completed.stderr)
        self.assertTrue(payload["returned"], payload)
        by_slot = {item["source_slot"]: item
                   for item in payload["result"]["outcomes"]}
        self.assertEqual("accepted", by_slot["ethernet/prod"]["outcome"])
        self.assertEqual(1, by_slot["ethernet/prod"]["child_result"]["schema_version"])
        self.assertEqual("failed", by_slot["ethernet/prod"]["child_result"]["state"])
        self.assertIsNone(payload["result"]["summary"])

    def test_prefrozen_production_unbound_runtime_target_gains_v2_authority(self):
        """A before-cron derived DHCP row is sealed into the plan and evidence."""
        with tempfile.TemporaryDirectory() as directory:
            root = self.make_layout(directory)
            helper = root / "ztp/tools/dhcp_runtime_inventory.py"
            helper.parent.mkdir(parents=True, exist_ok=True)
            helper.write_text(
                '#!/usr/bin/env python3\n'
                'import json\n'
                'print(json.dumps({"devices":[{"mac":"02:00:00:00:00:01",'
                '"ip":"192.0.2.99","platform":"cumulus",'
                '"lease_state":"active"}]}))\n',
                encoding="utf-8",
            )
            completed, payload, traces = self.run_workflow(root, "prod")
            ethernet_sidecars = list((root / "monitor/status").rglob(
                "ethernet-prod/evidence-manifest.json"
            ))
        self.assertEqual(0, completed.returncode, completed.stderr)
        self.assertTrue(payload["returned"], payload)
        by_slot = {item["source_slot"]: item
                   for item in payload["result"]["outcomes"]}
        self.assertEqual(1, len(ethernet_sidecars))
        self.assertIn("DISCOVERED-CUMULUS-020000000001",
                      traces[0]["context"]["target_plan"]["eth"][1])
        self.assertEqual(
            ["02:00:00:00:00:01|192.0.2.99|cumulus|active"],
            traces[0]["context"]["prod_runtime_rows"],
        )
        self.assertTrue(payload["result"]["summary"]["qualifying"])
        self.assertEqual("accepted", by_slot["ethernet/prod"]["outcome"])
        self.assertEqual(2, by_slot["ethernet/prod"]["child_result"]["schema_version"])
        self.assertEqual("success", by_slot["ethernet/prod"]["child_result"]["state"])

    def test_missing_dynamic_resolver_keeps_real_collection_v1_nonqualifying(self):
        with tempfile.TemporaryDirectory() as directory:
            root = self.make_layout(directory)
            (root / "ztp/tools/dhcp_runtime_inventory.py").unlink()
            completed, payload, traces = self.run_workflow(root, "prod")
            evidence = list((root / "monitor/status").rglob(
                "ethernet-prod/evidence-manifest.json"
            ))
        self.assertEqual(0, completed.returncode, completed.stderr)
        self.assertTrue(payload["returned"], payload)
        by_slot = {item["source_slot"]: item
                   for item in payload["result"]["outcomes"]}
        self.assertEqual("resolver_unavailable",
                         traces[0]["context"]["v2_unavailable"])
        self.assertEqual("accepted", by_slot["ethernet/prod"]["outcome"])
        self.assertEqual(1, by_slot["ethernet/prod"]["child_result"]["schema_version"])
        self.assertIsNone(payload["result"]["summary"])
        self.assertEqual([], evidence)

    def test_prefrozen_air_json_and_lease_dynamic_target_gains_v2_authority(self):
        """Real AIR resolver consumes private before-cron JSON/lease snapshots."""
        with tempfile.TemporaryDirectory() as directory:
            root = self.make_layout(directory)
            (root / "ethernet/monitor/eth.csv").write_text(
                "hostname,type,eth0_ip,eth0_mac\n"
                "AIR-Leaf01,air,192.0.2.10,02:00:00:00:00:10\n",
                encoding="utf-8",
            )
            air_json = root / "ztp/config/isc-dhcp-server/p2p-air.json"
            air_json.parent.mkdir(parents=True, exist_ok=True)
            air_json.write_text(json.dumps({"content": {"nodes": {
                "AIR-Leaf01": {"os": "cumulus-vx-5.16.4",
                               "management_interfaces": {"eth0": {
                                   "mac_address": "02:00:00:00:00:10"}}},
                "AIR-FW01": {"os": "cumulus-vx-5.16.4",
                             "management_interfaces": {"eth0": {
                                 "mac_address": "02:00:00:00:00:21"}}},
            }}}), encoding="utf-8")
            (root / "dhcpd.leases").write_text(
                "lease 192.0.2.21 {\n  binding state active;\n"
                "  hardware ethernet 02:00:00:00:00:21;\n  }\n",
                encoding="utf-8",
            )
            (root / "tools/lldp-analyze-tool/99-output-p2p/fixture-lldpq-air.dot").write_text(
                "digraph air_fixture {}\n", encoding="utf-8",
            )
            completed, payload, traces = self.run_workflow(root, "air")
            evidence = list((root / "monitor/status").rglob(
                "ethernet-air/evidence-manifest.json"))
            child_stderr = (root / "fixture-child-stderr.txt").read_text(encoding="utf-8")
            child_stdout = (root / "fixture-child-stdout.txt").read_text(encoding="utf-8")
        self.assertEqual(0, completed.returncode, completed.stderr)
        self.assertTrue(payload["returned"], payload)
        self.assertEqual(1, len(evidence), (payload, traces, child_stderr, child_stdout))
        self.assertTrue(payload["result"]["summary"]["qualifying"])
        self.assertIn("AIR-FW01|192.0.2.21", traces[0]["context"]["target_plan"]["eth"])
        self.assertEqual(2, payload["result"]["outcomes"][0]["child_result"]["planned"])

    def test_real_ib_and_nvlink_entrypoints_reject_an_empty_selected_lane(self):
        for area, inventory_name, slot in (
            ("infiniband", "ib.csv", "infiniband/prod"),
            ("nvlink", "nvsw.csv", "nvlink/prod"),
        ):
            with self.subTest(slot=slot), tempfile.TemporaryDirectory() as directory:
                root = self.make_layout(directory)
                (root / area / "monitor" / inventory_name).write_text(
                    "hostname,type,eth0_ip\n", encoding="utf-8",
                )
                completed, payload, _traces = self.run_workflow(root, "prod")

                self.assertEqual(0, completed.returncode, completed.stderr)
                self.assertIsNotNone(payload, completed.stdout)
                assert payload is not None
                outcomes = {
                    item["source_slot"]: item
                    for item in payload["result"]["outcomes"]
                }
                self.assertNotEqual("accepted", outcomes[slot]["outcome"])
                self.assertIsNone(outcomes[slot]["child_result"])

    def test_b300_layout_runs_only_the_infiniband_slot(self):
        # 问题文档 I-052（B300：只有 IB 和 UFM 的项目）；v3.1.6 指导 :1506
        with tempfile.TemporaryDirectory() as directory:
            root = self.make_layout(directory)
            for area, name in (("ethernet", "eth.csv"), ("nvlink", "nvsw.csv")):
                (root / area / "monitor" / name).write_text(
                    "hostname,type,eth0_ip\n"
                    "jump-a,eth_jump,192.0.2.20\nleaf-ib,ib,192.0.2.11\n",
                    encoding="utf-8",
                )
            completed, payload, traces = self.run_workflow(root, "prod")

        self.assertEqual(0, completed.returncode, completed.stderr)
        self.assertIsNotNone(payload, completed.stdout)
        assert payload is not None
        self.assertTrue(payload["returned"], payload)
        outcomes = {
            item["source_slot"]: item for item in payload["result"]["outcomes"]
        }
        self.assertEqual(list(EXPECTED_SLOTS["prod"]), list(outcomes))
        for slot in ("ethernet/prod", "nvlink/prod"):
            self.assertEqual("no_devices", outcomes[slot]["outcome"], slot)
            self.assertIsNone(outcomes[slot]["child_result"])
        self.assertEqual("accepted", outcomes["infiniband/prod"]["outcome"])
        self.assertIsNone(payload["result"]["summary"])
        self.assertEqual(
            {"infiniband"}, {Path(item["invoked_path"]).parent.parent.name for item in traces},
        )

    def test_worker_cycle_leaves_cron_output_in_each_lane_log(self):
        # 问题文档 I-053 修法（:1863）；v3.1.6 指导 :1554：真实 worker + 真实 cron.sh；make_layout
        # 没有项目指针，lane 的 cronjob.log 是普通文件（不存在时由 worker 建，C3-O4 (a)）
        with tempfile.TemporaryDirectory() as directory:
            root = self.make_layout(directory)
            completed, payload, _traces = self.run_workflow(root, "prod")
            logs = {
                area: (root / area / "monitor/cronjob.log").read_text(encoding="utf-8")
                if (root / area / "monitor/cronjob.log").is_file() else ""
                for area in ("ethernet", "infiniband", "nvlink")
            }

        self.assertEqual(0, completed.returncode, completed.stderr)
        self.assertIsNotNone(payload, completed.stdout)
        assert payload is not None
        self.assertTrue(payload["returned"], payload)
        for area, text in logs.items():
            slot = f"{area}/prod"
            heads = [line.split("] ", 1)[1] for line in text.splitlines()
                     if "] [SWITCH-COLLECTION][" in line]
            self.assertEqual(4, len(heads), (slot, text))
            self.assertTrue(heads[0].startswith(
                f"[SWITCH-COLLECTION][RUN] slot={slot} cycle={SEQUENCE} phase=plan "), heads)
            self.assertTrue(heads[1].startswith("[SWITCH-COLLECTION][EXIT] "), heads)
            self.assertTrue(heads[2].startswith(
                f"[SWITCH-COLLECTION][RUN] slot={slot} cycle={SEQUENCE} phase=collect "), heads)
            self.assertTrue(heads[3].startswith("[SWITCH-COLLECTION][EXIT] "), heads)
            collect_segment = text.split("phase=collect ", 1)[1]
            self.assertIn("========== cron start ==========", collect_segment, slot)

    def test_all_scope_order_and_every_slot_echo_mutation_fail_closed(self):
        with tempfile.TemporaryDirectory() as directory:
            root = self.make_layout(directory)
            completed, payload, traces = self.run_workflow(
                root, "all", "mixed_nonempty",
            )
            self.assertEqual(0, completed.returncode, completed.stderr)
            self.assertIsNotNone(payload, completed.stdout)
            self.assertTrue(payload["returned"], payload)
            self.assertEqual(
                list(EXPECTED_SLOTS["all"]),
                [item["source_slot"] for item in payload["result"]["outcomes"]],
            )
            self.assertIsNone(payload["result"]["summary"])
            by_slot = {
                item["source_slot"]: item
                for item in payload["result"]["outcomes"]
            }
            # The plan phase now rejects an empty AIR source before launching
            # a collection child; the old missing-marker failure moves earlier.
            self.assertEqual("worker_error", by_slot["ethernet/air"]["outcome"])
            self.assertTrue(all(
                by_slot[slot]["outcome"] == "accepted"
                and by_slot[slot]["child_result"]["schema_version"] == 1
                for slot in EXPECTED_SLOTS["prod"]
            ))

            mutations = (
                "missing_marker",
                "duplicate_marker",
                "malformed_marker",
                "duplicate_slot",
                "extra_slot",
                "wrong_source_slot",
                "wrong_run_token",
                "wrong_sequence",
                "wrong_project_key",
                "wrong_scope",
                "wrong_cycle_id",
                "bad_evidence_sha",
                "bad_envelope_size_bool",
                "bad_envelope_size_zero",
                "bad_inventory_sha",
                "wrong_evidence_digest",
                "wrong_envelope_size",
                "wrong_inventory_digest",
                "submitted_complete_empty",
                "success_payload_rc1",
                "failed_payload_rc0",
            )
            for mode in mutations:
                # A v2 slot publishes immutable private sidecars. Give each
                # marker mutation a fresh cycle tree so a preceding case's
                # accepted sidecar cannot turn this case into a replay.
                with self.subTest(mode=mode), tempfile.TemporaryDirectory() as variant:
                    variant_root = self.make_layout(variant)
                    completed, payload, _ = self.run_workflow(
                        variant_root, "prod", mode, "infiniband/prod",
                    )
                    self.assert_fail_closed(payload, completed)

    def test_v1_cannot_assert_artifacts_and_all_unreachable_stays_nonqualifying(self):
        with tempfile.TemporaryDirectory() as directory:
            root = self.make_layout(directory)
            completed, payload, traces = self.run_workflow(
                root, "prod", "zero_byte_evidence", "infiniband/prod",
            )
            self.assertEqual(0, completed.returncode, completed.stderr)
            self.assertIsNotNone(payload, completed.stdout)
            self.assertTrue(payload["returned"], payload)
            by_slot = {
                item["source_slot"]: item
                for item in payload["result"]["outcomes"]
            }
            self.assertEqual("accepted", by_slot["infiniband/prod"]["outcome"])
            child = by_slot["infiniband/prod"]["child_result"]
            self.assertEqual(1, child["schema_version"])
            self.assertNotIn("evidence", child)
            self.assertNotIn("envelope", child)
            self.assertNotIn("input_inventory_sha256", child)
            self.assertIsNone(payload["result"]["summary"])

            # The fixture identity is deliberately fixed at sequence 7. A
            # second run in the same root would reuse the first run's
            # immutable worker-owned input names, so give this independent
            # failure scenario its own project/root while retaining every
            # all-unreachable outcome assertion below.
            with tempfile.TemporaryDirectory() as unreachable_directory:
                unreachable_root = self.make_layout(unreachable_directory)
                completed, payload, _ = self.run_workflow(
                    unreachable_root, "prod", "all_unreachable",
                )
            self.assertEqual(0, completed.returncode, completed.stderr)
            self.assertIsNotNone(payload, completed.stdout)
            self.assertTrue(payload["returned"], payload)
            result = payload["result"]
            self.assertIsNone(result["summary"])
            self.assertEqual(
                list(EXPECTED_SLOTS["prod"]),
                [item["source_slot"] for item in result["outcomes"]],
            )
            self.assertTrue(all(
                item["outcome"] == "accepted"
                and item["child_result"]["schema_version"] == 1
                and item["child_result"]["state"] == "failed"
                for item in result["outcomes"]
            ))

    def _temporary_environment(self, root: Path) -> dict[str, str]:
        private_tmp = root / "fixture-tmp"
        metadata = private_tmp.lstat()
        if (private_tmp.is_symlink() or not private_tmp.is_dir()
                or metadata.st_uid != os.geteuid()
                or metadata.st_mode & 0o7777 != 0o700):
            raise ValueError("fixture temporary directory is not owned 0700")
        canonical_tmp = str(private_tmp.resolve(strict=True))
        return {
            "TMPDIR": canonical_tmp, "TMP": canonical_tmp,
            "TEMP": canonical_tmp, "FIXTURE_PRIVATE_TMP": canonical_tmp,
        }

    def _fixture_environment(self, root: Path) -> dict[str, str]:
        environment = {
            "BASH_ENV": str(root / "fixture-bash-env.sh"),
            "PATH": str(root / "fixture-bin") + ":/usr/bin:/bin:/usr/sbin:/sbin",
            "PYTHONDONTWRITEBYTECODE": "1",
        }
        if sys.platform == "darwin":
            environment["PYTHONEXECUTABLE"] = sys.executable
        return environment

    def _direct_cron_result(
        self, root: Path,
    ) -> subprocess.CompletedProcess[str]:
        self.set_html_result(root, success=True)
        (root / "fixture-control.json").write_text(
            json.dumps({"mode": "success"}), encoding="utf-8",
        )
        environment = self._collector_environment(root)
        return subprocess.run(
            [
                str(root / "fixture-bin/bash"),
                str(root / "infiniband/monitor/cron.sh"),
            ],
            text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            timeout=30, check=False, env=environment, cwd=environment["FIXTURE_PRIVATE_TMP"],
        )

    def _direct_post_collect_result(
        self, root: Path,
    ) -> subprocess.CompletedProcess[str]:
        self.set_html_result(root, success=True)
        archive = root / "ethernet/monitor/fixture-prod.tar.gz"
        archive.write_bytes(b"fixture archive")
        return subprocess.run(
            [
                sys.executable, "-B", str(root / "ethernet/monitor/post-collect.py"),
                "--archive", str(archive), "--environment", "prod",
            ],
            text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            timeout=20, check=False, env={"PYTHONDONTWRITEBYTECODE": "1"},
        )

    def _direct_password_failure_result(
        self, root: Path, password: str,
    ) -> tuple[int, bytes]:
        """Drive the copied cron's real password fallback through a private PTY."""
        environment = self._collector_environment(root)
        environment["FIXTURE_SSH_MODE"] = "auth_failure"
        master, slave = pty.openpty()
        process = subprocess.Popen(
            ["/bin/bash", str(root / "ethernet/monitor/cron.sh"), "--prod"],
            stdin=slave, stdout=slave, stderr=slave, env=environment,
            cwd=environment["FIXTURE_PRIVATE_TMP"],
            close_fds=True,
        )
        os.close(slave)
        transcript = bytearray()

        def read_until(needle: bytes) -> None:
            deadline = time.monotonic() + 20.0
            while needle not in transcript:
                remaining = deadline - time.monotonic()
                if remaining <= 0 or not select.select([master], [], [], remaining)[0]:
                    self.fail(f"password prompt did not appear: {needle!r}")
                try:
                    chunk = os.read(master, 65536)
                except OSError as exc:
                    if exc.errno == errno.EIO:
                        self.fail(f"collector exited before password prompt: {needle!r}")
                    raise
                if not chunk:
                    self.fail(f"collector exited before password prompt: {needle!r}")
                transcript.extend(chunk)

        def wait_until_password_echo_is_disabled() -> None:
            deadline = time.monotonic() + 5.0
            while time.monotonic() < deadline:
                if not termios.tcgetattr(master)[3] & termios.ECHO:
                    return
                time.sleep(0.005)
            self.fail("collector password prompt did not disable terminal echo")

        try:
            for attempt in (1, 2, 3):
                read_until(f"attempt {attempt}/3): ".encode("utf-8"))
                # Bash may write the prompt immediately before applying
                # `read -s` terminal flags.  Synchronise on the actual
                # no-echo state so the workflow tests the hidden-input
                # contract instead of racing the terminal transition.
                wait_until_password_echo_is_disabled()
                os.write(master, password.encode("utf-8") + b"\n")
            while process.poll() is None:
                ready, _, _ = select.select([master], [], [], 1.0)
                if ready:
                    try:
                        transcript.extend(os.read(master, 65536))
                    except OSError as exc:
                        if exc.errno != errno.EIO:
                            raise
                        break
            while True:
                try:
                    chunk = os.read(master, 65536)
                except OSError as exc:
                    if exc.errno == errno.EIO:
                        break
                    raise
                if not chunk:
                    break
                transcript.extend(chunk)
        finally:
            os.close(master)
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=5)
        return process.returncode, bytes(transcript)

    def _collector_environment(self, root: Path) -> dict[str, str]:
        """Bind direct collectors to the same validated temporary root as managed ones."""
        return {**self._fixture_environment(root), **self._temporary_environment(root)}

    def test_direct_cron_and_legacy_markers_are_operational_but_nonqualifying(self):
        with tempfile.TemporaryDirectory() as directory:
            root = self.make_layout(directory)
            direct = self._direct_cron_result(root)
            self.assertEqual(0, direct.returncode, direct.stderr)
            markers = [
                line for line in direct.stdout.splitlines()
                if line.startswith(TASK_RESULT_PREFIX)
            ]
            self.assertEqual(1, len(markers), direct.stdout)
            legacy = json.loads(markers[0].removeprefix(TASK_RESULT_PREFIX))
            self.assertEqual(1, legacy["schema_version"])
            self.assertEqual("success", legacy["state"])
            self.assertEqual(1, legacy["planned"])
            self.assertEqual(1, legacy["succeeded"])
            direct_trace = json.loads(
                (root / "fixture-trace.jsonl").read_text(encoding="utf-8").splitlines()[-1]
            )
            self.assertEqual(
                (root / "infiniband/monitor/cron.sh").absolute(),
                Path(direct_trace["invoked_path"]),
            )
            self.assertEqual(
                (root / "ethernet/monitor/cron.sh").resolve(),
                Path(direct_trace["resolved_path"]),
            )

            post_collect = self._direct_post_collect_result(root)
            self.assertEqual(0, post_collect.returncode, post_collect.stderr)
            self.assertIn("closed loop complete", post_collect.stdout)

            probe = r'''import json, runpy, sys
from pathlib import Path
root = Path(sys.argv[1]).resolve()
sys.path.insert(0, str(root / "monitor"))
worker = runpy.run_path(str(root / "monitor/switch-collection-worker.py"))
parse = worker.get("parse_collection_slot_result")
if not callable(parse):
    raise AssertionError("worker must define B3 parse_collection_slot_result")
legacy_output = sys.argv[2]
identity = json.loads(sys.argv[3])
outcomes = {}
try:
    parsed = parse(legacy_output, expected_context=identity, expected_slot="ethernet/prod")
except Exception as exc:
    outcomes["legacy"] = type(exc).__name__
else:
    outcomes["legacy"] = {"accepted": True, "schema_version": parsed["schema_version"]}
forged = {
    "schema_version": 2, "task": "switch_collection", **identity,
    "source_slot": "ethernet/prod", "state": "success",
    "planned": 0, "succeeded": 0, "failed_count": 0, "failed_devices": [],
    "evidence": {"sha256": "a" * 64, "size_bytes": 1},
    "envelope": {"sha256": "b" * 64, "size_bytes": 1},
    "input_inventory_sha256": "c" * 64,
}
forged_output = "[HTTP_ZTP_TASK_RESULT] " + json.dumps(forged, separators=(",", ":"))
try:
    parse(forged_output, expected_context=None, expected_slot=None)
except Exception as exc:
    outcomes["forged_without_worker_context"] = type(exc).__name__
else:
    outcomes["forged_without_worker_context"] = "ACCEPTED"
print(json.dumps(outcomes, sort_keys=True))
'''
            completed = subprocess.run(
                [
                    sys.executable, "-B", "-c", probe, str(root), direct.stdout,
                    json.dumps(expected_identity("prod"), separators=(",", ":")),
                ],
                text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                timeout=20, check=False,
                env={"PYTHONDONTWRITEBYTECODE": "1"},
            )
        self.assertEqual(0, completed.returncode, completed.stderr)
        outcomes = json.loads(completed.stdout)
        self.assertEqual(
            {"accepted": True, "schema_version": 1}, outcomes["legacy"]
        )
        self.assertNotEqual("ACCEPTED", outcomes["forged_without_worker_context"])

    def test_real_collector_passwords_do_not_change_failure_evidence(self):
        passwords = ("first-secret-Password1!", "different-secret-Password2!")
        markers = []
        transcripts = []
        for password in passwords:
            with tempfile.TemporaryDirectory() as directory:
                root = self.make_layout(directory)
                returncode, transcript = self._direct_password_failure_result(
                    root, password,
                )
            self.assertEqual(1, returncode, transcript.decode("utf-8", errors="replace"))
            lines = [line.rstrip(b"\r") for line in transcript.splitlines()]
            matches = [line for line in lines if line.startswith(TASK_RESULT_PREFIX.encode())]
            self.assertEqual(1, len(matches), transcript.decode("utf-8", errors="replace"))
            marker = matches[0]
            payload = json.loads(marker[len(TASK_RESULT_PREFIX):])
            self.assertEqual("failed", payload["state"])
            self.assertEqual(1, payload["planned"])
            self.assertEqual(0, payload["succeeded"])
            self.assertEqual(1, payload["failed_count"])
            self.assertEqual(
                [{
                    "hostname": "leaf-eth",
                    "operation": "ssh_prepare",
                    # 问题文档 I-018 期望 4（v3.1.6 C1-O5 (a)）：口令也被拒的设备写认证被拒
                    "reason": "authentication rejected",
                }],
                payload["failed_devices"],
            )
            markers.append(marker)
            transcripts.append(transcript)

        self.assertEqual(markers[0], markers[1])
        combined = b"\n".join(transcripts)
        for password in passwords:
            self.assertNotIn(password.encode("utf-8"), combined)

    # ---- HO-7: one private, stdlib-only, CHECKED_HASH pyc namespace per run ----

    def _ho7_intercept_bootstrap(self, root: Path, inspect, scope: str = "prod"):
        """run_workflow with only its BOOTSTRAP launch replaced by ``inspect``."""
        real_run = subprocess.run

        def fake_run(command, *args, **kwargs):
            if (
                isinstance(command, list) and len(command) > 3
                and command[1:3] == ["-B", "-c"] and command[3] == BOOTSTRAP
            ):
                return inspect(dict(kwargs["env"]), real_run, command)
            return real_run(command, *args, **kwargs)

        with mock.patch.object(subprocess, "run", fake_run):
            return self.run_workflow(root, scope)

    @staticmethod
    def _ho7_child(real_run, code: str, env: dict, cwd: Path, *flags: str):
        return real_run(
            [sys.executable, *flags, "-c", code],
            env=env, cwd=cwd, stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            text=True, timeout=60, check=False,
        )

    def _ho7_assert_outside(self, prefix: Path, forbidden: Path) -> None:
        resolved = prefix.resolve()
        forbidden = forbidden.resolve()
        self.assertNotEqual(forbidden, resolved)
        self.assertNotIn(forbidden, resolved.parents)
        self.assertNotIn(resolved, forbidden.parents)

    def test_ho7_bootstrap_shares_one_private_checked_hash_stdlib_prefix(self):
        """Children of one run read one owned 0700 prefix of current-stdlib pycs only."""
        observed = {}
        stdlib = os.path.realpath(sysconfig.get_paths()["stdlib"])

        def compiled_stdlib_sources(stderr: str) -> list[str]:
            return [
                line for line in stderr.splitlines()
                if line.startswith("# code object from /")
                and os.path.commonpath([
                    stdlib, os.path.realpath(line[len("# code object from "):]),
                ]) == stdlib
            ]

        def inspect(env, real_run, command):
            self.assertIn("PYTHONPYCACHEPREFIX", env, HO7_PREFIX_MISSING)
            prefix = Path(env["PYTHONPYCACHEPREFIX"])
            observed["prefix"] = prefix
            # Exactly the original fixture env plus the prefix: still no HOME,
            # and chain children still never write bytecode.
            # DEV merge: DEV's closed fixture env also binds PYTHONEXECUTABLE
            # to the current runtime on darwin (literal contract in
            # test_fixture_environment_is_closed_and_current_runtime_bound_on_darwin).
            darwin_binding = {"PYTHONEXECUTABLE"} if sys.platform == "darwin" else set()
            self.assertEqual(
                {
                    "TMPDIR", "TMP", "TEMP", "FIXTURE_PRIVATE_TMP", "BASH_ENV", "PATH",
                    "PYTHONDONTWRITEBYTECODE", "PYTHONPYCACHEPREFIX", "FIXTURE_TAR_MODE",
                    "DHCP_LEASES_FILE", "DHCP_RUNTIME_LOG_FILE",
                } | darwin_binding,
                set(env),
            )
            if darwin_binding:
                self.assertEqual(sys.executable, env["PYTHONEXECUTABLE"])
            self.assertEqual("1", env.get("PYTHONDONTWRITEBYTECODE"))
            self.assertNotIn("HOME", env)
            self.assertTrue(prefix.is_absolute(), prefix)
            metadata = prefix.lstat()
            self.assertTrue(stat.S_ISDIR(metadata.st_mode))
            self.assertEqual(os.geteuid(), metadata.st_uid)
            self.assertEqual(0o700, stat.S_IMODE(metadata.st_mode))
            self._ho7_assert_outside(prefix, root)
            self._ho7_assert_outside(prefix, ROOT)
            for runner_cache in {os.environ.get("PYTHONPYCACHEPREFIX"), sys.pycache_prefix}:
                if runner_cache:
                    self._ho7_assert_outside(prefix, Path(runner_cache))
            pycs = []
            for relative, kind in sorted(ho7_tree_digest(prefix).items()):
                path = prefix / relative
                if kind == "directory":
                    continue
                self.assertFalse(kind.startswith("other:"), relative)
                source = ho7_pyc_source(prefix, path)
                real_source = os.path.realpath(source)
                self.assertEqual(stdlib, os.path.commonpath([stdlib, real_source]), relative)
                self.assertNotIn("site-packages", Path(real_source).parts, relative)
                data = path.read_bytes()
                self.assertEqual(importlib.util.MAGIC_NUMBER, data[:4], relative)
                self.assertEqual(0b11, int.from_bytes(data[4:8], "little"), relative)
                self.assertEqual(
                    importlib.util.source_hash(source.read_bytes()), data[8:16], relative,
                )
                pycs.append(relative)
            self.assertTrue(pycs, "no stdlib pyc in the private prefix")
            before = ho7_tree_digest(prefix)
            for code in (
                "import fcntl, hashlib, json, os, pathlib, subprocess, sys",
                "import csv, json, tempfile, uuid",
            ):
                child = self._ho7_child(real_run, code, env, root, "-v")
                self.assertEqual(0, child.returncode, child.stderr[-2000:])
                self.assertEqual([], compiled_stdlib_sources(child.stderr), code)
                self.assertTrue(
                    any(" matches " in line and str(prefix) in line
                        for line in child.stderr.splitlines()),
                    "no stdlib import was served from the private prefix",
                )
            # Known-true control: the same child pointed at an empty private
            # prefix (no pyc anywhere, whatever the interpreter ships) compiles
            # stdlib from source and, with PYTHONDONTWRITEBYTECODE=1, writes nothing.
            empty = root / "ho7-empty-pyc-prefix"
            empty.mkdir(mode=0o700)
            cold_env = dict(env, PYTHONPYCACHEPREFIX=str(empty))
            cold = self._ho7_child(real_run, "import json", cold_env, root, "-v")
            self.assertEqual(0, cold.returncode, cold.stderr[-2000:])
            self.assertTrue(compiled_stdlib_sources(cold.stderr), "control saw no stdlib compile")
            self.assertEqual([], list(empty.iterdir()))
            # Modules outside the warmed set are compiled, never written back.
            extra = self._ho7_child(
                real_run, "import email.parser, json, xml.dom.minidom", env, root,
            )
            self.assertEqual(0, extra.returncode, extra.stderr[-2000:])
            self.assertEqual(before, ho7_tree_digest(prefix))
            return subprocess.CompletedProcess(command, 0, "", "")

        with tempfile.TemporaryDirectory() as directory:
            root = self.make_layout(directory)
            completed, payload, traces = self._ho7_intercept_bootstrap(root, inspect)
        self.assertIn("prefix", observed)
        self.assertFalse(observed["prefix"].exists(), "prefix must not outlive the run")
        self.assertEqual(0, completed.returncode)
        self.assertIsNone(payload)
        self.assertEqual([], traces)

    def test_ho7_private_prefix_removed_when_bootstrap_times_out(self):
        observed = {}

        def inspect(env, real_run, command):
            self.assertIn("PYTHONPYCACHEPREFIX", env, HO7_PREFIX_MISSING)
            observed["prefix"] = Path(env["PYTHONPYCACHEPREFIX"])
            self.assertTrue(observed["prefix"].is_dir())
            raise subprocess.TimeoutExpired(command, 30)

        with tempfile.TemporaryDirectory() as directory:
            root = self.make_layout(directory)
            with self.assertRaises(subprocess.TimeoutExpired):
                self._ho7_intercept_bootstrap(root, inspect)
        self.assertIn("prefix", observed)
        self.assertFalse(observed["prefix"].exists(), "prefix must be removed on error")

    def test_ho7_each_run_gets_a_new_prefix_that_never_outlives_it(self):
        seen = []

        def inspect(env, real_run, command):
            self.assertIn("PYTHONPYCACHEPREFIX", env, HO7_PREFIX_MISSING)
            prefix = Path(env["PYTHONPYCACHEPREFIX"])
            self.assertTrue(prefix.is_dir())
            for earlier in seen:
                self.assertFalse(earlier.exists(), "an earlier run's prefix is still present")
                self.assertNotEqual(earlier, prefix)
            seen.append(prefix)
            return subprocess.CompletedProcess(command, 0, "", "")

        with tempfile.TemporaryDirectory() as directory:
            root = self.make_layout(directory)
            self._ho7_intercept_bootstrap(root, inspect)
            self._ho7_intercept_bootstrap(root, inspect)
        self.assertEqual(2, len(seen))
        self.assertEqual(2, len(set(seen)))
        self.assertFalse(any(prefix.exists() for prefix in seen))

    def test_ho7_prefix_change_during_run_fails_closed(self):
        """A file added to, or a pyc rewritten in, the prefix fails the run."""

        def add_file(prefix: Path) -> None:
            (prefix / "planted.txt").write_bytes(b"literal foreign bytes")

        def rewrite_pyc(prefix: Path) -> None:
            target = next(path for path in sorted(prefix.rglob("*.pyc")) if path.is_file())
            data = bytearray(target.read_bytes())
            data[-1] ^= 0xFF
            target.write_bytes(bytes(data))

        for name, tamper in (("added file", add_file), ("rewritten pyc", rewrite_pyc)):
            with self.subTest(name):
                captured = {}

                def inspect(env, real_run, command):
                    captured["prefix"] = env.get("PYTHONPYCACHEPREFIX")
                    if captured["prefix"]:
                        tamper(Path(captured["prefix"]))
                    return subprocess.CompletedProcess(command, 0, "", "")

                raised = None
                with tempfile.TemporaryDirectory() as directory:
                    root = self.make_layout(directory)
                    try:
                        self._ho7_intercept_bootstrap(root, inspect)
                    except AssertionError as exc:
                        raised = exc
                self.assertTrue(captured.get("prefix"), HO7_PREFIX_MISSING)
                self.assertIsNotNone(raised, "prefix tampering went undetected")
                self.assertIn("changed during the run", str(raised))
                self.assertFalse(Path(captured["prefix"]).exists())

    def test_ho7_prefix_never_serves_stale_fixture_source(self):
        """Fixture/production copies are always compiled from their current bytes."""
        observed = {}

        def inspect(env, real_run, command):
            self.assertIn("PYTHONPYCACHEPREFIX", env, HO7_PREFIX_MISSING)
            module = root / "ho7_probe_source.py"
            code = (
                "import sys; sys.path.insert(0, sys.argv[1]); "
                "import ho7_probe_source as m; print(m.VALUE)"
            )

            def value(child_env) -> str:
                child = real_run(
                    [sys.executable, "-c", code, str(root)], env=child_env, cwd=root,
                    stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE, text=True, timeout=60, check=False,
                )
                self.assertEqual(0, child.returncode, child.stderr[-2000:])
                return child.stdout.strip()

            def same_size_rewrite(content: bytes) -> None:
                original = module.stat()
                self.assertEqual(original.st_size, len(content))
                module.write_bytes(content)
                os.utime(module, ns=(original.st_atime_ns, original.st_mtime_ns))

            module.write_bytes(b"VALUE = 1\n")
            first = value(env)
            same_size_rewrite(b"VALUE = 2\n")
            observed["fixture"] = (first, value(env))
            # Known-true control: a writable timestamp namespace runs the old bytes.
            control_prefix = root / "ho7-control-timestamp-pyc"
            control_prefix.mkdir(mode=0o700)
            control_env = {
                key: item for key, item in env.items() if key != "PYTHONDONTWRITEBYTECODE"
            }
            control_env["PYTHONPYCACHEPREFIX"] = str(control_prefix)
            module.write_bytes(b"VALUE = 3\n")
            first = value(control_env)
            same_size_rewrite(b"VALUE = 4\n")
            observed["control"] = (first, value(control_env))
            return subprocess.CompletedProcess(command, 0, "", "")

        with tempfile.TemporaryDirectory() as directory:
            root = self.make_layout(directory)
            self._ho7_intercept_bootstrap(root, inspect)
        self.assertEqual(("1", "2"), observed.get("fixture"), HO7_PREFIX_MISSING)
        self.assertEqual(("3", "3"), observed["control"])

    def test_ho7_checked_hash_binds_current_stdlib_source_bytes(self):
        """A pyc from older source bytes is ignored; the hash binds source, not code."""
        observed = {}
        source = importlib.util.find_spec("fnmatch").origin
        code = "import fnmatch; print(callable(getattr(fnmatch, 'fnmatch', None)))"

        def inspect(env, real_run, command):
            self.assertIn("PYTHONPYCACHEPREFIX", env, HO7_PREFIX_MISSING)
            prefix = Path(env["PYTHONPYCACHEPREFIX"])
            self.assertTrue(ho7_prefix_pyc_path(prefix, source).is_file())
            copy = root / "ho7-prefix-copy"
            shutil.copytree(prefix, copy)
            target = ho7_prefix_pyc_path(copy, source)
            forged = compile("print('HO7-FORGED-CODE')", source, "exec")
            current = Path(source).read_bytes()
            child_env = dict(env, PYTHONPYCACHEPREFIX=str(copy))
            runs = {}
            for label, digest in (
                ("stale", importlib.util.source_hash(current + b"\n# older bytes\n")),
                ("current", importlib.util.source_hash(current)),
            ):
                target.write_bytes(
                    importlib.util.MAGIC_NUMBER + (0b11).to_bytes(4, "little")
                    + digest + marshal.dumps(forged)
                )
                child = self._ho7_child(real_run, code, child_env, root)
                runs[label] = child.stdout
            observed["runs"] = runs
            return subprocess.CompletedProcess(command, 0, "", "")

        with tempfile.TemporaryDirectory() as directory:
            root = self.make_layout(directory)
            self._ho7_intercept_bootstrap(root, inspect)
        self.assertIn("runs", observed, HO7_PREFIX_MISSING)
        self.assertEqual("True\n", observed["runs"]["stale"])
        # Control: a hash-matching pyc is executed as stored, so the prefix
        # contents themselves must be validated and integrity-checked per run.
        self.assertIn("HO7-FORGED-CODE", observed["runs"]["current"])

    def test_ho7_prefix_validator_rejects_anything_but_current_stdlib_checked_pycs(self):
        validator = getattr(sys.modules[__name__], "validated_stdlib_pyc_manifest", None)
        self.assertIsNotNone(validator, HO7_PREFIX_MISSING)
        source = importlib.util.find_spec("fnmatch").origin

        def compiled(prefix: Path, path: str, mode) -> Path:
            target = ho7_prefix_pyc_path(prefix, path)
            py_compile.compile(path, cfile=str(target), doraise=True, invalidation_mode=mode)
            return target

        def good(prefix: Path) -> Path:
            return compiled(prefix, source, py_compile.PycInvalidationMode.CHECKED_HASH)

        def wrong_hash(prefix: Path) -> None:
            target = good(prefix)
            data = bytearray(target.read_bytes())
            data[8] ^= 0xFF
            target.write_bytes(bytes(data))

        def outside_stdlib(prefix: Path) -> None:
            good(prefix)
            foreign = prefix.parent / "foreign_module.py"
            foreign.write_text("VALUE = 1\n", encoding="utf-8")
            compiled(prefix, str(foreign), py_compile.PycInvalidationMode.CHECKED_HASH)

        def non_pyc_file(prefix: Path) -> None:
            good(prefix)
            (prefix / "notes.txt").write_text("literal\n", encoding="utf-8")

        def symlink(prefix: Path) -> None:
            target = good(prefix)
            (prefix / ("link." + sys.implementation.cache_tag + ".pyc")).symlink_to(target)

        cases = {
            "empty prefix": lambda prefix: None,
            "timestamp pyc": lambda prefix: compiled(
                prefix, source, py_compile.PycInvalidationMode.TIMESTAMP),
            "unchecked hash pyc": lambda prefix: compiled(
                prefix, source, py_compile.PycInvalidationMode.UNCHECKED_HASH),
            "stale source hash": wrong_hash,
            "pyc of a non-stdlib source": outside_stdlib,
            "non-pyc file": non_pyc_file,
            "symlink entry": symlink,
        }
        for name, build in cases.items():
            with self.subTest(name), tempfile.TemporaryDirectory() as directory:
                prefix = Path(directory) / "prefix"
                prefix.mkdir(mode=0o700)
                build(prefix)
                with self.assertRaises(AssertionError):
                    validator(prefix)
        # Positive control: one current checked-hash stdlib pyc is accepted and
        # the returned manifest is the literal inventory of the prefix.
        with tempfile.TemporaryDirectory() as directory:
            prefix = Path(directory) / "prefix"
            prefix.mkdir(mode=0o700)
            target = good(prefix)
            relative = target.relative_to(prefix).as_posix()
            parts = Path(relative).parts
            expected = {Path(*parts[:index]).as_posix(): "directory" for index in range(1, len(parts))}
            expected[relative] = hashlib.sha256(target.read_bytes()).hexdigest()
            self.assertEqual(expected, validator(prefix))


if __name__ == "__main__":
    unittest.main()
