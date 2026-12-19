"""Bootstrap persistent logs, applied receipts, helpers, and key contracts."""

import hashlib
import os
from pathlib import Path
import re
import signal
import shlex
import shutil
import stat
import subprocess
import sys
import tempfile
import textwrap
from typing import Optional
import unittest


ROOT = Path(__file__).resolve().parents[1]
TEMPLATE_PATH = ROOT / "ztp/templates/ztp-bootstrap.sh"
TEMPLATE = TEMPLATE_PATH.read_text(encoding="utf-8")
MAIN_MARKER = "if ! initialize_runtime_workspace; then"
MAC = "02:00:00:00:00:01"


def run_bash(path, *args, env=None, cwd=None):
    return subprocess.run(
        ["bash", str(path), *map(str, args)], text=True,
        capture_output=True, check=False, env=env,
        cwd=Path(path).parent if cwd is None else cwd,
    )


def library_harness(directory: Path, body: str) -> Path:
    """Build a non-root harness from the template's function-only prefix."""
    runtime_root = directory / "run"
    runtime_root.mkdir(exist_ok=True)
    state_dir = directory / "state"
    source = TEMPLATE.split(MAIN_MARKER, 1)[0]
    source = source.replace(
        'RUNTIME_WORK_ROOT="/run"',
        f"RUNTIME_WORK_ROOT={shlex.quote(str(runtime_root))}", 1,
    ).replace(
        'APPLIED_STATE_DIR="/var/lib/nvidia-ztp"',
        f"APPLIED_STATE_DIR={shlex.quote(str(state_dir))}", 1,
    )
    harness = directory / "harness.sh"
    harness.write_text(
        source + "\n" + textwrap.dedent(f"""
            TEST_LOG={shlex.quote(str(directory / 'test.log'))}
            log() {{ printf '%s\\n' "$*" >> "$TEST_LOG"; }}
            chown() {{ [[ "${{TEST_CHOWN_FAIL:-0}}" == "0" ]]; }}
            {body}
        """),
        encoding="utf-8",
    )
    return harness


def run_cumulus_mode_bootstrap(
    root: Path,
    *,
    mode_behavior: str,
    release_dir: Optional[Path] = None,
    mac: str = MAC,
    template_source: Optional[str] = None,
    product: str = "SN5600",
    prior_applied: Optional[bytes] = None,
    upgrade_enabled: bool = False,
) -> tuple[subprocess.CompletedProcess[str], list[str], dict[str, str]]:
    """Run the real Cumulus bootstrap with hermetic HTTP/NVUE shims."""
    root.mkdir(parents=True, exist_ok=True)
    runtime_root = root / "run"
    state = root / "state"
    home = root / "home/cumulus"
    fake_bin = root / "bin"
    events = root / "events.log"
    runtime_root.mkdir()
    home.mkdir(parents=True)
    fake_bin.mkdir()
    if prior_applied is not None:
        AppliedConfigHelperTests().prepare_state(root, prior_applied)

    def executable(name: str, content: str) -> None:
        path = fake_bin / name
        path.write_text(textwrap.dedent(content), encoding="utf-8")
        path.chmod(0o755)

    executable("ip", """
        #!/bin/sh
        if [ "$1" = vrf ] && [ "$2" = exec ]; then
            shift 3
            exec "$@"
        fi
        exit 1
    """)
    executable("chown", """
        #!/bin/sh
        exit 0
    """)
    executable("decode-syseeprom", """
        #!/bin/sh
        printf 'Product Name         0x21   6 SN5600\\nSerial Number        0x23  12 MT2401XZ0001\\n'
    """)
    executable("curl", """
        #!/bin/sh
        url=
        output=
        write_out=
        while [ "$#" -gt 0 ]; do
            case "$1" in
                -o) output=$2; shift 2 ;;
                -w) write_out=$2; shift 2 ;;
                --range) shift 2 ;;
                -*) shift ;;
                *) url=$1; shift ;;
            esac
        done
        printf 'curl:%s\\n' "$url" >> "$EVENTS"
        case "$url" in
            */release.id)
                printf '{"generation":"g1","schema_version":1}\\n' > "$output"
                [ -z "$write_out" ] || printf '200'
                ;;
            */sn-*.id)
                [ -z "$write_out" ] || printf '404'
                exit 22
                ;;
            *.id)
                if [ -n "$RELEASE_DIR" ] && [ -e "$RELEASE_DIR/${url##*/}" ]; then
                    cp -- "$RELEASE_DIR/${url##*/}" "$output"
                else
                    printf '{"expected_mac":"%s","expected_sn":"","generation":"g1","hostname":"leaf01","schema_version":1}\\n' "$TEST_MAC" > "$output"
                fi
                [ -z "$write_out" ] || printf '200'
                ;;
            *.spx) [ -z "$write_out" ] || printf '404'; exit 22 ;;
            *.mode)
                case "$MODE_BEHAVIOR" in
                    missing) rm -f -- "$output"; exit 22 ;;
                    empty) : > "$output" ;;
                    unreadable)
                        printf 'patch\n' > "$output"
                        chmod 000 "$output"
                        ;;
                    invalid) printf 'invalid-mode\n' > "$output" ;;
                    published)
                        source="$RELEASE_DIR/${url##*/}"
                        [ -e "$source" ] || exit 22
                        cp -- "$source" "$output"
                        ;;
                    replace|patch) printf '%s\n' "$MODE_BEHAVIOR" > "$output" ;;
                    *) exit 64 ;;
                esac
                ;;
            *.pub)
                printf 'ssh-ed25519 AAAATEST ztp-test\n' > "$output"
                ;;
            *.yaml)
                source="$RELEASE_DIR/${url##*/}"
                if [ -n "$RELEASE_DIR" ] && [ -e "$source" ]; then
                    cp -- "$source" "$output"
                else
                    printf '%s\n' '- set:' '    system:' '      hostname: leaf01' > "$output"
                fi
                ;;
            *) exit 22 ;;
        esac
    """)
    executable("nv", """
        #!/bin/sh
        if [ "$OBSERVE_RECEIPT_GUARD" = 1 ]; then
            if [ -e "$TEST_STATE_DIR/.receipt-publication.pending" ]; then
                printf 'guard:present\n' >> "$EVENTS"
            else
                printf 'guard:absent\n' >> "$EVENTS"
            fi
        fi
        printf 'nv:%s\n' "$*" >> "$EVENTS"
        exit 0
    """)
    # Never let a branch under test reach the host's image installer or reboot.
    for command in ("onie-install", "reboot"):
        executable(command, """
            #!/bin/sh
            if [ -e "$TEST_STATE_DIR/.receipt-publication.pending" ]; then
                printf 'guard:present\n' >> "$EVENTS"
            else
                printf 'guard:absent\n' >> "$EVENTS"
            fi
            printf '%s:%s\n' "${0##*/}" "$*" >> "$EVENTS"
            exit 0
        """)

    source = (TEMPLATE if template_source is None else template_source).replace(
        'RUNTIME_WORK_ROOT="/run"',
        f"RUNTIME_WORK_ROOT={shlex.quote(str(runtime_root))}", 1,
    ).replace(
        'APPLIED_STATE_DIR="/var/lib/nvidia-ztp"',
        f"APPLIED_STATE_DIR={shlex.quote(str(state))}", 1,
    ).replace(
        "PROD_NAME=$(decode-syseeprom 2>/dev/null | grep '^Product Name' | awk '{print $NF}' || echo \"unknown\")",
        f'PROD_NAME={shlex.quote(product)}', 1,
    ).replace(
        "IMG_VER=$(grep '^IMAGE_RELEASE=' /etc/image-release | awk -F'=' '{print $2}')",
        'IMG_VER="5.16.4"', 1,
    ).replace(
        "RUN_VER=$(grep '^DISTRIB_RELEASE=' /etc/lsb-release | awk -F'=' '{print $2}')",
        'RUN_VER="5.16.4"', 1,
    ).replace(
        'ETH0_RAW_MAC=$(cat /sys/class/net/eth0/address)',
        f'ETH0_RAW_MAC="{mac}"',
    ).replace(
        'USER_HOME=/home/${USER_NAME}', 'USER_HOME="${TEST_HOME}"',
    ).replace(
        '        install_manual_ztp_helper\n',
        '        : # helper installation covered separately\n', 1,
    ).replace(
        '        install_applied_config_helper "${USER_NAME}"\n',
        '        : # helper installation covered separately\n', 1,
    ).replace(
        '        install_time_sync_helper "${USER_NAME}"\n',
        '        : # helper installation covered separately\n', 1,
    )
    # NVOS uses the same canonical functions, with a different indentation.
    if upgrade_enabled:
        source = source.replace('ZTP_UPGRADE_ENABLED="false"', 'ZTP_UPGRADE_ENABLED="true"', 1)
    # Installing privileged helpers is outside this hermetic device test.
    source = re.sub(
        r'(?m)^    install_(?:applied_config_helper|time_sync_helper|manual_ztp_helper).*$',
        '    : # privileged helper installation covered separately', source,
    )
    source, network_replacements = re.subn(
        r'if ! select_ztp_network_path; then\n.*?\nfi\n\n'
        r'if ! check_network "\$\{ZTP_SERVER_HOST\}"; then\n.*?\nfi',
        'ZTP_VRF="default"\nZTP_INTERFACE="eth0"',
        source, count=1, flags=re.S,
    )
    if network_replacements != 1:
        raise AssertionError("bootstrap network harness no longer matches the real entrypoint")
    source, clock_replacements = re.subn(
        r'if ! sync_management_clock_for_ztp; then\n.*?\nfi\n'
        r'log "\[ZTP\] Network check passed after management-server time sync:.*?"',
        'log "[ZTP] Network/time prerequisites mocked for mode-sidecar test"',
        source, count=1, flags=re.S,
    )
    if clock_replacements != 1:
        raise AssertionError("bootstrap clock harness no longer matches the real entrypoint")
    script = root / "bootstrap.sh"
    script.write_text(source, encoding="utf-8")
    script.chmod(0o755)
    env = {
        **os.environ,
        "PATH": f"{fake_bin}:{os.environ.get('PATH', '')}",
        "EVENTS": str(events),
        "MODE_BEHAVIOR": mode_behavior,
        "RELEASE_DIR": str(release_dir or ""),
        "TEST_HOME": str(home),
        "TEST_MAC": mac.lower(),
        "TEST_STATE_DIR": str(state),
        "OBSERVE_RECEIPT_GUARD": "1" if prior_applied is not None else "0",
    }
    result = run_bash(script, env=env, cwd=root)
    event_lines = (
        events.read_text(encoding="utf-8").splitlines()
        if events.exists() else []
    )
    receipt_path = state / "receipt.env"
    receipt = (
        dict(
            line.split("=", 1)
            for line in receipt_path.read_text(encoding="utf-8").splitlines()
        )
        if receipt_path.exists() else {}
    )
    return result, event_lines, receipt


def helper_source() -> str:
    match = re.search(
        r"<<'EOF'\n(#!/bin/sh\n.*?\n)EOF\n    then",
        TEMPLATE, re.S,
    )
    if not match:
        raise AssertionError("applied-config helper heredoc not found")
    return match.group(1)


class AppliedReceiptPersistenceTests(unittest.TestCase):
    def test_upgrade_branch_fences_old_receipt_before_image_install_and_reboot(self):
        for product in ("SN5600", "VX-test"):
            with self.subTest(product=product), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                result, events, receipt = run_cumulus_mode_bootstrap(
                    root, mode_behavior="replace", product=product,
                    prior_applied=b"- set:\n    system:\n      hostname: leaf01\n",
                    upgrade_enabled=True,
                )
                self.assertEqual(0, result.returncode, result.stderr)
                self.assertEqual(1, sum(event.startswith("onie-install:") for event in events))
                self.assertEqual(1, sum(event.startswith("reboot:") for event in events))
                self.assertNotIn("guard:absent", events)
                self.assertEqual(2, events.count("guard:present"))
                self.assertFalse(any(event.startswith("nv:") for event in events))
                self.assertEqual("2026-08-31T12:34:56+00:00", receipt["applied_at"])
                self.assertEqual(b"schema=1\nstate=pending\n", (root / "state/.receipt-publication.pending").read_bytes())

    def test_apply_attempt_revokes_old_receipt_before_early_persistence_failure(self):
        with tempfile.TemporaryDirectory() as name:
            root = Path(name)
            raw = b"- set:\n    system:\n      hostname: leaf01\n"
            helper_tests = AppliedConfigHelperTests()
            receipt, applied = helper_tests.prepare_state(root, raw)
            original = receipt.read_bytes(), applied.read_bytes()
            harness = library_harness(root, '''
                begin_applied_config_attempt
                persist_applied_receipt "$1" success dedicated replace 020000000001.yaml 02:00:00:00:00:01
            ''')
            result = run_bash(harness, root / "missing-source.yaml")
            self.assertEqual(0, result.returncode, result.stderr)
            self.assertEqual(original, (receipt.read_bytes(), applied.read_bytes()))
            guard = root / "state/.receipt-publication.pending"
            self.assertEqual(b"schema=1\nstate=pending\n", guard.read_bytes())
            observed = run_bash(helper_tests.write_helper(root))
            self.assertNotEqual(0, observed.returncode, "later failed attempt must revoke old success")
            self.assertEqual("", observed.stdout)

    def test_apply_attempt_success_clears_only_its_own_durable_hold(self):
        with tempfile.TemporaryDirectory() as name:
            root = Path(name)
            source = root / "new.yaml"
            raw = b"- set:\n    system:\n      hostname: leaf01\n"
            source.write_bytes(raw)
            harness = library_harness(root, '''
                begin_applied_config_attempt
                persist_applied_receipt "$1" success dedicated replace 020000000001.yaml 02:00:00:00:00:01
            ''')
            result = run_bash(harness, source)
            self.assertEqual(0, result.returncode, result.stderr)
            self.assertFalse((root / "state/.receipt-publication.pending").exists())
            observed = run_bash(AppliedConfigHelperTests().write_helper(root))
            self.assertEqual(0, observed.returncode, observed.stderr)
            self.assertTrue(observed.stdout.endswith("---\n" + raw.decode()))

    def test_apply_attempt_cannot_adopt_rebound_or_preexisting_hold(self):
        for phase in ("before-begin", "before-publish"):
            with self.subTest(phase=phase), tempfile.TemporaryDirectory() as name:
                root = Path(name)
                raw = b"- set:\n    system:\n      hostname: leaf01\n"
                receipt, applied = AppliedConfigHelperTests().prepare_state(root, raw)
                original = receipt.read_bytes(), applied.read_bytes()
                source = root / "new.yaml"
                source.write_bytes(raw)
                harness = library_harness(root, '''
                    guard="${APPLIED_STATE_DIR}/.receipt-publication.pending"
                    if [[ "$2" == before-begin ]]; then
                        printf 'foreign HOLD\n' > "$guard"
                        chmod 0600 "$guard"
                        if begin_applied_config_attempt; then exit 90; fi
                    else
                        begin_applied_config_attempt
                        mv "$guard" "${guard}.own"
                        printf 'foreign HOLD\n' > "$guard"
                        chmod 0600 "$guard"
                        persist_applied_receipt "$1" success dedicated replace 020000000001.yaml 02:00:00:00:00:01
                    fi
                ''')
                result = run_bash(harness, source, phase)
                self.assertEqual(0, result.returncode, result.stderr)
                self.assertEqual(original, (receipt.read_bytes(), applied.read_bytes()))
                self.assertEqual(b"foreign HOLD\n", (root / "state/.receipt-publication.pending").read_bytes())

    def test_canonical_template_is_bash_syntax_valid_and_uses_persistent_logs(self):
        result = subprocess.run(
            ["bash", "-n", str(TEMPLATE_PATH)], text=True,
            capture_output=True, check=False,
        )
        self.assertEqual(0, result.returncode, result.stderr)
        self.assertIn(
            'PERSISTENT_LOG_DIR="${APPLIED_STATE_DIR}/logs"', TEMPLATE,
        )
        self.assertIn("initialize_persistent_log", TEMPLATE)
        self.assertNotIn(
            'LOG_FILE_PATH="${TMP_DIR}/${LOG_FILE_NAME}"', TEMPLATE,
        )
        self.assertNotRegex(
            TEMPLATE,
            r'cp "\$\{LOG_FILE_PATH\}" "\$\{USER_HOME\}/\$\{LOG_FILE_NAME\}',
        )
        self.assertIn('APPLIED_STATE_DIR="/var/lib/nvidia-ztp"', TEMPLATE)
        self.assertIn('RUNTIME_WORK_ROOT="/run"', TEMPLATE)
        self.assertNotIn('TMP_DIR="/tmp/ztp"', TEMPLATE)
        self.assertIn('PERSISTENT_LOG_POINTER="${PERSISTENT_LOG_DIR}/latest-log"', TEMPLATE)
        self.assertIn('stat.S_IMODE(target_info.st_mode) != 0o600', TEMPLATE)
        self.assertIn('stage_applied_source_bound "${source_file}" "${yaml_tmp}"', TEMPLATE)
        self.assertIn('stage_applied_receipt_bound "${receipt_tmp}"', TEMPLATE)
        self.assertNotIn('chmod 0600 "${yaml_tmp}"', TEMPLATE)
        self.assertNotIn('chmod 0600 "${receipt_tmp}"', TEMPLATE)
        self.assertLess(
            TEMPLATE.index('mv -f -- "${yaml_tmp}" "${APPLIED_YAML_PATH}"'),
            TEMPLATE.index('mv -f -- "${receipt_tmp}" "${APPLIED_RECEIPT_PATH}"'),
        )

    def test_success_receipt_preserves_exact_bytes_hash_and_modes(self):
        with tempfile.TemporaryDirectory() as name:
            root = Path(name)
            raw = b"- set:\n    system:\n      hostname: leaf01\n"
            source = root / "020000000001.yaml"
            source.write_bytes(raw)
            harness = library_harness(root, """
                persist_applied_receipt \
                    "$1" success dedicated replace 020000000001.yaml \
                    02:00:00:00:00:01
            """)
            result = run_bash(harness, source)
            self.assertEqual(0, result.returncode, result.stderr)

            state = root / "state"
            applied = state / "last-success.yaml"
            receipt = state / "receipt.env"
            self.assertEqual(raw, applied.read_bytes())
            self.assertEqual(0o711, stat.S_IMODE(state.stat().st_mode))
            self.assertEqual(0o600, stat.S_IMODE(applied.stat().st_mode))
            self.assertEqual(0o600, stat.S_IMODE(receipt.stat().st_mode))
            fields = dict(
                line.split("=", 1)
                for line in receipt.read_text(encoding="utf-8").splitlines()
            )
            self.assertEqual("1", fields["schema"])
            self.assertEqual("success", fields["status"])
            self.assertEqual("dedicated", fields["source_kind"])
            self.assertEqual("replace", fields["apply_mode"])
            self.assertEqual(hashlib.sha256(raw).hexdigest(), fields["raw_sha256"])
            self.assertEqual("020000000001.yaml", fields["source_name"])
            self.assertEqual(MAC, fields["eth0_mac"])
            self.assertRegex(fields["applied_at"], r"^\d{4}-.*(?:Z|[+-]\d\d:\d\d)$")
            self.assertNotIn("failed_raw_sha256", fields)
            self.assertGreaterEqual(receipt.stat().st_mtime_ns, applied.stat().st_mtime_ns)

    def test_writer_rejects_source_rebound_to_same_byte_symlink_after_hash(self):
        with tempfile.TemporaryDirectory() as name:
            root = Path(name)
            source = root / "020000000001.yaml"
            source.write_bytes(b"- set:\n    system:\n      hostname: leaf01\n")
            fake_bin = root / "bin"
            fake_bin.mkdir()
            real_mktemp = shutil.which("mktemp")
            self.assertIsNotNone(real_mktemp)
            mktemp_shim = fake_bin / "mktemp"
            mktemp_shim.write_text(
                "#!/bin/sh\n"
                'if [ ! -e "$SWAP_MARKER" ]; then\n'
                '  mv "$SOURCE_TO_REBIND" "$ORIGINAL_SOURCE"\n'
                '  ln -s "$ORIGINAL_SOURCE" "$SOURCE_TO_REBIND"\n'
                '  : > "$SWAP_MARKER"\n'
                "fi\n"
                f"exec {shlex.quote(real_mktemp)} \"$@\"\n",
                encoding="utf-8",
            )
            mktemp_shim.chmod(0o755)
            harness = library_harness(root, """
                persist_applied_receipt \
                    "$1" success dedicated replace 020000000001.yaml \
                    02:00:00:00:00:01
            """)
            env = {
                **os.environ,
                "PATH": f"{fake_bin}:{os.environ['PATH']}",
                "SOURCE_TO_REBIND": str(source),
                "ORIGINAL_SOURCE": str(root / "original-source.yaml"),
                "SWAP_MARKER": str(root / "swap-reached"),
            }
            result = run_bash(harness, source, env=env)
            self.assertEqual(0, result.returncode, result.stderr)
            self.assertTrue(source.is_symlink(), "test did not reach the post-hash swap")
            self.assertFalse((root / "state/receipt.env").exists())
            self.assertFalse((root / "state/last-success.yaml").exists())

    def test_writer_rejects_fifo_rebound_at_yaml_stage_without_blocking(self):
        with tempfile.TemporaryDirectory() as name:
            root = Path(name)
            source = root / "next.yaml"
            source.write_bytes(b"- set:\n    system:\n      hostname: next\n")
            state = root / "state"
            state.mkdir(mode=0o711)
            state.chmod(0o711)
            previous_yaml = b"previous protected YAML\n"
            previous_receipt = b"previous protected receipt\n"
            (state / "last-success.yaml").write_bytes(previous_yaml)
            (state / "receipt.env").write_bytes(previous_receipt)

            fake_bin = root / "bin"
            fake_bin.mkdir()
            real_mktemp = shutil.which("mktemp")
            self.assertIsNotNone(real_mktemp)
            mktemp_shim = fake_bin / "mktemp"
            mktemp_shim.write_text(
                "#!/bin/sh\n"
                f"created=$({shlex.quote(real_mktemp)} \"$@\") || exit $?\n"
                'case "$created" in\n'
                '  */.last-success.yaml.*) unlink "$created" || exit $?; '
                'mkfifo "$created" || exit $?;;\n'
                "esac\n"
                'printf "%s\\n" "$created"\n',
                encoding="utf-8",
            )
            mktemp_shim.chmod(0o755)
            harness = library_harness(root, """
                persist_applied_receipt \
                    "$1" success dedicated replace next.yaml \
                    02:00:00:00:00:01
            """)
            env = {**os.environ, "PATH": f"{fake_bin}:{os.environ['PATH']}"}
            process = subprocess.Popen(
                ["bash", "-x", str(harness), str(source)],
                text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                env=env, start_new_session=True,
            )
            try:
                _, stderr = process.communicate(timeout=10)
            except subprocess.TimeoutExpired:
                os.killpg(process.pid, signal.SIGKILL)
                process.communicate()
                self.fail("FIFO stage replacement blocked applied receipt persistence")
            self.assertEqual(0, process.returncode, stderr)
            self.assertEqual(previous_yaml, (state / "last-success.yaml").read_bytes())
            self.assertEqual(previous_receipt, (state / "receipt.env").read_bytes())
            self.assertEqual([], list(state.glob(".last-success.yaml.*")))

    def test_writer_rejects_fifo_rebound_at_receipt_stage_without_blocking(self):
        with tempfile.TemporaryDirectory() as name:
            root = Path(name)
            source = root / "next.yaml"
            source.write_bytes(b"- set:\n    system:\n      hostname: next\n")
            state = root / "state"
            state.mkdir(mode=0o711)
            state.chmod(0o711)
            previous_yaml = b"previous protected YAML\n"
            previous_receipt = b"previous protected receipt\n"
            (state / "last-success.yaml").write_bytes(previous_yaml)
            (state / "receipt.env").write_bytes(previous_receipt)

            fake_bin = root / "bin"
            fake_bin.mkdir()
            real_mktemp = shutil.which("mktemp")
            self.assertIsNotNone(real_mktemp)
            mktemp_shim = fake_bin / "mktemp"
            mktemp_shim.write_text(
                "#!/bin/sh\n"
                f"created=$({shlex.quote(real_mktemp)} \"$@\") || exit $?\n"
                'case "$created" in\n'
                '  */.receipt.env.*) unlink "$created" || exit $?; '
                'mkfifo "$created" || exit $?;;\n'
                "esac\n"
                'printf "%s\\n" "$created"\n',
                encoding="utf-8",
            )
            mktemp_shim.chmod(0o755)
            harness = library_harness(root, """
                persist_applied_receipt \
                    "$1" success dedicated replace next.yaml \
                    02:00:00:00:00:01
            """)
            env = {**os.environ, "PATH": f"{fake_bin}:{os.environ['PATH']}",
                   "PS4": "+receipt-stage:${SECONDS}: "}
            process = subprocess.Popen(
                ["bash", "-x", str(harness), str(source)],
                text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                env=env, start_new_session=True,
            )
            try:
                _, stderr = process.communicate(timeout=10)
            except subprocess.TimeoutExpired:
                os.killpg(process.pid, signal.SIGKILL)
                _, stderr = process.communicate()
                # Preserve the actual shell phase before temporary-dir cleanup;
                # a timeout alone cannot distinguish startup from FIFO I/O.
                self.fail("FIFO receipt replacement blocked applied receipt persistence; shell trace:\n" + stderr)
            self.assertEqual(0, process.returncode, stderr)
            self.assertEqual(previous_yaml, (state / "last-success.yaml").read_bytes())
            self.assertEqual(previous_receipt, (state / "receipt.env").read_bytes())
            self.assertEqual([], list(state.glob(".receipt.env.*")))

    def test_writer_rejects_fifo_rebound_before_stage_fsync_without_blocking(self):
        with tempfile.TemporaryDirectory() as name:
            root = Path(name)
            source = root / "next.yaml"
            source.write_bytes(b"- set:\n    system:\n      hostname: next\n")
            state = root / "state"
            state.mkdir(mode=0o711)
            state.chmod(0o711)
            previous_yaml = b"previous protected YAML\n"
            previous_receipt = b"previous protected receipt\n"
            (state / "last-success.yaml").write_bytes(previous_yaml)
            (state / "receipt.env").write_bytes(previous_receipt)
            harness = library_harness(root, """
                original_fsync_definition=$(declare -f fsync_applied_state)
                eval "${original_fsync_definition/fsync_applied_state/fsync_applied_state_original}"
                fsync_applied_state() {
                    local target
                    for target in "$@"; do
                        case "$target" in
                            */.receipt.env.*)
                                rm -f -- "$target" || return
                                mkfifo -- "$target" || return
                                ;;
                        esac
                    done
                    fsync_applied_state_original "$@"
                }
                persist_applied_receipt \
                    "$1" success dedicated replace next.yaml \
                    02:00:00:00:00:01
            """)
            process = subprocess.Popen(
                ["bash", str(harness), str(source)],
                text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                start_new_session=True,
            )
            try:
                _, stderr = process.communicate(timeout=10)
            except subprocess.TimeoutExpired:
                os.killpg(process.pid, signal.SIGKILL)
                process.communicate()
                self.fail("FIFO substitution blocked staged receipt fsync")
            self.assertEqual(0, process.returncode, stderr)
            self.assertEqual(previous_yaml, (state / "last-success.yaml").read_bytes())
            self.assertEqual(previous_receipt, (state / "receipt.env").read_bytes())
            self.assertEqual([], list(state.glob(".receipt.env.*")))

    def test_writer_never_mutates_rebound_stage_path_after_descriptor_validation(self):
        for staged_name in (".last-success.yaml.", ".receipt.env."):
            with self.subTest(staged_name=staged_name), tempfile.TemporaryDirectory() as name:
                root = Path(name)
                source = root / "next.yaml"
                raw = b"- set:\n    system:\n      hostname: next\n"
                source.write_bytes(raw)
                victim = root / "unrelated.txt"
                victim.write_bytes(b"unrelated content\n")
                victim.chmod(0o644)
                marker = root / "rebound-at-chown"
                harness = library_harness(root, """
                    chown() {
                        local target="${@: -1}"
                        case "$target" in
                            *"$STAGED_NAME"*)
                                rm -f -- "$target" || return
                                ln -s -- "$VICTIM" "$target" || return
                                : > "$REBOUND_MARKER"
                                ;;
                        esac
                    }
                    persist_applied_receipt \
                        "$1" success dedicated replace next.yaml \
                        02:00:00:00:00:01
                """)
                env = {
                    **os.environ,
                    "STAGED_NAME": staged_name,
                    "VICTIM": str(victim),
                    "REBOUND_MARKER": str(marker),
                }
                result = run_bash(harness, source, env=env)
                self.assertEqual(0, result.returncode, result.stderr)
                self.assertFalse(marker.exists(), "post-validation path mutation was attempted")
                self.assertEqual(0o644, stat.S_IMODE(victim.stat().st_mode))
                self.assertEqual(b"unrelated content\n", victim.read_bytes())
                self.assertEqual(raw, (root / "state/last-success.yaml").read_bytes())
                self.assertTrue((root / "state/receipt.env").is_file())

    def test_writer_rejects_degenerate_receipt_budget_and_retains_prior(self):
        with tempfile.TemporaryDirectory() as name:
            root = Path(name)
            source = root / "next.yaml"
            source.write_bytes(b"- set:\n    system:\n      hostname: next\n")
            state = root / "state"
            state.mkdir(mode=0o711)
            state.chmod(0o711)
            previous_yaml = b"- set:\n    system:\n      hostname: prior\n"
            previous_receipt = b"prior protected receipt\n"
            (state / "last-success.yaml").write_bytes(previous_yaml)
            (state / "receipt.env").write_bytes(previous_receipt)
            harness = library_harness(root, """
                APPLIED_RECEIPT_MAX_BYTES=1
                persist_applied_receipt \
                    "$1" success dedicated replace 020000000001.yaml \
                    02:00:00:00:00:01
            """)
            result = run_bash(harness, source)
            self.assertEqual(0, result.returncode, result.stderr)
            self.assertEqual(previous_yaml, (state / "last-success.yaml").read_bytes())
            self.assertEqual(previous_receipt, (state / "receipt.env").read_bytes())
            self.assertEqual([], list(state.glob(".*.??????")))
            self.assertIn("exceeds schema-1 safety budget", (root / "test.log").read_text())

    def test_fsync_failure_vetoes_receipt_promotion_and_cleans_stage(self):
        with tempfile.TemporaryDirectory() as name:
            root = Path(name)
            source = root / "next.yaml"
            source.write_bytes(b"- set:\n    system:\n      hostname: next\n")
            state = root / "state"
            state.mkdir(mode=0o711)
            state.chmod(0o711)
            old_yaml = b"- set:\n    system:\n      hostname: prior\n"
            old_receipt = b"prior protected receipt\n"
            (state / "last-success.yaml").write_bytes(old_yaml)
            (state / "receipt.env").write_bytes(old_receipt)
            harness = library_harness(root, """
                fsync_applied_state() { return 86; }
                persist_applied_receipt \
                    "$1" success dedicated replace 020000000001.yaml \
                    02:00:00:00:00:01
            """)
            result = run_bash(harness, source)
            self.assertEqual(0, result.returncode, result.stderr)
            self.assertEqual(old_yaml, (state / "last-success.yaml").read_bytes())
            self.assertEqual(old_receipt, (state / "receipt.env").read_bytes())
            self.assertEqual([], list(state.glob(".*.??????")))
            self.assertIn("fsync", (root / "test.log").read_text())

    def test_persistent_log_is_unique_regular_and_written_from_first_line(self):
        with tempfile.TemporaryDirectory() as name:
            root = Path(name)
            harness = library_harness(root, """
                initialize_persistent_log
                printf '%s\n' \
                    "======================== ZTP START ========================" \
                    "[ZTP] first durable event" | tee -a "$LOG_FILE_PATH"
                printf '%s\n' "$LOG_FILE_PATH"
            """)
            result = run_bash(harness)
            self.assertEqual(0, result.returncode, result.stderr)

            state = root / "state"
            logs = state / "logs"
            files = list(logs.glob("ztp-result.log_*"))
            self.assertEqual(1, len(files))
            log_file = files[0]
            self.assertFalse(log_file.is_symlink())
            self.assertTrue(log_file.is_file())
            self.assertEqual(0o711, stat.S_IMODE(state.stat().st_mode))
            self.assertEqual(0o755, stat.S_IMODE(logs.stat().st_mode))
            self.assertEqual(0o644, stat.S_IMODE(log_file.stat().st_mode))
            text = log_file.read_text(encoding="utf-8")
            self.assertIn("ZTP START", text)
            self.assertIn("first durable event", text)
            self.assertNotIn(str(root / "tmp"), str(log_file))
            pointer = logs / "latest-log"
            self.assertTrue(pointer.is_file())
            self.assertFalse(pointer.is_symlink())
            self.assertEqual(0o644, stat.S_IMODE(pointer.stat().st_mode))
            self.assertEqual(log_file.name, pointer.read_text(encoding="utf-8").strip())

    def test_last_run_hardlink_tracks_live_log_and_is_replaced_next_run(self):
        with tempfile.TemporaryDirectory() as name:
            root = Path(name)
            first_harness = library_harness(root, """
                initialize_persistent_log
                printf '%s\n' '[ZTP] live-after-publish' >> "$LOG_FILE_PATH"
                printf '%s\n' "$LOG_FILE_PATH"
            """)
            first = run_bash(first_harness)
            self.assertEqual(0, first.returncode, first.stderr)

            logs = root / "state/logs"
            alias = logs / "ztp-last-run.log"
            first_log = Path(first.stdout.strip())
            self.assertTrue(alias.is_file())
            self.assertFalse(alias.is_symlink())
            self.assertEqual(first_log.stat().st_dev, alias.stat().st_dev)
            self.assertEqual(first_log.stat().st_ino, alias.stat().st_ino)
            self.assertEqual(0o644, stat.S_IMODE(alias.stat().st_mode))
            self.assertIn("live-after-publish", alias.read_text(encoding="utf-8"))

            second_harness = library_harness(root, """
                initialize_persistent_log
                printf '%s\n' "$LOG_FILE_PATH"
            """)
            second = run_bash(second_harness)
            self.assertEqual(0, second.returncode, second.stderr)
            second_log = Path(second.stdout.strip())
            self.assertNotEqual(first_log, second_log)
            self.assertNotEqual(first_log.stat().st_ino, alias.stat().st_ino)
            self.assertEqual(second_log.stat().st_ino, alias.stat().st_ino)
            self.assertTrue(first_log.is_file(), "replacing alias must retain timestamped log")
            pointer_name = (logs / "latest-log").read_text(encoding="utf-8").strip()
            self.assertEqual(second_log.name, pointer_name)

    def test_last_run_unsafe_target_is_preserved_and_nonfatal(self):
        for unsafe_kind in ("symlink", "directory"):
            with self.subTest(unsafe_kind=unsafe_kind), tempfile.TemporaryDirectory() as name:
                root = Path(name)
                logs = root / "state/logs"
                logs.mkdir(parents=True)
                alias = logs / "ztp-last-run.log"
                outside = root / "outside"
                if unsafe_kind == "symlink":
                    outside.write_text("do-not-touch", encoding="utf-8")
                    alias.symlink_to(outside)
                else:
                    alias.mkdir()
                    (alias / "sentinel").write_text("do-not-touch", encoding="utf-8")

                harness = library_harness(root, """
                    initialize_persistent_log
                    printf '%s\n' "$LOG_FILE_PATH"
                """)
                result = run_bash(harness)
                self.assertEqual(0, result.returncode, result.stderr)
                self.assertIn("Refusing unsafe persistent ZTP last-run link", result.stderr)
                self.assertTrue((logs / "latest-log").is_file())
                self.assertTrue(Path(result.stdout.strip()).is_file())
                if unsafe_kind == "symlink":
                    self.assertTrue(alias.is_symlink())
                    self.assertTrue(alias.samefile(outside))
                    self.assertEqual("do-not-touch", outside.read_text(encoding="utf-8"))
                else:
                    self.assertTrue(alias.is_dir())
                    self.assertEqual(
                        "do-not-touch",
                        (alias / "sentinel").read_text(encoding="utf-8"),
                    )

    def test_last_run_link_failure_is_nonfatal_and_cleans_only_private_stage(self):
        with tempfile.TemporaryDirectory() as name:
            root = Path(name)
            harness = library_harness(root, """
                ln() { return 1; }
                initialize_persistent_log
                printf '%s\n' "$LOG_FILE_PATH"
            """)
            result = run_bash(harness)
            self.assertEqual(0, result.returncode, result.stderr)
            self.assertIn("Could not publish persistent ZTP last-run link", result.stderr)
            logs = root / "state/logs"
            log_file = Path(result.stdout.strip())
            self.assertTrue(log_file.is_file())
            self.assertEqual(
                log_file.name,
                (logs / "latest-log").read_text(encoding="utf-8").strip(),
            )
            self.assertFalse((logs / "ztp-last-run.log").exists())
            self.assertEqual([], list(logs.glob(".ztp-last-run.*")))

    def test_last_run_target_rebind_before_publish_is_preserved(self):
        with tempfile.TemporaryDirectory() as name:
            root = Path(name)
            outside = root / "outside"
            outside.write_text("do-not-touch", encoding="utf-8")
            harness = library_harness(root, f"""
                ln() {{
                    command ln "$@"
                    command ln -s {shlex.quote(str(outside))} "$PERSISTENT_LOG_ALIAS"
                }}
                initialize_persistent_log
                printf '%s\n' "$LOG_FILE_PATH"
            """)
            result = run_bash(harness)
            self.assertEqual(0, result.returncode, result.stderr)
            self.assertIn("Refusing unsafe persistent ZTP last-run link", result.stderr)
            logs = root / "state/logs"
            alias = logs / "ztp-last-run.log"
            self.assertTrue(alias.is_symlink())
            self.assertTrue(alias.samefile(outside))
            self.assertEqual("do-not-touch", outside.read_text(encoding="utf-8"))
            self.assertTrue(Path(result.stdout.strip()).is_file())
            self.assertTrue((logs / "latest-log").is_file())
            self.assertEqual([], list(logs.glob(".ztp-last-run.*")))

    def test_last_run_link_is_atomic_nonfatal_and_after_latest_pointer(self):
        self.assertIn(
            'PERSISTENT_LOG_ALIAS="${PERSISTENT_LOG_DIR}/ztp-last-run.log"',
            TEMPLATE,
        )
        self.assertIn("publish_persistent_log_alias", TEMPLATE)
        self.assertIn(
            'mktemp -d "${PERSISTENT_LOG_DIR}/.ztp-last-run.XXXXXX"',
            TEMPLATE,
        )
        self.assertIn('ln -- "${LOG_FILE_PATH}" "${alias_tmp}"', TEMPLATE)
        self.assertIn(
            'mv -f -- "${alias_tmp}" "${PERSISTENT_LOG_ALIAS}"',
            TEMPLATE,
        )
        self.assertNotIn('ln -f', TEMPLATE)
        self.assertLess(
            TEMPLATE.index('mv -f -- "${pointer_tmp}" "${PERSISTENT_LOG_POINTER}"'),
            TEMPLATE.index("\n    publish_persistent_log_alias\n"),
        )

    def test_runtime_workspace_ignores_precreated_names_and_is_private(self):
        with tempfile.TemporaryDirectory() as name:
            root = Path(name)
            runtime_root = root / "run"
            runtime_root.mkdir()
            attacker = runtime_root / "nvidia-ztp.ATTACK"
            attacker.mkdir()
            sentinel = attacker / "do-not-touch"
            sentinel.write_text("attacker", encoding="utf-8")
            harness = library_harness(root, """
                initialize_runtime_workspace
                printf '%s\n' "$TMP_DIR"
                ls -ld "$TMP_DIR"
                cleanup_runtime_workspace
            """)
            result = run_bash(harness)
            self.assertEqual(0, result.returncode, result.stderr)
            workspace, mode_line = result.stdout.splitlines()
            self.assertTrue(mode_line.startswith("drwx------"), mode_line)
            self.assertEqual(runtime_root, Path(workspace).parent)
            self.assertNotEqual(attacker, Path(workspace))
            self.assertFalse(Path(workspace).exists())
            self.assertEqual("attacker", sentinel.read_text(encoding="utf-8"))

    def test_runtime_workspace_refuses_symlinked_runtime_root(self):
        with tempfile.TemporaryDirectory() as name:
            root = Path(name)
            outside = root / "outside"
            outside.mkdir()
            runtime_root = root / "run"
            runtime_root.symlink_to(outside, target_is_directory=True)
            state_dir = root / "state"
            source = TEMPLATE.split(MAIN_MARKER, 1)[0].replace(
                'RUNTIME_WORK_ROOT="/run"',
                f"RUNTIME_WORK_ROOT={shlex.quote(str(runtime_root))}", 1,
            ).replace(
                'APPLIED_STATE_DIR="/var/lib/nvidia-ztp"',
                f"APPLIED_STATE_DIR={shlex.quote(str(state_dir))}", 1,
            )
            harness = root / "harness.sh"
            harness.write_text(source + "\ninitialize_runtime_workspace\n", encoding="utf-8")
            result = run_bash(harness)
            self.assertNotEqual(0, result.returncode)
            self.assertIn("Refusing unsafe ZTP runtime root", result.stderr)
            self.assertEqual([], list(outside.iterdir()))

    def test_persistent_log_refuses_symlinked_latest_pointer(self):
        with tempfile.TemporaryDirectory() as name:
            root = Path(name)
            state = root / "state"
            logs = state / "logs"
            logs.mkdir(parents=True)
            outside = root / "outside"
            outside.write_text("do-not-touch", encoding="utf-8")
            (logs / "latest-log").symlink_to(outside)
            harness = library_harness(root, """
                initialize_persistent_log
            """)
            result = run_bash(harness)
            self.assertNotEqual(0, result.returncode)
            self.assertIn("Refusing unsafe persistent ZTP latest-log pointer", result.stderr)
            self.assertEqual("do-not-touch", outside.read_text(encoding="utf-8"))

    def test_persistent_log_refuses_symlinked_log_directory(self):
        with tempfile.TemporaryDirectory() as name:
            root = Path(name)
            state = root / "state"
            state.mkdir()
            outside = root / "outside"
            outside.mkdir()
            (state / "logs").symlink_to(outside, target_is_directory=True)
            harness = library_harness(root, """
                initialize_persistent_log
            """)
            result = run_bash(harness)
            self.assertNotEqual(0, result.returncode)
            self.assertIn("Refusing unsafe persistent ZTP log directory", result.stderr)
            self.assertEqual([], list(outside.iterdir()))

    def test_failed_dedicated_fallback_keeps_root_state_and_failed_hash(self):
        with tempfile.TemporaryDirectory() as name:
            root = Path(name)
            default_raw = b"- set:\n    system:\n      timezone: Etc/UTC\n"
            failed_raw = b"- set:\n    interface:\n      swp2:\n        ipv4:\n"
            default = root / "default.yaml"
            failed = root / "020000000001.yaml"
            default.write_bytes(default_raw)
            failed.write_bytes(failed_raw)
            harness = library_harness(root, """
                persist_applied_receipt \
                    "$1" success fallback_default patch default.yaml \
                    02:00:00:00:00:01 "$2"
            """)
            result = run_bash(harness, default, failed)
            self.assertEqual(0, result.returncode, result.stderr)
            state = root / "state"
            self.assertEqual(
                failed_raw, (state / "last-failed-dedicated.yaml").read_bytes(),
            )
            self.assertEqual(
                0o600,
                stat.S_IMODE((state / "last-failed-dedicated.yaml").stat().st_mode),
            )
            receipt = dict(
                line.split("=", 1)
                for line in (state / "receipt.env").read_text().splitlines()
            )
            self.assertEqual("success", receipt["status"])
            self.assertEqual("fallback_default", receipt["source_kind"])
            self.assertEqual(
                hashlib.sha256(failed_raw).hexdigest(),
                receipt["failed_raw_sha256"],
            )

    def test_unsafe_or_unwritable_receipt_warns_without_failing_ztp(self):
        with tempfile.TemporaryDirectory() as name:
            root = Path(name)
            source = root / "source.yaml"
            target = root / "target.yaml"
            target.write_text("- set: {}\n", encoding="utf-8")
            source.symlink_to(target)
            harness = library_harness(root, """
                persist_applied_receipt \
                    "$1" success dedicated replace source.yaml \
                    02:00:00:00:00:01
                printf 'survived\\n'
            """)
            result = run_bash(harness, source)
            self.assertEqual(0, result.returncode, result.stderr)
            self.assertEqual("survived\n", result.stdout)
            self.assertFalse((root / "state/receipt.env").exists())
            self.assertIn("WARN", (root / "test.log").read_text())

            source.unlink()
            source.write_text("- set: {}\n", encoding="utf-8")
            env = {**os.environ, "TEST_CHOWN_FAIL": "1"}
            result = run_bash(harness, source, env=env)
            self.assertEqual(0, result.returncode, result.stderr)
            self.assertEqual("survived\n", result.stdout)


class ModeSidecarFailClosedTests(unittest.TestCase):
    def test_mode_sidecar_parser_bounds_raw_input_before_exact_hex_match(self):
        replace_hex = b"replace\n".hex()
        patch_hex = b"patch\n".hex()
        self.assertRegex(
            TEMPLATE,
            r'head -c 17 -- "\$\{MAC_MODE_LOCAL\}" \|\s*'
            r'od -An -tx1 -v',
        )
        replace_match = re.search(
            r"^REPLACE_MODE_HEX='([0-9a-f]+)'$", TEMPLATE, re.M,
        )
        self.assertIsNotNone(replace_match)
        self.assertEqual(replace_hex, replace_match.group(1))
        fragments = re.findall(
            r"^PATCH_MODE_HEX_FRAGMENT_[12]='([0-9a-f]+)'$", TEMPLATE, re.M,
        )
        self.assertEqual(2, len(fragments))
        self.assertIn(
            "# These fragments compose the hexadecimal form of the six raw "
            "bytes `patch\\n`.\nPATCH_MODE_HEX_FRAGMENT_1=",
            TEMPLATE,
        )
        self.assertTrue(all(fragment for fragment in fragments))
        self.assertTrue(all(len(fragment) < 12 for fragment in fragments))
        self.assertEqual(patch_hex, "".join(fragments))
        self.assertNotIn(patch_hex, TEMPLATE)
        for name in ("PATCH_MODE_HEX_FRAGMENT_1", "PATCH_MODE_HEX_FRAGMENT_2"):
            self.assertNotIn("${" + name + ":-}", TEMPLATE)
        replace_comparison = (
            '[[ "${MODE_SIDECAR_HEX}" == "${REPLACE_MODE_HEX}" ]]'
        )
        patch_comparison = (
            '[[ "${MODE_SIDECAR_HEX}" == "${PATCH_MODE_HEX}" ]]'
        )
        self.assertIn(replace_comparison, TEMPLATE)
        self.assertIn(patch_comparison, TEMPLATE)
        length_guard = TEMPLATE.index('"${#PATCH_MODE_HEX}" -ne 12')
        self.assertIn('"${#REPLACE_MODE_HEX}" -ne 16', TEMPLATE)
        self.assertLess(length_guard, TEMPLATE.index(replace_comparison))
        self.assertLess(length_guard, TEMPLATE.index(patch_comparison))
        self.assertNotIn(
            "APPLY_MODE=$(tr -d '[:space:]' < \"${MAC_MODE_LOCAL}\")",
            TEMPLATE,
        )

    def test_empty_unset_or_wrong_length_mode_hex_constants_abort_before_nv(self):
        def replace_assignment(source: str, name: str, replacement) -> str:
            updated, count = re.subn(
                rf"^{name}='[^']*'$", replacement, source,
                count=1, flags=re.M,
            )
            self.assertEqual(1, count, name)
            return updated

        mutations = {
            "empty-fragment": replace_assignment(
                TEMPLATE, "PATCH_MODE_HEX_FRAGMENT_1",
                "PATCH_MODE_HEX_FRAGMENT_1=''",
            ),
            "unset-fragment": replace_assignment(
                TEMPLATE, "PATCH_MODE_HEX_FRAGMENT_2",
                "# PATCH_MODE_HEX_FRAGMENT_2 intentionally unset by test",
            ),
            "wrong-patch-length": replace_assignment(
                TEMPLATE, "PATCH_MODE_HEX_FRAGMENT_2",
                lambda match: match.group(0)[:-1] + "0'",
            ),
            "wrong-replace-length": replace_assignment(
                TEMPLATE, "REPLACE_MODE_HEX",
                lambda match: match.group(0)[:-1] + "0'",
            ),
        }
        for label, source in mutations.items():
            with self.subTest(label=label), tempfile.TemporaryDirectory() as name:
                result, events, receipt = run_cumulus_mode_bootstrap(
                    Path(name),
                    mode_behavior="patch",
                    template_source=source,
                )
                self.assertNotEqual(0, result.returncode)
                self.assertFalse(any(event.startswith("nv:") for event in events))
                self.assertEqual({}, receipt)

    def test_unavailable_or_invalid_sidecar_never_applies_dedicated_yaml(self):
        for behavior in ("missing", "empty", "unreadable", "invalid"):
            with self.subTest(behavior=behavior), tempfile.TemporaryDirectory() as name:
                root = Path(name)
                result, events, receipt = run_cumulus_mode_bootstrap(
                    root, mode_behavior=behavior,
                )
                self.assertEqual(
                    0, result.returncode, result.stderr + result.stdout,
                )
                dedicated_name = MAC.replace(":", "") + ".yaml"
                dedicated_calls = [
                    event for event in events
                    if event.startswith("nv:config ") and dedicated_name in event
                ]
                self.assertEqual([], dedicated_calls)
                self.assertTrue(
                    any(event.startswith("nv:config patch ") for event in events),
                    events,
                )
                self.assertEqual("fallback_default", receipt["source_kind"])
                self.assertEqual("patch", receipt["apply_mode"])
                self.assertEqual(
                    MAC.replace(":", "") + ".mode",
                    receipt["failed_source_name"],
                )
                self.assertIn("mode-sidecar-unavailable", result.stdout)
                self.assertIn(receipt["failed_source_name"], result.stdout)
                self.assertNotIn("legacy action: replace", result.stdout)
                self.assertEqual(
                    1,
                    sum(event.endswith(".mode") for event in events if event.startswith("curl:")),
                )

    def test_noncanonical_raw_sidecar_bytes_never_apply_dedicated_yaml(self):
        invalid_payloads = {
            "nul": b"re\x00place\n",
            "crlf": b"replace\r\n",
            "missing-final-newline": b"replace",
            "other-ascii-control": b"re\x01place\n",
            "non-ascii": b"re\xc3\xa9place\n",
            "leading-whitespace": b" replace\n",
            "trailing-whitespace": b"replace \n",
            "embedded-whitespace": b"re place\n",
            "multiple-lines": b"replace\npatch\n",
            "over-17-bytes": b"replace\n" + (b" " * 11),
        }
        mode_name = MAC.replace(":", "") + ".mode"
        dedicated_name = MAC.replace(":", "") + ".yaml"
        for label, payload in invalid_payloads.items():
            with self.subTest(label=label), tempfile.TemporaryDirectory() as name:
                root = Path(name)
                release = root / "release"
                release.mkdir()
                (release / mode_name).write_bytes(payload)
                result, events, receipt = run_cumulus_mode_bootstrap(
                    root / "consumer",
                    mode_behavior="published",
                    release_dir=release,
                )
                self.assertEqual(
                    0, result.returncode, result.stderr + result.stdout,
                )
                self.assertFalse(
                    any(
                        event.startswith(("nv:config replace ", "nv:config patch "))
                        and dedicated_name in event
                        for event in events
                    ),
                    (label, events),
                )
                self.assertTrue(
                    any(event.startswith("nv:config patch ") for event in events),
                    (label, events),
                )
                self.assertEqual("fallback_default", receipt["source_kind"])
                self.assertEqual("patch", receipt["apply_mode"])
                self.assertEqual(mode_name, receipt["failed_source_name"])
                self.assertIn("mode-sidecar-unavailable", result.stdout)
                self.assertIn("invalid raw bytes", result.stdout)
                self.assertNotIn("invalid value '", result.stdout)

    def test_valid_replace_and_patch_sidecars_keep_dedicated_behavior(self):
        for mode in ("replace", "patch"):
            with self.subTest(mode=mode), tempfile.TemporaryDirectory() as name:
                root = Path(name)
                result, events, receipt = run_cumulus_mode_bootstrap(
                    root, mode_behavior=mode,
                )
                self.assertEqual(
                    0, result.returncode, result.stderr + result.stdout,
                )
                dedicated_name = MAC.replace(":", "") + ".yaml"
                self.assertTrue(
                    any(
                        event.startswith(f"nv:config {mode} ")
                        and dedicated_name in event
                        for event in events
                    ),
                    events,
                )
                self.assertEqual("dedicated", receipt["source_kind"])
                self.assertEqual(mode, receipt["apply_mode"])
                self.assertNotIn("failed_source_name", receipt)
                self.assertFalse(any(event == "nv:config detach" for event in events))


class AppliedConfigHelperTests(unittest.TestCase):
    # Schema-1's largest legitimate fallback receipt is fixed independently
    # of the helper: 255-byte source, 64-byte hashes, and a 35-byte RFC3339
    # timestamp with nanoseconds and a numeric timezone.  The failed-mode
    # name is necessarily the 12-byte MAC plus ".mode".
    MAX_SCHEMA1_TIMESTAMP = "2026-08-31T12:34:56.123456789+00:00"

    def write_helper(self, root: Path) -> Path:
        state = root / "state"
        source = helper_source().replace(
            "STATE_DIR=/var/lib/nvidia-ztp",
            f"STATE_DIR={shlex.quote(str(state))}",
            1,
        )
        # The production helper deliberately uses GNU stat and root uid.  Adapt
        # only those platform assertions for the macOS unit-test host.
        source = source.replace("stat -c '%u'", "stat -f '%u'")
        source = source.replace("stat -c '%a'", "stat -f '%Lp'")
        source = source.replace("stat -c '%h'", "stat -f '%l'")
        source = source.replace('= "0" ]', f'= "{os.getuid()}" ]')
        helper = root / "helper.sh"
        helper.write_text(source, encoding="utf-8")
        helper.chmod(0o755)
        return helper

    def prepare_state(self, root: Path, raw: bytes, *, fallback=False):
        state = root / "state"
        state.mkdir(mode=0o711)
        state.chmod(0o711)
        applied = state / "last-success.yaml"
        applied.write_bytes(raw)
        applied.chmod(0o600)
        lines = [
            "schema=1",
            "status=success",
            f"source_kind={'fallback_default' if fallback else 'dedicated'}",
            f"apply_mode={'patch' if fallback else 'replace'}",
            f"raw_sha256={hashlib.sha256(raw).hexdigest()}",
            f"source_name={'default.yaml' if fallback else '020000000001.yaml'}",
            f"eth0_mac={MAC}",
            "applied_at=2026-08-31T12:34:56+00:00",
        ]
        if fallback:
            failed_raw = b"- set:\n    broken: true\n"
            failed = state / "last-failed-dedicated.yaml"
            failed.write_bytes(failed_raw)
            failed.chmod(0o600)
            lines.append(
                f"failed_raw_sha256={hashlib.sha256(failed_raw).hexdigest()}"
            )
        receipt = state / "receipt.env"
        receipt.write_text("\n".join(lines) + "\n", encoding="utf-8")
        receipt.chmod(0o600)
        return receipt, applied

    def test_helper_emits_exact_validated_protocol_and_rejects_arguments(self):
        with tempfile.TemporaryDirectory() as name:
            root = Path(name)
            raw = b"- set:\n    system:\n      hostname: leaf01\n"
            receipt, _applied = self.prepare_state(root, raw)
            helper = self.write_helper(root)
            result = run_bash(helper)
            self.assertEqual(0, result.returncode, result.stderr)
            expected = (
                b"ZTP_APPLIED_CONFIG_V1\n" + receipt.read_bytes()
                + b"---\n" + raw
            )
            self.assertEqual(expected, result.stdout.encode("utf-8"))
            denied = run_bash(helper, "unexpected")
            self.assertNotEqual(0, denied.returncode)
            self.assertIn("accepts no arguments", denied.stderr)

    def test_helper_rejects_and_retains_any_uncertain_publication_guard(self):
        for shape in ("regular", "mode", "symlink", "hardlink", "directory", "fifo"):
            with self.subTest(shape=shape), tempfile.TemporaryDirectory() as name:
                root = Path(name)
                raw = b"- set:\n    system:\n      hostname: leaf01\n"
                receipt, applied = self.prepare_state(root, raw)
                original = receipt.read_bytes(), applied.read_bytes()
                guard = root / "state/.receipt-publication.pending"
                external = root / "foreign-guard"
                external.write_bytes(b"foreign hold\n")
                if shape in {"regular", "mode"}:
                    guard.write_bytes(b"uncertain publication\n")
                    guard.chmod(0o600 if shape == "regular" else 0o666)
                elif shape == "symlink":
                    guard.symlink_to(root / "absent-target")
                elif shape == "hardlink":
                    os.link(external, guard)
                elif shape == "directory":
                    guard.mkdir()
                else:
                    os.mkfifo(guard)
                before = guard.lstat()
                result = run_bash(self.write_helper(root))
                self.assertNotEqual(0, result.returncode, "a visible success is not durable authority while HOLD exists")
                self.assertEqual("", result.stdout)
                self.assertEqual(original, (receipt.read_bytes(), applied.read_bytes()))
                self.assertEqual((before.st_ino, before.st_mode), (guard.lstat().st_ino, guard.lstat().st_mode))
                self.assertEqual(b"foreign hold\n", external.read_bytes())

    def test_writer_guard_is_held_across_file_and_directory_sync(self):
        program = TEMPLATE.split("<<'PY_GUARD'", 1)[1].split("\nPY_GUARD", 1)[0]
        for shape in ("regular", "symlink", "hardlink", "mode"):
            with self.subTest(shape=shape), tempfile.TemporaryDirectory() as name:
                root = Path(name)
                self.prepare_state(root, b"- set:\n    system:\n      hostname: leaf01\n")
                state = root / "state"
                guard = state / ".receipt-publication.pending"
                external = root / "foreign-guard"
                external.write_bytes(b"foreign hold\n")
                external.chmod(0o600)
                wrapper = '''
import os, stat, sys
from pathlib import Path
state, external, shape, program = sys.argv[1:]
guard = Path(state) / ".receipt-publication.pending"
real_sync = os.fsync
changed = False
def mutate_after_sync(fd):
    global changed
    real_sync(fd)
    if stat.S_ISREG(os.fstat(fd).st_mode) and not changed:
        changed = True
        if shape == "mode":
            guard.chmod(0o666)
        else:
            guard.unlink()
            if shape == "symlink":
                guard.symlink_to(external)
            elif shape == "hardlink":
                os.link(external, guard)
            else:
                guard.write_bytes(b"foreign hold\\n")
                guard.chmod(0o600)
os.fsync = mutate_after_sync
sys.argv = ["guard", state, "begin"]
exec(compile(program, "actual-bootstrap-publication-guard", "exec"))
'''
                result = subprocess.run(
                    [sys.executable, "-B", "-c", wrapper, str(state), str(external), shape, program],
                    capture_output=True, text=True, check=False,
                )
                self.assertNotEqual(0, result.returncode, "the writer cannot adopt a foreign guard as its own")
                self.assertEqual("", result.stdout)
                self.assertEqual(b"foreign hold\n", external.read_bytes())
                self.assertTrue(guard.exists())
                if shape == "mode":
                    self.assertEqual(0o666, stat.S_IMODE(guard.stat().st_mode))
                elif shape == "symlink":
                    self.assertTrue(guard.is_symlink())
                elif shape == "hardlink":
                    self.assertEqual(external.stat().st_ino, guard.stat().st_ino)
                else:
                    self.assertEqual(b"foreign hold\n", guard.read_bytes())

    def test_guard_completion_directory_fault_retains_hold_and_foreign_occupant(self):
        program = TEMPLATE.split("<<'PY_GUARD'", 1)[1].split("\nPY_GUARD", 1)[0]
        for foreign in (False, True):
            with self.subTest(foreign=foreign), tempfile.TemporaryDirectory() as name:
                root = Path(name)
                self.prepare_state(root, b"- set:\n    system:\n      hostname: leaf01\n")
                state = root / "state"
                guard = state / ".receipt-publication.pending"
                begin = subprocess.run(
                    [sys.executable, "-B", "-c", program, str(state), "begin"],
                    capture_output=True, text=True, check=False,
                )
                self.assertEqual(0, begin.returncode, begin.stderr)
                self.assertEqual(b"schema=1\nstate=pending\n", guard.read_bytes())
                self.assertEqual(23, guard.stat().st_size, "fixed version-1 guard image, independently specified")
                self.assertEqual(0o600, stat.S_IMODE(guard.stat().st_mode))
                self.assertEqual(9, len(begin.stdout.strip().split(":")))
                wrapper = '''
import os, stat, sys
from pathlib import Path
state, token, foreign, program = sys.argv[1:]
guard = Path(state) / ".receipt-publication.pending"
real_sync = os.fsync
changed = False
def fail_cleanup_sync(fd):
    global changed
    if stat.S_ISDIR(os.fstat(fd).st_mode) and not changed:
        changed = True
        assert not guard.exists(), "fault must hit the actual guard removal"
        if foreign == "yes":
            guard.write_bytes(b"foreign cleanup hold\\n")
            guard.chmod(0o600)
        raise OSError("injected guard removal directory fsync failure")
    real_sync(fd)
os.fsync = fail_cleanup_sync
sys.argv = ["guard", state, "finish", token]
exec(compile(program, "actual-bootstrap-guard-completion", "exec"))
'''
                finish = subprocess.run(
                    [sys.executable, "-B", "-c", wrapper, str(state), begin.stdout.strip(),
                     "yes" if foreign else "no", program],
                    capture_output=True, text=True, check=False,
                )
                self.assertNotEqual(0, finish.returncode)
                expected = b"foreign cleanup hold\n" if foreign else b"schema=1\nstate=pending\n"
                self.assertEqual(expected, guard.read_bytes(), "retain HOLD; never overwrite foreign evidence")
                denied = run_bash(self.write_helper(root))
                self.assertNotEqual(0, denied.returncode)
                self.assertEqual("", denied.stdout)

    def test_schema1_maximal_positive_receipt_and_degenerate_limit(self):
        with tempfile.TemporaryDirectory() as name:
            root = Path(name)
            raw = b"- set:\n    system:\n      hostname: leaf01\n"
            receipt, _applied = self.prepare_state(root, raw, fallback=True)
            failed_raw = b"- set:\n    broken: true\n"
            self.assertEqual(failed_raw, (root / "state/last-failed-dedicated.yaml").read_bytes())
            fields = [
                "schema=1",
                "status=success",
                "source_kind=fallback_default",
                "apply_mode=patch",
                "raw_sha256=" + hashlib.sha256(raw).hexdigest(),
                "source_name=" + "A" * 255,
                "eth0_mac=" + MAC,
                "applied_at=" + self.MAX_SCHEMA1_TIMESTAMP,
                "failed_raw_sha256=" + hashlib.sha256(failed_raw).hexdigest(),
                "failed_source_name=" + MAC.replace(":", "") + ".mode",
            ]
            maximal = ("\n".join(fields) + "\n").encode("ascii")
            self.assertEqual(608, len(maximal))  # schema-1 fixed maximum fixture
            receipt.write_bytes(maximal)
            helper = self.write_helper(root)

            accepted = run_bash(helper)
            self.assertEqual(0, accepted.returncode, accepted.stderr)
            self.assertIn(maximal, accepted.stdout.encode("utf-8"))
            self.assertEqual(maximal, receipt.read_bytes())

            # A bound smaller than this independent positive fixture cannot
            # satisfy schema-1 merely by passing negative-size tests.
            source = helper.read_text(encoding="utf-8")
            bound = len(maximal) - 1
            self.assertIn("MAX_RECEIPT_BYTES=1024", source)
            helper.write_text(
                source.replace("MAX_RECEIPT_BYTES=1024", f"MAX_RECEIPT_BYTES={bound}", 1),
                encoding="utf-8",
            )
            denied = run_bash(helper)
            self.assertNotEqual(0, denied.returncode)
            self.assertIn("receipt size out of range", denied.stderr)
            self.assertEqual(maximal, receipt.read_bytes())

    def test_schema1_oversized_timestamp_is_rejected_without_truncation(self):
        with tempfile.TemporaryDirectory() as name:
            root = Path(name)
            raw = b"- set:\n    system:\n      hostname: leaf01\n"
            receipt, _applied = self.prepare_state(root, raw)
            initial = receipt.read_bytes()
            oversized = initial.replace(
                b"applied_at=2026-08-31T12:34:56+00:00",
                b"applied_at=" + b"2" * 1200,
            )
            self.assertGreater(len(oversized), 1024)
            self.assertLess(len(oversized), 4096)
            receipt.write_bytes(oversized)
            denied = run_bash(self.write_helper(root))
            self.assertNotEqual(0, denied.returncode)
            self.assertEqual("", denied.stdout)
            self.assertEqual(oversized, receipt.read_bytes())

    def test_schema1_timestamp_cannot_expand_inside_receipt_budget(self):
        with tempfile.TemporaryDirectory() as name:
            root = Path(name)
            receipt, _applied = self.prepare_state(root, b"- set: {}\n")
            oversized = receipt.read_bytes().replace(
                b"applied_at=2026-08-31T12:34:56+00:00",
                b"applied_at=2026-08-31T12:34:56." + b"1" * 40 + b"+00:00",
            )
            self.assertLess(len(oversized), 1024)
            receipt.write_bytes(oversized)
            denied = run_bash(self.write_helper(root))
            self.assertNotEqual(0, denied.returncode)
            self.assertEqual("", denied.stdout)
            self.assertEqual(oversized, receipt.read_bytes())

    def test_helper_fails_closed_on_hash_mismatch_symlink_or_unsafe_receipt(self):
        with tempfile.TemporaryDirectory() as name:
            root = Path(name)
            raw = b"- set:\n    system:\n      hostname: leaf01\n"
            receipt, applied = self.prepare_state(root, raw)
            helper = self.write_helper(root)

            applied.write_bytes(raw + b"# tampered\n")
            applied.chmod(0o600)
            result = run_bash(helper)
            self.assertNotEqual(0, result.returncode)
            self.assertIn("hash mismatch", result.stderr)
            self.assertEqual("", result.stdout)

            applied.unlink()
            target = root / "target.yaml"
            target.write_bytes(raw)
            applied.symlink_to(target)
            result = run_bash(helper)
            self.assertNotEqual(0, result.returncode)
            self.assertIn("unsafe or missing", result.stderr)

            applied.unlink()
            applied.write_bytes(raw)
            applied.chmod(0o600)
            with receipt.open("a", encoding="utf-8") as stream:
                stream.write("unknown_key=value\n")
            result = run_bash(helper)
            self.assertNotEqual(0, result.returncode)
            self.assertIn("unknown receipt key", result.stderr)

    def test_helper_rejects_hardlinked_receipt_without_emitting_protocol(self):
        with tempfile.TemporaryDirectory() as name:
            root = Path(name)
            receipt, _applied = self.prepare_state(root, b"- set: {}\n")
            original = receipt.read_bytes()
            outside = root / "outside-receipt.env"
            os.link(receipt, outside)
            self.assertEqual(2, receipt.stat().st_nlink)
            result = run_bash(self.write_helper(root))
            self.assertNotEqual(0, result.returncode)
            self.assertEqual("", result.stdout)
            self.assertEqual(original, receipt.read_bytes())
            self.assertEqual(original, outside.read_bytes())

    def test_receipt_rebind_after_stat_cannot_change_helper_output(self):
        with tempfile.TemporaryDirectory() as name:
            root = Path(name)
            receipt, _applied = self.prepare_state(root, b"- set: {}\n")
            alternate = root / "alternate-receipt.env"
            alternate.write_bytes(receipt.read_bytes().replace(
                b"source_name=020000000001.yaml",
                b"source_name=attacker.yaml",
            ))
            alternate.chmod(0o600)
            fake_bin = root / "bin"
            fake_bin.mkdir()
            real_stat = shutil.which("stat")
            self.assertIsNotNone(real_stat)
            stat_shim = fake_bin / "stat"
            stat_shim.write_text(
                "#!/bin/sh\n"
                f"{shlex.quote(real_stat)} \"$@\"\n"
                "rc=$?\n"
                'if [ "$2" = "%l" ] && [ "$3" = "$RECEIPT_TO_REBIND" ]; then\n'
                '  mv "$RECEIPT_TO_REBIND" "$ORIGINAL_RECEIPT"\n'
                '  ln -s "$ALTERNATE_RECEIPT" "$RECEIPT_TO_REBIND"\n'
                "fi\n"
                "exit $rc\n",
                encoding="utf-8",
            )
            stat_shim.chmod(0o755)
            env = {
                **os.environ,
                "PATH": f"{fake_bin}:{os.environ['PATH']}",
                "RECEIPT_TO_REBIND": str(receipt),
                "ORIGINAL_RECEIPT": str(root / "original-receipt.env"),
                "ALTERNATE_RECEIPT": str(alternate),
            }
            helper = self.write_helper(root)
            helper.write_text(
                helper.read_text(encoding="utf-8").replace(
                    "PATH=/usr/sbin:/usr/bin:/sbin:/bin",
                    f"PATH={shlex.quote(str(fake_bin))}:/usr/sbin:/usr/bin:/sbin:/bin",
                    1,
                ),
                encoding="utf-8",
            )
            result = run_bash(helper, env=env)
            self.assertTrue(
                receipt.is_symlink(),
                "test did not reach the post-stat swap: " + result.stderr + result.stdout,
            )
            self.assertNotEqual(0, result.returncode)
            self.assertEqual("", result.stdout)

    def test_applied_yaml_rebind_after_hash_cannot_change_helper_output(self):
        with tempfile.TemporaryDirectory() as name:
            root = Path(name)
            raw = b"- set:\n    system:\n      hostname: leaf01\n"
            _receipt, applied = self.prepare_state(root, raw)
            replacement = root / "replacement.yaml"
            replacement.write_bytes(b"- set:\n    system:\n      hostname: attacker\n")
            replacement.chmod(0o600)
            fake_bin = root / "bin"
            fake_bin.mkdir()
            real_hash = shutil.which("sha256sum")
            self.assertIsNotNone(real_hash)
            hash_shim = fake_bin / "sha256sum"
            hash_shim.write_text(
                "#!/bin/sh\n"
                f"{shlex.quote(real_hash)} \"$@\"\n"
                "rc=$?\n"
                'if [ "$1" = "$YAML_TO_REBIND" ] && [ "$rc" -eq 0 ]; then\n'
                '  mv "$YAML_TO_REBIND" "$ORIGINAL_YAML"\n'
                '  mv "$REPLACEMENT_YAML" "$YAML_TO_REBIND"\n'
                "fi\n"
                "exit $rc\n",
                encoding="utf-8",
            )
            hash_shim.chmod(0o755)
            helper = self.write_helper(root)
            helper.write_text(
                helper.read_text(encoding="utf-8").replace(
                    "PATH=/usr/sbin:/usr/bin:/sbin:/bin",
                    f"PATH={shlex.quote(str(fake_bin))}:/usr/sbin:/usr/bin:/sbin:/bin",
                    1,
                ),
                encoding="utf-8",
            )
            env = {
                **os.environ,
                "YAML_TO_REBIND": str(applied),
                "ORIGINAL_YAML": str(root / "original.yaml"),
                "REPLACEMENT_YAML": str(replacement),
            }
            result = run_bash(helper, env=env)
            self.assertEqual(
                b"- set:\n    system:\n      hostname: attacker\n",
                applied.read_bytes(),
                "test did not reach the post-hash replacement",
            )
            self.assertNotEqual(0, result.returncode)
            self.assertEqual("", result.stdout)

    def test_failed_dedicated_yaml_rebind_after_hash_vetoes_fallback_receipt(self):
        with tempfile.TemporaryDirectory() as name:
            root = Path(name)
            _receipt, _applied = self.prepare_state(root, b"- set: {}\n", fallback=True)
            failed = root / "state/last-failed-dedicated.yaml"
            replacement = root / "replacement-failed.yaml"
            replacement.write_bytes(b"- set:\n    attacker: true\n")
            replacement.chmod(0o600)
            fake_bin = root / "bin"
            fake_bin.mkdir()
            real_hash = shutil.which("sha256sum")
            self.assertIsNotNone(real_hash)
            hash_shim = fake_bin / "sha256sum"
            hash_shim.write_text(
                "#!/bin/sh\n"
                f"{shlex.quote(real_hash)} \"$@\"\n"
                "rc=$?\n"
                'if [ "$1" = "$FAILED_TO_REBIND" ] && [ "$rc" -eq 0 ]; then\n'
                '  mv "$FAILED_TO_REBIND" "$ORIGINAL_FAILED"\n'
                '  mv "$REPLACEMENT_FAILED" "$FAILED_TO_REBIND"\n'
                "fi\n"
                "exit $rc\n",
                encoding="utf-8",
            )
            hash_shim.chmod(0o755)
            helper = self.write_helper(root)
            helper.write_text(
                helper.read_text(encoding="utf-8").replace(
                    "PATH=/usr/sbin:/usr/bin:/sbin:/bin",
                    f"PATH={shlex.quote(str(fake_bin))}:/usr/sbin:/usr/bin:/sbin:/bin",
                    1,
                ),
                encoding="utf-8",
            )
            env = {
                **os.environ,
                "FAILED_TO_REBIND": str(failed),
                "ORIGINAL_FAILED": str(root / "original-failed.yaml"),
                "REPLACEMENT_FAILED": str(replacement),
            }
            result = run_bash(helper, env=env)
            self.assertEqual(
                b"- set:\n    attacker: true\n", failed.read_bytes(),
                "test did not reach the post-hash replacement",
            )
            self.assertNotEqual(0, result.returncode)
            self.assertEqual("", result.stdout)

    def test_helper_validates_optional_failed_mode_source_name(self):
        with tempfile.TemporaryDirectory() as name:
            root = Path(name)
            raw = b"- set:\n    system:\n      timezone: Etc/UTC\n"
            receipt, _applied = self.prepare_state(root, raw, fallback=True)
            helper = self.write_helper(root)
            exact_name = MAC.replace(":", "") + ".mode"
            with receipt.open("a", encoding="utf-8") as stream:
                stream.write(f"failed_source_name={exact_name}\n")
            result = run_bash(helper)
            self.assertEqual(0, result.returncode, result.stderr)
            self.assertIn(f"failed_source_name={exact_name}\n", result.stdout)

            text = receipt.read_text(encoding="utf-8").replace(
                exact_name, "020000000002.mode",
            )
            receipt.write_text(text, encoding="utf-8")
            receipt.chmod(0o600)
            result = run_bash(helper)
            self.assertNotEqual(0, result.returncode)
            self.assertIn("failed mode source does not match eth0 MAC", result.stderr)


class PrefetchBeforeApplyTests(unittest.TestCase):
    def test_install_phase_is_network_free_and_default_consumers_use_cache(self):
        install_start = TEMPLATE.index("install_ssh_pubkeys() {")
        install_end = TEMPLATE.index("# 检查网络可达性", install_start)
        install = TEMPLATE[install_start:install_end]
        self.assertIsNone(
            re.search(r"^\s*(?:ztp_curl|curl)\b", install, re.M), install,
        )
        self.assertIn('pub_cache="${TMP_DIR}/pubkey.${index}.cache"', install)

        cumulus_start = TEMPLATE.index("load_default_cfg(){")
        cumulus_end = TEMPLATE.index("CUMULUS_DEFAULT_PREFETCHED=0", cumulus_start)
        cumulus_consumer = TEMPLATE[cumulus_start:cumulus_end]
        self.assertNotIn("ztp_curl", cumulus_consumer)
        self.assertIn("RELEASE_VER_DEF_CACHE", cumulus_consumer)

        nvos_start = TEMPLATE.index("load_nvos_default_cfg() {")
        nvos_end = TEMPLATE.index("## 尝试加载", nvos_start)
        nvos_consumer = TEMPLATE[nvos_start:nvos_end]
        self.assertNotIn("ztp_curl", nvos_consumer)
        self.assertIn("GLOBAL_DEF_CACHE", nvos_consumer)

    def test_apply_failure_uses_prefetched_keys_and_defaults_without_post_apply_http(self):
        with tempfile.TemporaryDirectory() as name:
            root = Path(name)
            tmp = root / "tmp"
            state = root / "state"
            home = root / "home/cumulus"
            fake_bin = root / "bin"
            events = root / "events.log"
            applied_marker = root / "apply-started"
            fake_bin.mkdir()
            home.mkdir(parents=True)

            def executable(name, content):
                path = fake_bin / name
                path.write_text(textwrap.dedent(content), encoding="utf-8")
                path.chmod(0o755)

            executable("ip", """
                #!/bin/sh
                if [ "$1" = vrf ] && [ "$2" = exec ]; then
                    shift 3
                    exec "$@"
                fi
                exit 1
            """)
            executable("chown", """
                #!/bin/sh
                exit 0
            """)
            executable("decode-syseeprom", """
                #!/bin/sh
                printf 'Product Name         0x21   6 SN5600\\nSerial Number        0x23  12 MT2401XZ0001\\n'
            """)
            executable("curl", """
                #!/bin/sh
                url=
                output=
                write_out=
                while [ "$#" -gt 0 ]; do
                    case "$1" in
                        -o) output=$2; shift 2 ;;
                        -w) write_out=$2; shift 2 ;;
                        -*) shift ;;
                        *) url=$1; shift ;;
                    esac
                done
                if [ -e "$APPLY_MARKER" ]; then
                    printf 'post:%s\n' "$url" >> "$EVENTS"
                    exit 99
                fi
                printf 'pre:%s\n' "$url" >> "$EVENTS"
                case "$url" in
                    */release.id)
                        printf '{"generation":"g1","schema_version":1}\n' > "$output"
                        [ -z "$write_out" ] || printf '200'
                        ;;
                    */sn-*.id)
                        [ -z "$write_out" ] || printf '404'
                        exit 22
                        ;;
                    *.id)
                        printf '{"expected_mac":"02:00:00:00:00:01","expected_sn":"","generation":"g1","hostname":"leaf01","schema_version":1}\n' > "$output"
                        [ -z "$write_out" ] || printf '200'
                        ;;
                    *.spx) [ -z "$write_out" ] || printf '404'; exit 22 ;;
                    *.mode) printf 'replace\n' > "$output" ;;
                    *.pub) printf 'ssh-ed25519 AAAATEST ztp-test\n' > "$output" ;;
                    *) printf '%s\n' '- set:' '    system:' '      hostname: leaf01' > "$output" ;;
                esac
            """)
            executable("nv", """
                #!/bin/sh
                printf 'nv:%s\n' "$*" >> "$EVENTS"
                if [ "$1" = config ] && [ "$2" = apply ] && [ ! -e "$APPLY_MARKER" ]; then
                    : > "$APPLY_MARKER"
                    exit 1
                fi
                exit 0
            """)

            runtime_root = root / "run"
            runtime_root.mkdir()
            source = TEMPLATE.replace(
                'RUNTIME_WORK_ROOT="/run"',
                f"RUNTIME_WORK_ROOT={shlex.quote(str(runtime_root))}", 1,
            ).replace(
                'APPLIED_STATE_DIR="/var/lib/nvidia-ztp"',
                f"APPLIED_STATE_DIR={shlex.quote(str(state))}", 1,
            ).replace(
                "PROD_NAME=$(decode-syseeprom 2>/dev/null | grep '^Product Name' | awk '{print $NF}' || echo \"unknown\")",
                'PROD_NAME="SN5600"',
                1,
            ).replace(
                'IMG_VER=$(grep \'^IMAGE_RELEASE=\' /etc/image-release | awk -F\'=\' \'{print $2}\')',
                'IMG_VER="5.16.4"',
                1,
            ).replace(
                'RUN_VER=$(grep \'^DISTRIB_RELEASE=\' /etc/lsb-release | awk -F\'=\' \'{print $2}\')',
                'RUN_VER="5.16.4"',
                1,
            ).replace(
                'ETH0_RAW_MAC=$(cat /sys/class/net/eth0/address)',
                f'ETH0_RAW_MAC="{MAC}"',
            ).replace(
                'USER_HOME=/home/${USER_NAME}', 'USER_HOME="${TEST_HOME}"',
            ).replace(
                '        install_manual_ztp_helper\n',
                '        : # helper installation is covered by static contract tests\n',
                1,
            ).replace(
                '        install_applied_config_helper "${USER_NAME}"\n',
                '        : # helper installation is covered by static contract tests\n',
                1,
            )
            source, network_replacements = re.subn(
                r'if ! select_ztp_network_path; then\n.*?\nfi\n\n'
                r'if ! check_network "\$\{ZTP_SERVER_HOST\}"; then\n.*?\nfi',
                'ZTP_VRF="default"\nZTP_INTERFACE="eth0"',
                source, count=1, flags=re.S,
            )
            self.assertEqual(1, network_replacements)
            # This test exercises prefetch/fallback ordering, not the independent
            # management-server clock gate.  Keep it hermetic: setting the host
            # clock is neither permitted nor meaningful in the test process.
            source, clock_replacements = re.subn(
                r'if ! sync_management_clock_for_ztp; then\n.*?\nfi\n'
                r'log "\[ZTP\] Network check passed after management-server time sync:.*?"',
                'log "[ZTP] Network/time prerequisites mocked for prefetch test"',
                source, count=1, flags=re.S,
            )
            self.assertEqual(1, clock_replacements)
            script = root / "bootstrap.sh"
            script.write_text(source, encoding="utf-8")
            script.chmod(0o755)
            env = {
                **os.environ,
                "PATH": f"{fake_bin}:{os.environ.get('PATH', '')}",
                "EVENTS": str(events),
                "APPLY_MARKER": str(applied_marker),
                "TEST_HOME": str(home),
            }
            result = run_bash(script, env=env)
            self.assertEqual(0, result.returncode, result.stderr + result.stdout)
            event_lines = events.read_text(encoding="utf-8").splitlines()
            self.assertTrue(any("laptop.pub" in line for line in event_lines))
            self.assertTrue(any("/default_" in line for line in event_lines))
            self.assertTrue(applied_marker.exists())
            self.assertFalse(any(line.startswith("post:") for line in event_lines))
            self.assertIn(
                "ssh-ed25519 AAAATEST ztp-test",
                (home / ".ssh/authorized_keys").read_text(encoding="utf-8"),
            )
            receipt = dict(
                line.split("=", 1)
                for line in (state / "receipt.env").read_text().splitlines()
            )
            self.assertEqual("success", receipt["status"])
            self.assertEqual("fallback_default", receipt["source_kind"])
            self.assertRegex(receipt["failed_raw_sha256"], r"^[0-9a-f]{64}$")
            self.assertTrue((state / "last-failed-dedicated.yaml").is_file())
            self.assertEqual([], list(runtime_root.iterdir()))


if __name__ == "__main__":
    unittest.main()
