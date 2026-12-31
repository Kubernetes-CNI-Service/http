#!/usr/bin/env python3
"""v3.1.25 (`WT-25-1C`) tests for unified `Auto` scheduler, CAS & 4-tuple receipts, RAM auth, and RMA isolation.

Covers:
1. `switch-collection-control.cgi` <-> `auto_schedule_contract.py` constant literal parity,
   `admin` read-only `403`, `X-Requested-With`, Origin/Host CSRF guards, and `GET ?view=auto_schedule`
   redaction (`has_password`, `credential_version`, `auth_halted`, `halt_reason`; zero secrets on disk/wire).
2. Whole-batch atomic validation: `CONTENT_LENGTH > 16_384` -> `413`, `257 B` UTF-8 password or
   `\x00|\r|\n` -> `400` with zero partial writes, and independent ETH and SPX slots.
3. Context & CAS guards: cross-project / `activation_epoch` mismatch -> `409 active_project_changed`
   (both CGI primary and Worker pre-commit secondary checks), stale `expected_schedule_version` ->
   `409 schedule_version_conflict`.
4. 4-tuple `(project, scope, activation_epoch, request_id)` ack receipts (`200 OK` vs `202 Accepted`
   bounded `<= 1.5s`, idempotent replay, same `request_id` with different action/params/password -> `400`,
   256-entry bounded cache).
5. All 4 scheduler boundaries + retired dual continuous loop in `main()` + consumer `v2` role validation
   + legacy minute config (`10/30/60/90/240`) lossless migration & UTC-only persistence.
6. RAM credential version CAS (`V+1` not tripped by late `V` failure), `yaml-collect.py` intra-pool
   first-failure circuit breaker (`auth_failed` & `sudo_authentication_failed`), zero `""` empty-password
   probing (`credentials_required_after_restart`), non-empty valid UTF-8 (`0xff` rejected) `startup.yaml`
   receipts, pure-monitor updated identity consumption, and mid-flight RMA device swap result isolation.
"""

from __future__ import annotations

import ast
from concurrent.futures import ThreadPoolExecutor
import contextlib
import copy
import hashlib
import importlib.machinery
import importlib.util
import io
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
import unittest
from unittest import mock

import yaml

ROOT = Path(__file__).resolve().parents[1]
for _p in (ROOT, ROOT / "tools", ROOT / "monitor/tools"):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

from monitor.tools import auto_schedule_contract as asc  # noqa: E402
import tools.project_contract as project_contract  # noqa: E402


def _owned_tmp_dir() -> str | None:
    for env_name in ("HTTP_TEST_OWNED_ROOT", "TMPDIR"):
        val = os.environ.get(env_name, "").strip()
        if val and os.path.isdir(val):
            return val
    return None


def _load_script_module(name: str, path: Path):
    loader = importlib.machinery.SourceFileLoader(name, str(path))
    spec = importlib.util.spec_from_loader(name, loader)
    if spec is None or spec.loader is None:
        raise ImportError(f"cannot load module {name} from {path}")
    module = importlib.util.module_from_spec(spec)
    prev = sys.modules.get(name)
    sys.modules[name] = module
    try:
        spec.loader.exec_module(module)
    finally:
        if prev is None:
            sys.modules.pop(name, None)
        else:
            sys.modules[name] = prev
    return module


def _cgi_post_env(
    body_bytes: bytes,
    *,
    remote_user: str = "nvis",
    xrw: str | None = "SwitchCollectionControl",
    origin: str = "http://192.0.2.40",
    content_type: str = "application/json",
    content_length_override: int | None = None,
) -> dict[str, str]:
    env = {
        "REQUEST_METHOD": "POST",
        "CONTROL_REQUIRE_AUTH": "1",
        "AUTH_TYPE": "Basic",
        "REMOTE_USER": remote_user,
        "PATH_INFO": "",
        "SCRIPT_NAME": "/monitor/control/switch-collection",
        "SERVER_ADDR": "192.0.2.40",
        "SERVER_PORT": "80",
        "REQUEST_SCHEME": "http",
        "HTTPS": "off",
        "HTTP_HOST": "192.0.2.40",
        "HTTP_ORIGIN": origin,
        "HTTP_SEC_FETCH_SITE": "same-origin",
        "CONTENT_TYPE": content_type,
        "CONTENT_LENGTH": str(len(body_bytes) if content_length_override is None else content_length_override),
    }
    if xrw is not None:
        env["HTTP_X_REQUESTED_WITH"] = xrw
    return env


def _cgi_get_env(query: str = "view=auto_schedule", *, remote_user: str = "nvis") -> dict[str, str]:
    return {
        "REQUEST_METHOD": "GET",
        "QUERY_STRING": query,
        "CONTROL_REQUIRE_AUTH": "1",
        "AUTH_TYPE": "Basic",
        "REMOTE_USER": remote_user,
        "PATH_INFO": "",
        "SCRIPT_NAME": "/monitor/control/switch-collection",
    }


def _write_active_identity(status_dir: Path, project: str | None, scope: str | None = "prod", epoch: int = 1) -> None:
    status_dir.mkdir(parents=True, exist_ok=True)
    doc = {
        "schema_version": 1,
        "state": "unbound" if project is None else "active",
        "project": project,
        "scope": None if project is None else scope,
        "activation_epoch": epoch,
        "activated_at": "2026-12-25T00:00:00Z",
    }
    (status_dir / "active-identity.json").write_text(json.dumps(doc) + "\n", encoding="utf-8")


def _stage_pure_monitor_committed_project(
    base_dir: Path,
    project_name: str,
    csv_text: str,
    *,
    cleanup_cb=None,
) -> Path:
    """Create a real sealed pure-monitor committed project layout under `DAY0-Prepare/<project_name>`."""
    os.chmod(base_dir, 0o755)
    day0 = base_dir / "DAY0-Prepare"
    proj = day0 / project_name
    proj.mkdir(parents=True, mode=0o755)
    os.chmod(day0, 0o755)

    global_yaml = (
        "schema_version: 2\n"
        "common:\n"
        "  mgmt:\n"
        "    dhcp-server: {status: disabled, package: isc-dhcp-server}\n"
        "    ztp: {status: disabled, ztp_url_prefix: /ztp}\n"
        "    http: {status: enabled, address: 192.0.2.10, port: 8080, http_root: /srv/http-ztp, package: apache2}\n"
        "    issue-tracker: {status: disabled}\n"
        "  switch:\n"
        "    ber-threshold: 1.5E-12\n"
        "    system: {date-time: {timezone: Etc/UTC}}\n"
        "switches:\n"
        "- eth: {version: 5.16.4, system: {}}\n"
    )
    global_bytes = global_yaml.encode("utf-8")
    devices_bytes = csv_text.encode("utf-8")
    subnet_bytes = b"subnet,netmask,range_start,range_end,routers\n192.0.2.0,255.255.255.0,192.0.2.100,192.0.2.150,192.0.2.1\n"
    p2p_bytes = b"synthetic-p2p-seed\n"
    p2p_real_name = "Site_P2P_v1.0.xlsx"

    (proj / "01-global.yaml").write_bytes(global_bytes)
    (proj / "02-devices_config.csv").write_bytes(devices_bytes)
    (proj / "02-dhcp-subnet_config.csv").write_bytes(subnet_bytes)
    (proj / p2p_real_name).write_bytes(p2p_bytes)
    (proj / "p2p.xlsx").symlink_to(p2p_real_name)

    eth_rel_dir = proj / "99-output-eth/20261225_000000_combine"
    eth_rel_dir.mkdir(parents=True, mode=0o755)
    sw1_yaml = "- header:\n    model: VX\n- set:\n    system:\n      hostname: leaf01\n"
    sw2_yaml = "- header:\n    model: VX\n- set:\n    system:\n      hostname: leaf02\n"
    (eth_rel_dir / "leaf01.yaml").write_text(sw1_yaml, encoding="utf-8")
    (eth_rel_dir / "leaf02.yaml").write_text(sw2_yaml, encoding="utf-8")
    child_manifest = {
        "release_id": "cumulus-rel-001",
        "devices": [
            {
                "hostname": "leaf01",
                "type": "eth",
                "config": "leaf01.yaml",
                "config_sha256": hashlib.sha256(sw1_yaml.encode("utf-8")).hexdigest(),
            },
            {
                "hostname": "leaf02",
                "type": "eth",
                "config": "leaf02.yaml",
                "config_sha256": hashlib.sha256(sw2_yaml.encode("utf-8")).hexdigest(),
            },
        ],
    }
    child_manifest_bytes = (json.dumps(child_manifest, sort_keys=True) + "\n").encode("utf-8")
    marker_bytes = b"published\n"
    (eth_rel_dir / "release-manifest.json").write_bytes(child_manifest_bytes)
    (eth_rel_dir / ".published-complete").write_bytes(marker_bytes)
    (proj / "99-output-eth/latest").symlink_to("20261225_000000_combine")

    out_ztp = proj / "99-output-ztp"
    (out_ztp / "load-records").mkdir(parents=True, mode=0o755)
    (out_ztp / "load-records/current_success.json").write_text(
        json.dumps({"result": "committed_serving"}), encoding="utf-8",
    )

    p2p_sha = hashlib.sha256(p2p_bytes).hexdigest()
    basis = {
        "project": project_name,
        "deployment_scope": "prod",
        "switch_scope": "all",
        "dhcp_status": "disabled",
        "inputs": {
            "global": hashlib.sha256(global_bytes).hexdigest(),
            "devices": hashlib.sha256(devices_bytes).hexdigest(),
            "subnet": hashlib.sha256(subnet_bytes).hexdigest(),
            "p2p": p2p_sha,
        },
        "input_sources": {"p2p": {"path": p2p_real_name, "sha256": p2p_sha}},
        "components": {
            "cumulus": {
                "release_id": "cumulus-rel-001",
                "release_dir": "99-output-eth/20261225_000000_combine",
                "manifest_sha256": hashlib.sha256(child_manifest_bytes).hexdigest(),
                "published_marker_sha256": hashlib.sha256(marker_bytes).hexdigest(),
            },
        },
        "inventory": [
            {
                "hostname": "leaf01",
                "type": "eth",
                "sn": "OLD_SN_0001",
                "eth0_mac": "02:00:00:00:00:11",
                "eth1_mac": None,
            },
            {
                "hostname": "leaf02",
                "type": "eth",
                "sn": "KEEP_SN_0002",
                "eth0_mac": "02:00:00:00:00:12",
                "eth1_mac": None,
            },
        ],
    }
    rel_id = hashlib.sha256(
        json.dumps(basis, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()[:20]

    dom = project_contract.compute_global_yaml_domain_hashes(
        project_contract.safe_load_global_yaml(global_yaml)
    )
    parent = {
        "schema_version": 2,
        "release_id": rel_id,
        "generated_at": "2026-12-25T00:00:00+00:00",
        "validation": "passed",
        "ztp_delivery_sha256": dom["ztp_delivery_sha256"],
        "independent_ops_sha256": dom["independent_ops_sha256"],
        **basis,
    }
    parent_bytes = (json.dumps(parent, sort_keys=True) + "\n").encode("utf-8")
    gen_dir = out_ztp / "generations" / rel_id
    gen_inputs = gen_dir / "inputs"
    gen_inputs.mkdir(parents=True, mode=0o755)
    (gen_inputs / "global").write_bytes(global_bytes)
    (gen_inputs / "devices").write_bytes(devices_bytes)
    (out_ztp / "current-release.json").write_bytes(parent_bytes)
    (gen_dir / "current-release.json").write_bytes(parent_bytes)
    (out_ztp / "current").symlink_to(f"generations/{rel_id}")
    os.chmod(gen_inputs, 0o555)
    os.chmod(gen_dir, 0o555)

    if cleanup_cb is not None:
        def _unseal() -> None:
            for p in (gen_dir, gen_inputs):
                if p.exists():
                    try:
                        os.chmod(p, 0o755)
                    except OSError:
                        pass
        cleanup_cb(_unseal)

    ptr = day0 / "activate-project"
    if os.path.lexists(ptr):
        ptr.unlink()
    ptr.symlink_to(project_name)
    return proj


class V3125CgiContractAndCasTests(unittest.TestCase):
    """Tests for `monitor/switch-collection-control.cgi` <-> `switch-collection-worker.py` IPC, CAS, & receipts."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.cgi = _load_script_module("v3125_switch_cgi", ROOT / "monitor/switch-collection-control.cgi")
        cls.worker = _load_script_module("v3125_switch_worker", ROOT / "monitor/switch-collection-worker.py")

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(dir=_owned_tmp_dir(), prefix="v3125-cgi-")
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name).resolve()
        self.status_dir = self.root / "monitor/status"
        self.status_dir.mkdir(parents=True, mode=0o755)
        (self.root / "DAY0-Prepare/proj-a").mkdir(parents=True)
        (self.root / "DAY0-Prepare/proj-b").mkdir(parents=True)
        (self.root / "DAY0-Prepare/activate-project").symlink_to("proj-a")
        _write_active_identity(self.status_dir, "proj-a", "prod", 1)

        self.worker._AUTO_SCHEDULE_STATE = None
        self.worker._REQUEST_ACK_CACHE.clear()
        self.worker._ATTEMPT_OUTCOMES.clear()
        self.worker._LINK_RUN_SEQ = 0
        self.worker._clear_all_ram_passwords()

    def tearDown(self) -> None:
        self.worker.stop_ufm_slow_task(timeout=5.0)
        self.worker.join_lane_tasks(timeout=5.0)
        self.worker._clear_all_ram_passwords()
        self.worker._AUTO_SCHEDULE_STATE = None
        self.worker._REQUEST_ACK_CACHE.clear()
        self.worker._ATTEMPT_OUTCOMES.clear()

    def test_live_lane_progress_reaches_cgi_before_exit(self):
        worker, cgi = self.worker, self.cgi
        for backup in (False, True):
            area = "backup" if backup else "ethernet"
            lane = worker.BACKUP_LANE if backup else worker.COLLECTION_LANE
            status = self.status_dir / ("yaml-backup.status.json" if backup else "switch-collection.status.json")
            dest = self.root / ("ztp/backup" if backup else "ethernet/monitor")
            dest.mkdir(parents=True)
            log = self.status_dir / "yaml-backup.log" if backup else dest / "cronjob.log"
            getter = cgi.yaml_backup_status if backup else cgi.collection_status
            setter = worker.write_yaml_backup_status if backup else worker.write_status
            network = "eth" if backup else area
            doc = dict(network=network,phase="collect",planned=8,succeeded=3,failed_count=1)
            line = "[HTTP_ZTP_PROGRESS] " + json.dumps(doc)
            marker = "[HTTP_ZTP_TASK_RESULT] {}"
            script = dest / ("yaml-collect.py" if backup else "cron.sh")
            script.write_text("import time, pathlib\nprint("+repr(line)+", flush=True)\n"
                              "for _ in range(70):\n if pathlib.Path('ack').exists():break\n time.sleep(.05)\n"
                              "print("+repr(marker)+")\n")
            name = "YAML_BACKUP_STATUS_FILE" if backup else "STATUS_FILE"
            with mock.patch.object(worker,"STATUS_DIR",self.status_dir), mock.patch.object(worker,name,status), \
                    mock.patch.object(cgi,name,status), mock.patch.object(worker,"HTTP_ROOT",self.root), \
                    mock.patch.object(worker,"YAML_BACKUP_SCRIPT",script if backup else self.root/"not-a-backup"):
                for trigger in ("manual","auto"):
                    (dest/"ack").unlink(missing_ok=True)
                    log.unlink(missing_ok=True)
                    setter("collecting",scope="prod",started_at=worker.timestamp(),progress={
                        "trigger":trigger,"category":"config" if backup else "device","networks":{}})
                    args=[sys.executable,str(script)]+([] if backup else ["--worker-context-fd","3"])
                    t=threading.Thread(target=worker.run_interruptible,args=(args,dest,8),kwargs={"lane":lane})
                    t.start()
                    try:
                        for _ in range(40):
                            row = getter().get("progress",{}).get("networks",{}).get(network)
                            if row and row.get("planned")==8 and log.is_file(): break
                            time.sleep(.05)
                        self.assertTrue(t.is_alive())
                        self.assertIn("collect",log.read_text())
                        self.assertEqual(4,row["remaining"])
                        unsafe = json.loads(status.read_text())
                        unsafe["progress"]["networks"][network]["privileged"] = "NotPublic"
                        self.assertNotIn("NotPublic",json.dumps(cgi.status_with_remaining(unsafe)))
                        self.assertEqual(str(log),row["log_path"])
                    finally:
                        (dest/"ack").touch()
                        t.join(6)
                    self.assertEqual(1,log.read_text().count(marker))
                    setter("partial",started_at=getter()["started_at"],scope="prod")
                    self.assertEqual(trigger,getter()["progress"]["trigger"])

    def _invoke_cgi_with_worker_bridge(
        self,
        *,
        method: str = "POST",
        body_bytes: bytes = b"",
        query: str = "view=auto_schedule",
        remote_user: str = "nvis",
        xrw: str | None = "SwitchCollectionControl",
        origin: str = "http://192.0.2.40",
        content_type: str = "application/json",
        content_length_override: int | None = None,
        deliver_to_worker: bool = True,
        ack_timeout: float = 0.25,
        process_alive: bool = True,
    ) -> tuple[dict[str, object], str, list[bytes]]:
        sent_payloads: list[bytes] = []
        cgi_mod = self.cgi
        worker_mod = self.worker
        root = self.root
        sdir = self.status_dir

        class _BridgeSocket:
            def __enter__(self):
                return self

            def __exit__(self, *_a):
                return False

            def sendto(self, payload: bytes, _addr: str) -> int:
                sent_payloads.append(payload)
                if deliver_to_worker:
                    decoded = worker_mod.decode_yaml_backup_request(payload)
                    worker_mod.handle_auto_schedule_request(
                        decoded, "prod", dispatch_async=False,
                    )
                return len(payload)

        env = (
            _cgi_get_env(query, remote_user=remote_user)
            if method == "GET"
            else _cgi_post_env(
                body_bytes,
                remote_user=remote_user,
                xrw=xrw,
                origin=origin,
                content_type=content_type,
                content_length_override=content_length_override,
            )
        )
        stdin_obj = io.BytesIO(body_bytes)
        stdin_wrapper = io.TextIOWrapper(stdin_obj, encoding="utf-8")
        resp_mock = mock.Mock()
        with (
            mock.patch.dict(os.environ, {**env, "HTTP_ROOT": str(root)}, clear=True),
            mock.patch.object(sys, "stdin", stdin_wrapper),
            mock.patch.object(cgi_mod, "STATUS_DIR", sdir),
            mock.patch.object(cgi_mod, "ACK_WAIT_TIMEOUT_SECONDS", ack_timeout),
            mock.patch.object(cgi_mod, "process_state", return_value=(process_alive, 4321 if process_alive else None)),
            mock.patch.object(cgi_mod, "control_request_guard", side_effect=lambda: (
                (False, "admin role is read-only") if os.environ.get("REMOTE_USER") == "admin"
                else (True, "")
            )),
            mock.patch.object(cgi_mod.socket, "socket", return_value=_BridgeSocket()),
            mock.patch.object(cgi_mod, "respond", resp_mock),
            mock.patch.object(worker_mod, "HTTP_ROOT", root),
            mock.patch.object(worker_mod, "STATUS_DIR", sdir),
        ):
            cgi_mod.main()
        resp_mock.assert_called_once()
        args = resp_mock.call_args.args
        payload = args[0]
        status = args[1] if len(args) > 1 else "200 OK"
        return payload, status, sent_payloads

    def test_cgi_and_contract_constants_are_byte_identical_literals(self) -> None:
        shared_names = (
            "DEVICE_INTERVAL_MIN_HOURS",
            "DEVICE_INTERVAL_MAX_HOURS",
            "DEVICE_INTERVAL_DEFAULT_HOURS",
            "LINK_INTERVAL_MIN_MINUTES",
            "LINK_INTERVAL_MAX_MINUTES",
            "LINK_INTERVAL_DEFAULT_MINUTES",
            "CONFIG_INTERVAL_MIN_HOURS",
            "CONFIG_INTERVAL_MAX_HOURS",
            "CONFIG_INTERVAL_DEFAULT_HOURS",
            "PLATFORM_PASSWORD_FIELDS",
            "MAX_PASSWORD_UTF8_BYTES",
            "MAX_CONTROL_POST_BODY_BYTES",
            "MAX_MEMORY_IPC_BYTES",
        )
        cgi_tree = ast.parse((ROOT / "monitor/switch-collection-control.cgi").read_text(encoding="utf-8"))
        cgi_literals: dict[str, object] = {}
        for node in cgi_tree.body:
            if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
                name = node.targets[0].id
                if name in shared_names:
                    cgi_literals[name] = ast.literal_eval(node.value)
        self.assertEqual(set(shared_names), set(cgi_literals.keys()))
        for name in shared_names:
            with self.subTest(constant=name):
                self.assertEqual(getattr(asc, name), cgi_literals[name])
                self.assertEqual(getattr(asc, name), getattr(self.cgi, name))

        self.assertEqual("eth", asc.resolve_platform_password_slot("eth"))
        self.assertEqual("eth", asc.resolve_platform_password_slot("eth_spx"))
        for kind in ("spx", "spx_leaf", "spx_spine"):
            self.assertEqual("spx", asc.resolve_platform_password_slot(kind))
        self.assertEqual("ib", asc.resolve_platform_password_slot("ib"))
        self.assertEqual("nvl", asc.resolve_platform_password_slot("nvl"))

    def test_security_guards_and_sanitized_auto_schedule_get_view(self) -> None:
        # 1) `admin` read-only 403, missing XRW 403, cross-origin 403 on all new actions:
        for action in (
            "auto_schedule_apply",
            "auto_schedule_stop",
            "auto_schedule_clear_passwords",
            "manual_collect",
            "manual_yaml_backup",
        ):
            body = json.dumps({
                "action": action,
                "selected_categories": ["device"],
                "intervals": {"device": 2},
            }).encode("utf-8")
            for bad_case in (
                {"remote_user": "admin"},
                {"xrw": None},
                {"origin": "http://198.51.100.99"},
            ):
                payload, status, sent = self._invoke_cgi_with_worker_bridge(body_bytes=body, **bad_case)
                self.assertEqual("403 Forbidden", status)
                self.assertEqual([], sent)

        # 2) Apply with RAM secret -> verify GET ?view=auto_schedule returns full schema & ZERO secrets on disk/wire:
        secret_eth = "TopSecretEthPw!2026"
        apply_body = json.dumps({
            "action": "auto_schedule_apply",
            "request_id": "req-init-apply",
            "expected_project": "proj-a",
            "expected_scope": "prod",
            "expected_activation_epoch": 1,
            "expected_schedule_version": 1,
            "selected_categories": ["device", "config"],
            "intervals": {"device": 2, "config": 12},
            "eth_password": secret_eth,
        }).encode("utf-8")
        post_resp, post_status, _sent = self._invoke_cgi_with_worker_bridge(body_bytes=apply_body)
        self.assertEqual("200 OK", post_status)
        self.assertTrue(post_resp["confirmed"])
        self.assertEqual(2, post_resp["schedule_version"])

        # Inspect every file written under `status_dir`: secret & its SHA-256 must NEVER appear on disk!
        secret_sha = hashlib.sha256(secret_eth.encode("utf-8")).hexdigest()
        for fpath in self.status_dir.rglob("*"):
            if fpath.is_file():
                text = fpath.read_text(encoding="utf-8")
                self.assertNotIn(secret_eth, text, f"plaintext secret leaked to {fpath.name}")
                self.assertNotIn(secret_sha, text, f"password sha256 leaked to {fpath.name}")
                self.assertNotIn("next_due_mono", text, f"monotonic clock leaked to {fpath.name}")
                self.assertNotIn("last_actual_started_mono", text, f"monotonic clock leaked to {fpath.name}")

        get_resp, get_status, _ = self._invoke_cgi_with_worker_bridge(method="GET", query="view=auto_schedule")
        self.assertEqual("200 OK", get_status)
        for required_key in (
            "schema_version",
            "project",
            "scope",
            "activation_epoch",
            "schedule_version",
            "process_alive",
            "migration_notices",
            "categories",
            "manual",
        ):
            self.assertIn(required_key, get_resp)
        self.assertEqual(1, get_resp["schema_version"])
        self.assertEqual("proj-a", get_resp["project"])
        self.assertEqual("prod", get_resp["scope"])
        self.assertEqual(1, get_resp["activation_epoch"])
        self.assertEqual(2, get_resp["schedule_version"])
        self.assertTrue(get_resp["process_alive"])
        self.assertEqual({"device", "link", "config"}, set(get_resp["categories"].keys()))
        self.assertEqual({"collect", "yaml_backup"}, set(get_resp["manual"].keys()))

        eth_cred = get_resp["categories"]["config"]["credentials"]["eth"]
        self.assertEqual(
            {
                "has_password": True,
                "credential_version": 1,
                "auth_halted": False,
                "halt_reason": None,
            },
            eth_cred,
        )
        self.assertNotIn(secret_eth, json.dumps(get_resp))

        # When worker process is dead (`process_alive=False`), `has_password` reports `False`:
        dead_resp, dead_status, _ = self._invoke_cgi_with_worker_bridge(
            method="GET", query="view=auto_schedule", process_alive=False,
        )
        self.assertEqual("200 OK", dead_status)
        self.assertFalse(dead_resp["process_alive"])
        self.assertFalse(dead_resp["categories"]["config"]["credentials"]["eth"]["has_password"])

    def test_257b_password_control_chars_and_over_16kib_payload_rejected_atomically(self) -> None:
        # 1) > 16 KiB body -> 413 Payload Too Large, zero IPC sent:
        huge = b'{"action":"auto_schedule_apply","pad":"' + (b"x" * 16_400) + b'"}'
        resp_413, status_413, sent_413 = self._invoke_cgi_with_worker_bridge(body_bytes=huge)
        self.assertTrue(status_413.startswith("413"), status_413)
        self.assertFalse(resp_413["confirmed"])
        self.assertEqual([], sent_413)

        # 2) Exact 256-byte UTF-8 password succeeds:
        pw_256 = ("密" * 85) + "a"  # 85 * 3 + 1 == 256 bytes
        self.assertEqual(256, len(pw_256.encode("utf-8")))
        ok_body = json.dumps({
            "action": "auto_schedule_apply",
            "request_id": "req-256b-ok",
            "selected_categories": ["config"],
            "intervals": {"config": 6},
            "eth_password": pw_256,
        }).encode("utf-8")
        ok_resp, ok_status, _ = self._invoke_cgi_with_worker_bridge(body_bytes=ok_body)
        self.assertEqual("200 OK", ok_status)
        self.assertEqual(pw_256, self.worker._RAM_PASSWORDS["eth"])

        # 3) 257-byte password in `ib_password` + valid new `nvl_password` -> whole-batch 400, ZERO partial write!
        pw_257 = ("密" * 85) + "ab"  # 257 bytes
        self.assertEqual(257, len(pw_257.encode("utf-8")))
        bad_batch = json.dumps({
            "action": "auto_schedule_apply",
            "request_id": "req-257b-reject",
            "selected_categories": ["config"],
            "intervals": {"config": 8},
            "ib_password": pw_257,
            "nvl_password": "ValidNvlShouldNotWrite",
        }).encode("utf-8")
        bad_resp, bad_status, bad_sent = self._invoke_cgi_with_worker_bridge(body_bytes=bad_batch)
        self.assertEqual("400 Bad Request", bad_status)
        self.assertFalse(bad_resp["confirmed"])
        self.assertEqual([], bad_sent)
        self.assertIsNone(self.worker._RAM_PASSWORDS["ib"])
        self.assertIsNone(self.worker._RAM_PASSWORDS["nvl"])
        self.assertEqual(6, self.worker._AUTO_SCHEDULE_STATE["categories"]["config"]["saved_interval"])

        # 4) Control chars (`\x00`, `\r`, `\n`) rejected atomically with zero partial write:
        for ctrl in ("\x00", "\r", "\n"):
            ctrl_body = json.dumps({
                "action": "auto_schedule_apply",
                "request_id": f"req-ctrl-{ord(ctrl)}",
                "selected_categories": ["config"],
                "intervals": {"config": 10},
                "eth_password": "ValidEthShouldNotOverwrite",
                "ib_password": f"bad{ctrl}pw",
            }).encode("utf-8")
            c_resp, c_status, c_sent = self._invoke_cgi_with_worker_bridge(body_bytes=ctrl_body)
            self.assertEqual("400 Bad Request", c_status)
            self.assertFalse(c_resp["confirmed"])
            self.assertEqual([], c_sent)
            self.assertEqual(pw_256, self.worker._RAM_PASSWORDS["eth"])
            self.assertIsNone(self.worker._RAM_PASSWORDS["ib"])

    def test_auto_owns_conflicting_manual_action(self) -> None:
        def post(action, **payload):
            return self._invoke_cgi_with_worker_bridge(body_bytes=json.dumps(dict(
                action=action, request_id=f"r27-{action}", expected_project="proj-a",
                expected_scope="prod", expected_activation_epoch=1, **payload)).encode())
        result, status, _ = post("auto_schedule_apply", selected_categories=["link", "config"],
                                 intervals={"link": 60, "config": 12})
        self.assertEqual("200 OK", status, result)
        for category, action in (("link", "manual_collect"), ("config", "manual_yaml_backup")):
            result, status, sent = post(action)
            self.assertEqual("409 Conflict", status, result)
            self.assertEqual([category], result["blocking_categories"])
            self.assertFalse(result["confirmed"])
            self.assertEqual([], sent)

    def test_cross_project_epoch_409_and_stale_schedule_version_409_in_cgi_and_worker(self) -> None:
        # Initial apply on proj-a (epoch=1, schedule_version 1 -> 2):
        init_body = json.dumps({
            "action": "auto_schedule_apply",
            "request_id": "req-cas-1",
            "expected_project": "proj-a",
            "expected_scope": "prod",
            "expected_activation_epoch": 1,
            "expected_schedule_version": 1,
            "selected_categories": ["device"],
            "intervals": {"device": 3},
            "eth_password": "ProjASecret",
        }).encode("utf-8")
        r1, s1, _ = self._invoke_cgi_with_worker_bridge(body_bytes=init_body)
        self.assertEqual("200 OK", s1)
        self.assertEqual(2, r1["schedule_version"])

        # 1) Stale `expected_schedule_version=1` (current is 2) -> 409 `schedule_version_conflict`:
        stale_ver_body = json.dumps({
            "action": "auto_schedule_apply",
            "request_id": "req-cas-stale",
            "expected_project": "proj-a",
            "expected_scope": "prod",
            "expected_activation_epoch": 1,
            "expected_schedule_version": 1,
            "selected_categories": ["device"],
            "intervals": {"device": 12},
            "eth_password": "ShouldNotWriteOnStaleVer",
        }).encode("utf-8")
        r_stale, s_stale, sent_stale = self._invoke_cgi_with_worker_bridge(body_bytes=stale_ver_body)
        self.assertEqual("409 Conflict", s_stale)
        self.assertEqual("schedule_version_conflict", r_stale["error"])
        self.assertFalse(r_stale["confirmed"])
        self.assertEqual([], sent_stale)
        self.assertEqual("ProjASecret", self.worker._RAM_PASSWORDS["eth"])

        # 2) Switch active project to `proj-b` (`activation_epoch=2`) and verify proj-a request gets 409:
        (self.root / "DAY0-Prepare/activate-project").unlink()
        (self.root / "DAY0-Prepare/activate-project").symlink_to("proj-b")
        _write_active_identity(self.status_dir, "proj-b", "prod", 2)

        cross_proj_body = json.dumps({
            "action": "auto_schedule_apply",
            "request_id": "req-cross-proj",
            "expected_project": "proj-a",
            "expected_scope": "prod",
            "expected_activation_epoch": 1,
            "selected_categories": ["config"],
            "intervals": {"config": 4},
            "eth_password": "ProjALatePasswordMustNotLeakToProjB",
        }).encode("utf-8")
        r_cross, s_cross, sent_cross = self._invoke_cgi_with_worker_bridge(body_bytes=cross_proj_body)
        self.assertEqual("409 Conflict", s_cross)
        self.assertEqual("active_project_changed", r_cross["error"])
        self.assertFalse(r_cross["confirmed"])
        self.assertEqual([], sent_cross)

        # 3) Worker-side secondary check: simulate TOCTOU where IPC datagram for `proj-a/epoch=1`
        #    reaches Worker AFTER `proj-b/epoch=2` became active:
        with (
            mock.patch.object(self.worker, "HTTP_ROOT", self.root),
            mock.patch.object(self.worker, "STATUS_DIR", self.status_dir),
        ):
            w_resp, w_status = self.worker.handle_auto_schedule_request(
                {
                    "action": "auto_schedule_apply",
                    "request_id": "req-worker-toctou",
                    "expected_project": "proj-a",
                    "expected_scope": "prod",
                    "expected_activation_epoch": 1,
                    "selected_categories": ["config"],
                    "intervals": {"config": 6},
                    "passwords": {"eth": "LateProjAPw", "ib": None, "nvl": None},
                },
                "prod",
                dispatch_async=False,
            )
            self.assertEqual("409 Conflict", w_status)
            self.assertEqual("active_project_changed", w_resp["error"])
            # Initialize proj-b and confirm ZERO password or interval from proj-a leaked into proj-b!
            proj_b_state = self.worker.initialize_auto_scheduler("prod")
            self.assertEqual("proj-b", proj_b_state["project"])
            self.assertEqual(2, proj_b_state["activation_epoch"])
            self.assertEqual({k: None for k in ("eth", "spx", "ib", "nvl")}, self.worker._RAM_PASSWORDS)
            self.assertFalse(proj_b_state["categories"]["config"]["enabled"])

    def test_quad_tuple_request_id_receipts_202_timeout_400_conflict_and_256_cache(self) -> None:
        # 1) Unanswered IPC within bounded window (`<= 1.5s`) returns `202 Accepted` (`pending_verification=True`):
        body_202 = json.dumps({
            "action": "auto_schedule_apply",
            "request_id": "req-pending-202",
            "selected_categories": ["link"],
            "intervals": {"link": 30},
        }).encode("utf-8")
        t0 = time.monotonic()
        r_202, s_202, sent_202 = self._invoke_cgi_with_worker_bridge(
            body_bytes=body_202, deliver_to_worker=False, ack_timeout=0.08,
        )
        elapsed = time.monotonic() - t0
        self.assertEqual("202 Accepted", s_202)
        self.assertFalse(r_202["confirmed"])
        self.assertTrue(r_202["pending_verification"])
        self.assertLessEqual(elapsed, 1.5)
        self.assertEqual(1, len(sent_202))

        # 2) Two distinct `request_id`s coexist independently (never overwritten by a single `last_ack`):
        b1 = json.dumps({
            "action": "auto_schedule_apply",
            "request_id": "req-indep-1",
            "selected_categories": ["device"],
            "intervals": {"device": 2},
        }).encode("utf-8")
        b2 = json.dumps({
            "action": "auto_schedule_apply",
            "request_id": "req-indep-2",
            "selected_categories": ["link"],
            "intervals": {"link": 45},
        }).encode("utf-8")
        r_ind1, s_ind1, _ = self._invoke_cgi_with_worker_bridge(body_bytes=b1)
        r_ind2, s_ind2, _ = self._invoke_cgi_with_worker_bridge(body_bytes=b2)
        self.assertEqual("200 OK", s_ind1)
        self.assertEqual("200 OK", s_ind2)
        self.assertEqual(2, r_ind1["schedule_version"])
        self.assertEqual(3, r_ind2["schedule_version"])

        # Replaying `req-indep-1` with IDENTICAL parameters returns its cached receipt (`schedule_version=2`)
        # even after `req-indep-2` ran, without re-applying or bumping `schedule_version` past 3!
        r_replay1, s_replay1, _ = self._invoke_cgi_with_worker_bridge(body_bytes=b1)
        self.assertEqual("200 OK", s_replay1)
        self.assertTrue(r_replay1["confirmed"])
        self.assertEqual(2, r_replay1["schedule_version"])
        self.assertEqual(3, self.worker._AUTO_SCHEDULE_STATE["schedule_version"])

        # 3) Reusing `req-indep-1` with DIFFERENT interval or DIFFERENT action -> `400 Bad Request`:
        b1_diff_interval = json.dumps({
            "action": "auto_schedule_apply",
            "request_id": "req-indep-1",
            "selected_categories": ["device"],
            "intervals": {"device": 6},
        }).encode("utf-8")
        r_conf1, s_conf1, _ = self._invoke_cgi_with_worker_bridge(body_bytes=b1_diff_interval)
        self.assertEqual("400 Bad Request", s_conf1)
        self.assertEqual("request_id_conflict", r_conf1["error"])
        self.assertFalse(r_conf1["confirmed"])

        b1_diff_action = json.dumps({
            "action": "auto_schedule_stop",
            "request_id": "req-indep-1",
            "selected_categories": ["device"],
        }).encode("utf-8")
        r_conf2, s_conf2, _ = self._invoke_cgi_with_worker_bridge(body_bytes=b1_diff_action)
        self.assertEqual("400 Bad Request", s_conf2)
        self.assertEqual("request_id_conflict", r_conf2["error"])

        # Reusing same `request_id` with same non-secret params but DIFFERENT password -> Worker RAM HMAC rejects 400!
        b_pw_1 = json.dumps({
            "action": "auto_schedule_apply",
            "request_id": "req-pw-idemp",
            "selected_categories": ["config"],
            "intervals": {"config": 12},
            "eth_password": "PasswordAlpha",
        }).encode("utf-8")
        b_pw_2 = json.dumps({
            "action": "auto_schedule_apply",
            "request_id": "req-pw-idemp",
            "selected_categories": ["config"],
            "intervals": {"config": 12},
            "eth_password": "PasswordBeta",
        }).encode("utf-8")
        _, s_pw1, _ = self._invoke_cgi_with_worker_bridge(body_bytes=b_pw_1)
        self.assertEqual("200 OK", s_pw1)
        r_pw2, s_pw2, _ = self._invoke_cgi_with_worker_bridge(body_bytes=b_pw_2)
        self.assertEqual("400 Bad Request", s_pw2)
        self.assertEqual("request_id_conflict", r_pw2["error"])
        self.assertEqual("PasswordAlpha", self.worker._RAM_PASSWORDS["eth"])

        # 4) Verify Worker `_REQUEST_ACK_CACHE` is strictly bounded to 256 entries:
        with (
            mock.patch.object(self.worker, "HTTP_ROOT", self.root),
            mock.patch.object(self.worker, "STATUS_DIR", self.status_dir),
        ):
            for idx in range(270):
                self.worker.handle_auto_schedule_request(
                    {
                        "action": "auto_schedule_stop",
                        "request_id": f"req-cap-{idx:03d}",
                        "selected_categories": ["link"],
                    },
                    "prod",
                    dispatch_async=False,
                )
        self.assertEqual(256, len(self.worker._REQUEST_ACK_CACHE))


class V3125SchedulerBoundariesAndMigrationTests(unittest.TestCase):
    """Tests for the 4 scheduler boundaries, legacy migration (`10/30/60/90/240`), and `v2` role checks."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.worker = _load_script_module("v3125_sched_worker", ROOT / "monitor/switch-collection-worker.py")

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(dir=_owned_tmp_dir(), prefix="v3125-sched-")
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name).resolve()
        self.status_dir = self.root / "monitor/status"
        self.status_dir.mkdir(parents=True, mode=0o755)
        (self.root / "DAY0-Prepare/proj-a").mkdir(parents=True)
        (self.root / "DAY0-Prepare/activate-project").symlink_to("proj-a")
        _write_active_identity(self.status_dir, "proj-a", "prod", 1)

        self.worker._AUTO_SCHEDULE_STATE = None
        self.worker._REQUEST_ACK_CACHE.clear()
        self.worker._ATTEMPT_OUTCOMES.clear()
        self.worker._LINK_RUN_SEQ = 0
        self.worker._clear_all_ram_passwords()

    def tearDown(self) -> None:
        self.worker.stop_ufm_slow_task(timeout=5.0)
        self.worker.join_lane_tasks(timeout=5.0)
        self.worker._clear_all_ram_passwords()
        self.worker._AUTO_SCHEDULE_STATE = None

    def test_worker_main_retires_dual_continuous_loops_to_prevent_double_runs(self) -> None:
        source = (ROOT / "monitor/switch-collection-worker.py").read_text(encoding="utf-8")
        tree = ast.parse(source)
        main_fn = next(
            node for node in tree.body
            if isinstance(node, ast.FunctionDef) and node.name == "main"
        )
        called_names = {
            node.func.id
            for node in ast.walk(main_fn)
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
        }
        self.assertIn("initialize_auto_scheduler", called_names)
        self.assertIn("tick_auto_scheduler", called_names)
        self.assertNotIn("run_continuous_collection_cycle", called_names)
        self.assertNotIn("run_continuous_backup_cycle", called_names)

    def test_legacy_continuous_minutes_10_30_60_90_240_migration_in_worker(self) -> None:
        cases = (
            (10, False, None, None, "interval_out_of_range"),
            (30, False, None, 30, "non_whole_hour_interval"),
            (60, True, 1, 60, None),
            (90, False, None, 90, "non_whole_hour_interval"),
            (240, True, 4, 240, None),
        )
        for mins, exp_enabled, exp_dev_h, exp_link_m, exp_notice_reason in cases:
            with self.subTest(legacy_minutes=mins):
                sub_status = self.root / f"status-{mins}"
                sub_status.mkdir(parents=True)
                _write_active_identity(sub_status, "proj-a", "prod", 1)
                (sub_status / "continuous-collection.status.json").write_text(
                    json.dumps({"state": "scheduled", "enabled": True, "interval_minutes": mins}),
                    encoding="utf-8",
                )
                (sub_status / "continuous-backup.status.json").write_text(
                    json.dumps({"state": "scheduled", "enabled": True, "interval_minutes": 90 if mins == 90 else 120}),
                    encoding="utf-8",
                )
                self.worker._AUTO_SCHEDULE_STATE = None
                with (
                    mock.patch.object(self.worker, "HTTP_ROOT", self.root),
                    mock.patch.object(self.worker, "STATUS_DIR", sub_status),
                ):
                    st = self.worker.initialize_auto_scheduler("prod", now_mono=50.0, now_epoch=1700000000.0)
                    persisted = json.loads((sub_status / "auto-schedule.status.json").read_text(encoding="utf-8"))

                self.assertEqual(exp_enabled, st["categories"]["device"]["enabled"])
                self.assertEqual(exp_enabled, st["categories"]["link"]["enabled"])
                self.assertEqual("Scheduled" if exp_enabled else "Paused", st["categories"]["device"]["status"])
                self.assertEqual("Scheduled" if exp_enabled else "Paused", st["categories"]["link"]["status"])
                if exp_dev_h is not None:
                    self.assertEqual(exp_dev_h, st["categories"]["device"]["saved_interval"])
                if exp_link_m is not None:
                    self.assertEqual(exp_link_m, st["categories"]["link"]["saved_interval"])
                col_notices = [n for n in st["migration_notices"] if n["source"] == "continuous_collection"]
                if exp_notice_reason is None:
                    self.assertEqual([], col_notices)
                else:
                    self.assertEqual(1, len(col_notices))
                    self.assertEqual(exp_notice_reason, col_notices[0]["reason"])
                if mins == 90:
                    self.assertEqual("Paused", st["categories"]["config"]["status"])
                else:
                    self.assertEqual("Scheduled", st["categories"]["config"]["status"])
                    self.assertEqual(2, st["categories"]["config"]["saved_interval"])
                # Verify UTC-only persistence (no `*_mono` keys in `auto-schedule.status.json`):
                for cat_doc in persisted["categories"].values():
                    self.assertNotIn("next_due_mono", cat_doc)
                    self.assertNotIn("last_actual_started_mono", cat_doc)

    def test_manual_all_does_not_dispatch_ufm_slow_on_scheduler_tick(self):
        # One click from Paused. Hold the all-category worker at its entry point so
        # the real scheduler gets two ticks before collection finishes.
        worker = self.worker
        with (
            mock.patch.object(worker, "HTTP_ROOT", self.root),
            mock.patch.object(worker, "STATUS_DIR", self.status_dir),
            mock.patch.object(worker, "has_ufm_targets", return_value=True),
            mock.patch.object(worker, "start_lane_task", return_value=True) as dispatch,
            mock.patch.object(worker, "ufm_slow_runner", return_value={
                "returncode": 1, "stdout": "", "stderr": "unexpected second scan",
            }) as slow,
        ):
            _, status = worker.handle_auto_schedule_request(
                {"action": "manual_collect", "request_id": "one-click"}, "prod",
            )
            self.assertEqual(status, "200 OK")
            dispatch.assert_called_once()
            self.assertEqual(dispatch.call_args.args[3], "all")
            for _ in range(2):
                worker.tick_auto_scheduler("prod", 3600, 600)
                self.assertTrue(worker.join_ufm_slow_task(timeout=2))
            slow.assert_not_called()
            cats = worker._AUTO_SCHEDULE_STATE["categories"]
            self.assertEqual(cats["link"]["in_flight_run_id"], cats["device"]["in_flight_run_id"])
            self.assertIsNone(cats["link"]["in_flight_run_id"])
            self.assertEqual("running", worker._AUTO_SCHEDULE_STATE["manual"]["collect"]["state"])
            self.assertFalse(cats["link"]["ufm_slow"]["pending"])
            self.assertEqual(cats["link"]["ufm_slow"]["status"], "idle")

    def test_manual_then_apply_waits_for_free_lane_and_starts_once(self) -> None:
        w = self.worker
        with (
            mock.patch.object(w, "HTTP_ROOT", self.root),
            mock.patch.object(w, "STATUS_DIR", self.status_dir),
            mock.patch.object(w, "has_ufm_targets", return_value=True),
            mock.patch.object(w, "_dispatch_category_execution") as dispatch,
        ):
            def request(action, **payload):
                response, code = w.handle_auto_schedule_request(
                    dict(action=action, request_id=f"{action}-{cat}-{stop}", **payload),
                    "prod", now_mono=100, now_epoch=1000, dispatch_async=False)
                self.assertEqual("200 OK", code, response)
                return response

            def tick():
                return w.tick_auto_scheduler("prod", 60, 0, now_mono=105, now_epoch=1005,
                                             dispatch_async=False)

            for cat, interval in (("link", 60), ("device", 2), ("config", 12)):
                for stop in (False, True):
                    with self.subTest(cat=cat, stop=stop):
                        w._AUTO_SCHEDULE_STATE = w.auto_schedule_contract.create_initial_schedule_state(
                            project="proj-a", scope="prod", activation_epoch=1)
                        dispatch.reset_mock()
                        task = "config" if cat == "config" else "all"
                        action = "manual_yaml_backup" if cat == "config" else "manual_collect"
                        self.assertEqual("started", request(action)["state"])
                        self.assertEqual(task, dispatch.call_args.args[0])
                        manual_id = dispatch.call_args.args[1]
                        self.assertNotEqual("running", w._AUTO_SCHEDULE_STATE["categories"]["link"]["ufm_slow"]["status"])
                        request("auto_schedule_apply", selected_categories=[cat], intervals={cat: interval})
                        self.assertIsNone(tick())
                        row = w._AUTO_SCHEDULE_STATE["categories"][cat]
                        self.assertEqual("Scheduled", row["status"])
                        self.assertIsNone(row["last_actual_started_epoch"])
                        self.assertEqual(1000, row["next_due_epoch"])
                        self.assertEqual(1, dispatch.call_count)
                        if stop:
                            request("auto_schedule_stop", selected_categories=[cat])
                        w.complete_auto_category_run(task, manual_id, now_mono=104, now_epoch=1004)
                        self.assertEqual(None if stop else cat, tick())
                        self.assertIsNone(tick())
                        row = w._AUTO_SCHEDULE_STATE["categories"][cat]
                        self.assertEqual("Paused" if stop else "Running", row["status"])
                        self.assertEqual(None if stop else 1005, row["last_actual_started_epoch"])
                        self.assertEqual(1 if stop else 2, dispatch.call_count)

    def test_four_scheduler_boundaries_in_worker(self) -> None:
        with (
            mock.patch.object(self.worker, "HTTP_ROOT", self.root),
            mock.patch.object(self.worker, "STATUS_DIR", self.status_dir),
        ):
            # ── Boundary ①: Unstarted first run preserves order & shorten->lengthen clears `pending_merged`
            self.worker.handle_auto_schedule_request(
                {
                    "action": "auto_schedule_apply",
                    "request_id": "b1-apply-1",
                    "selected_categories": ["device", "config"],
                    "intervals": {"device": 4, "config": 4},
                },
                "prod",
                now_mono=100.0,
                now_epoch=1000.0,
                dispatch_async=False,
            )
            st = self.worker._AUTO_SCHEDULE_STATE
            dev_enq_before = st["categories"]["device"]["enqueue_seq"]
            cfg_enq_before = st["categories"]["config"]["enqueue_seq"]
            self.assertLess(dev_enq_before, cfg_enq_before)

            # Edit `device` interval before its first run starts -> preserves immediate due & `enqueue_seq`!
            self.worker.handle_auto_schedule_request(
                {
                    "action": "auto_schedule_apply",
                    "request_id": "b1-apply-2",
                    "selected_categories": ["device"],
                    "intervals": {"device": 4},
                },
                "prod",
                now_mono=105.0,
                now_epoch=1005.0,
                dispatch_async=False,
            )
            self.assertEqual(dev_enq_before, self.worker._AUTO_SCHEDULE_STATE["categories"]["device"]["enqueue_seq"])
            self.assertEqual(100.0, self.worker._AUTO_SCHEDULE_STATE["categories"]["device"]["next_due_mono"])

            # Start `device` at mono=200.0, then at mono=5800.0 (1h elapsed) shorten to 1h -> `pending_merged=True`,
            # then lengthen to 6h -> `pending_merged=False`!
            winner = self.worker.tick_auto_scheduler(
                "prod", 60, 0, now_mono=200.0, now_epoch=1100.0, dispatch_async=False,
            )
            self.assertEqual("device", winner)
            dev_run_id = str(self.worker._AUTO_SCHEDULE_STATE["categories"]["device"]["in_flight_run_id"])

            self.worker.handle_auto_schedule_request(
                {
                    "action": "auto_schedule_apply",
                    "request_id": "b1-shorten",
                    "selected_categories": ["device"],
                    "intervals": {"device": 1},
                },
                "prod",
                now_mono=5800.0,
                now_epoch=6700.0,
                dispatch_async=False,
            )
            self.assertTrue(self.worker._AUTO_SCHEDULE_STATE["categories"]["device"]["pending_merged"])

            self.worker.handle_auto_schedule_request(
                {
                    "action": "auto_schedule_apply",
                    "request_id": "b1-lengthen",
                    "selected_categories": ["device"],
                    "intervals": {"device": 6},
                },
                "prod",
                now_mono=5810.0,
                now_epoch=6710.0,
                dispatch_async=False,
            )
            self.assertFalse(self.worker._AUTO_SCHEDULE_STATE["categories"]["device"]["pending_merged"])
            self.worker.complete_auto_category_run("device", dev_run_id, now_mono=5820.0, now_epoch=6720.0)
            self.assertEqual(200.0 + 6 * 3600.0, self.worker._AUTO_SCHEDULE_STATE["categories"]["device"]["next_due_mono"])

            # ── Boundary ②: Dual low-frequency starvation promotion & runner-up retention
            self.worker._AUTO_SCHEDULE_STATE = None
            (self.status_dir / "auto-schedule.status.json").unlink(missing_ok=True)
            self.worker.handle_auto_schedule_request(
                {
                    "action": "auto_schedule_apply",
                    "request_id": "b2-apply",
                    "selected_categories": ["link", "device", "config"],
                    "intervals": {"link": 20, "device": 2, "config": 12},
                },
                "prod",
                now_mono=10.0,
                now_epoch=2000.0,
                dispatch_async=False,
            )
            # Round 1 at t=10: `link` wins; `device` & `config` yield #1
            w1 = self.worker.tick_auto_scheduler("prod", 60, 0, now_mono=10.0, now_epoch=2000.0, dispatch_async=False)
            self.assertEqual("link", w1)
            r1_id = str(self.worker._AUTO_SCHEDULE_STATE["categories"]["link"]["in_flight_run_id"])
            # Busy ticks must NEVER increment `actual_yield_count`:
            for busy_t in (100.0, 500.0, 900.0):
                self.assertIsNone(
                    self.worker.tick_auto_scheduler("prod", 60, 0, now_mono=busy_t, now_epoch=2000.0 + busy_t, dispatch_async=False)
                )
            self.assertEqual(1, self.worker._AUTO_SCHEDULE_STATE["categories"]["device"]["actual_yield_count"])
            self.assertEqual(1, self.worker._AUTO_SCHEDULE_STATE["categories"]["config"]["actual_yield_count"])
            self.worker.complete_auto_category_run("link", r1_id, now_mono=1300.0, now_epoch=3290.0)

            # Round 2 at t=1300 (`link` due again at 1210): `link` wins; `device` & `config` reach yield #2 -> BOTH promoted!
            w2 = self.worker.tick_auto_scheduler("prod", 60, 0, now_mono=1300.0, now_epoch=3290.0, dispatch_async=False)
            self.assertEqual("link", w2)
            r2_id = str(self.worker._AUTO_SCHEDULE_STATE["categories"]["link"]["in_flight_run_id"])
            self.assertTrue(self.worker._AUTO_SCHEDULE_STATE["categories"]["device"]["starvation_promoted"])
            self.assertTrue(self.worker._AUTO_SCHEDULE_STATE["categories"]["config"]["starvation_promoted"])
            self.worker.complete_auto_category_run("link", r2_id, now_mono=2600.0, now_epoch=4590.0)

            # Round 3 at t=2600 (even though `link` is due again at 2500!): promoted `device` wins,
            # AND runner-up `config` RETAINS `starvation_promoted=True` & `actual_yield_count >= 2`!
            w3 = self.worker.tick_auto_scheduler("prod", 60, 0, now_mono=2600.0, now_epoch=4590.0, dispatch_async=False)
            self.assertEqual("device", w3)
            r3_id = str(self.worker._AUTO_SCHEDULE_STATE["categories"]["device"]["in_flight_run_id"])
            self.assertTrue(self.worker._AUTO_SCHEDULE_STATE["categories"]["config"]["starvation_promoted"])
            self.assertGreaterEqual(self.worker._AUTO_SCHEDULE_STATE["categories"]["config"]["actual_yield_count"], 2)
            self.worker.complete_auto_category_run("device", r3_id, now_mono=2700.0, now_epoch=4690.0)

            # Round 4 at t=2700: `config` retains promotion and beats due `link`!
            w4 = self.worker.tick_auto_scheduler("prod", 60, 0, now_mono=2700.0, now_epoch=4690.0, dispatch_async=False)
            self.assertEqual("config", w4)
            r4_id = str(self.worker._AUTO_SCHEDULE_STATE["categories"]["config"]["in_flight_run_id"])
            self.worker.complete_auto_category_run("config", r4_id, now_mono=2800.0, now_epoch=4790.0)

            # ── Boundary ③ & ④: Partial `Link`-in-flight `Collect Now` + Dual-Branch `ufm_slow` Purge & New `bound_link_seq`
            self.worker._AUTO_SCHEDULE_STATE = None
            (self.status_dir / "auto-schedule.status.json").unlink(missing_ok=True)
            self.worker._LINK_RUN_SEQ = 0
            (self.root / "DAY0-Prepare/proj-a/02-devices_config.csv").write_text(
                "hostname,type,eth0_ip,eth0_mac\n"
                "spx-leaf01,eth_spx,10.0.0.11,02:00:00:00:00:11\n"
                "ib-sw01,ib,10.0.0.21,02:00:00:00:00:21\n"
                "ufm01,server_ufm,10.0.0.31,02:00:00:00:00:31\n",
                encoding="utf-8",
            )
            b34_r1_started = threading.Event()
            b34_r1_release = threading.Event()
            b34_r3_started = threading.Event()
            b34_r3_release = threading.Event()
            b34_slow_calls: list[tuple[int, list[str]]] = []

            def _b34_ufm_slow_runner(cmd: list[str], _cwd: Path, _timeout: int, env: dict[str, str]) -> dict[str, object]:
                bseq = int(env["HTTP_UFM_SLOW_BOUND_LINK_SEQ"])
                aseq = int(env["HTTP_UFM_SLOW_ATTEMPT_SEQ"])
                self.assertGreaterEqual(aseq, 1)
                b34_slow_calls.append((bseq, list(cmd)))
                if bseq == 1:
                    b34_r1_started.set()
                    self.assertTrue(b34_r1_release.wait(timeout=5.0))
                elif bseq == 3:
                    b34_r3_started.set()
                    self.assertTrue(b34_r3_release.wait(timeout=5.0))
                return {
                    "returncode": 0,
                    "stdout": (
                        "[HTTP_ZTP_TASK_RESULT] "
                        + json.dumps(
                            {
                                "schema_version": 1,
                                "task": "switch_collection",
                                "category": "ufm_slow",
                                "state": "success",
                                "bound_link_seq": bseq,
                                "attempt_seq": aseq,
                                "planned": 1,
                                "succeeded": 1,
                                "failed_count": 0,
                                "failed_devices": [],
                                "ufm_run_status": "ok",
                            },
                            separators=(",", ":"),
                        )
                        + "\n"
                    ),
                    "stderr": "",
                }

            self.worker.handle_auto_schedule_request(
                {
                    "action": "auto_schedule_apply",
                    "request_id": "b34-apply-link",
                    "selected_categories": ["link"],
                    "intervals": {"link": 20},
                },
                "prod",
                now_mono=10.0,
                now_epoch=5000.0,
                dispatch_async=False,
            )
            # Start `link` #1 -> real Worker spawns `ufm_slow` thread with `bound_link_seq=1`:
            self.assertEqual(
                "link",
                self.worker.tick_auto_scheduler(
                    "prod", 60, 0, now_mono=10.0, now_epoch=5000.0,
                    dispatch_async=False, ufm_slow_runner=_b34_ufm_slow_runner,
                ),
            )
            self.assertTrue(b34_r1_started.wait(timeout=5.0))
            lnk1_id = str(self.worker._AUTO_SCHEDULE_STATE["categories"]["link"]["in_flight_run_id"])
            self.assertEqual(1, self.worker._AUTO_SCHEDULE_STATE["categories"]["link"]["ufm_slow"]["bound_link_seq"])

            # While `link` #1 is in-flight (`device` is Paused!), trigger `manual_collect`:
            mc_resp, mc_code = self.worker.handle_auto_schedule_request(
                {"action": "manual_collect", "request_id": "b3-manual-col"},
                "prod",
                now_mono=15.0,
                now_epoch=5005.0,
                dispatch_async=False,
            )
            self.assertEqual("409 Conflict", mc_code)
            self.assertEqual("blocked", mc_resp["state"])
            self.assertEqual(["link"], mc_resp["blocking_categories"])
            self.assertEqual([], mc_resp["reused_categories"])
            self.assertEqual([], mc_resp["queued_categories"])
            self.assertFalse(self.worker._AUTO_SCHEDULE_STATE["categories"]["device"]["enabled"])

            # R27-23: no make-up Device after the running Link finishes.
            self.worker.complete_auto_category_run("link", lnk1_id, now_mono=20.0, now_epoch=5010.0)
            missing_dispatched = self.worker.tick_auto_scheduler(
                "prod", 60, 0, now_mono=21.0, now_epoch=5011.0,
                dispatch_async=False, ufm_slow_runner=_b34_ufm_slow_runner,
            )
            self.assertIsNone(missing_dispatched)
            self.assertEqual("Paused", self.worker._AUTO_SCHEDULE_STATE["categories"]["device"]["status"])
            self.assertEqual("idle", self.worker._AUTO_SCHEDULE_STATE["manual"]["collect"]["state"])

            # Now `ufm_slow` #1 is STILL running in background thread; start `link` #2 at t=1220 -> sets `ufm_slow.pending=True, pending_bound_link_seq=2`:
            self.assertEqual(
                "link",
                self.worker.tick_auto_scheduler(
                    "prod", 60, 0, now_mono=1220.0, now_epoch=6210.0,
                    dispatch_async=False, ufm_slow_runner=_b34_ufm_slow_runner,
                ),
            )
            lnk2_id = str(self.worker._AUTO_SCHEDULE_STATE["categories"]["link"]["in_flight_run_id"])
            self.assertTrue(self.worker._AUTO_SCHEDULE_STATE["categories"]["link"]["ufm_slow"]["pending"])
            self.assertEqual(2, self.worker._AUTO_SCHEDULE_STATE["categories"]["link"]["ufm_slow"]["pending_bound_link_seq"])

            # In-flight branch `Stop(["link"])` -> immediately clears `ufm_slow.pending` while `link` #2 is still Running!
            self.worker.handle_auto_schedule_request(
                {"action": "auto_schedule_stop", "request_id": "b4-stop-inflight", "selected_categories": ["link"]},
                "prod",
                now_mono=1225.0,
                now_epoch=6215.0,
                dispatch_async=False,
            )
            self.assertEqual("Running", self.worker._AUTO_SCHEDULE_STATE["categories"]["link"]["status"])
            self.assertFalse(self.worker._AUTO_SCHEDULE_STATE["categories"]["link"]["ufm_slow"]["pending"])
            self.assertIsNone(self.worker._AUTO_SCHEDULE_STATE["categories"]["link"]["ufm_slow"]["pending_bound_link_seq"])
            self.worker.complete_auto_category_run("link", lnk2_id, now_mono=1230.0, now_epoch=6220.0)
            self.assertEqual("Paused", self.worker._AUTO_SCHEDULE_STATE["categories"]["link"]["status"])
            self.assertTrue(asc.inspect_auto_worker_busy_and_credentials(self.status_dir).busy)

            # Release underlying `ufm_slow` #1 subprocess -> Worker production `try/finally` auto-completes to `idle`!
            b34_r1_release.set()
            self.assertTrue(self.worker.join_ufm_slow_task(timeout=5.0))
            self.assertEqual(1, self.worker._AUTO_SCHEDULE_STATE["categories"]["link"]["ufm_slow"]["published_seq"])
            self.assertEqual("idle", self.worker._AUTO_SCHEDULE_STATE["categories"]["link"]["ufm_slow"]["status"])
            self.assertFalse(asc.inspect_auto_worker_busy_and_credentials(self.status_dir).busy)

            # Re-`Apply(["link"])` -> binds strictly NEW `bound_link_seq == 3` (> 2)!
            self.worker.handle_auto_schedule_request(
                {
                    "action": "auto_schedule_apply",
                    "request_id": "b4-reapply-link",
                    "selected_categories": ["link"],
                    "intervals": {"link": 30},
                },
                "prod",
                now_mono=1300.0,
                now_epoch=6290.0,
                dispatch_async=False,
            )
            self.assertEqual(
                "link",
                self.worker.tick_auto_scheduler(
                    "prod", 60, 0, now_mono=1300.0, now_epoch=6290.0,
                    dispatch_async=False, ufm_slow_runner=_b34_ufm_slow_runner,
                ),
            )
            self.assertTrue(b34_r3_started.wait(timeout=5.0))
            self.assertEqual(3, self.worker._AUTO_SCHEDULE_STATE["categories"]["link"]["ufm_slow"]["bound_link_seq"])
            b34_r3_release.set()
            self.assertTrue(self.worker.join_ufm_slow_task(timeout=5.0))
            self.assertEqual(3, self.worker._AUTO_SCHEDULE_STATE["categories"]["link"]["ufm_slow"]["published_seq"])
            self.assertEqual("idle", self.worker._AUTO_SCHEDULE_STATE["categories"]["link"]["ufm_slow"]["status"])
            self.assertEqual([1, 3], [seq for seq, _ in b34_slow_calls])

            # Also verify idle-branch `Stop(["link"])` purges `ufm_slow.pending`:
            lnk3_id = str(self.worker._AUTO_SCHEDULE_STATE["categories"]["link"]["in_flight_run_id"])
            self.worker.complete_auto_category_run("link", lnk3_id, now_mono=1310.0, now_epoch=6300.0)
            self.worker._AUTO_SCHEDULE_STATE["categories"]["link"]["ufm_slow"]["pending"] = True
            self.worker._AUTO_SCHEDULE_STATE["categories"]["link"]["ufm_slow"]["pending_bound_link_seq"] = 3
            self.worker.handle_auto_schedule_request(
                {"action": "auto_schedule_stop", "request_id": "b4-stop-idle", "selected_categories": ["link"]},
                "prod",
                now_mono=1320.0,
                now_epoch=6310.0,
                dispatch_async=False,
            )
            self.assertEqual("Paused", self.worker._AUTO_SCHEDULE_STATE["categories"]["link"]["status"])
            self.assertFalse(self.worker._AUTO_SCHEDULE_STATE["categories"]["link"]["ufm_slow"]["pending"])
            self.assertIsNone(self.worker._AUTO_SCHEDULE_STATE["categories"]["link"]["ufm_slow"]["pending_bound_link_seq"])

    def test_worker_consumer_validates_v2_category_roles_strictly(self) -> None:
        info_rel = "ethernet/monitor/eth-info/20261225-0100-prod.tar.gz"
        info_full = self.root / info_rel
        info_full.parent.mkdir(parents=True, exist_ok=True)
        with tarfile.open(info_full, "w:gz") as tf:
            payload = b"Device: leaf01\n"
            ti = tarfile.TarInfo("batch/leaf01.txt")
            ti.size = len(payload)
            tf.addfile(ti, io.BytesIO(payload))
        info_bytes = info_full.read_bytes()
        info_sha = hashlib.sha256(info_bytes).hexdigest()

        device_roles = [
            {"role": "info_archive", "state": "present", "relative_path": info_rel, "sha256": info_sha, "size_bytes": len(info_bytes)},
            {"role": "link_archive", "state": "not_applicable", "relative_path": None, "sha256": None, "size_bytes": None},
            {"role": "link_csv", "state": "not_applicable", "relative_path": None, "sha256": None, "size_bytes": None},
        ]
        validated = self.worker.validate_consumed_v2_roles(
            device_roles, category="device", slot="ethernet/prod", http_root=self.root,
        )
        self.assertEqual("present", validated[0]["state"])

        # Borrowed previous round digest rejected:
        with self.assertRaises(asc.ScheduleValidationError) as ctx:
            self.worker.validate_consumed_v2_roles(
                device_roles,
                category="device",
                slot="ethernet/prod",
                http_root=self.root,
                previous_artifact_hashes={info_sha},
            )
        self.assertEqual("borrowed_previous_artifact", ctx.exception.code)

    def _join_collection_lane(self) -> None:
        # The fake UFM is independent. Wait for the real three-network worker
        # and its on-disk publications, not just the UFM result.
        self.worker.join_lane_tasks(timeout=15.0)
        self.assertFalse(self.worker.lane_busy(self.worker.COLLECTION_LANE))

    @contextlib.contextmanager
    def _isolated_link_worker(self, scripts, child, ufm_runner, *release_events):
        with (
            mock.patch.object(self.worker, "HTTP_ROOT", self.root),
            mock.patch.object(self.worker, "HTML_SCRIPT", self.root / "monitor/generate-monitor-html.py"),
            mock.patch.object(self.worker, "STATUS_DIR", self.status_dir),
            mock.patch.object(self.worker, "STATUS_FILE", self.status_dir / "switch-collection.status.json"),
            mock.patch.object(self.worker, "SCRIPTS", scripts),
            mock.patch.object(self.worker.subprocess, "Popen", side_effect=child),
            mock.patch.object(self.worker, "ufm_slow_runner", side_effect=ufm_runner),
        ):
            try:
                yield
            finally:
                # Even assertion failures must drain real workers before restoring
                # the checkout's global paths or subprocess.Popen.
                for event in release_events:
                    event.set()
                self.worker.stop_ufm_slow_task(timeout=5.0)
                self._join_collection_lane()
                self.assertTrue(self.worker.join_ufm_slow_task(timeout=5.0))

    def test_real_worker_async_ufm_slow_two_round_continuation_stop_and_no_ufm_not_applicable(self) -> None:
        """Codex R27 §三.3 & R28 §六: Drive real `dispatch_async=True` Worker across 2 `Auto Link` rounds without manual completion."""
        proj_a = self.root / "DAY0-Prepare/proj-a"
        (proj_a / "01-global.yaml").write_text("schema_version: 2\nservers: []\n", encoding="utf-8")
        (proj_a / "02-devices_config.csv").write_text(
            "hostname,type,eth0_ip,eth0_mac,sn\n"
            "spx-leaf01,eth_spx,10.0.0.11,02:00:00:00:00:11,SN_SPX_01\n"
            "ib-sw01,ib,10.0.0.21,02:00:00:00:00:21,SN_IB_01\n"
            "ufm01,server_ufm,10.0.0.31,02:00:00:00:00:31,SN_UFM_01\n",
            encoding="utf-8",
        )
        fake_scripts: dict[str, Path] = {}
        for area in ("ethernet", "infiniband", "nvlink"):
            mon = self.root / area / "monitor"
            mon.mkdir(parents=True, exist_ok=True)
            sh = mon / "cron.sh"
            sh.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            sh.chmod(0o755)
            fake_scripts[area] = sh

        worker_mod = self.worker

        class _LowLevelChildStandIn:
            """Lowest-level `subprocess.Popen` stand-in for `--internal-cycle` & `cron.sh`."""

            _next_pid = 51000

            def __init__(self, argv, **kwargs):
                type(self)._next_pid += 1
                self.pid = type(self)._next_pid
                self.args = list(argv)
                self._argv = [str(a) for a in argv]
                self.returncode: int | None = None
                self._done = threading.Event()
                if "--internal-cycle" in self._argv:
                    ctx_fd = int(self._argv[self._argv.index("--internal-cycle-context-fd") + 1])
                    res_fd = int(self._argv[self._argv.index("--internal-cycle-result-fd") + 1])

                    def _drive_internal() -> None:
                        try:
                            ctx_doc = worker_mod._read_collection_cycle_fd_json(ctx_fd)
                            worker_mod._write_collection_cycle_fd_json(
                                res_fd,
                                {
                                    "kind": "ready",
                                    "pid": self.pid,
                                    "boot_id": worker_mod._current_boot_identity(),
                                    "process_start_time": worker_mod._process_start_identity(os.getpid()),
                                },
                            )
                            worker_mod._wait_for_collection_cycle_go(ctx_fd)
                            res = worker_mod.run_collection_slots(
                                ctx_doc["identity"],
                                artifact_bindings={},
                                timeout=30,
                                lock_wait=0,
                                category="link",
                            )
                            worker_mod._write_collection_cycle_fd_json(res_fd, res)
                            self.returncode = 0
                        finally:
                            self._done.set()

                    threading.Thread(target=_drive_internal, daemon=True).start()
                else:
                    out_fh = kwargs.get("stdout")
                    if out_fh is not None and hasattr(out_fh, "write"):
                        out_fh.write(
                            '[HTTP_ZTP_TASK_RESULT] {"schema_version":1,"task":"switch_collection",'
                            '"state":"success","planned":1,"succeeded":1,"failed_count":0,"failed_devices":[]}\n'
                        )
                        out_fh.flush()
                    self.returncode = 0
                    self._done.set()

            def __enter__(self):
                return self

            def __exit__(self, *_a):
                return False

            def poll(self):
                return self.returncode if self._done.is_set() else None

            def wait(self, timeout=None):
                self._done.wait(timeout=timeout)
                return 0 if self.returncode is None else self.returncode

            def communicate(self, input=None, timeout=None):
                self._done.wait(timeout=timeout)
                if self._argv and self._argv[0] in ("/usr/sbin/sysctl", "sysctl", "/bin/ps", "ps"):
                    return ("boot-ident-test\n", "")
                return ("", "")

            def terminate(self):
                self.returncode = -15
                self._done.set()

            def kill(self):
                self.returncode = -9
                self._done.set()

        r1_started = threading.Event()
        r1_release = threading.Event()
        r2_started = threading.Event()
        r2_release = threading.Event()
        slow_invocations: list[tuple[int, list[str]]] = []

        def _low_level_ufm_slow(cmd: list[str], _cwd: Path, _timeout: int, env: dict[str, str]) -> dict[str, object]:
            bseq = int(env["HTTP_UFM_SLOW_BOUND_LINK_SEQ"])
            aseq = int(env["HTTP_UFM_SLOW_ATTEMPT_SEQ"])
            slow_invocations.append((bseq, list(cmd)))
            if bseq == 1:
                self.assertEqual(1, aseq)
                r1_started.set()
                self.assertTrue(r1_release.wait(timeout=5.0))
                return {
                    "returncode": 0,
                    "stdout": (
                        "[HTTP_ZTP_TASK_RESULT] "
                        + json.dumps(
                            {
                                "schema_version": 1,
                                "task": "switch_collection",
                                "category": "ufm_slow",
                                "state": "success",
                                "bound_link_seq": bseq,
                                "attempt_seq": aseq,
                                "planned": 1,
                                "succeeded": 1,
                                "failed_count": 0,
                                "failed_devices": [],
                                "ufm_run_status": "ok",
                            },
                            separators=(",", ":"),
                        )
                        + "\n"
                    ),
                    "stderr": "",
                }
            if bseq == 2:
                self.assertEqual(2, aseq)
                r2_started.set()
                self.assertTrue(r2_release.wait(timeout=5.0))
                return {
                    "returncode": 0,
                    "stdout": (
                        "[HTTP_ZTP_TASK_RESULT] "
                        + json.dumps(
                            {
                                "schema_version": 1,
                                "task": "switch_collection",
                                "category": "ufm_slow",
                                "state": "success",
                                "bound_link_seq": bseq,
                                "attempt_seq": aseq,
                                "planned": 1,
                                "succeeded": 1,
                                "failed_count": 0,
                                "failed_devices": [],
                                "ufm_run_status": "ok",
                            },
                            separators=(",", ":"),
                        )
                        + "\n"
                    ),
                    "stderr": "",
                }
            if bseq == 3:
                return {"returncode": 1, "stdout": "", "stderr": "ibdiagnet failed on VIP"}
            raise subprocess.TimeoutExpired(cmd, 5)

        with self._isolated_link_worker(
            fake_scripts, _LowLevelChildStandIn, _low_level_ufm_slow, r1_release, r2_release,
        ):
            # 1) Two consecutive real `Auto Link` rounds: Round 1 slow in-flight -> Round 2 queues `pending(2)`
            #    -> Round 1 exits -> auto-completes `published_seq=1` & auto-launches `bound_link_seq=2` -> `published_seq=2, status=='idle'`!
            self.worker.handle_auto_schedule_request(
                {
                    "action": "auto_schedule_apply",
                    "request_id": "real-2r-apply",
                    "selected_categories": ["link"],
                    "intervals": {"link": 20},
                },
                "prod",
                now_mono=10.0,
                now_epoch=10000.0,
                dispatch_async=True,
            )
            self.assertEqual(
                "link",
                self.worker.tick_auto_scheduler("prod", 60, 0, now_mono=10.0, now_epoch=10000.0, dispatch_async=True),
            )
            self.assertTrue(r1_started.wait(timeout=5.0))
            self._join_collection_lane()
            self.assertEqual("Scheduled", self.worker._AUTO_SCHEDULE_STATE["categories"]["link"]["status"])
            self.assertEqual("running", self.worker._AUTO_SCHEDULE_STATE["categories"]["link"]["ufm_slow"]["status"])
            self.assertEqual(1, self.worker._AUTO_SCHEDULE_STATE["categories"]["link"]["ufm_slow"]["bound_link_seq"])
            self.assertEqual(0, self.worker._AUTO_SCHEDULE_STATE["categories"]["link"]["ufm_slow"]["published_seq"])

            # Round 2 `Auto Link` due at +20m while `ufm_slow` #1 is STILL blocked in background:
            self.assertEqual(
                "link",
                self.worker.tick_auto_scheduler("prod", 60, 0, now_mono=1220.0, now_epoch=11210.0, dispatch_async=True),
            )
            self._join_collection_lane()
            ufm_mid = self.worker._AUTO_SCHEDULE_STATE["categories"]["link"]["ufm_slow"]
            self.assertEqual("running", ufm_mid["status"])
            self.assertTrue(ufm_mid["pending"])
            self.assertEqual(2, ufm_mid["pending_bound_link_seq"])

            # Release Round 1 subprocess -> Worker auto-publishes seq=1 AND auto-starts Round 2 (`bound_link_seq=2`)!
            r1_release.set()
            self.assertTrue(r2_started.wait(timeout=5.0))
            ufm_r2_inflight = self.worker._AUTO_SCHEDULE_STATE["categories"]["link"]["ufm_slow"]
            self.assertEqual(1, ufm_r2_inflight["published_seq"])
            self.assertEqual(2, ufm_r2_inflight["bound_link_seq"])
            self.assertEqual(2, ufm_r2_inflight["attempt_seq"])
            self.assertFalse(ufm_r2_inflight["pending"])

            # Release Round 2 subprocess -> Worker auto-publishes seq=2 & transitions to `idle` (`!= 'running'`)!
            r2_release.set()
            self.assertTrue(self.worker.join_ufm_slow_task(timeout=5.0))
            disk_sched = json.loads((self.status_dir / "auto-schedule.status.json").read_text(encoding="utf-8"))
            self.assertEqual(2, disk_sched["categories"]["link"]["ufm_slow"]["published_seq"])
            self.assertEqual(2, disk_sched["categories"]["link"]["ufm_slow"]["bound_link_seq"])
            self.assertEqual("idle", disk_sched["categories"]["link"]["ufm_slow"]["status"])
            busy = asc.inspect_auto_worker_busy_and_credentials(self.status_dir)
            self.assertFalse(busy.busy, busy.busy_reasons)
            for _bseq, argv_cmd in slow_invocations:
                self.assertIn("--category", argv_cmd)
                self.assertEqual("ufm_slow", argv_cmd[argv_cmd.index("--category") + 1])

            # 2) `rc != 0` failure & `TimeoutExpired` exception both auto-complete to `status == 'failed'` (`!= 'running'`)!
            self.assertEqual(
                "link",
                self.worker.tick_auto_scheduler("prod", 60, 0, now_mono=2500.0, now_epoch=12490.0, dispatch_async=True),
            )
            self._join_collection_lane()
            self.assertTrue(self.worker.join_ufm_slow_task(timeout=5.0))
            ufm_after_rc1 = self.worker._AUTO_SCHEDULE_STATE["categories"]["link"]["ufm_slow"]
            self.assertEqual("failed", ufm_after_rc1["status"])
            self.assertEqual(2, ufm_after_rc1["published_seq"])
            busy = asc.inspect_auto_worker_busy_and_credentials(self.status_dir)
            self.assertFalse(busy.busy, busy.busy_reasons)

            self.assertEqual(
                "link",
                self.worker.tick_auto_scheduler("prod", 60, 0, now_mono=3800.0, now_epoch=13790.0, dispatch_async=True),
            )
            self._join_collection_lane()
            self.assertTrue(self.worker.join_ufm_slow_task(timeout=5.0))
            ufm_after_timeout = self.worker._AUTO_SCHEDULE_STATE["categories"]["link"]["ufm_slow"]
            self.assertEqual("failed", ufm_after_timeout["status"])
            self.assertEqual(2, ufm_after_timeout["published_seq"])
            busy = asc.inspect_auto_worker_busy_and_credentials(self.status_dir)
            self.assertFalse(busy.busy, busy.busy_reasons)

            # 3) Project WITHOUT `server_ufm` targets keeps `ufm_slow.status == 'not_applicable'` with ZERO fake `running`:
            proj_b = self.root / "DAY0-Prepare/proj-b"
            proj_b.mkdir(parents=True, exist_ok=True)
            (proj_b / "01-global.yaml").write_text("schema_version: 2\nservers: []\n", encoding="utf-8")
            (proj_b / "02-devices_config.csv").write_text(
                "hostname,type,eth0_ip,eth0_mac,sn\n"
                "spx-leaf01,eth_spx,10.0.0.11,02:00:00:00:00:11,SN_SPX_01\n"
                "nvl-sw01,nvl,10.0.0.41,02:00:00:00:00:41,SN_NVL_01\n",
                encoding="utf-8",
            )
            (self.root / "DAY0-Prepare/activate-project").unlink()
            (self.root / "DAY0-Prepare/activate-project").symlink_to("proj-b")
            _write_active_identity(self.status_dir, "proj-b", "prod", 2)
            prev_slow_count = len(slow_invocations)

            self.worker.handle_auto_schedule_request(
                {
                    "action": "auto_schedule_apply",
                    "request_id": "proj-b-no-ufm-apply",
                    "selected_categories": ["link"],
                    "intervals": {"link": 20},
                },
                "prod",
                now_mono=5000.0,
                now_epoch=15000.0,
                dispatch_async=True,
            )
            self.assertEqual(
                "link",
                self.worker.tick_auto_scheduler("prod", 60, 0, now_mono=5000.0, now_epoch=15000.0, dispatch_async=True),
            )
            self._join_collection_lane()
            ufm_no_target = self.worker._AUTO_SCHEDULE_STATE["categories"]["link"]["ufm_slow"]
            self.assertEqual("not_applicable", ufm_no_target["status"])
            self.assertEqual(0, ufm_no_target["attempt_seq"])
            self.assertEqual(prev_slow_count, len(slow_invocations), "no ufm_slow process may spawn when project has 0 server_ufm")
            busy = asc.inspect_auto_worker_busy_and_credentials(self.status_dir)
            self.assertFalse(busy.busy, busy.busy_reasons)

    def test_r29_06_ufm_slow_rc0_empty_stdout_truncated_json_not_applicable_and_valid_receipt_gates(self) -> None:
        """Codex R29-06: `rc=0` empty stdout, truncated JSON, `not_applicable (planned=0)`, and full valid receipt."""
        proj_a = self.root / "DAY0-Prepare/proj-a"
        proj_a.mkdir(parents=True, exist_ok=True)
        (proj_a / "01-global.yaml").write_text("schema_version: 2\nservers: []\n", encoding="utf-8")
        (proj_a / "02-devices_config.csv").write_text(
            "hostname,type,eth0_ip,eth0_mac,sn\n"
            "spx-leaf01,eth_spx,10.0.0.11,02:00:00:00:00:11,SN_SPX_01\n"
            "ib-sw01,ib,10.0.0.21,02:00:00:00:00:21,SN_IB_01\n"
            "ufm01,server_ufm,10.0.0.31,02:00:00:00:00:31,SN_UFM_01\n",
            encoding="utf-8",
        )
        fake_scripts: dict[str, Path] = {}
        for area in ("ethernet", "infiniband", "nvlink"):
            mon = self.root / area / "monitor"
            mon.mkdir(parents=True, exist_ok=True)
            sh = mon / "cron.sh"
            sh.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            sh.chmod(0o755)
            fake_scripts[area] = sh

        worker_mod = self.worker

        class _FastLinkChildStandIn:
            _next_pid = 79000

            def __init__(self, argv, **kwargs):
                type(self)._next_pid += 1
                self.pid = type(self)._next_pid
                self.args = list(argv)
                self._argv = [str(a) for a in argv]
                self.returncode: int | None = None
                self._done = threading.Event()
                if "--internal-cycle" in self._argv:
                    ctx_fd = int(self._argv[self._argv.index("--internal-cycle-context-fd") + 1])
                    res_fd = int(self._argv[self._argv.index("--internal-cycle-result-fd") + 1])

                    def _drive_internal() -> None:
                        try:
                            ctx_doc = worker_mod._read_collection_cycle_fd_json(ctx_fd)
                            worker_mod._write_collection_cycle_fd_json(
                                res_fd,
                                {
                                    "kind": "ready",
                                    "pid": self.pid,
                                    "boot_id": worker_mod._current_boot_identity(),
                                    "process_start_time": worker_mod._process_start_identity(os.getpid()),
                                },
                            )
                            worker_mod._wait_for_collection_cycle_go(ctx_fd)
                            res = worker_mod.run_collection_slots(
                                ctx_doc["identity"],
                                artifact_bindings={},
                                timeout=30,
                                lock_wait=0,
                                category="link",
                            )
                            worker_mod._write_collection_cycle_fd_json(res_fd, res)
                            self.returncode = 0
                        finally:
                            self._done.set()

                    threading.Thread(target=_drive_internal, daemon=True).start()
                else:
                    out_fh = kwargs.get("stdout")
                    if out_fh is not None and hasattr(out_fh, "write"):
                        out_fh.write(
                            '[HTTP_ZTP_TASK_RESULT] {"schema_version":1,"task":"switch_collection",'
                            '"state":"success","planned":1,"succeeded":1,"failed_count":0,"failed_devices":[]}\n'
                        )
                        out_fh.flush()
                    self.returncode = 0
                    self._done.set()

            def __enter__(self):
                return self

            def __exit__(self, *_a):
                return False

            def poll(self):
                return self.returncode if self._done.is_set() else None

            def wait(self, timeout=None):
                self._done.wait(timeout=timeout)
                return 0 if self.returncode is None else self.returncode

            def communicate(self, input=None, timeout=None):
                self._done.wait(timeout=timeout)
                return ("", "")

        def _na_receipt(bseq: int, aseq: int) -> str:
            return (
                "[HTTP_ZTP_TASK_RESULT] "
                + json.dumps(
                    {
                        "schema_version": 1,
                        "task": "switch_collection",
                        "category": "ufm_slow",
                        "state": "success",
                        "bound_link_seq": bseq,
                        "attempt_seq": aseq,
                        "planned": 0,
                        "succeeded": 0,
                        "failed_count": 0,
                        "failed_devices": [],
                        "ufm_run_status": "not_applicable",
                    },
                    separators=(",", ":"),
                )
                + "\n"
            )

        def _ok_receipt(bseq: int, aseq: int) -> str:
            return (
                "[HTTP_ZTP_TASK_RESULT] "
                + json.dumps(
                    {
                        "schema_version": 1,
                        "task": "switch_collection",
                        "category": "ufm_slow",
                        "state": "success",
                        "bound_link_seq": bseq,
                        "attempt_seq": aseq,
                        "planned": 1,
                        "succeeded": 1,
                        "failed_count": 0,
                        "failed_devices": [],
                        "ufm_run_status": "ok",
                    },
                    separators=(",", ":"),
                )
                + "\n"
            )

        receipt_queue: list[str] = [
            # ① `rc=0` with empty stdout -> `"failed"`, `published_seq` must stay `0`
            "",
            # ② `rc=0` with truncated JSON -> `"failed"`, `published_seq` must stay `0`
            "[HTTP_ZTP_TASK_RESULT] {\n",
            # ③ `rc=0` with `ufm_run_status="not_applicable", planned=0, succeeded=0` -> `"not_applicable"`, `published_seq` must stay `0`
            _na_receipt(3, 3),
            # ④ `rc=0` with complete valid receipt -> `"success"`, `published_seq` advances to `4`!
            _ok_receipt(4, 4),
        ]

        # Direct unit checks on `_execute_single_ufm_slow_attempt` first:
        with mock.patch.object(self.worker, "HTTP_ROOT", self.root):
            o_empty, err_empty = self.worker._execute_single_ufm_slow_attempt(
                "prod", timeout=10, lock_wait=0, bound_link_seq=1, attempt_seq=1,
                runner_override=lambda *_a, **_k: {"returncode": 0, "stdout": "", "stderr": ""},
            )
            self.assertEqual("failed", o_empty)
            self.assertIn("missing [HTTP_ZTP_TASK_RESULT]", err_empty or "")

            o_trunc, err_trunc = self.worker._execute_single_ufm_slow_attempt(
                "prod", timeout=10, lock_wait=0, bound_link_seq=1, attempt_seq=1,
                runner_override=lambda *_a, **_k: {"returncode": 0, "stdout": "[HTTP_ZTP_TASK_RESULT] {\n", "stderr": ""},
            )
            self.assertEqual("failed", o_trunc)
            self.assertIn("malformed", err_trunc or "")

            o_wrong_task, _ = self.worker._execute_single_ufm_slow_attempt(
                "prod", timeout=10, lock_wait=0, bound_link_seq=1, attempt_seq=1,
                runner_override=lambda *_a, **_k: {
                    "returncode": 0,
                    "stdout": '[HTTP_ZTP_TASK_RESULT] {"schema_version":1,"task":"yaml_backup","state":"success","planned":1,"succeeded":1}\n',
                    "stderr": "",
                },
            )
            self.assertEqual("failed", o_wrong_task)

            o_na, err_na = self.worker._execute_single_ufm_slow_attempt(
                "prod", timeout=10, lock_wait=0, bound_link_seq=1, attempt_seq=1,
                runner_override=lambda *_a, **_k: {
                    "returncode": 0,
                    "stdout": _na_receipt(1, 1),
                    "stderr": "",
                },
            )
            self.assertEqual("not_applicable", o_na)
            self.assertIsNone(err_na)

            o_ok, err_ok = self.worker._execute_single_ufm_slow_attempt(
                "prod", timeout=10, lock_wait=0, bound_link_seq=1, attempt_seq=1,
                runner_override=lambda *_a, **_k: {
                    "returncode": 0,
                    "stdout": _ok_receipt(1, 1),
                    "stderr": "",
                },
            )
            self.assertEqual("success", o_ok)
            self.assertIsNone(err_ok)

        # End-to-end Worker scheduler + `published_seq` / `ufm_slow.status` checks across all 4 `rc=0` cases:
        seen_env_seqs: list[tuple[int, int]] = []

        def _queued_runner(cmd: list[str], _cwd: Path, _timeout: int, env: dict[str, str]) -> dict[str, object]:
            seen_env_seqs.append((
                int(env["HTTP_UFM_SLOW_BOUND_LINK_SEQ"]),
                int(env["HTTP_UFM_SLOW_ATTEMPT_SEQ"]),
            ))
            out_s = receipt_queue.pop(0)
            return {"returncode": 0, "stdout": out_s, "stderr": ""}

        with self._isolated_link_worker(
            fake_scripts, _FastLinkChildStandIn, _queued_runner,
        ):
            self.worker.handle_auto_schedule_request(
                {
                    "action": "auto_schedule_apply",
                    "request_id": "r29-06-apply",
                    "selected_categories": ["link"],
                    "intervals": {"link": 20},
                },
                "prod",
                now_mono=10.0,
                now_epoch=20000.0,
                dispatch_async=True,
            )

            # Case ①: `rc=0` empty stdout -> `status == "failed"`, `published_seq == 0`
            self.assertEqual("link", self.worker.tick_auto_scheduler("prod", 60, 0, now_mono=10.0, now_epoch=20000.0, dispatch_async=True))
            self._join_collection_lane()
            self.assertTrue(self.worker.join_ufm_slow_task(timeout=5.0))
            ufm_s1 = self.worker._AUTO_SCHEDULE_STATE["categories"]["link"]["ufm_slow"]
            self.assertEqual("failed", ufm_s1["status"])
            self.assertEqual(0, ufm_s1["published_seq"])

            # Case ②: `rc=0` truncated JSON -> `status == "failed"`, `published_seq == 0`
            self.assertEqual("link", self.worker.tick_auto_scheduler("prod", 60, 0, now_mono=1215.0, now_epoch=21205.0, dispatch_async=True))
            self._join_collection_lane()
            self.assertTrue(self.worker.join_ufm_slow_task(timeout=5.0))
            ufm_s2 = self.worker._AUTO_SCHEDULE_STATE["categories"]["link"]["ufm_slow"]
            self.assertEqual("failed", ufm_s2["status"])
            self.assertEqual(0, ufm_s2["published_seq"])

            # Case ③: `rc=0` `not_applicable (planned=0)` -> `status == "not_applicable"`, `published_seq == 0`
            self.assertEqual("link", self.worker.tick_auto_scheduler("prod", 60, 0, now_mono=2420.0, now_epoch=22410.0, dispatch_async=True))
            self._join_collection_lane()
            self.assertTrue(self.worker.join_ufm_slow_task(timeout=5.0))
            ufm_s3 = self.worker._AUTO_SCHEDULE_STATE["categories"]["link"]["ufm_slow"]
            self.assertEqual("not_applicable", ufm_s3["status"])
            self.assertEqual(0, ufm_s3["published_seq"])

            # Case ④: `rc=0` complete valid receipt -> `status == "idle"`, `published_seq == 4`
            self.assertEqual("link", self.worker.tick_auto_scheduler("prod", 60, 0, now_mono=3625.0, now_epoch=23615.0, dispatch_async=True))
            self._join_collection_lane()
            self.assertTrue(self.worker.join_ufm_slow_task(timeout=5.0))
            ufm_s4 = self.worker._AUTO_SCHEDULE_STATE["categories"]["link"]["ufm_slow"]
            self.assertEqual("idle", ufm_s4["status"])
            self.assertEqual(4, ufm_s4["published_seq"])
            self.assertEqual([(1, 1), (2, 2), (3, 3), (4, 4)], seen_env_seqs)

    def test_r26_08_real_ufm_slow_emitter_consumer_roundtrip_and_nine_negative_rejections(self) -> None:
        """`R26-08` (`AG-06-UFM-SLOW-ROUNDTRIP`): Real `CollectorRun` emitter <-> strict Worker consumer sequence & count gates."""
        cron_mod = _load_script_module("v3126_r26_08_cron", ROOT / "monitor/collector-cron.py")

        def _emit_real_cron_stdout(bseq: str | None, aseq: str | None, *, planned: int = 2, run_status: str = "ok") -> tuple[int, str, dict[str, object]]:
            dummy_cron = object.__new__(cron_mod.CollectorRun)
            dummy_cron.area = "infiniband"
            dummy_cron.ufm_planned = planned
            dummy_cron.ufm_candidates = ["ufm01", "ufm02"]
            dummy_cron.ufm_run_status = run_status
            dummy_cron.ufm_run_reason = ""
            dummy_cron.postprocess_status = "ok"
            dummy_cron.publication_status = "ok"
            dummy_cron.postprocess_errors = []
            dummy_cron.publication_errors = []
            dummy_cron.ufm_ib_analysis = "ok"
            dummy_cron.ufm_run_record_file = "record.json"
            dummy_cron.context_data = None
            dummy_cron.category_target_plan = {}
            dummy_cron.log = lambda *_a, **_k: None

            env_updates: dict[str, str] = {}
            if bseq is not None:
                env_updates["HTTP_UFM_SLOW_BOUND_LINK_SEQ"] = bseq
            if aseq is not None:
                env_updates["HTTP_UFM_SLOW_ATTEMPT_SEQ"] = aseq

            clean_env = {
                k: v for k, v in os.environ.items()
                if k not in {"HTTP_UFM_SLOW_BOUND_LINK_SEQ", "HTTP_UFM_SLOW_ATTEMPT_SEQ"}
            }
            clean_env.update(env_updates)
            buf = io.StringIO()
            with mock.patch.dict(os.environ, clean_env, clear=True), contextlib.redirect_stdout(buf):
                rc = dummy_cron._emit_ufm_slow_completion_result(
                    env_scope="prod",
                    collection_failed=False,
                    ufm_failed=False,
                    ufm_keys_rejected=False,
                )
            stdout_txt = buf.getvalue()
            line = next((ln for ln in stdout_txt.splitlines() if ln.startswith("[HTTP_ZTP_TASK_RESULT] ")), "")
            doc = json.loads(line[len("[HTTP_ZTP_TASK_RESULT] "):]) if line else {}
            return rc, stdout_txt, doc

        # 1) Real emitter invoked via Worker's subprocess env injection (`bound_link_seq=8, attempt_seq=3`):
        self.worker._AUTO_SCHEDULE_STATE = {
            "scope": "prod",
            "project": "proj-a",
            "categories": {
                "link": {
                    "enabled": True,
                    "ufm_slow": {
                        "status": "running",
                        "bound_link_seq": 8,
                        "attempt_seq": 3,
                        "published_seq": 0,
                        "pending": False,
                        "pending_bound_link_seq": None,
                    },
                }
            },
        }

        captured_env: dict[str, str] = {}

        def _real_emitter_via_worker_env(_cmd: list[str], _cwd: Path, _timeout: int, env: dict[str, str]) -> subprocess.CompletedProcess[str]:
            captured_env.update(env)
            rc, out_s, _doc = _emit_real_cron_stdout(
                env.get("HTTP_UFM_SLOW_BOUND_LINK_SEQ"),
                env.get("HTTP_UFM_SLOW_ATTEMPT_SEQ"),
            )
            return subprocess.CompletedProcess(["cron"], rc, out_s, "")

        with (
            mock.patch.object(self.worker, "HTTP_ROOT", self.root),
            mock.patch.object(self.worker, "write_auto_schedule_status", lambda *_a, **_k: {}),
            mock.patch.object(self.worker, "has_ufm_targets", lambda *_a, **_k: True),
        ):
            r1_st, r1_err = self.worker._execute_single_ufm_slow_attempt(
                "prod",
                timeout=60,
                lock_wait=0,
                bound_link_seq=8,
                attempt_seq=3,
                runner_override=_real_emitter_via_worker_env,
            )
            self.assertEqual(("8", "3"), (
                captured_env.get("HTTP_UFM_SLOW_BOUND_LINK_SEQ"),
                captured_env.get("HTTP_UFM_SLOW_ATTEMPT_SEQ"),
            ))
            self.assertEqual("success", r1_st, r1_err)
            self.worker.complete_ufm_slow_run(succeeded=(r1_st == "success"), error_reason=r1_err)
            ufm_state = self.worker._AUTO_SCHEDULE_STATE["categories"]["link"]["ufm_slow"]
            self.assertEqual(8, ufm_state["published_seq"])
            self.assertEqual("idle", ufm_state["status"])

            # 2) All 9 `AG-06-UFM-SLOW-ROUNDTRIP` negatives + strict bool/missing-field spoofs at `(bound_link_seq=9, attempt_seq=4)`
            valid_rcpt: dict[str, object] = {
                "schema_version": 1,
                "task": "switch_collection",
                "category": "ufm_slow",
                "state": "success",
                "planned": 2,
                "succeeded": 2,
                "failed_count": 0,
                "ufm_run_status": "ok",
                "bound_link_seq": 9,
                "attempt_seq": 4,
            }
            negatives: dict[str, str] = {
                "empty_stdout": "",
                "truncated_json": "[HTTP_ZTP_TASK_RESULT] {\n",
                "wrong_bound_link_seq": "[HTTP_ZTP_TASK_RESULT] " + json.dumps({**valid_rcpt, "bound_link_seq": 8}) + "\n",
                "wrong_attempt_seq": "[HTTP_ZTP_TASK_RESULT] " + json.dumps({**valid_rcpt, "attempt_seq": 2}) + "\n",
                "partial_failed_marked_success": "[HTTP_ZTP_TASK_RESULT] " + json.dumps({**valid_rcpt, "succeeded": 1, "failed_count": 1}) + "\n",
                "succeeded_gt_planned": "[HTTP_ZTP_TASK_RESULT] " + json.dumps({**valid_rcpt, "succeeded": 3}) + "\n",
                "zero_planned_nonzero_succeeded": "[HTTP_ZTP_TASK_RESULT] " + json.dumps({**valid_rcpt, "planned": 0, "succeeded": 1}) + "\n",
                "ufm_run_status_skipped": "[HTTP_ZTP_TASK_RESULT] " + json.dumps({**valid_rcpt, "ufm_run_status": "skipped"}) + "\n",
                "unknown_schema_version_99": "[HTTP_ZTP_TASK_RESULT] " + json.dumps({**valid_rcpt, "schema_version": 99}) + "\n",
                # Additional strict fail-closed invariants:
                "ufm_run_status_partial": "[HTTP_ZTP_TASK_RESULT] " + json.dumps({**valid_rcpt, "ufm_run_status": "partial"}) + "\n",
                "zero_planned_ok_status": "[HTTP_ZTP_TASK_RESULT] " + json.dumps({**valid_rcpt, "planned": 0, "succeeded": 0}) + "\n",
                "missing_bound_link_seq": "[HTTP_ZTP_TASK_RESULT] " + json.dumps({k: v for k, v in valid_rcpt.items() if k != "bound_link_seq"}) + "\n",
                "missing_attempt_seq": "[HTTP_ZTP_TASK_RESULT] " + json.dumps({k: v for k, v in valid_rcpt.items() if k != "attempt_seq"}) + "\n",
                "missing_category": "[HTTP_ZTP_TASK_RESULT] " + json.dumps({k: v for k, v in valid_rcpt.items() if k != "category"}) + "\n",
                "bool_bound_link_seq": "[HTTP_ZTP_TASK_RESULT] " + json.dumps({**valid_rcpt, "bound_link_seq": True, "attempt_seq": 4}) + "\n",
                "bool_attempt_seq": "[HTTP_ZTP_TASK_RESULT] " + json.dumps({**valid_rcpt, "bound_link_seq": 9, "attempt_seq": True}) + "\n",
                "bool_schema_version": "[HTTP_ZTP_TASK_RESULT] " + json.dumps({**valid_rcpt, "schema_version": True}) + "\n",
                "bool_counts": "[HTTP_ZTP_TASK_RESULT] " + json.dumps({**valid_rcpt, "planned": True, "succeeded": True, "failed_count": False}) + "\n",
            }
            for neg_name, bad_stdout in negatives.items():
                with self.subTest(negative=neg_name):
                    ufm_state["status"] = "running"
                    ufm_state["bound_link_seq"] = 9
                    ufm_state["attempt_seq"] = 4
                    before_pub = int(ufm_state["published_seq"])
                    proc_bad = subprocess.CompletedProcess(["cron"], 0, bad_stdout, "")
                    st_bad, err_bad = self.worker._execute_single_ufm_slow_attempt(
                        "prod",
                        timeout=60,
                        lock_wait=0,
                        bound_link_seq=9 if not neg_name.startswith("bool_") else (1 if neg_name == "bool_bound_link_seq" else 9),
                        attempt_seq=4 if neg_name != "bool_attempt_seq" else 1,
                        runner_override=lambda *_a, _p=proc_bad, **_k: _p,
                    )
                    self.assertEqual("failed", st_bad, f"{neg_name} must fail closed, got {st_bad!r}")
                    self.assertTrue(bool(err_bad))
                    self.worker.complete_ufm_slow_run(succeeded=(st_bad == "success"), error_reason=err_bad)
                    self.assertEqual(before_pub, int(ufm_state["published_seq"]), f"{neg_name} advanced published_seq!")
                    self.assertEqual("failed", ufm_state["status"])

            # 3) Also verify state-derived expected `(bound_link_seq, attempt_seq)` when omitted from kwargs,
            #    and clean recovery on subsequent valid attempt (`bound_link_seq=10, attempt_seq=5` -> `published_seq == 10`)!
            ufm_state["status"] = "running"
            ufm_state["bound_link_seq"] = 10
            ufm_state["attempt_seq"] = 5
            emit_rc_10, real_out_10, emit_doc_10 = _emit_real_cron_stdout("10", "5")
            self.assertEqual(0, emit_rc_10)
            self.assertEqual((10, 5), (emit_doc_10["bound_link_seq"], emit_doc_10["attempt_seq"]))

            st_mismatch_state, _ = self.worker._execute_single_ufm_slow_attempt(
                "prod",
                timeout=60,
                lock_wait=0,
                runner_override=lambda *_a, **_k: subprocess.CompletedProcess(
                    ["cron"], 0, "[HTTP_ZTP_TASK_RESULT] " + json.dumps({**valid_rcpt, "bound_link_seq": 9, "attempt_seq": 5}) + "\n", ""
                ),
            )
            self.assertEqual("failed", st_mismatch_state)

            rec_st, rec_err = self.worker._execute_single_ufm_slow_attempt(
                "prod",
                timeout=60,
                lock_wait=0,
                bound_link_seq=10,
                attempt_seq=5,
                runner_override=lambda *_a, **_k: subprocess.CompletedProcess(["cron"], 0, real_out_10, ""),
            )
            self.assertEqual("success", rec_st, rec_err)
            self.worker.complete_ufm_slow_run(succeeded=(rec_st == "success"), error_reason=rec_err)
            self.assertEqual(10, int(ufm_state["published_seq"]))
            self.assertEqual("idle", ufm_state["status"])
            self.assertNotIn("last_error", ufm_state)

    def test_r26_10_simultaneous_device_link_config_auto_due_non_starvation_under_shared_lock(self) -> None:
        """`R26-10`: Simultaneous `Device + Link + Config` `Auto` due ticks execute deterministically without starvation under shared lock."""
        (self.root / "DAY0-Prepare/proj-a/02-devices_config.csv").write_text(
            "hostname,type,eth0_ip,eth0_mac\n"
            "spx-leaf01,eth_spx,10.0.0.11,02:00:00:00:00:11\n",
            encoding="utf-8",
        )
        with (
            mock.patch.object(self.worker, "HTTP_ROOT", self.root),
            mock.patch.object(self.worker, "STATUS_DIR", self.status_dir),
        ):
            # Apply all 3 `Auto` categories simultaneously (`link=20m`, `device=1h`, `config=2h`) at `t=0`:
            apply_resp, apply_code = self.worker.handle_auto_schedule_request(
                {
                    "action": "auto_schedule_apply",
                    "request_id": "r26-10-multi-auto",
                    "selected_categories": ["device", "link", "config"],
                    "intervals": {"device": 1, "link": 20, "config": 2},
                    "passwords": {"eth": "ValidRamPw", "ib": None, "nvl": None},
                },
                "prod",
                now_mono=0.0,
                now_epoch=10000.0,
                dispatch_async=False,
            )
            self.assertEqual("200 OK", apply_code)
            self.assertTrue(apply_resp["confirmed"])

            # 1) Concurrent contender threads hitting `tick_auto_scheduler` at `t=0` under `_AUTO_SCHEDULE_LOCK`
            #    must dispatch EXACTLY ONE winner (`link`), with zero double-dispatch!
            barrier = threading.Barrier(6)

            def _contend_tick(mono_t: float, epoch_t: float) -> str | None:
                barrier.wait(timeout=5.0)
                return self.worker.tick_auto_scheduler(
                    "prod", 60, 0, now_mono=mono_t, now_epoch=epoch_t, dispatch_async=False,
                )

            t0_dispatched: list[str] = []
            for step_idx, step_mono in enumerate((0.0, 30.0, 60.0)):
                with ThreadPoolExecutor(max_workers=6) as pool:
                    winners = [
                        f.result(timeout=5.0)
                        for f in [pool.submit(_contend_tick, step_mono, 10000.0 + step_mono) for _ in range(6)]
                    ]
                non_none = [w for w in winners if w is not None]
                self.assertEqual(1, len(non_none), f"step {step_idx} concurrent ticks dispatched {non_none}")
                won_cat = non_none[0]
                t0_dispatched.append(won_cat)
                run_id = str(self.worker._AUTO_SCHEDULE_STATE["categories"][won_cat]["in_flight_run_id"])
                self.worker.complete_auto_category_run(
                    won_cat, run_id, now_mono=step_mono + 20.0, now_epoch=10020.0 + step_mono,
                )

            # Initial simultaneous `t=0` batch executes all 3 categories deterministically by shortest interval (`link -> device -> config`):
            self.assertEqual(["link", "device", "config"], t0_dispatched)

            # 2) Jump to common multi-due point `t=7260` (> 2h) where `link`, `device`, and `config` ALL contend repeatedly
            #    while each run takes `1250s` (> `20m` `link` interval, so `link` becomes due again before every next tick!):
            contend_order: list[str] = []
            cur_mono = 7260.0
            for _round in range(4):
                with ThreadPoolExecutor(max_workers=6) as pool:
                    winners = [
                        f.result(timeout=5.0)
                        for f in [pool.submit(_contend_tick, cur_mono, 10000.0 + cur_mono) for _ in range(6)]
                    ]
                non_none = [w for w in winners if w is not None]
                self.assertEqual(1, len(non_none))
                won_cat = non_none[0]
                contend_order.append(won_cat)
                run_id = str(self.worker._AUTO_SCHEDULE_STATE["categories"][won_cat]["in_flight_run_id"])
                cur_mono += 1250.0
                self.worker.complete_auto_category_run(
                    won_cat, run_id, now_mono=cur_mono, now_epoch=10000.0 + cur_mono,
                )

            # `link` wins at most 2 consecutive yields (`STARVATION_YIELD_THRESHOLD == 2`), after which BOTH `device` and `config`
            # are promoted and guaranteed execution without starvation!
            self.assertEqual(["link", "link", "device", "config"], contend_order)


class V3125RamAuthPoolHaltAndRmaIsolationTests(unittest.TestCase):
    """Tests for `credential_version` CAS, pool circuit-breaker, no-empty-pw, UTF-8 YAML, and `R25-28` RMA isolation."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.worker = _load_script_module("v3125_auth_worker", ROOT / "monitor/switch-collection-worker.py")
        cls.backup = _load_script_module("v3125_yaml_collect", ROOT / "ztp/backup/yaml-collect.py")

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(dir=_owned_tmp_dir(), prefix="v3125-auth-")
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name).resolve()
        self.status_dir = self.root / "monitor/status"
        self.status_dir.mkdir(parents=True, mode=0o755)
        self.worker._AUTO_SCHEDULE_STATE = None
        self.worker._REQUEST_ACK_CACHE.clear()
        self.worker._ATTEMPT_OUTCOMES.clear()
        self.worker._clear_all_ram_passwords()
        self.backup.reset_platform_auth_state()
        self.backup._AUTH_MODES.clear()

    def tearDown(self) -> None:
        self.worker._clear_all_ram_passwords()
        self.worker._AUTO_SCHEDULE_STATE = None
        self.backup.reset_platform_auth_state()
        self.backup._AUTH_MODES.clear()

    def test_new_password_version_v_plus_1_is_never_halted_by_late_version_v_failure(self) -> None:
        (self.root / "DAY0-Prepare/proj-a").mkdir(parents=True)
        (self.root / "DAY0-Prepare/activate-project").symlink_to("proj-a")
        _write_active_identity(self.status_dir, "proj-a", "prod", 1)

        with (
            mock.patch.object(self.worker, "HTTP_ROOT", self.root),
            mock.patch.object(self.worker, "STATUS_DIR", self.status_dir),
        ):
            # 1) Apply V=1 wrong password on `eth`:
            self.worker.handle_auto_schedule_request(
                {
                    "action": "auto_schedule_apply",
                    "request_id": "cred-v1",
                    "selected_categories": ["config"],
                    "intervals": {"config": 12},
                    "passwords": {"eth": "WrongV1Pw", "ib": None, "nvl": None},
                },
                "prod",
                dispatch_async=False,
            )
            pw_map_v1, ctx_v1 = self.worker._build_backup_dispatch_credentials()
            self.assertEqual("WrongV1Pw", pw_map_v1["eth"])
            self.assertEqual(1, ctx_v1["credential_versions"]["eth"])

            # 2) While V=1 backup is in-flight, user supplies new password -> increments to V+1 == 2!
            self.worker.handle_auto_schedule_request(
                {
                    "action": "auto_schedule_apply",
                    "request_id": "cred-v2",
                    "selected_categories": ["config"],
                    "intervals": {"config": 12},
                    "passwords": {"eth": "FreshCorrectV2Pw", "ib": None, "nvl": None},
                },
                "prod",
                dispatch_async=False,
            )
            self.assertEqual(
                2,
                self.worker._AUTO_SCHEDULE_STATE["categories"]["config"]["credentials"]["eth"]["credential_version"],
            )

            # 3) Late failure from V=1 arrives -> MUST NOT halt V+1 (`auth_halted` stays `False`)!
            self.worker.record_backup_credential_outcomes(
                ctx_v1,
                auth_failures={"eth": "auth_failed: Permission denied"},
                missing_passwords={},
            )
            eth_meta_after_late = self.worker._AUTO_SCHEDULE_STATE["categories"]["config"]["credentials"]["eth"]
            self.assertFalse(eth_meta_after_late["auth_halted"])
            self.assertIsNone(eth_meta_after_late["halt_reason"])

            # 4) Matching current version V=2 failure DOES set `auth_halted=True`, and later new V=3 clears it:
            _pw_map_v2, ctx_v2 = self.worker._build_backup_dispatch_credentials()
            self.worker.record_backup_credential_outcomes(
                ctx_v2,
                auth_failures={"eth": "sudo_authentication_failed: Sorry, try again."},
                missing_passwords={},
            )
            self.assertTrue(self.worker._AUTO_SCHEDULE_STATE["categories"]["config"]["credentials"]["eth"]["auth_halted"])

            self.worker.handle_auto_schedule_request(
                {
                    "action": "auto_schedule_apply",
                    "request_id": "cred-v3",
                    "selected_categories": ["config"],
                    "intervals": {"config": 12},
                    "passwords": {"eth": "RecoveredV3Pw", "ib": None, "nvl": None},
                },
                "prod",
                dispatch_async=False,
            )
            eth_meta_v3 = self.worker._AUTO_SCHEDULE_STATE["categories"]["config"]["credentials"]["eth"]
            self.assertEqual(3, eth_meta_v3["credential_version"])
            self.assertFalse(eth_meta_v3["auth_halted"])
            self.assertIsNone(eth_meta_v3["halt_reason"])

    def test_yaml_collect_forbids_empty_password_probes_and_reports_credentials_required(self) -> None:
        # 1) Direct `_password_ssh_env("")` and `_password_ssh_attempt(..., "", ...)` fail closed:
        with self.assertRaisesRegex(ValueError, "credentials_required_after_restart"):
            with self.backup._password_ssh_env(""):
                pass
        with self.assertRaisesRegex(ValueError, "credentials_required_after_restart"):
            self.backup._password_ssh_attempt(
                "cumulus", "", "192.0.2.10", "true", 5, self.root, "prod",
            )

        # 2) SSH publickey rejected + no RAM password -> NEVER calls `_password_ssh_attempt`, reports `credentials_required_after_restart`:
        out_dir = self.root / "backup-root/batch1"
        for fam in ("eth", "spx", "ib", "nvl"):
            (out_dir / fam).mkdir(parents=True, mode=0o700)
        dev = {
            "hostname": "leaf01",
            "fmt": "eth",
            "eth0_ip": "192.0.2.10",
            "eth0_pfx": "24",
            "eth0_gw": "192.0.2.1",
            "eth0_mac": "02:00:00:00:00:10",
            "sn": "SNLEAF0001",
            "eth1_ip": "198.51.100.10",
            "eth1_pfx": "24",
            "eth1_gw": "198.51.100.1",
            "eth1_mac": "",
            "alternate_ssh_ips": ["192.0.2.250"],
        }
        fake_key_fail = subprocess.CompletedProcess(
            ["ssh"], 255, "", "cumulus@192.0.2.10: Permission denied (publickey,password).",
        )
        with (
            mock.patch.object(self.backup, "_ENVIRONMENT", "prod"),
            mock.patch.object(self.backup, "_run_ssh", return_value=fake_key_fail) as run_ssh_mock,
            mock.patch.object(
                self.backup,
                "_password_ssh_attempt",
                side_effect=AssertionError("empty password must never invoke _password_ssh_attempt"),
            ),
        ):
            log_ssh, res_ssh = self.backup.collect_device(dev, str(out_dir), "", "", "")
        self.assertIsNone(res_ssh)
        self.assertEqual(1, run_ssh_mock.call_count, "must stop immediately without probing alternate IPs")
        self.assertTrue(any("credentials_required_after_restart" in ln for ln in log_ssh), log_ssh)

        # 3) SSH publickey succeeds, `sudo -n` asks for password, RAM password empty -> NEVER calls `sudo -S`:
        sudo_calls: list[tuple[str, object]] = []

        def _fake_ssh_key_ok_sudo_needs_pw(_u, _pw, _ip, cmd, **kwargs):
            sudo_calls.append((cmd, kwargs.get("stdin_text")))
            if cmd.startswith("hostname"):
                return "leaf01\n", "", 0
            if "eth0/address" in cmd:
                return "02:00:00:00:00:10\n", "", 0
            if cmd == self.backup.SN_CMD:
                return "SNLEAF0001\n", "", 0
            if cmd.startswith("sudo -n cat "):
                return "", "sudo: a password is required", 1
            if cmd.startswith("sudo -S"):
                raise AssertionError("empty password must never invoke sudo -S")
            if "__HTTP_NET_META_BEGIN__" in cmd:
                return "__HTTP_NET_META_BEGIN__\n__HTTP_NET_META_END__\n", "", 0
            return "", "", 0

        with (
            mock.patch.object(self.backup, "_ENVIRONMENT", "prod"),
            mock.patch.object(self.backup, "_ssh", side_effect=_fake_ssh_key_ok_sudo_needs_pw),
        ):
            _log_sudo, res_sudo = self.backup.collect_device(dev, str(out_dir), "", "", "")
        self.assertIsNotNone(res_sudo)
        self.assertFalse(res_sudo["yaml_ok"])
        self.assertIn("credentials_required_after_restart", res_sudo["yaml_error"])

    def test_first_wrong_password_halts_same_platform_pool_immediately_for_ssh_and_sudo(self) -> None:
        # Subcase A: SSH password `auth_failed` across 8 concurrent ETH/SPX switches + 1 valid IB switch:
        out_a = self.root / "pool-a/batch"
        for fam in ("eth", "spx", "ib", "nvl"):
            (out_a / fam).mkdir(parents=True, mode=0o700)

        eth_devs = [
            {
                "hostname": f"eth-sw{i:02d}",
                "fmt": "spx" if i % 2 else "eth",
                "eth0_ip": f"192.0.2.{10 + i}",
                "eth0_pfx": "24",
                "eth0_gw": "192.0.2.1",
                "eth0_mac": f"02:00:00:00:01:{i:02x}",
                "sn": f"SNETH{i:04d}",
                "eth1_ip": "",
                "eth1_pfx": "",
                "eth1_gw": "",
                "eth1_mac": "",
                "alternate_ssh_ips": [],
            }
            for i in range(1, 9)
        ]
        ib_dev = {
            "hostname": "ib-sw01",
            "fmt": "ib",
            "eth0_ip": "192.0.2.99",
            "eth0_pfx": "24",
            "eth0_gw": "192.0.2.1",
            "eth0_mac": "02:00:00:00:02:01",
            "sn": "SNIB0001",
            "eth1_ip": "",
            "eth1_pfx": "",
            "eth1_gw": "",
            "eth1_mac": "",
            "alternate_ssh_ips": [],
        }

        pw_attempts_lock = threading.Lock()
        eth_pw_attempts: list[str] = []
        spx_pw_attempts: list[str] = []
        ib_pw_attempts: list[str] = []

        def _fake_run_ssh_key_fail(user, ip, cmd, _timeout, extra_opts, env=None, stdin_text=None):
            return subprocess.CompletedProcess(
                ["ssh"], 255, "", f"{user}@{ip}: Permission denied (publickey,password).",
            )

        def _fake_pw_ssh_attempt(user, password, target, command, timeout, project_output, scope, stdin_text=None):
            with pw_attempts_lock:
                if user == "cumulus":
                    if password == "BadSpxPw":
                        spx_pw_attempts.append(target)
                    elif password == "BadEthPw":
                        eth_pw_attempts.append(target)
                    else:
                        raise AssertionError("unexpected password slot")
                    rc = subprocess.CompletedProcess(["ssh"], 255, "", "Permission denied, please try again.")
                    return rc, None, project_output / "pin"
                ib_pw_attempts.append((target, command))
                out = {
                    "true": "",
                    "hostname -s 2>/dev/null": "ib-sw01\n",
                    "cat /sys/class/net/eth0/address 2>/dev/null": "02:00:00:00:02:01\n",
                    self.backup.SN_CMD: "SNIB0001\n",
                }.get(command, "- set:\n    system:\n      hostname: ib-sw01\n" if command.startswith("sudo ") else "__HTTP_NET_META_BEGIN__\n__HTTP_NET_META_END__\n")
                return subprocess.CompletedProcess(["ssh"], 0, out, ""), None, project_output / "pin"

        self.backup.reset_platform_auth_state()
        self.backup._AUTH_MODES.clear()
        with (
            mock.patch.object(self.backup, "_ENVIRONMENT", "prod"),
            mock.patch.object(self.backup, "_run_ssh", side_effect=_fake_run_ssh_key_fail),
            mock.patch.object(self.backup, "_password_ssh_attempt", side_effect=_fake_pw_ssh_attempt),
        ):
            with ThreadPoolExecutor(max_workers=8) as pool:
                futs = [
                    pool.submit(self.backup.collect_device, d, str(out_a), "BadEthPw", "GoodIbPw", "", spx_pass="BadSpxPw")
                    for d in [*eth_devs, ib_dev]
                ]
                results_a = [f.result() for f in futs]

        # Authentication pauses are independent even with the same SSH user.
        self.assertEqual(1, len(spx_pw_attempts))
        self.assertEqual(1, len(eth_pw_attempts), f"expected 1 ETH password attempt, got {eth_pw_attempts}")
        ib_log, ib_res = results_a[-1]
        self.assertIsNotNone(ib_res, ib_log)
        self.assertTrue(ib_res["yaml_ok"])

        # Subcase B: `sudo_authentication_failed` across 6 concurrent ETH switches:
        out_b = self.root / "pool-b/batch"
        for fam in ("eth", "spx", "ib", "nvl"):
            (out_b / fam).mkdir(parents=True, mode=0o700)
        sudo_s_attempts: list[str] = []

        def _fake_ssh_sudo_wrong(_u, _pw, ip, cmd, **kwargs):
            idx = int(ip.rsplit(".", 1)[1]) - 10
            if cmd.startswith("hostname"):
                return f"eth-sw{idx:02d}\n", "", 0
            if "eth0/address" in cmd:
                return f"02:00:00:00:01:{idx:02x}\n", "", 0
            if cmd == self.backup.SN_CMD:
                return f"SNETH{idx:04d}\n", "", 0
            if cmd.startswith("sudo -n cat "):
                return "", "sudo: a password is required", 1
            if cmd.startswith("sudo -S"):
                with pw_attempts_lock:
                    sudo_s_attempts.append(ip)
                return "", "Sorry, try again.\nsudo: 1 incorrect password attempt", 1
            return "__HTTP_NET_META_BEGIN__\n__HTTP_NET_META_END__\n", "", 0

        self.backup.reset_platform_auth_state()
        self.backup._AUTH_MODES.clear()
        with (
            mock.patch.object(self.backup, "_ENVIRONMENT", "prod"),
            mock.patch.object(self.backup, "_ssh", side_effect=_fake_ssh_sudo_wrong),
        ):
            with ThreadPoolExecutor(max_workers=6) as pool:
                futs_b = [
                    pool.submit(self.backup.collect_device, d, str(out_b), "BadSudoPw", "", "")
                    for d in eth_devs[:6]
                ]
                _ = [f.result() for f in futs_b]

        self.assertEqual(1, len(sudo_s_attempts), f"expected 1 sudo -S attempt, got {sudo_s_attempts}")

    def test_startup_yaml_rejects_invalid_utf8_0xff_and_empty_bytes(self) -> None:
        out_dir = self.root / "utf8-check/batch"
        (out_dir / "eth").mkdir(parents=True, mode=0o700)

        for bad_payload in (b"- set:\n  bad: \xff\xfe\n", b"", b"   \n\t  ", b"- set:\x00null\n"):
            with self.subTest(payload=bad_payload[:12]), self.assertRaises(ValueError):
                self.backup._write_sensitive_backup_yaml(str(out_dir / "eth"), "leaf01.yaml", bad_payload)
            self.assertFalse((out_dir / "eth/leaf01.yaml").exists())

        good_receipt = self.backup._write_sensitive_backup_yaml(
            str(out_dir / "eth"), "leaf01.yaml", "- set:\n    system:\n      hostname: leaf01\n",
        )
        self.assertGreater(good_receipt["size_bytes"], 0)
        self.assertTrue((out_dir / "eth/leaf01.yaml").is_file())

    def test_pure_monitor_updated_identities_and_midflight_rma_swap_result_isolation(self) -> None:
        initial_csv = (
            "hostname,type,template,eth0_ip,netmask,eth0_gw,eth0_mac,sn\n"
            "leaf01,eth,leaf,192.0.2.11,24,192.0.2.1,02:00:00:00:00:11,OLD_SN_0001\n"
            "leaf02,eth,leaf,192.0.2.12,24,192.0.2.1,02:00:00:00:00:12,KEEP_SN_0002\n"
        )
        swapped_csv = (
            "hostname,type,template,eth0_ip,netmask,eth0_gw,eth0_mac,sn\n"
            "leaf01,eth,leaf,192.0.2.11,24,192.0.2.1,02:00:00:00:00:99,NEW_SN_9999\n"
            "leaf02,eth,leaf,192.0.2.12,24,192.0.2.1,02:00:00:00:00:12,KEEP_SN_0002\n"
        )
        proj = _stage_pure_monitor_committed_project(
            self.root, "proj-rma", initial_csv, cleanup_cb=self.addCleanup,
        )
        _write_active_identity(self.status_dir, "proj-rma", "prod", 1)

        # 1) Worker dispatches backup while `leaf01` has `OLD_SN_0001`, then mid-flight RMA updates CSV to `NEW_SN_9999`:
        fake_yaml_script = self.root / "ztp/backup/yaml-collect.py"
        fake_yaml_script.parent.mkdir(parents=True, exist_ok=True)
        fake_yaml_script.write_text("#!/usr/bin/env python3\n", encoding="utf-8")

        def _midflight_swap_run(command, cwd, timeout, *, pass_fds=(), lane="backup", env=None):
            _ = os.read(pass_fds[0], 4096)
            # Mid-flight RMA swap of `leaf01` in `02-devices_config.csv` (without `11-load.py`):
            (proj / "02-devices_config.csv").write_text(swapped_csv, encoding="utf-8")
            # Old `leaf01` pre-swap hardware reported an auth/connect failure while `leaf02` succeeded!
            marker = {
                "schema_version": 1,
                "task": "yaml_backup",
                "state": "partial",
                "planned": 2,
                "succeeded": 1,
                "failed_count": 1,
                "failed_devices": [
                    {
                        "hostname": "leaf01",
                        "operation": "connect",
                        "reason": "auth_failed (eth): Permission denied on pre-swap switch",
                    }
                ],
            }
            return {
                "returncode": 0,
                "stdout": "[HTTP_ZTP_TASK_RESULT] " + json.dumps(marker) + "\n",
                "stderr": "",
            }, False

        with (
            mock.patch.object(self.worker, "HTTP_ROOT", self.root),
            mock.patch.object(self.worker, "STATUS_DIR", self.status_dir),
            mock.patch.object(self.worker, "YAML_BACKUP_STATUS_FILE", self.status_dir / "yaml-backup.status.json"),
            mock.patch.object(self.worker, "YAML_BACKUP_SCRIPT", fake_yaml_script),
            mock.patch.object(self.worker, "run_interruptible", side_effect=_midflight_swap_run),
        ):
            self.worker.handle_auto_schedule_request(
                {
                    "action": "auto_schedule_apply",
                    "request_id": "rma-cfg-apply",
                    "selected_categories": ["config"],
                    "intervals": {"config": 12},
                    "passwords": {"eth": "ValidSwitchPw", "ib": None, "nvl": None},
                },
                "prod",
                dispatch_async=False,
            )
            pw_map, cred_ctx = self.worker._build_backup_dispatch_credentials()
            ok = self.worker.run_yaml_backup(
                "",
                "prod",
                60,
                0,
                passwords=pw_map,
                enforce_cooldown=False,
                credential_dispatch_ctx=cred_ctx,
            )
            self.assertTrue(ok)
            bak_status = json.loads((self.status_dir / "yaml-backup.status.json").read_text(encoding="utf-8"))
            # Unchanged `leaf02` published as `success`; swapped `leaf01` isolated to history & did NOT trip `auth_halted`!
            self.assertEqual("success", bak_status["state"])
            self.assertEqual(["leaf02"], bak_status["current_device_backups"])
            self.assertEqual(1, len(bak_status["isolated_history_devices"]))
            self.assertEqual("leaf01", bak_status["isolated_history_devices"][0]["hostname"])
            self.assertEqual("identity_changed", bak_status["isolated_history_devices"][0]["change_reason"])
            self.assertFalse(
                self.worker._AUTO_SCHEDULE_STATE["categories"]["config"]["credentials"]["eth"]["auth_halted"]
            )

        # 2) `yaml-collect.py` `load_devices_csv` reads the pure-monitor updated `(NEW_SN_9999, 02:00:00:00:00:99)`
        #    without `11-load.py`, rejecting old hardware and accepting the replacement switch!
        with mock.patch.object(self.backup, "HTTP_ROOT", str(self.root)):
            loaded_devs = self.backup.load_devices_csv(str(proj / "02-devices_config.csv"))
        by_hn = {d["hostname"]: d for d in loaded_devs}
        self.assertEqual("NEW_SN_9999", by_hn["leaf01"]["sn"])
        self.assertEqual("02:00:00:00:00:99", by_hn["leaf01"]["eth0_mac"])

        out_old = self.root / "rma-verify/old-hw"
        out_new = self.root / "rma-verify/new-hw"
        (out_old / "eth").mkdir(parents=True, mode=0o700)
        (out_new / "eth").mkdir(parents=True, mode=0o700)

        with (
            mock.patch.object(self.backup, "_ENVIRONMENT", "prod"),
            mock.patch.object(
                self.backup,
                "_ssh",
                side_effect=lambda _u, _p, _ip, cmd, **_kw: (
                    ("leaf01\n", "", 0) if cmd.startswith("hostname")
                    else ("02:00:00:00:00:11\n", "", 0) if "eth0/address" in cmd
                    else ("OLD_SN_0001\n", "", 0) if cmd == self.backup.SN_CMD
                    else ("- set: {}\n", "", 0)
                ),
            ),
        ):
            _old_log, old_res = self.backup.collect_device(by_hn["leaf01"], str(out_old), None, "", "")
        self.assertIsNone(old_res)
        self.assertFalse((out_old / "eth/leaf01.yaml").exists())

        with (
            mock.patch.object(self.backup, "_ENVIRONMENT", "prod"),
            mock.patch.object(
                self.backup,
                "_ssh",
                side_effect=lambda _u, _p, _ip, cmd, **_kw: (
                    ("leaf01\n", "", 0) if cmd.startswith("hostname")
                    else ("02:00:00:00:00:99\n", "", 0) if "eth0/address" in cmd
                    else ("NEW_SN_9999\n", "", 0) if cmd == self.backup.SN_CMD
                    else ("- set:\n    system:\n      hostname: leaf01\n", "", 0) if cmd.startswith("sudo ")
                    else ("__HTTP_NET_META_BEGIN__\n__HTTP_NET_META_END__\n", "", 0)
                ),
            ),
        ):
            _new_log, new_res = self.backup.collect_device(by_hn["leaf01"], str(out_new), None, "", "")
        self.assertIsNotNone(new_res)
        self.assertTrue(new_res["yaml_ok"])
        self.assertTrue((out_new / "eth/leaf01.yaml").is_file())


if __name__ == "__main__":
    unittest.main()
