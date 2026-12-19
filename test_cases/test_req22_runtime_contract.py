"""Independent REQ22 DHCP runtime input and mode expectations."""

from __future__ import annotations

import ast
import hashlib
import inspect
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from types import SimpleNamespace
from unittest import mock

from test_cases.module_loader import load_script


ROOT = Path(__file__).resolve().parents[1]
RUNTIME = load_script("req22_runtime_contract", ROOT / "tools/ztp_service_runtime.py")
LOAD = load_script("req22_load_contract", ROOT / "DAY0-Prepare/11-load.py")
DHCP = load_script(
    "req22_dhcp_generator_contract",
    ROOT / "ztp/config/isc-dhcp-server/c1-generate_dhcp.py",
)
HEADER = (
    "shared_network,subnet,netmask,range_start,range_end,routers,"
    "ztp_service_ip,cumulus_profile,nvos_ztp\n"
)


class Req22RuntimeInputTests(unittest.TestCase):
    @staticmethod
    def _project(root: Path, *, dhcp: str, ztp: str) -> Path:
        project = root / "DAY0-Prepare" / "fixture"
        project.mkdir(parents=True)
        # R-016 §2 (O4 左列): the project is DAY0-Prepare/activate-project's.
        (root / "DAY0-Prepare/activate-project").symlink_to("fixture")
        (project / "01-global.yaml").write_text(
            "common:\n  mgmt:\n"
            f"    dhcp-server:\n      status: {dhcp}\n"
            "    http:\n      status: enabled\n      address: 192.0.2.10\n"
            f"    ztp:\n      status: {ztp}\n",
            encoding="utf-8",
        )
        (project / "02-dhcp-subnet_config.csv").write_text(
            HEADER, encoding="utf-8",
        )
        return project

    def test_load_rejects_subnet_replacement_before_receipt_admission(self):
        for phase in ("after_validation", "during_source_hash"):
            with self.subTest(phase=phase), tempfile.TemporaryDirectory() as directory:
                project = Path(directory)
                subnet = project / "02-dhcp-subnet_config.csv"
                subnet.write_text(HEADER, encoding="utf-8")
                replacement = project / "replacement.csv"
                replacement.write_text(
                    HEADER if phase == "during_source_hash"
                    else HEADER.replace("shared_network", "shared_networb"),
                    encoding="utf-8",
                )
                self.assertEqual(subnet.stat().st_size, replacement.stat().st_size)
                (project / "01-global.yaml").write_text("common: {}\n", encoding="utf-8")
                (project / "02-devices_config.csv").write_text("hostname,type\n", encoding="utf-8")
                p2p = project / "p2p.xlsx"
                p2p.write_bytes(b"read-only fixture\n")
                args = SimpleNamespace(
                    p2p_file=None, deployment_scope="all", switch_scope="all",
                    no_upgrade=True, mini=None, ssh_dir=None,
                )
                real_sha = LOAD._sha256_path
                swapped = False

                def swap():
                    nonlocal swapped
                    subnet.rename(project / "old.csv")
                    replacement.rename(subnet)
                    swapped = True

                def validate_then_swap(_path, _settings):
                    if phase == "after_validation":
                        swap()

                def hash_then_swap(path):
                    if phase == "during_source_hash" and Path(path) == subnet and not swapped:
                        swap()
                    return real_sha(path)

                with mock.patch.object(LOAD, "_load_global_document", return_value={}), \
                        mock.patch.object(
                            LOAD, "load_global", return_value=SimpleNamespace(schema_version="test", versions={}),
                        ), \
                        mock.patch.object(LOAD, "find_placeholder_password_sections", return_value=()), \
                        mock.patch.object(LOAD, "apply_subnet_service_ips", side_effect=lambda s, _: s), \
                        mock.patch.object(LOAD, "load_device_types", return_value=frozenset()), \
                        mock.patch.object(LOAD, "select_p2p", return_value=p2p), \
                        mock.patch.object(LOAD, "project_air_topology_policy", return_value=None), \
                        mock.patch.object(LOAD, "project_mini_air_devices", return_value=(None, None)), \
                        mock.patch.object(LOAD, "validate_subnet_file", side_effect=validate_then_swap), \
                        mock.patch.object(LOAD, "_sha256_path", side_effect=hash_then_swap), \
                        mock.patch.object(
                            LOAD, "validate_shared_artifact_receipts",
                            side_effect=AssertionError("receipt admission reached"),
                        ) as receipts:
                    with self.assertRaisesRegex(LOAD.LoadError, "subnet source changed"):
                        LOAD.validate_inputs(
                            project, args, allow_management_key_generation=False,
                            host_role="workstation",
                        )
                self.assertTrue(swapped)
                receipts.assert_not_called()

    def test_preserved_empty_host_count_rejects_rebound_leaf(self):
        for replacement_kind in ("symlink", "same-byte new inode"):
            with self.subTest(replacement=replacement_kind), \
                    tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                output = root / "dhcpd_ib.hosts"
                output.write_bytes(b"")
                detached = root / "detached.hosts"
                foreign = root / "foreign.hosts"
                foreign.write_bytes(b"")
                actual_lstat = os.lstat
                switched = False

                def rebind_after_checked_stat(path, *args, **kwargs):
                    nonlocal switched
                    metadata = actual_lstat(path, *args, **kwargs)
                    if os.fspath(path) == os.fspath(output) and not switched:
                        switched = True
                        output.rename(detached)
                        if replacement_kind == "symlink":
                            output.symlink_to(foreign)
                        else:
                            output.write_bytes(b"")
                    return metadata

                with mock.patch.object(
                    DHCP.os, "lstat", side_effect=rebind_after_checked_stat,
                ):
                    with self.assertRaises(OSError):
                        DHCP._count_preserved_host_declarations(output)
                self.assertTrue(switched)
                self.assertEqual(b"", detached.read_bytes())
                self.assertEqual(b"", foreign.read_bytes())

    def test_disabled_header_only_csv_produces_no_local_listeners(self):
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / "02-dhcp-subnet_config.csv"
            source.write_text(HEADER, encoding="utf-8")
            plan = RUNTIME.plan_dhcp_runtime(
                source, link_snapshot=[], address_snapshot=[],
                dhcp_enabled=False, ztp_enabled=False,
            )
            self.assertEqual((), plan.listener_names)
            self.assertEqual((), plan.endpoint_ips)

    def test_enabled_header_only_csv_is_not_a_runnable_dhcp_plan(self):
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / "02-dhcp-subnet_config.csv"
            source.write_text(HEADER, encoding="utf-8")
            with self.assertRaisesRegex(RUNTIME.RuntimeContractError, "subnet row"):
                RUNTIME.plan_dhcp_runtime(
                    source, link_snapshot=[], address_snapshot=[],
                    dhcp_enabled=True, ztp_enabled=False,
                )

    def test_delimiter_only_record_is_not_a_blank_physical_line(self):
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / "02-dhcp-subnet_config.csv"
            source.write_text(HEADER + ",,,,,,,,\n", encoding="utf-8")
            with self.assertRaisesRegex(RUNTIME.RuntimeContractError, "empty delimiter"):
                RUNTIME._read_dhcp_networks(source)

    def test_symlink_csv_cannot_supply_runtime_authority(self):
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory) / "target.csv"
            target.write_text(HEADER, encoding="utf-8")
            source = Path(directory) / "02-dhcp-subnet_config.csv"
            source.symlink_to(target.name)
            with self.assertRaisesRegex(RUNTIME.RuntimeContractError, "non-symlink"):
                RUNTIME._read_dhcp_networks(source)








    def test_native_dhcp_dry_run_accepts_receipt_proven_empty_hosts(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory)
            bodies = {
                "dhcpd.conf": b'include "/etc/dhcp/dhcpd_eth.hosts";\n'
                b'include "/etc/dhcp/dhcpd_ib.hosts";\n'
                b'include "/etc/dhcp/dhcpd_nvl.hosts";\n',
                "dhcpd_eth.hosts": b"host sw1 {\n}\n",
                "dhcpd_ib.hosts": b"",
                "dhcpd_nvl.hosts": b"",
            }
            for name, body in bodies.items():
                (output / name).write_bytes(body)
            child = {
                "schema_version": 1, "release_id": "fixture-dhcp",
                "counts": {"host_declarations_by_family": {
                    "eth": 1, "ib": 0, "nvl": 0,
                }},
                "outputs": {
                    name: {"sha256": hashlib.sha256(body).hexdigest()}
                    for name, body in bodies.items()
                },
            }
            (output / "dhcp-release-manifest.json").write_text(
                json.dumps(child), encoding="utf-8",
            )
            mappings = {
                output / name: Path("/etc/dhcp") / name
                for name in bodies
            }
            with mock.patch.object(
                LOAD, "dhcp_file_mappings", return_value=mappings,
            ), mock.patch.object(LOAD, "run") as run:
                LOAD.mount_and_test_dhcp(dry_run=True)
            self.assertEqual(5, run.call_count)

    def test_parent_publication_checks_exact_host_counts(self):
        from test_cases import test_load_release_transaction as release_fixture

        fixture = release_fixture.ReleaseTransactionTests(
            "test_writes_parent_release_after_all_components_match",
        )
        fixture.setUp()
        try:
            output = fixture.ztp / "config/isc-dhcp-server"
            child_path = output / "dhcp-release-manifest.json"
            child = json.loads(child_path.read_text(encoding="utf-8"))
            for family, body in (
                ("eth", b"host leaf01 {\n}\n"),
                ("ib", b""),
                ("nvl", b""),
            ):
                name = f"dhcpd_{family}.hosts"
                (output / name).write_bytes(body)
                child["outputs"][name]["sha256"] = hashlib.sha256(body).hexdigest()
            child["counts"] = {"host_declarations_by_family": {
                "eth": 1, "ib": 0, "nvl": 0,
            }}
            child_path.write_text(json.dumps(child), encoding="utf-8")
            parent = release_fixture.LOAD.validate_and_publish_release(
                fixture.project, fixture.inputs,
            )
            self.assertEqual("passed", parent["validation"])
            current = fixture.project / "99-output-ztp/current-release.json"
            before = current.read_bytes()
            child["counts"]["host_declarations_by_family"]["ib"] = 1
            child_path.write_text(json.dumps(child), encoding="utf-8")
            with self.assertRaises(release_fixture.LOAD.LoadError):
                release_fixture.LOAD.validate_and_publish_release(
                    fixture.project, fixture.inputs,
                )
            self.assertEqual(before, current.read_bytes())
        finally:
            fixture.tearDown()

    def test_generator_candidate_option_targets_protected_sibling_before_inputs(self):
        """DEV #13 under T+: c1's --candidate-dir is qualified before any input is read.

        A LOAD-owned empty private candidate reaches the input check (missing subnet: exit 1); a foreign
        candidate is refused first (exit 2) although the same input is missing. Public bytes and the
        candidate stay untouched either way. TEST's c1 does not rebind OUTPUT_CONF, so DEV's check of
        that global has no counterpart.
        """
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            project = root / "DAY0-Prepare/fixture"
            outputs = project / "99-output-dhcp"
            outputs.mkdir(parents=True)
            # R-016 §5.1 (O4 左列): c1 names the current project by DAY0-Prepare/activate-project.
            (root / "DAY0-Prepare/activate-project").symlink_to("fixture")
            (project / "01-global.yaml").write_text("schema_version: 2\n", encoding="utf-8")
            public = outputs / "dhcpd.conf"
            public.write_bytes(b"accepted DHCP output\n")
            names = {"OUTPUT_CONF": "dhcpd.conf", "OUTPUT_ETH": "dhcpd_eth.hosts",
                     "OUTPUT_IB": "dhcpd_ib.hosts", "OUTPUT_NVL": "dhcpd_nvl.hosts",
                     "OUTPUT_MANIFEST": "dhcp-release-manifest.json"}
            own = outputs / LOAD._create_dhcp_candidate_dir(project).name
            foreign = root / ".load-dhcp-candidate-foreign0"
            foreign.mkdir(mode=0o700)
            missing_subnet = project / "missing-subnet.csv"
            for candidate, code in ((own, 1), (foreign, 2)):
                with self.subTest(candidate=candidate.parent.name), mock.patch.object(sys, "argv", [
                    "c1-generate_dhcp.py", "-y", "--candidate-dir", str(candidate),
                ]), mock.patch.multiple(
                    DHCP, HTTP_ROOT=str(root), GLOBAL_YAML=str(project / "01-global.yaml"),
                    SUBNET_CSV=str(missing_subnet),
                    **{key: str(outputs / name) for key, name in names.items()},
                ):
                    with self.assertRaises(SystemExit) as caught:
                        DHCP.main()
                    self.assertEqual(code, caught.exception.code)
                    self.assertEqual(b"accepted DHCP output\n", public.read_bytes())
                    self.assertEqual([], list(candidate.iterdir()))

    def test_committed_dhcp_publish_failure_rolls_back_original_file_identities(self):
        """DEV #14 under T+: a failed post-commit publish restores every original flat identity."""
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            project = root / "DAY0-Prepare/fixture"
            private = project / "99-output-dhcp"
            private.mkdir(parents=True)
            public = root / "ztp/config/isc-dhcp-server"
            public.mkdir(parents=True)
            names = (
                "dhcpd.conf", "dhcpd_eth.hosts", "dhcpd_ib.hosts",
                "dhcpd_nvl.hosts", "dhcp-release-manifest.json",
            )
            before = {}
            for name in names:
                target = private / name
                target.write_bytes(b"old:" + name.encode("ascii"))
                (public / name).symlink_to(os.path.relpath(target, public))
                before[name] = (target.stat().st_ino, target.read_bytes())
            candidate = LOAD._create_dhcp_candidate_dir(project)
            for name in names:
                (candidate / name).write_bytes(b"new:" + name.encode("ascii"))
                (candidate / name).chmod(0o600)
            replace = os.replace

            def fail_last_install(source, destination, **kwargs):
                if (source == destination == "dhcp-release-manifest.json"
                        and kwargs.get("src_dir_fd") is not None):
                    raise OSError("controlled last DHCP publish failure")
                return replace(source, destination, **kwargs)

            with mock.patch.object(LOAD, "ZTP_DIR", root / "ztp"), \
                    mock.patch.object(LOAD.os, "replace", side_effect=fail_last_install):
                with self.assertRaisesRegex(OSError, "controlled last DHCP publish failure"):
                    LOAD.publish_committed_dhcp_candidate(project, candidate, "all")
            self.assertEqual(
                before,
                {name: ((private / name).stat().st_ino,
                        (private / name).read_bytes()) for name in names},
            )

    def test_load_generator_keeps_c1_private_when_c2_rejects(self):
        """DEV #15 under T+: c1 writes only the LOAD-created candidate; main's discard leaves no residue."""
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            project = root / "DAY0-Prepare/fixture"
            private = project / "99-output-dhcp"
            private.mkdir(parents=True)
            public = root / "ztp/config/isc-dhcp-server"
            public.mkdir(parents=True)
            names = (
                "dhcpd.conf", "dhcpd_eth.hosts", "dhcpd_ib.hosts",
                "dhcpd_nvl.hosts", "dhcp-release-manifest.json",
            )
            before = {}
            for name in names:
                target = private / name
                target.write_bytes(b"accepted:" + name.encode("ascii"))
                (public / name).symlink_to(target)
                before[name] = (target.stat().st_ino, target.read_bytes())
            candidate = LOAD._create_dhcp_candidate_dir(project)
            identity = (candidate.lstat().st_dev, candidate.lstat().st_ino)
            reached = []

            def generator(command, **_kwargs):
                script = command[1]
                reached.append(script)
                if script == "c1-generate_dhcp.py":
                    self.assertIn("--candidate-dir", command)
                    target = Path(command[command.index("--candidate-dir") + 1])
                    self.assertEqual(candidate, target)
                    for name in names:
                        (target / name).write_bytes(
                            b"candidate:" + name.encode("ascii"),
                        )
                if script == "90-c2-generate_configs.py":
                    raise LOAD.LoadError("controlled C2 rejection")

            with mock.patch.object(LOAD, "ZTP_DIR", root / "ztp"), \
                    mock.patch.object(LOAD, "run", side_effect=generator), \
                    mock.patch.object(
                        LOAD, "_device_types_after_dhcp",
                        return_value=frozenset({"eth"}),
                    ):
                with self.assertRaisesRegex(LOAD.LoadError, "controlled C2 rejection"):
                    LOAD.generate_configs(
                        frozenset({"eth"}), install_dhcp=False,
                        dhcp_candidate_dir=candidate,
                    )
            self.assertEqual(
                ["b-xlsx_to_dot.py", "c1-generate_dhcp.py",
                 "90-c2-generate_configs.py"], reached,
            )
            self.assertEqual(
                before,
                {name: ((private / name).stat().st_ino,
                        (private / name).read_bytes()) for name in names},
            )
            LOAD._discard_dhcp_candidate_dir(candidate, identity)
            self.assertEqual([], list(private.glob(".load-dhcp-*")))

    def test_load_main_defers_dhcp_until_parent_transaction(self):
        """DEV #16 under T+: flat DHCP outputs change only after the parent and selector commits."""
        source = inspect.getsource(LOAD.main)
        create = source.index("dhcp_candidate_dir = _create_dhcp_candidate_dir(project)")
        generate = source.index("generated_inventory = generate_configs(")
        validate = source.index("parent_release = validate_and_publish_release(")
        prepare = source.index("parent_candidate = prepare_current_release(")
        commit = source.index("commit_pinned_generation(")
        gate = source.index("if dhcp_candidate_dir is not None and release_committed and not args.dry_run:")
        publish = source.index("publish_committed_dhcp_candidate(project, dhcp_candidate_dir, switch_scope)")
        discard_gate = source.index("if dhcp_candidate_dir is not None and not release_committed:")
        discard = source.index("_discard_dhcp_candidate_dir(dhcp_candidate_dir, dhcp_candidate_identity)")
        self.assertLess(create, generate)
        self.assertLess(generate, validate)
        self.assertLess(validate, prepare)
        self.assertLess(prepare, commit)
        self.assertLess(commit, gate)
        self.assertLess(gate, publish)
        self.assertLess(discard_gate, discard)
        self.assertEqual(1, source.count("publish_committed_dhcp_candidate("))


if __name__ == "__main__":
    unittest.main()
