"""WP-13 IMG-O6: independently specified UFM target planning, no device/network/files written."""
import ast
from contextlib import redirect_stderr, redirect_stdout
import io
import os
from pathlib import Path
import tempfile
import unittest
from unittest import mock

from test_cases.module_loader import load_script

ROOT = Path(__file__).resolve().parents[1]
TOOL = load_script("img_offline_ufm_target", ROOT / "tools/os-image-download.py")
UFM = ROOT / "infiniband/bringup/ufm-setup-upgrade/ufm-setup-upgrade.py"


def setUpModule():
    # No test can consult a real machine's site override, even accidentally.
    tmp = tempfile.TemporaryDirectory()
    unittest.addModuleCleanup(tmp.cleanup)
    patch = mock.patch.object(TOOL, "SITE_CATALOG", Path(tmp.name) / "absent.json", create=True)
    patch.start()
    unittest.addModuleCleanup(patch.stop)
    state = mock.patch.object(TOOL, "STATE_ROOT", Path(tmp.name) / "test-only-state")
    state.start()
    unittest.addModuleCleanup(state.stop)


class ProjectImageLoadCopyTests(unittest.TestCase):
    """S6: A project switch image is an input to LOAD, not an image to fetch."""

    name = "cumulus-linux-5.12.0-mlx-amd64.bin"

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        root = Path(self.temp.name)
        self.project, self.http = root / "project", root / "http"
        self.project.mkdir()
        (self.http / "image").mkdir(parents=True)
        (self.project / "01-global.yaml").write_text('switches: [{eth: {version: "5.12.0"}}]\n')

    def payload(self, path):
        with path.open("wb") as f:
            f.write(b"#!/bin/sh\n")
            f.truncate(1024 * 1024)

    def invoke(self, *options):
        report = io.StringIO()
        with mock.patch.object(TOOL, "HTTP_ROOT", self.http), mock.patch.object(os, "geteuid", return_value=0), \
                mock.patch("socket.socket", side_effect=AssertionError("unexpected network")), \
                redirect_stderr(report), redirect_stdout(report):
            rc = TOOL.main(["--component-type", "eth", "--project-dir", str(self.project), "--all-declared", *options])
        return rc, report.getvalue()

    def test_top_level_image_skips_fetch_and_is_the_actual_load_dry_run_source(self):
        image = self.project / self.name
        self.payload(image)
        original = image.stat()
        for options in ((), ("--check",)):
            with self.subTest(options=options):
                rc, report = self.invoke(*options)
                self.assertEqual(rc, 0)
                self.assertIn("load 会复制", report)
                self.assertIn(self.name, report)
                self.assertFalse((self.http / "image" / self.name).exists())
                self.assertEqual(image.stat().st_mtime_ns, original.st_mtime_ns)
        load = load_script("img_s6_load_dry_run", ROOT / "DAY0-Prepare/11-load.py")
        with mock.patch.object(load, "IMAGE_DIR", self.http / "image"):
            self.assertEqual(load.prepare_images(self.project, {"eth": self.name}, dry_run=True, quiet=True), {"eth": image})
        self.assertFalse((self.http / "image" / self.name).exists())

    def test_placeholder_in_one_location_does_not_mask_the_real_load_source(self):
        image, shared = self.project / self.name, self.http / "image" / self.name
        load = load_script("img_local_placeholder_load", ROOT / "DAY0-Prepare/11-load.py")
        for source, placeholder in ((shared, image), (image, shared)):
            with self.subTest(source=source.parent.name):
                self.payload(source)
                placeholder.write_bytes(b"")
                rc, text = self.invoke("--check")
                self.assertEqual(rc, 0)
                self.assertIn("占位", text)
                self.assertEqual("load 会复制" in text, source == image)
                self.assertEqual(placeholder.stat().st_size, 0)
                with mock.patch.object(load, "IMAGE_DIR", shared.parent):
                    self.assertEqual(load.prepare_images(self.project, {"eth": self.name}, dry_run=True, quiet=True), {"eth": source})

    def test_nested_placeholder_bad_header_and_shared_copy_are_not_reported_as_future_copy(self):
        image = self.project / self.name
        nested = self.project / "image"
        nested.mkdir()
        self.payload(nested / self.name)
        for state in ("nested", "empty", "bad", "symlink", "shared"):
            with self.subTest(state=state):
                if state == "empty":
                    image.touch()
                elif state == "bad":
                    with image.open("wb") as f:
                        f.truncate(1024 * 1024)
                elif state == "symlink":
                    image.unlink()
                    image.symlink_to(nested / self.name)
                elif state == "shared":
                    image.unlink()
                    self.payload(image)
                    self.payload(self.http / "image" / self.name)
                rc, report = self.invoke("--check")
                self.assertNotIn("load 会复制", report)
                self.assertEqual(rc == 0, state == "shared")


class ImageInventorySelectionTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        root = Path(temp.name)
        self.project, self.http, self.site = root / "project", root / "http", root / "site.json"
        self.project.mkdir()
        self.http.mkdir()
        self.declarations('spx: {version: "5.99.8"}')

    def declarations(self, spx):
        (self.project / "01-global.yaml").write_text(
            'switches:\n  - eth: {version: "5.12.0"}\n' + ('  - ' + spx + '\n' if spx else ''))

    def csv(self, kind):
        (self.project / "02-devices_config.csv").write_text(
            "hostname,type,template,eth0_ip,netmask,eth0_gw,eth0_mac,eth1_ip,netmask,eth1_gw,eth1_mac\n"
            f"unit,{kind},leaf,192.0.2.10,24,,,,,,\n")

    def invoke(self, family, *options, enabled=None):
        import json
        cmd = ["--check", "--project-dir", str(self.project), "--component-type", family, *options]
        if enabled is not None:
            self.site.write_text(json.dumps({"enabled": enabled if isinstance(enabled, dict) else {"spx": enabled}}))
            cmd.extend(["--catalog", str(self.site)])
        report = io.StringIO()
        with mock.patch.object(TOOL, "HTTP_ROOT", self.http), mock.patch.object(os, "geteuid", return_value=0), \
                mock.patch("socket.socket", side_effect=AssertionError("offline only")), redirect_stderr(report), redirect_stdout(report):
            try:
                rc = TOOL.main(cmd)
            except SystemExit as exc:
                rc = exc.code
        return rc, report.getvalue()

    def test_disabled_spx_never_opens_missing_project_or_reads_future_field(self):
        (self.project / "01-global.yaml").unlink()
        for enabled in (None, False):
            with self.subTest(enabled=enabled):
                rc, text = self.invoke("spx", enabled=enabled)
                self.assertEqual(rc, 0)
                self.assertIn("关闭", text)

    def test_enabled_spx_selects_own_version_only_for_real_spx_rows(self):
        for kind in ("eth_spx", "spx", "spx_leaf", "spx_spine", "eth", "ib"):
            with self.subTest(kind=kind):
                self.csv(kind)
                rc, text = self.invoke("spx", enabled=True)
                selected = kind in {"spx", "spx_leaf", "spx_spine"}
                self.assertEqual("5.99.8" in text, selected)
                self.assertEqual(rc == 0, not selected)  # a requested but unprepared OS is not ready
                self.assertNotIn("5.12.0", text)
                self.assertNotIn("load 会复制", text)

    def test_spx_all_declared_needs_no_csv_and_reports_undeclared(self):
        rc, text = self.invoke("spx", "--all-declared", enabled=True)
        self.assertIn("5.99.8", text)
        self.assertNotEqual(rc, 0)
        self.declarations("")
        rc, text = self.invoke("spx", "--all-declared", enabled=True)
        self.assertNotEqual(rc, 0)
        self.assertIn("未声明", text)

    def test_enabled_spx_rows_are_counted_once_across_two_requested_types(self):
        self.csv("spx")
        rc, text = self.invoke("eth", "--component-type", "spx", enabled=True)
        self.assertNotEqual(rc, 0)
        self.assertEqual(text.count("5.99.8"), 1)
        self.assertNotIn("5.12.0", text)
        from types import SimpleNamespace
        load = load_script("img_solo_eth_load", ROOT / "DAY0-Prepare/11-load.py")
        for kind in ("spx", "eth_spx"):
            with self.subTest(kind=kind, only="eth"):
                self.csv(kind)
                current = load.load_device_types(self.project / "02-devices_config.csv", 1)
                if kind == "spx":
                    with self.assertRaisesRegex(load.LoadError, "spx.version"):
                        load.expected_images(SimpleNamespace(versions={"eth":"5.12.0"}), current)
                    self.assertEqual({"spx":"cumulus-linux-5.12.0-mlx-amd64.bin"},
                                     load.expected_images(SimpleNamespace(versions={"eth":"5.12.0","spx":"5.12.0"}), current))
                    self.assertNotIn("5.12.0", self.invoke("eth", enabled=True)[1])
                    continue
                actual = load.expected_images(SimpleNamespace(versions={"eth": "5.12.0"}), current)
                rc, text = self.invoke("eth", enabled=True)
                self.assertNotEqual(rc, 0)  # the ETH package is required but missing
                self.assertIn(actual["eth"], text)

    def test_eth_uses_load_device_types_and_switch_or_deployment_scope(self):
        self.declarations('spx: {version: {not: a-version}}')  # off: not interpreted
        for kind, options, selected in (
            ("eth", (), True), ("eth_spx", (), True), ("spx", (), False), ("ib", (), False),
            ("eth", ("--switch", "ib"), False), ("air", ("--prod",), False),
            ("air", ("--air",), True), ("ib", ("--all-declared",), True),
        ):
            with self.subTest(kind=kind, options=options):
                self.csv(kind)
                rc, text = self.invoke("eth", *options)
                self.assertEqual(rc == 0, not selected)
                self.assertEqual("cumulus-linux-5.12.0-mlx-amd64.bin" in text, selected)

    def test_missing_spx_declaration_keeps_ordinary_eth_for_joint_request(self):
        self.declarations("")
        self.csv("eth_spx")
        rc, text = self.invoke("eth", "--component-type", "spx", enabled=True)
        self.assertNotEqual(rc, 0)
        self.assertNotIn("switches.spx.version 未声明", text)
        self.assertEqual(text.count("cumulus-linux-5.12.0-mlx-amd64.bin"), 1)
        self.csv("spx")
        rc, text = self.invoke("spx", enabled=True)
        self.assertNotEqual(rc, 0)
        self.assertIn("未声明", text)
        self.assertNotIn("cumulus-linux-5.12.0", text)

    def test_invalid_real_inventory_does_not_fall_back_to_global_declarations(self):
        (self.project / "02-devices_config.csv").write_text("hostname,type\nunit,eth\n")
        rc, text = self.invoke("eth")
        self.assertNotEqual(rc, 0)
        self.assertIn("CSV", text)
        self.assertNotIn("5.12.0", text)

    def test_missing_catalog_warning_includes_enabled_families_outside_selection(self):
        # Q-119: report the merged catalog; never open the other families' project data.
        rc, text = self.invoke("eth", "--all-declared", enabled={"ufm": True, "spx": False})
        self.assertNotEqual(rc, 0)  # the declared ETH 5.12.0 is missing
        self.assertIn("已启用但未登记 URL：UFM", text.splitlines())
        self.assertIn("cumulus-linux-5.12.0-mlx-amd64.bin", text)
        self.assertNotIn("UFM 声明目标", text)

    def test_catalog_in_project_or_source_root_is_refused_before_selection(self):
        for directory in (self.project, self.http):
            with self.subTest(directory=directory.name):
                path = directory / "site.json"
                path.write_text("{}")
                rc, text = self.invoke("eth", "--all-declared", "--catalog", str(path))
                self.assertEqual(rc, 2)
                self.assertIn("站点来源清单不能位于项目或发布根内", text)

    def test_default_cli_selects_real_active_pointer_and_reports_unregistered_enabled_sources(self):
        self.csv("eth")
        day = self.http / "DAY0-Prepare"; day.mkdir()
        selected = day / "public-project"
        self.project.rename(selected)
        link = day / "activate-project"
        link.symlink_to(selected.name)
        source = selected / "cumulus-linux-5.12.0-mlx-amd64.bin"
        ProjectImageLoadCopyTests.payload(self, source)
        with mock.patch.object(TOOL, "HTTP_ROOT", self.http), mock.patch.object(os, "geteuid", return_value=0), \
                mock.patch("socket.socket", side_effect=AssertionError("check must be offline")):
            report = io.StringIO()
            with redirect_stdout(report), redirect_stderr(report):
                rc = TOOL.main(["--check"])
            self.assertEqual(rc, 0)
            self.assertIn("load 会复制", report.getvalue())
            self.assertNotIn("已启用但未登记 URL", report.getvalue())
            # Mask the registered ETH source at the site, keeping ETH enabled.
            self.site.write_text('{"eth":{"5.18.1":{}}}')
            report = io.StringIO()
            with redirect_stdout(report), redirect_stderr(report):
                rc = TOOL.main(["--check", "--catalog", str(self.site)])
            self.assertEqual(rc, 0)
            self.assertIn("已启用但未登记 URL：ETH", report.getvalue())
            self.assertFalse((self.http / "image").exists())
            link.unlink(); link.symlink_to("../public-project")
            with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
                self.assertNotEqual(TOOL.main(["--check","--component-type","eth"]), 0)

    def test_public_default_source_catalog_has_no_enable_switch_or_placeholder_urls(self):
        import ipaddress
        import json
        path = ROOT / "tools/os-image-sources.json"
        self.assertTrue(path.is_file())
        catalog = json.loads(path.read_text())
        self.assertNotIn("enabled", catalog)
        # The reviewed address belongs only in the catalog, not in a fixture.
        self.assertIsInstance(catalog["public_dns"], str)
        self.assertTrue(ipaddress.IPv4Address(catalog["public_dns"]).is_global)
        self.assertEqual(catalog["allowed_hosts"], ["networkingdownloads.nvidia.com"])
        for family in ("eth", "ib", "nvl", "spx", "ufm"):
            self.assertIsInstance(catalog[family], dict)
            for row in catalog[family].values():
                self.assertTrue(row["url"].startswith("https://"))
                self.assertNotIn(".test/", row["url"])

    def test_registered_eth_and_ib_targets_match_offline_without_site_catalog(self):
        for kind, version, name in (
            ("eth", "5.18.1", "cumulus-linux-5.18.1-mlx-amd64.bin"),
            ("ib", "25.03.1015", "nvos-amd64-25.03.1015.bin"),
            # WP13 step 2 + Q-178: without an upgrade chain the same IB release
            # still uses its registered key and the exact LOAD-compatible name.
            ("ib", "25-03-1015", "nvos-amd64-25.03.1015.bin"),
        ):
            with self.subTest(kind=kind, version=version):
                self.csv(kind)
                (self.project / "01-global.yaml").write_text(
                    f'switches: [{{{kind}: {{version: "{version}"}}}}]\n')
                rc, text = self.invoke(kind)
                self.assertEqual(rc, 1)
                self.assertIn(name + "：缺包；已登记匹配来源，未联网", text)
                self.assertFalse((self.http / "image").exists())

    def test_missing_eth_version_never_downloads_another_registered_release(self):
        self.csv("eth")  # This project asks for 5.12.0, not the registered 5.18.1.
        self.site.write_text('{"eth":{"5.18.1":{}}}')
        for options in ([], ["--catalog", str(self.site)]):
            report = io.StringIO()
            with self.subTest(site=bool(options)), mock.patch.object(TOOL, "HTTP_ROOT", self.http), \
                    mock.patch.object(os, "geteuid", return_value=0), \
                    mock.patch.object(TOOL, "_network_inputs", side_effect=AssertionError("unexpected preflight")) as inputs, \
                    mock.patch("socket.socket", side_effect=AssertionError("unexpected socket")) as sock, \
                    redirect_stdout(report), redirect_stderr(report):
                rc = TOOL.main(["--component-type", "eth", "--project-dir", str(self.project), *options])
                self.assertEqual(rc, 1)
                self.assertIn("cumulus-linux-5.12.0-mlx-amd64.bin：未找到，未登记该版本来源", report.getvalue())
                inputs.assert_not_called()
                sock.assert_not_called()
                self.assertFalse((TOOL.STATE_ROOT / "records.jsonl").exists())
                self.assertEqual(list(self.http.iterdir()), [])

    def nvos(self, ib="25.03.1000", nvl="25.03.1015"):
        (self.project / "01-global.yaml").write_text(
            f'switches:\n  - ib: {{version: "{ib}"}}\n  - nvl: {{version: "{nvl}", upgrade: {{not_an_os_chain: "intermediate.bin"}}}}\n')

    def test_nvl_is_disabled_by_default_and_skips_non_nvl_inventory(self):
        self.nvos()
        self.csv("eth")
        rc, text = self.invoke("nvl")
        self.assertEqual(rc, 0)
        self.assertIn("关闭", text)
        rc, text = self.invoke("nvl", enabled={"nvl": True})
        self.assertEqual(rc, 0)
        self.assertNotIn("1015", text)

    def test_nvl_only_plans_target_and_load_accepts_either_name(self):
        self.nvos()
        self.csv("nvl")
        names = ("nvos-amd64-25.03.1015.bin", "nvosv25-03-1015amd64.bin")
        rc, text = self.invoke("nvl", enabled={"nvl": True})
        self.assertNotEqual(rc, 0)
        self.assertIn(names[0], text)
        self.assertNotIn("intermediate.bin", text)
        load = load_script("img_nvl_alias_load", ROOT / "DAY0-Prepare/11-load.py")
        for name in names:
            source = self.project / name
            with self.subTest(name=name):
                ProjectImageLoadCopyTests.payload(self, source)
                rc, text = self.invoke("nvl", enabled={"nvl": True})
                self.assertEqual(rc, 0)
                self.assertIn(name, text)
                self.assertIn("load 会复制", text)
                with mock.patch.object(load, "IMAGE_DIR", self.http / "image"):
                    self.assertEqual(load.prepare_images(self.project, {"nvl": names[1]}, dry_run=True, quiet=True), {"nvl": source})
            source.unlink()

    def test_nvl_ib_same_normalized_target_reports_conflict_without_inspecting_images(self):
        self.nvos(ib="25-03-1015")
        self.csv("nvl")
        csv_file = self.project / "02-devices_config.csv"
        with csv_file.open("a") as f:
            f.write("other,ib,leaf,192.0.2.11,24,,,,,,\n")
        (self.project / "nvos-amd64-25.03.1015.bin").symlink_to("not-a-payload")
        for options in ((), ("--all-declared",)):
            with self.subTest(options=options):
                rc, text = self.invoke("nvl", "--component-type", "ib", *options, enabled={"nvl": True})
                self.assertNotEqual(rc, 0)
                self.assertIn("冲突", text)
                self.assertIn("共用同一个文件", text)
                self.assertNotIn("load 会复制", text)

    def ib_chain(self, *, outside=False, custom=False):
        import json
        self.csv("ib")
        directory = self.http / "image"
        directory.mkdir(exist_ok=True)
        first = "nvosv24-10-1000amd64.bin"
        a, b = "nvos-amd64-25.3.1001.bin", "nvosv25-03-1002amd64.bin"
        final = "nvos-amd64-25.03.1015.bin"
        files = [{"file": first}, {"alternatives": [{"file": a}, {"file": b}]}]
        if custom:
            files.append({"file": "public-site.bin", "version": "25.3.1003"})
        files.append({"file": final})
        doc = {"switches": [{"ib": {"version": "25.03.1015", "upgrade": {
            "package_dir": str(self.project if outside else self.http),
            "packages": {"os": {"sub_dir": "image", "files": files}}}}}]}
        (self.project / "01-global.yaml").write_text(json.dumps(doc))
        return doc, directory, first, a, b, final

    def test_ib_uses_one_available_declared_stage_and_skips_start(self):
        doc, directory, first, a, b, final = self.ib_chain()
        for name in (b, final):
            ProjectImageLoadCopyTests.payload(self, directory / name)
        rc, text = self.invoke("ib")
        self.assertEqual(rc, 0)
        self.assertNotIn(first, text)
        self.assertNotIn(a, text)
        self.assertIn(b, text)
        self.assertEqual(text.count(final), 1)
        from tools.ibsw_upgrade_contract import normalize_upgrade, select_os_path
        policy = normalize_upgrade(doc, method="local", selected=("os",))
        route = select_os_path(policy, "24.10.1000", available=frozenset(str(directory / n) for n in (b, final)))
        self.assertEqual([p.file for p in route], [b, final])
        self.assertFalse((directory / a).exists())

    def test_ib_missing_stage_keeps_first_exact_filename_and_normalized_key(self):
        _, directory, first, a, b, final = self.ib_chain(custom=True)
        rc, text = self.invoke("ib")
        self.assertNotEqual(rc, 0)
        self.assertIn(a, text)
        self.assertIn("25.03.1001", text)
        self.assertNotIn(first, text)
        self.assertNotIn(b, text)
        self.assertIn("public-site.bin", text)
        self.assertIn("无可登记来源", text)
        self.assertEqual(text.count(final), 1)
        self.assertFalse(list(directory.iterdir()))

    def test_ib_import_fills_an_actual_v2_device_route_without_an_upgrade_or_network(self):
        from types import SimpleNamespace
        import json, sys
        doc, directory, first, a, other, final = self.ib_chain()
        ProjectImageLoadCopyTests.payload(self, directory / final)
        with mock.patch.object(sys, "path", [str(ROOT / "tools"), *sys.path]), \
                mock.patch("socket.socket", side_effect=AssertionError("no device or network")):
            import ibsw_device, fleet_engine
            from ibsw_upgrade_contract import normalize_upgrade
            policy = normalize_upgrade(doc, method="local", selected=("os",))
            family = ibsw_device.IbFamily(policy)
            subject = SimpleNamespace(family=family, options=SimpleNamespace(selected=("os",)),
                                      evidence=fleet_engine.Evidence(self.http.parent / "canary-evidence"))
            facts = SimpleNamespace(os_version="24.10.1000", firmware_record=None)
            def plan():
                subject.packages = {}
                fleet_engine.Engine._load_packages(subject)
                snap = json.loads((subject.evidence.root/"packages.json").read_bytes())
                self.assertEqual(set(snap), set(subject.packages))
                return ibsw_device.plan_device(policy, ("os",), facts, available=frozenset(subject.packages))
            self.assertIn(("os","OS_PACKAGE_ROUTE_UNAVAILABLE"), plan().issues)
            self.assertEqual(self.do_os_import("ib", a)[0], 0)
            ready = plan()
            self.assertEqual(ready.issues, ())
            self.assertEqual([p.file for p in ready.os_path], [a, final])
            self.assertFalse((directory/first).exists() or (directory/other).exists())

    def test_ib_wrong_contract_directory_is_not_treated_as_the_asset_directory(self):
        _, directory, first, a, b, final = self.ib_chain(outside=True)
        ProjectImageLoadCopyTests.payload(self, directory / a)
        ProjectImageLoadCopyTests.payload(self, directory / final)
        rc, text = self.invoke("ib")
        self.assertNotEqual(rc, 0)
        self.assertIn("路径不一致，未准备", text)
        self.assertNotIn(first, text)
        self.assertEqual(text.count(final), 1)
        self.assertFalse((self.project / "image").exists())

    def test_ib_matches_exact_canonical_directory_including_empty_subdir_and_similarly_named_siblings(self):
        import json
        doc, image, _, middle, _, final = self.ib_chain()
        for name in (middle, final):
            ProjectImageLoadCopyTests.payload(self, image/name)
        policy = doc["switches"][0]["ib"]["upgrade"]
        for base, subdir, expected in ((image, "", True), (image.parent, "", False),
                                        (self.project, "image", False), (image.parent, "image-old", False)):
            with self.subTest(base=base.name, subdir=subdir):
                policy["package_dir"] = str(base)
                policy["packages"]["os"]["sub_dir"] = subdir
                (self.project/"01-global.yaml").write_text(json.dumps(doc))
                rc, text = self.invoke("ib")
                self.assertEqual(rc == 0, expected)
                self.assertEqual("路径不一致" in text, not expected)
                self.assertEqual({p.name for p in image.iterdir()}, {middle, final})

    def test_nonstandard_ib_node_is_report_only_even_when_matching_local_bytes_are_offered(self):
        _, directory, _, a, _, final = self.ib_chain(custom=True)
        ProjectImageLoadCopyTests.payload(self, directory / a)
        ProjectImageLoadCopyTests.payload(self, directory / final)
        rc, text = self.do_os_import("ib", "public-site.bin")
        self.assertNotEqual(rc, 0)
        self.assertIn("无可登记来源", text)
        self.assertIn(final, text)
        self.assertFalse((directory / "public-site.bin").exists())
        self.assertFalse((self.http.parent/"private"/"records.jsonl").exists())

    def test_ib_explicit_malformed_packages_rejected_without_rejecting_absent_os(self):
        import json
        self.csv("ib")
        for upgrade, version, malformed in (
            (None, "25.03.1015", False),
            ({"packages": {}}, "25.03.1015", False),
            (None, "25.03.1000", False),
            ({"packages": {}}, "25.03.1000", False),
            ({"packages": None}, "25.03.1015", True),
            ({"packages": []}, "25.03.1015", True),
        ):
            with self.subTest(upgrade=upgrade, version=version):
                ib = {"version": version}
                if upgrade is not None:
                    ib["upgrade"] = upgrade
                (self.project / "01-global.yaml").write_text(json.dumps({"switches":[{"ib":ib}]}))
                rc, text = self.invoke("ib")
                self.assertNotEqual(rc, 0)  # either malformed or no actual image
                self.assertEqual("合同无效" in text, malformed)
                if malformed:
                    self.assertNotIn("未找到", text)
                    self.assertNotIn("缺包", text)
                elif version == "25.03.1015":
                    self.assertIn("nvos-amd64-25.03.1015.bin：缺包；已登记匹配来源，未联网", text)
                    self.assertNotIn("未登记该版本来源", text)
                else:
                    self.assertIn("未找到，未登记该版本来源", text)
                self.assertNotIn("Traceback", text)
                self.assertEqual(list(self.http.iterdir()), [])

    def do_os_import(self, family, name, *, enabled=None):
        import json
        scratch = self.http.parent / "private"
        scratch.mkdir(mode=0o700, exist_ok=True)
        src = self.http.parent / name
        ProjectImageLoadCopyTests.payload(self, src)
        args = ["--project-dir", str(self.project), "--component-type", family, "--import", str(src)]
        if enabled:
            self.site.write_text(json.dumps({"enabled": enabled}))
            args.extend(["--catalog", str(self.site)])
        report = io.StringIO()
        with mock.patch.object(TOOL, "HTTP_ROOT", self.http), mock.patch.object(TOOL, "STATE_ROOT", scratch), \
                mock.patch.object(os, "geteuid", return_value=0), mock.patch("socket.socket", side_effect=AssertionError("offline only")), \
                redirect_stdout(report), redirect_stderr(report):
            return TOOL.main(args), report.getvalue()

    def test_ib_import_only_missing_first_candidate_and_never_changes_an_existing_route(self):
        _, directory, _, a, b, final = self.ib_chain()
        ProjectImageLoadCopyTests.payload(self, directory / final)
        rc, _ = self.do_os_import("ib", b)
        self.assertNotEqual(rc, 0)
        self.assertFalse((directory / b).exists())
        rc, _ = self.do_os_import("ib", a)
        self.assertEqual(rc, 0)
        self.assertTrue((directory / a).is_file())
        (directory / a).unlink()
        ProjectImageLoadCopyTests.payload(self, directory / b)
        rc, _ = self.do_os_import("ib", a)
        self.assertEqual(rc, 0)
        self.assertFalse((directory / a).exists())

    def assert_switch_import_bound(self, kind, version, name):
        import json
        limit = 1024*1024
        src = self.http.parent / name
        ProjectImageLoadCopyTests.payload(self, src)
        with src.open("ab") as f:
            f.write(b"x")
        self.site.write_text(json.dumps({kind:{version:{"max_bytes":limit}}}))
        state = self.http.parent / "owned-state"
        cmd = ["--project-dir", str(self.project), "--component-type", kind, "--catalog", str(self.site), "--import", str(src)]
        target = self.http / "image" / name
        with mock.patch.object(TOOL,"HTTP_ROOT",self.http), mock.patch.object(TOOL,"STATE_ROOT",state), \
                mock.patch.object(os,"geteuid",return_value=0), mock.patch("socket.socket",side_effect=AssertionError("offline only")), \
                redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            self.assertNotEqual(TOOL.main(cmd), 0)
            self.assertFalse(target.exists())
            self.assertFalse((state/"records.jsonl").exists())
            with src.open("r+b") as f:
                f.truncate(limit)
            self.assertEqual(TOOL.main(cmd), 0)
            self.assertEqual(target.stat().st_size, limit)

    def test_ethernet_import_enforces_the_registered_max_bytes_including_boundary(self):
        self.csv("eth")
        self.assert_switch_import_bound("eth", "5.12.0", "cumulus-linux-5.12.0-mlx-amd64.bin")

    def test_ib_intermediate_import_uses_the_intermediate_registry_limit_not_the_final_key(self):
        _, directory, _, a, _, final = self.ib_chain()
        ProjectImageLoadCopyTests.payload(self, directory / final)
        self.assert_switch_import_bound("ib", "25.03.1001", a)

    def test_nvl_import_accepts_declared_load_alias_but_never_an_unrelated_name(self):
        self.nvos()
        self.csv("nvl")
        directory = self.http / "image"; directory.mkdir()
        wrong = "nvosv26-03-1000amd64.bin"
        rc, _ = self.do_os_import("nvl", wrong, enabled={"nvl": True})
        self.assertNotEqual(rc, 0)
        self.assertFalse((directory / wrong).exists())
        name = "nvosv25-03-1015amd64.bin"
        rc, _ = self.do_os_import("nvl", name, enabled={"nvl": True})
        self.assertEqual(rc, 0)
        self.assertTrue((directory / name).is_file())


class LocalStagingTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        self.http, self.private, self.source = root / "http", root / "state", root / "public.bin"
        (self.http / "image").mkdir(parents=True)
        self.private.mkdir(mode=0o700)
        ProjectImageLoadCopyTests.payload(self, self.source)

    def invoke_import(self):
        project = self.source.parent / "project"
        project.mkdir(exist_ok=True)
        (project / "01-global.yaml").write_text('switches: [{eth: {version: "5.12.0"}}]')
        name = "cumulus-linux-5.12.0-mlx-amd64.bin"
        incoming = self.source.with_name(name)
        if not incoming.exists():
            self.source.rename(incoming)
        out = io.StringIO()
        with mock.patch.object(TOOL, "HTTP_ROOT", self.http), mock.patch.object(TOOL, "STATE_ROOT", self.private, create=True), \
                mock.patch.object(os, "geteuid", return_value=0), mock.patch("socket.socket", side_effect=AssertionError("no network")), \
                redirect_stdout(out), redirect_stderr(out):
            rc = TOOL.main(["--project-dir", str(project), "--all-declared", "--component-type", "eth", "--import", str(incoming)])
        return rc, out.getvalue(), self.http / "image" / name, incoming

    def test_local_import_publishes_noreplace_records_private_receipt_and_preserves_existing(self):
        import hashlib, json, stat
        rc, text, dest, src = self.invoke_import()
        self.assertEqual(rc, 0)
        self.assertEqual(dest.read_bytes(), src.read_bytes())
        self.assertEqual(stat.S_IMODE(dest.stat().st_mode), 0o644)
        self.assertEqual(dest.stat().st_nlink, 1)
        log = self.private / "records.jsonl"
        self.assertEqual(stat.S_IMODE(log.stat().st_mode), 0o600)
        record = json.loads(log.read_text())
        self.assertEqual(record["sha256"], hashlib.sha256(src.read_bytes()).hexdigest())
        self.assertEqual(record["size"], dest.stat().st_size)
        self.assertEqual(record["path"], str(dest))
        self.assertEqual(record["key"], "eth:5.12.0")
        ident = (dest.stat().st_ino, dest.stat().st_mtime_ns)
        self.assertEqual(self.invoke_import()[0], 0)
        self.assertEqual(ident, (dest.stat().st_ino, dest.stat().st_mtime_ns))

    def test_competing_writer_wins_real_noreplace_without_an_import_success_record(self):
        observed = []
        real = TOOL._rename_noreplace_at
        def publish(srcfd, src, dstfd, name):
            fd = os.open(name, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o644, dir_fd=dstfd)
            try:
                os.write(fd, b"winner")
                observed.append(os.fstat(fd).st_ino)
            finally:
                os.close(fd)
            return real(srcfd, src, dstfd, name)
        with mock.patch.object(TOOL, "_rename_noreplace_at", side_effect=publish):
            rc, _, dest, _ = self.invoke_import()
        self.assertNotEqual(rc, 0)
        self.assertEqual(observed, [dest.stat().st_ino])
        self.assertEqual(dest.read_bytes(), b"winner")
        log = self.private/"records.jsonl"
        self.assertFalse(log.exists() and log.stat().st_size)
        self.assertFalse(list(self.private.glob("img-part-*")))

    def test_first_import_creates_public_image_only_while_holding_deployment_lock(self):
        import hashlib, stat
        from tools.deployment_lock import deployment_lock
        (self.http / "image").rmdir()
        old = os.umask(0o077)
        try:
            with deployment_lock(self.http):
                rc, text, dest, src = self.invoke_import()
                self.assertNotEqual(rc, 0)
                self.assertIn("部署占用", text)
                self.assertFalse(dest.parent.exists())
                self.assertTrue((self.private / hashlib.sha256(src.read_bytes()).hexdigest()).is_file())
            rc, _, dest, src = self.invoke_import()
            self.assertEqual(rc, 0)
            self.assertEqual(stat.S_IMODE(dest.parent.stat().st_mode), 0o755)
            self.assertEqual(stat.S_IMODE(dest.stat().st_mode), 0o644)
            self.assertEqual(dest.read_bytes(), src.read_bytes())
        finally:
            os.umask(old)

    def test_enabled_spx_only_imports_the_registered_basename_not_a_current_load_copy(self):
        import json
        project = self.source.parent / "spx-project"; project.mkdir()
        (project / "01-global.yaml").write_text('switches: [{spx: {version: "5.99.8"}}, {eth: {version: "5.12.0"}}]')
        site = self.source.parent / "spx-site.json"
        name = "public-spx-5.99.8.bin"
        site.write_text(json.dumps({"enabled":{"spx":True},"allowed_hosts":["assets.example.test"],
                                    "spx":{"5.99.8":{"url":"https://assets.example.test/" + name}}}))
        src = self.source.with_name(name); self.source.rename(src)
        (project / name).write_bytes(src.read_bytes())
        cmd = ["--component-type","spx","--all-declared","--project-dir",str(project),"--catalog",str(site)]
        with mock.patch.object(TOOL,"HTTP_ROOT",self.http), mock.patch.object(TOOL,"STATE_ROOT",self.private), \
                mock.patch.object(os,"geteuid",return_value=0), mock.patch("socket.socket",side_effect=AssertionError("offline only")):
            out = io.StringIO()
            with redirect_stdout(out), redirect_stderr(out):
                self.assertNotEqual(TOOL.main([*cmd,"--check"]), 0)
                self.assertEqual(TOOL.main([*cmd,"--import",str(src)]), 0)
                self.assertEqual(TOOL.main([*cmd,"--check"]), 0)
            self.assertNotIn("load 会复制",out.getvalue())
            self.assertEqual((self.http/"image"/name).read_bytes(), src.read_bytes())
            self.assertEqual(json.loads((self.private/"records.jsonl").read_bytes())["key"],"spx:5.99.8")

    def test_default_or_multi_family_import_resolves_exactly_one_current_required_file(self):
        import json
        name = "cumulus-linux-5.12.0-mlx-amd64.bin"
        incoming = self.source.with_name(name); self.source.rename(incoming)
        project = self.source.parent / "multi"; project.mkdir()
        (project/"01-global.yaml").write_text('switches: [{eth: {version: "5.12.0"}}, {ib: {version: "25.03.1015"}}]')
        with mock.patch.object(TOOL,"HTTP_ROOT",self.http), mock.patch.object(TOOL,"STATE_ROOT",self.private), \
                mock.patch.object(os,"geteuid",return_value=0), mock.patch("socket.socket",side_effect=AssertionError("offline only")), \
                redirect_stderr(io.StringIO()), redirect_stdout(io.StringIO()):
            args = ["--project-dir",str(project),"--all-declared"]
            wrong = incoming.with_name("unrelated.bin")
            self.assertNotEqual(TOOL.main([*args,"--import",str(wrong)]), 0)
            self.assertFalse((self.private/"records.jsonl").exists())
            self.assertEqual(TOOL.main([*args,"--import",str(incoming)]), 0)
            self.assertEqual(TOOL.main([*args,"--component-type","ib","--component-type","eth","--import",str(incoming)]), 0)
            self.assertEqual([p.name for p in (self.http/"image").iterdir()], [name])
            self.assertEqual(json.loads((self.private/"records.jsonl").read_bytes())["key"], "eth:5.12.0")

    def test_registered_public_dns_fallback_and_explicit_site_override_reach_preflight_without_a_get(self):
        import json
        name = "cumulus-linux-5.12.0-mlx-amd64.bin"
        project = self.source.parent/"site-project"; project.mkdir()
        (project/"01-global.yaml").write_text('switches: [{eth: {version: "5.12.0"}}]')
        policy = self.source.parent/"site.json"
        public = ROOT/"tools/os-image-sources.json"
        defaults = json.loads(public.read_bytes())
        defaults["public_dns"] = "192.0.2.53"
        saved = Path.read_text
        def read(p, *a, **kw):
            return json.dumps(defaults) if p == public else saved(p, *a, **kw)
        for override in (None,"192.0.2.54"):
            with self.subTest(override=bool(override)):
                site = {"eth":{"5.12.0":{"url":"https://assets.example.test/" + name}}, "allowed_hosts":["assets.example.test"]}
                if override: site["public_dns"] = override
                policy.write_text(json.dumps(site))
                adapters = mock.Mock(return_value={"dns_probe":lambda:False,"https_probe":lambda *_:False,
                                                   "response":lambda *_:self.fail("no GET")})
                with mock.patch.object(TOOL,"HTTP_ROOT",self.http), mock.patch.object(TOOL,"STATE_ROOT",self.private), \
                        mock.patch.object(os,"geteuid",return_value=0), mock.patch.object(Path,"read_text",read), \
                        mock.patch.object(TOOL,"_network_inputs",adapters), mock.patch("socket.socket",side_effect=AssertionError("offline only")), \
                        redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
                    self.assertNotEqual(TOOL.main(["--component-type","eth","--all-declared","--catalog",str(policy),"--project-dir",str(project)]),0)
                adapters.assert_called_once_with(override or "192.0.2.53")
                self.assertEqual(list(self.private.iterdir()), [])

    def test_joint_import_ignores_only_undeclared_optional_families_not_invalid_or_ambiguous_declarations(self):
        import json
        name = "cumulus-linux-5.12.0-mlx-amd64.bin"
        incoming = self.source.with_name(name); self.source.rename(incoming)
        project = self.source.parent / "optional"; project.mkdir()
        (project/"02-devices_config.csv").write_text("hostname,type,template,eth0_ip,netmask,eth0_gw,eth0_mac,eth1_ip,netmask,eth1_gw,eth1_mac\nunit,eth_spx,leaf,192.0.2.10,24,,,,,,\n")
        policy = self.source.parent/"switches.json"
        for case in ("joint","all","malformed","duplicate"):
            with self.subTest(case=case):
                http=self.http.parent/("root-"+case); http.mkdir()
                state=self.private.parent/("records-"+case)
                doc={"switches":[{"eth":{"version":"5.12.0"}}]}
                if case=="malformed": doc["switches"].append({"spx":{"version":{"invalid":True}}})
                if case=="duplicate": doc["switches"].append({"spx":{"version":"5.99.8"}})
                (project/"01-global.yaml").write_text(json.dumps(doc))
                policy.write_text(json.dumps({"enabled":{"spx":True,"ufm":True},"spx":{"5.99.8":{"file":name}}}))
                args=["--all-declared"] if case=="all" else ["--component-type","eth","--component-type","spx"]
                # Independent SPX targets exercise the declared-version gates. ETH_SPX stays on ETH.
                if case=="joint":
                    with (project/"02-devices_config.csv").open("a") as f:
                        f.write("other,spx_leaf,mini,192.0.2.11,24,,,,,,\n")
                capture=io.StringIO()
                with mock.patch.object(TOOL,"HTTP_ROOT",http), mock.patch.object(TOOL,"STATE_ROOT",state), \
                        mock.patch.object(os,"geteuid",return_value=0), mock.patch("socket.socket",side_effect=AssertionError("offline only")), \
                        redirect_stderr(capture),redirect_stdout(capture):
                    rc=TOOL.main(["--project-dir",str(project),"--catalog",str(policy),"--import",str(incoming),*args])
                if case in {"joint","all"}:
                    self.assertEqual(rc,0)
                    self.assertIn("未声明",capture.getvalue())
                    self.assertEqual((http/"image"/name).read_bytes(),incoming.read_bytes())
                    self.assertEqual(json.loads((state/"records.jsonl").read_bytes())["key"],"eth:5.12.0")
                else:
                    self.assertNotEqual(rc,0)
                    self.assertFalse((http/"image"/name).exists() or (state/"records.jsonl").exists())

    def test_busy_local_import_retains_only_digest_named_copy_and_does_not_publish(self):
        import hashlib
        from tools.deployment_lock import deployment_lock
        with deployment_lock(self.http):
            rc, text, dest, src = self.invoke_import()
        self.assertNotEqual(rc, 0)
        self.assertIn("部署占用，未提交", text)
        self.assertFalse(dest.exists())
        digest = hashlib.sha256(src.read_bytes()).hexdigest()
        self.assertEqual([p.name for p in self.private.iterdir()], [digest])
        pinned = (self.private / digest).stat().st_ino
        rc, _, dest, _ = self.invoke_import()
        self.assertEqual(rc, 0)
        self.assertEqual(dest.stat().st_ino, pinned)
        self.assertFalse((self.private / digest).exists())

    def test_digest_named_retry_refuses_an_extra_link_before_chmod_or_publish(self):
        from tools.deployment_lock import deployment_lock
        import hashlib
        with deployment_lock(self.http):
            rc, text, dest, src = self.invoke_import()
        self.assertNotEqual(rc, 0)
        self.assertIn("部署占用，未提交", text)
        data = src.read_bytes()
        kept = self.private / hashlib.sha256(data).hexdigest()
        kept.chmod(0o600)
        alias = self.private / "other-image"
        os.link(kept, alias)
        original = kept.stat()
        rc, text, dest, _ = self.invoke_import()
        self.assertNotEqual(rc, 0)
        self.assertIn("额外硬链接", text)
        self.assertIn("核实", text)
        self.assertFalse(os.path.lexists(dest))
        for path in (kept, alias):
            info = path.lstat()
            self.assertTrue(os.path.samestat(info, original))
            self.assertEqual(info.st_nlink, 2)
            self.assertEqual(info.st_mode, original.st_mode)
            self.assertEqual(path.read_bytes(), data)

    def test_commit_cleans_only_unlocked_abandoned_private_parts(self):
        import fcntl
        stale, active = (self.private / ("img-part-" + c*8) for c in ("a", "b"))
        keep = self.private / "unrelated"
        stale.touch(mode=0o600)
        keep.touch(mode=0o600)
        with active.open("xb") as opened:
            fcntl.flock(opened, fcntl.LOCK_EX)
            self.assertEqual(self.invoke_import()[0], 0)
            self.assertTrue(active.exists())
        self.assertFalse(stale.exists())
        self.assertTrue(keep.exists())

    def test_unrelated_publication_never_prunes_a_double_link_before_target_ownership_is_checked(self):
        suspect = self.private / "img-part-1234abcd"
        other = self.http/"image"/"belongs-to-another-job.bin"
        suspect.write_bytes(b"synthetic unrelated data")
        os.link(suspect, other)
        self.assertEqual(self.invoke_import()[0], 0)
        self.assertTrue(suspect.exists())
        self.assertTrue(os.path.samestat(suspect.stat(),other.stat()))
        self.assertEqual(other.stat().st_nlink,2)

    def test_extra_public_links_are_refused_and_preserved_even_for_known_staging_names(self):
        import hashlib
        from contextlib import nullcontext
        from tools.deployment_lock import deployment_lock
        project = self.http.parent / "existing-project"
        project.mkdir()
        (project / "01-global.yaml").write_text('switches: [{eth: {version: "5.12.0"}}]')
        target = self.http / "image" / "cumulus-linux-5.12.0-mlx-amd64.bin"
        payload = self.source.read_bytes()
        for base in ("img-part-abcd1234", hashlib.sha256(payload).hexdigest(), "do-not-touch"):
            with self.subTest(alias=base):
                staged = self.private / base
                staged.write_bytes(payload)
                os.link(staged, target)
                original = target.stat()
                for opts, guard in (((), nullcontext()), (("--check",), nullcontext()), ((), deployment_lock(self.http))):
                    err = io.StringIO()
                    with guard, mock.patch.object(TOOL, "HTTP_ROOT", self.http), mock.patch.object(TOOL, "STATE_ROOT", self.private), \
                            mock.patch.object(os, "geteuid", return_value=0), mock.patch("socket.socket", side_effect=AssertionError("offline only")), \
                            redirect_stdout(io.StringIO()), redirect_stderr(err):
                        rc = TOOL.main(["--project-dir", str(project), "--component-type", "eth", "--all-declared", *opts])
                    self.assertNotEqual(rc, 0)
                    self.assertIn("额外硬链接", err.getvalue())
                    self.assertIn("核实", err.getvalue())
                    self.assertTrue(os.path.samestat(original, target.stat()))
                    self.assertTrue(os.path.samestat(original, staged.stat()))
                    self.assertEqual(target.stat().st_nlink, 2)
                    self.assertEqual(target.read_bytes(), payload)
                target.unlink()
                staged.unlink()

    def test_local_import_does_not_publish_if_receipt_names_target_even_if_file_is_missing(self):
        import json
        name = "cumulus-linux-5.12.0-mlx-amd64.bin"
        directory = self.http / ".shared-artifact-receipts"
        directory.mkdir(); directory.chmod(0o755)
        inputs = {k: {"size": 1, "sha256": "b"*64} for k in ("01-global.yaml", "02-devices_config.csv")}
        rec = {"archive_sha256":"a"*64, "metadata_sha256":"b"*64, "artifact_type":"http-ztp-shared-artifact-receipt",
               "project":"public", "schema_version":1, "selection":{"deployment_scope":"all", "switch_scope":"all", "inputs":inputs,
               "mini":False,"mini_input":None,"upgrade_policy":"enabled"}, "artifacts":[{"consumers":[{"family":"eth","version":"5.12.0"}],
               "kind":"switch-image","platform":None,"sha256":"c"*64,"size":123,"target":"image/"+name}]}
        rp = directory / ("a"*64+".json")
        rp.write_text(json.dumps(rec)); rp.chmod(0o600)
        rc, text, dest, _ = self.invoke_import()
        self.assertNotEqual(rc, 0)
        self.assertIn("receipt", text)
        self.assertFalse(dest.exists())

    def test_stage_computes_actual_digest_size_in_a_private_root_and_no_publication(self):
        import hashlib, stat
        with TOOL.stage_local_switch(self.source, self.http, self.private, max_bytes=2 * 1024 * 1024) as stage:
            self.assertEqual(stage["size"], self.source.stat().st_size)
            self.assertEqual(stage["sha256"], hashlib.sha256(self.source.read_bytes()).hexdigest())
            staged = stage["path"]
            self.assertEqual(staged.parent, self.private)
            self.assertEqual(stat.S_IMODE(staged.stat().st_mode), 0o600)
            self.assertEqual(staged.stat().st_dev, (self.http / "image").stat().st_dev)
            self.assertFalse(list((self.http / "image").iterdir()))
        self.assertFalse(staged.exists())

    def test_stage_rejects_bad_header_oversize_or_source_link_without_partial_file(self):
        for state in ("oversize", "bad", "link"):
            with self.subTest(state=state):
                path = self.source
                if state == "bad":
                    with path.open("r+b") as f:
                        f.write(b"BADPREFIX")
                if state == "link":
                    path = self.source.with_suffix(".link")
                    path.symlink_to(self.source)
                with self.assertRaises((ValueError, OSError)):
                    with TOOL.stage_local_switch(path, self.http, self.private, max_bytes=31 if state == "oversize" else 2*1024*1024):
                        self.fail("invalid source reached staged state")
                self.assertFalse(list(self.private.iterdir()))

    def test_stage_rejects_public_or_group_accessible_state_before_copy(self):
        self.private.chmod(0o755)
        nested = self.http / "nested"
        nested.mkdir(mode=0o700)
        for state in (nested, self.private):
            with self.subTest(state=state.name), self.assertRaises(ValueError):
                with TOOL.stage_local_switch(self.source, self.http, state, max_bytes=2 * 1024 * 1024):
                    self.fail("unsafe state reached")
            self.assertFalse(list(state.iterdir()))

    def test_stage_rejects_foreign_owner_and_existing_non_file_target_remains_untouched(self):
        peer_uid = os.getuid() + 1
        with mock.patch.object(os, "getuid", return_value=peer_uid), self.assertRaisesRegex(ValueError, "自有"):
            with TOOL.stage_local_switch(self.source, self.http, self.private, max_bytes=2*1024*1024):
                self.fail("foreign temporary root accepted")
        self.assertFalse(list(self.private.iterdir()))
        name = "cumulus-linux-5.12.0-mlx-amd64.bin"
        dest = self.http/"image"/name
        for shape in ("directory", "dangling-link"):
            with self.subTest(shape=shape):
                if shape == "directory":
                    dest.mkdir()
                else:
                    dest.symlink_to("public-missing-target")
                before = dest.lstat()
                self.assertNotEqual(self.invoke_import()[0], 0)
                self.assertTrue(os.path.samestat(before, dest.lstat()))
                self.assertFalse(list(self.private.iterdir()))
                if shape == "directory":
                    dest.rmdir()
                else:
                    dest.unlink()

    def test_missing_optional_declarations_do_not_cancel_a_registered_eth_download(self):
        import http.client, json
        project = self.source.parent / "ordinary-eth"
        project.mkdir()
        (project / "01-global.yaml").write_text('switches: [{eth: {version: "5.12.0"}}]')
        name = "cumulus-linux-5.12.0-mlx-amd64.bin"
        url = "https://eth.example.test/" + name
        body = self.source.read_bytes()
        site = self.source.parent / "site.json"
        site.write_text(json.dumps({
            "enabled": {"spx": True, "ufm": True},
            "allowed_hosts": ["eth.example.test"], "public_dns": "192.0.2.53",
            "eth": {"5.12.0": {"url": url, "size": len(body)}},
        }))
        gets = []
        class Channel:
            def makefile(self, _):
                return io.BytesIO(b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n" % len(body) + body)
        def response(uri, context, timeout):
            gets.append(uri)
            doc = http.client.HTTPResponse(Channel())
            doc.begin()
            return doc
        adapters = {"dns_probe": lambda: True, "https_probe": lambda h, c: h == "eth.example.test",
                    "response": response}
        out = io.StringIO()
        with mock.patch.object(TOOL, "HTTP_ROOT", self.http), mock.patch.object(TOOL, "STATE_ROOT", self.private), \
                mock.patch.object(os, "geteuid", return_value=0), mock.patch.object(TOOL, "_network_inputs", return_value=adapters), \
                mock.patch("socket.socket", side_effect=AssertionError("offline only")), redirect_stdout(out), redirect_stderr(out):
            rc = TOOL.main(["--component-type", "eth", "--component-type", "spx", "--component-type", "ufm", "--all-declared",
                            "--catalog", str(site), "--project-dir", str(project)])
        self.assertNotEqual(rc, 0)
        self.assertEqual(gets, [url])
        self.assertEqual((self.http / "image" / name).read_bytes(), body)
        self.assertIn("switches.spx.version 未声明", out.getvalue())
        self.assertIn("servers.ufm.version 未声明", out.getvalue())

    def test_both_hosts_must_pass_before_first_get_or_first_publication(self):
        import http.client, json
        project = self.source.parent / "two-hosts"
        project.mkdir()
        (project / "01-global.yaml").write_text(
            'switches: [{eth: {version: "5.12.0"}}, {ib: {version: "25.03.1015"}}]')
        names = ["cumulus-linux-5.12.0-mlx-amd64.bin", "nvos-amd64-25.03.1015.bin"]
        hosts = ["eth.example.test", "ib.example.test"]
        urls = ["https://" + h + "/" + n for h, n in zip(hosts, names)]
        body = self.source.read_bytes()
        site = self.source.parent / "site.json"
        site.write_text(json.dumps({
            "allowed_hosts": hosts, "public_dns": "192.0.2.53",
            "eth": {"5.12.0": {"url": urls[0], "size": len(body)}},
            "ib": {"25.03.1015": {"url": urls[1], "size": len(body)}},
        }))
        events = []

        class Channel:
            def makefile(self, _):
                return io.BytesIO(b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n" % len(body) + body)

        def response(url, ctx, timeout):
            events.append(url)
            doc = http.client.HTTPResponse(Channel())
            doc.begin()
            return doc

        def network(address):
            self.assertEqual(address, "192.0.2.53")
            def probe(host, context):
                events.append(host)
                return not fail_second or not set(hosts) <= set(events)
            return {"dns_probe": lambda: events.append("dns") or True,
                    "https_probe": probe,
                    "response": response}

        def invoke():
            with mock.patch.object(TOOL, "HTTP_ROOT", self.http), mock.patch.object(TOOL, "STATE_ROOT", self.private), \
                    mock.patch.object(os, "geteuid", return_value=0), mock.patch.object(TOOL, "_network_inputs", network), \
                    mock.patch("socket.socket", side_effect=AssertionError("no network")), \
                    redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
                return TOOL.main(["--component-type", "eth", "--component-type", "ib", "--all-declared",
                                  "--catalog", str(site), "--project-dir", str(project)])

        fail_second = True
        self.assertNotEqual(invoke(), 0)
        self.assertIn("dns", events)
        self.assertTrue(set(hosts) <= set(events))
        self.assertFalse(set(urls) & set(events))
        self.assertFalse(list((self.http / "image").iterdir()))
        self.assertFalse(list(self.private.iterdir()))
        self.assertFalse((self.http / ".deployment.lock").exists())

        fail_second = False
        events.clear()
        self.assertEqual(invoke(), 0)
        self.assertCountEqual([event for event in events if event in urls], urls)
        first_get = min(events.index(url) for url in urls)
        self.assertTrue(set(hosts + ["dns"]) <= set(events[:first_get]))
        for name in names:
            self.assertEqual((self.http / "image" / name).read_bytes(), body)
        rows = [json.loads(line) for line in (self.private / "records.jsonl").read_text().splitlines()]
        self.assertCountEqual([row["key"] for row in rows], ["eth:5.12.0", "ib:25.03.1015"])

    def test_normal_cli_registered_source_uses_preflight_and_the_same_bytes_commit_as_import(self):
        import hashlib, http.client, json
        from contextlib import ExitStack
        name = "cumulus-linux-5.12.0-mlx-amd64.bin"
        project = self.source.parent / "project"; project.mkdir()
        (project / "01-global.yaml").write_text('switches: [{eth: {version: "5.12.0"}}]')
        body = self.source.read_bytes()
        url = "https://assets.example.test/" + name + "?ticket=public-synthetic-token"
        site = self.source.parent / "site.json"
        site.write_text(json.dumps({"enabled":{"eth":True},"public_dns":"192.0.2.53","allowed_hosts":["assets.example.test"],
                                    "eth":{"5.12.0":{"url": url,"size":len(body),"max_bytes":2*len(body)}}}))
        probes, gets = [], []
        class Channel:
            def makefile(self, _):
                return io.BytesIO(b"HTTP/1.1 200 OK\r\nContent-Length: " + str(len(body)).encode() + b"\r\n\r\n" + body)
        def response(uri, ctx, _):
            gets.append(uri); out = http.client.HTTPResponse(Channel()); out.begin(); return out
        def invoke(*opts):
            out = io.StringIO()
            with redirect_stdout(out), redirect_stderr(out):
                rc = TOOL.main(["--project-dir",str(project),"--component-type","eth","--all-declared","--catalog",str(site),*opts])
            self.assertNotIn("public-synthetic-token", out.getvalue())
            return rc
        with ExitStack() as switches:
            for key, val in (("HTTP_ROOT",self.http), ("STATE_ROOT",self.private),
                             ("_network_inputs",lambda ip: {"dns_probe":lambda:probes.append("dns") or ready,
                                                            "https_probe":lambda h,c:probes.append(h) or True,
                                                            "response":response})):
                switches.enter_context(mock.patch.object(TOOL, key, val, create=True))
            switches.enter_context(mock.patch.object(os,"geteuid",return_value=0))
            switches.enter_context(mock.patch("socket.socket",side_effect=AssertionError("test must not network")))
            ready = False
            self.assertNotEqual(invoke("--check"), 0)
            self.assertEqual(probes, [])
            self.assertNotEqual(invoke(), 0)
            self.assertFalse(gets)
            self.assertEqual(list(self.private.iterdir()), [])
            ready = True
            self.assertEqual(invoke(), 0)
            self.assertEqual(gets, [url])
            dest = self.http / "image" / name
            self.assertEqual(dest.read_bytes(), body)
            record = json.loads((self.private/"records.jsonl").read_bytes())
            self.assertEqual((record["sha256"],record["key"]), (hashlib.sha256(body).hexdigest(),"eth:5.12.0"))
            self.assertNotIn("ticket", str(record))
        load = load_script("img_download_to_load_dry_run", ROOT / "DAY0-Prepare/11-load.py")
        with mock.patch.object(load, "IMAGE_DIR", dest.parent):
            selected = load.prepare_images(project, {"eth": name}, dry_run=True, quiet=True)
        self.assertEqual(selected, {"eth": dest})
        self.assertFalse((project / name).exists())


    def test_cli_dual_preflight_tls_redirect_publishes_image_and_digest(self):
        self._cli_tls_redirect(connection_header="Connection: close\r\n")

    def test_cli_tls_redirect_reads_complete_http11_persistent_response(self):
        # REQ6: a complete HTTPS GET is valid without a Connection: close header.
        self._cli_tls_redirect(connection_header="")

    def _cli_tls_redirect(self, *, connection_header):
        import hashlib, http.client, json, socket, ssl, subprocess
        from concurrent.futures import ThreadPoolExecutor

        root = self.source.parent
        name = "cumulus-linux-5.12.0-mlx-amd64.bin"
        origin, cdn = "origin.example.test", "cdn.example.test"
        body = self.source.read_bytes()
        project = root / "project"; project.mkdir()
        (project / "01-global.yaml").write_text('switches: [{eth: {version: "5.12.0"}}]')
        catalog = root / "site.json"
        # Omit the site override: exercise the real default without copying it to a fixture.
        catalog.write_text(json.dumps({"enabled": {"eth": True},
            "allowed_hosts": [origin, cdn], "eth": {"5.12.0": {"url": "https://" + origin + "/" + name,
            "size": len(body), "max_bytes": len(body)}}}))
        cert, key = root / "test-ca.crt", root / "test.key"
        config = root / "fixture.cnf"
        config.write_text("[req]\ndistinguished_name=dn\nx509_extensions=ext\nprompt=no\n[dn]\nCN=" + origin +
                          "\n[ext]\nsubjectAltName=DNS:" + origin + ",DNS:" + cdn + "\nbasicConstraints=CA:TRUE\n")
        subprocess.run(["/usr/bin/openssl", "req", "-new", "-x509", "-newkey", "rsa:2048", "-nodes",
                        "-days", "1", "-config", str(config), "-keyout", str(key), "-out", str(cert)],
                       cwd=root, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                       check=True, timeout=15)
        trust_dir = root / "empty-trust-dir"; trust_dir.mkdir()
        server = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); server.load_cert_chain(cert, key)
        sni, requests, calls, peers = [], [], [], []
        server.set_servername_callback(lambda sock, hostname, ctx: sni.append(hostname))
        def serve(peer, phase):
            with peer, server.wrap_socket(peer, server_side=True) as conn, conn.makefile("rb") as inp:
                first = inp.readline(4096)
                if phase == 1:  # the TLS-only probe handshakes, then closes without GET
                    self.assertEqual(first, b"")
                    return
                host, path = (origin, "/" + name) if phase == 2 else (cdn, "/final")
                self.assertEqual(first, ("GET " + path + " HTTP/1.1\r\n").encode())
                headers = http.client.parse_headers(inp)
                self.assertEqual(headers["Host"], host)
                requests.append((host, path))
                if phase == 2:
                    conn.sendall(("HTTP/1.1 302 Found\r\nLocation: https://" + cdn +
                                  "/final\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").encode())
                else:
                    conn.sendall((f"HTTP/1.1 200 OK\r\nContent-Length: {len(body)}\r\n"
                                  f"{connection_header}\r\n").encode() + body)

        class LocalStream(socket.socket):
            def setsockopt(self, level, opt, val):
                # CLT 3.9 HTTPConnection requests this TCP-only option; our stream is AF_UNIX.
                if (self.family, level, opt, val) != (socket.AF_UNIX, socket.IPPROTO_TCP, socket.TCP_NODELAY, 1):
                    return super().setsockopt(level, opt, val)
        endpoints = [("catalog DNS", 53), (origin, 443), (origin, 443), (cdn, 443)]
        def dial(address, timeout, source_address=None):
            n = len(calls)
            if n == 0:
                expected = json.loads((ROOT / "tools/os-image-sources.json").read_bytes())
                self.assertTrue(address[0] == expected["public_dns"], "unexpected probe host")
                address = ("catalog DNS", address[1])
            self.assertLess(n, len(endpoints)); self.assertEqual(address, endpoints[n])
            self.assertIsNone(source_address); self.assertGreater(timeout, 0)
            calls.append(address)
            if n == 1:  # DNS reachability is a connect-and-close, not a DNS message.
                self.assertEqual(dns_peer[0].recv(1), b"")
            local, peer = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
            client = LocalStream(fileno=local.detach()); client.settimeout(timeout); peer.settimeout(5)
            self.addCleanup(client.close); self.addCleanup(peer.close)
            if n == 0: dns_peer.append(peer)
            else: peers.append(pool.submit(serve, peer, n))
            return client
        dns_peer = []
        env = {"SSL_CERT_FILE": str(cert), "SSL_CERT_DIR": str(trust_dir), "https_proxy": "", "HTTPS_PROXY": ""}
        with ThreadPoolExecutor(max_workers=1) as pool, mock.patch.dict(os.environ, env), \
                mock.patch.object(TOOL, "HTTP_ROOT", self.http), mock.patch.object(TOOL, "STATE_ROOT", self.private), \
                mock.patch.object(os, "geteuid", return_value=0), mock.patch.object(socket, "create_connection", dial), \
                redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            rc = TOOL.main(["--project-dir", str(project), "--component-type", "eth", "--all-declared", "--catalog", str(catalog)])
            for future in peers: future.result(timeout=10)
        self.assertEqual(rc, 0); self.assertEqual(calls, endpoints)
        self.assertEqual(sni, [origin, origin, cdn]); self.assertEqual(requests, [(origin, "/" + name), (cdn, "/final")])
        self.assertEqual((self.http / "image" / name).read_bytes(), body)
        record = json.loads((self.private / "records.jsonl").read_bytes())
        self.assertEqual((record["key"], record["size"], record["sha256"]),
                         ("eth:5.12.0", len(body), hashlib.sha256(body).hexdigest()))


class ImageTransferProtocolTests(unittest.TestCase):
    url = "https://assets.example.test/start?ticket=public-synthetic-secret"

    def test_https_proxy_and_bypass_use_the_same_tls_route_for_preflight_and_get(self):
        import ssl
        ctx = ssl.create_default_context()
        for bypass in ("", "assets.example.test"):
            with self.subTest(bypass=bool(bypass)), mock.patch("http.client.HTTPSConnection") as make, \
                    mock.patch("socket.create_connection", side_effect=AssertionError("no real connections")):
                conn = make.return_value
                adapters = TOOL._network_inputs("192.0.2.53", environ={"HTTPS_PROXY":"http://proxy.example.test:8080","NO_PROXY":bypass})
                self.assertTrue(adapters["https_probe"]("assets.example.test", ctx))
                self.assertIs(adapters["response"](self.url,ctx,7), conn.getresponse.return_value)
                self.assertEqual([c.args[:2] for c in make.call_args_list],
                                 [("assets.example.test",443) if bypass else ("proxy.example.test",8080)]*2)
                self.assertTrue(all(c.kwargs["context"] is ctx for c in make.call_args_list))
                if bypass:
                    conn.set_tunnel.assert_not_called()
                else:
                    self.assertEqual([c.args[:2] for c in conn.set_tunnel.call_args_list],[("assets.example.test",443)]*2)
                conn.request.assert_called_once_with("GET","/start?ticket=public-synthetic-secret")

    def receive(self, replies, *, dns=True, https=True, room=True, limit=16, expected=None):
        import http.client
        from contextlib import contextmanager
        try:
            from tools.os_image_transfer import transfer
        except ModuleNotFoundError:
            self.fail("transfer protocol not implemented")
        class ByteSocket:
            def makefile(self, _):
                return io.BytesIO(self.wire)
        self.opened, self.probes, self.sinks, self.delays = [], [], [], []
        def response(url, ctx, timeout):
            self.opened.append(url)
            self.assertTrue(ctx.check_hostname)
            self.assertGreater(timeout, 0)
            wire = replies.pop(0)
            if isinstance(wire, Exception):
                raise wire
            s = ByteSocket(); s.wire = wire
            res = http.client.HTTPResponse(s)
            res.begin()
            return res
        @contextmanager
        def sink():
            buf = io.BytesIO()
            self.sinks.append(buf)
            yield buf
        return transfer(self.url, {"assets.example.test", "cdn.example.test"}, size_limit=limit,
                        expected_size=expected, minimum_rate=64, redirects=2, response=response,
                        dns_probe=lambda: self.probes.append("dns") or dns,
                        https_probe=lambda host, ctx: self.probes.append(host) or https,
                        enough_space=lambda size: self.probes.append("space") or room,
                        sink=sink, sleep=self.delays.append)

    def test_https_redirect_then_chunked_real_http_parser(self):
        import hashlib
        redirect = b"HTTP/1.1 302 Found\r\nLocation: https://cdn.example.test/image?auth=unused\r\nContent-Length: 0\r\n\r\n"
        chunked = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n2\r\nde\r\n0\r\n\r\n"
        meta = self.receive([redirect, chunked], expected=5)
        self.assertEqual(meta, (5, hashlib.sha256(b"abcde").hexdigest()))
        self.assertEqual(self.sinks[0].getvalue(), b"abcde")
        self.assertEqual(len(self.opened), 2)

    def test_preflight_failure_writes_nothing_and_redirect_must_stay_on_an_allowed_tls_host(self):
        for opts in ({"dns":False}, {"https":False}, {"room":False}):
            with self.subTest(opts=opts), self.assertRaises(ValueError) as fail:
                self.receive([], **opts)
            self.assertFalse(self.opened or self.sinks)
            self.assertNotIn("ticket", str(fail.exception))
        for dest in (b"http://cdn.example.test/image", b"https://not-allowed.example.test/"):
            with self.subTest(dest=dest), self.assertRaises(ValueError) as fail:
                self.receive([b"HTTP/1.1 302 Found\r\nLocation: "+dest+b"\r\nContent-Length: 0\r\n\r\n"])
            self.assertEqual(len(self.opened), 1)
            self.assertFalse(self.sinks)
            self.assertNotIn("ticket", str(fail.exception))

    def test_short_or_oversized_response_does_not_resume_after_accepting_body_bytes(self):
        redirect = b"HTTP/1.1 302 Found\r\nLocation: https://cdn.example.test/image\r\nContent-Length: 0\r\n\r\n"
        with self.assertRaises(ValueError):
            self.receive([redirect]*3)
        self.assertEqual(len(self.opened), 3)
        self.assertFalse(self.sinks)
        for raw in (b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\nabc",
                    b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n6\r\ndef"):
            with self.subTest(raw=raw[:22]), self.assertRaises(ValueError):
                self.receive([raw])
            self.assertEqual(len(self.opened), 1)
            self.assertFalse(self.delays)
        with self.assertRaises(ValueError):
            self.receive([b"HTTP/1.1 200 OK\r\nContent-Length: 77\r\n\r\n"])
        self.assertFalse(self.sinks)

    def test_two_prebody_resets_retry_then_accept_but_login_requires_manual_import(self):
        meta = self.receive([ConnectionResetError(), ConnectionResetError(), b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"])
        self.assertEqual(meta[0], 2)
        self.assertEqual(len(self.delays), 2)
        with self.assertRaisesRegex(ValueError, "import"):
            self.receive([b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n"])
        self.assertFalse(self.sinks)

    def test_transport_reset_after_headers_before_body_has_two_retries_but_partial_or_disk_error_has_none(self):
        import errno, hashlib
        from contextlib import nullcontext
        from email.message import Message
        from tools.os_image_transfer import transfer
        class Reply:
            status = 200
            def __init__(self, chunks):
                self.chunks = iter(chunks)
                self.headers = Message(); self.headers["Content-Length"] = "2"
            def read1(self, _):
                x = next(self.chunks)
                if isinstance(x, Exception): raise x
                return x
            def close(self): pass
        class FullDisk(io.BytesIO):
            def write(self, buf): raise OSError(errno.ENOSPC,"test disk full")
        def attempt(parts, writer):
            self.attempts, self.delays = [], []
            def response(*_):
                self.attempts.append(True); return Reply(parts.pop(0))
            return transfer(self.url,{"assets.example.test"},size_limit=2,expected_size=2,minimum_rate=2,redirects=0,
                            response=response,dns_probe=lambda:True,https_probe=lambda *_:True,enough_space=lambda n:True,
                            sink=lambda:nullcontext(writer),sleep=self.delays.append)
        ok = io.BytesIO()
        self.assertEqual(attempt([[ConnectionResetError()],[ConnectionResetError()],[b"ok",b""]],ok),
                         (2, hashlib.sha256(b"ok").hexdigest()))
        self.assertEqual((ok.getvalue(),len(self.attempts),len(self.delays)), (b"ok",3,2))
        for steps, writer in (([b"x", ConnectionResetError()],io.BytesIO()), ([b"ok",b""],FullDisk())):
            with self.subTest(writer=type(writer).__name__), self.assertRaises(ValueError):
                attempt([steps], writer)
            self.assertEqual((len(self.attempts),len(self.delays)), (1,0))

    def test_slow_terminal_read_cannot_complete_past_the_byte_rate_deadline(self):
        from contextlib import nullcontext
        from email.message import Message
        from tools.os_image_transfer import transfer
        now = [0.0]
        class Slow:
            status = 200
            headers = Message()
            def read1(self,_):
                if not now[0]:
                    now[0] = 1.0
                    return b"x"
                now[0] = 10.0
                return b""
            def close(self): pass
        with self.assertRaisesRegex(ValueError,"时限"):
            transfer(self.url,{"assets.example.test"},size_limit=1,expected_size=1,minimum_rate=1,redirects=0,
                     response=lambda *_:Slow(),dns_probe=lambda:True,https_probe=lambda *_:True,enough_space=lambda n:True,
                     sink=lambda:nullcontext(io.BytesIO()),clock=lambda:now[0])

    def test_actual_tls_handshake_uses_only_ephemeral_test_ca_and_checks_hostname(self):
        import http.client, ssl, subprocess
        from contextlib import nullcontext
        from urllib.parse import urlsplit
        from tools.os_image_transfer import transfer
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp); cert, key = root / "public.crt", root / "ephemeral.key"
            config = root / "fixture.cnf"
            config.write_text("[req]\ndistinguished_name=dn\nx509_extensions=ext\nprompt=no\n"
                              "[dn]\nCN=assets.example.test\n[ext]\nsubjectAltName=DNS:assets.example.test\nbasicConstraints=CA:TRUE\n")
            subprocess.run(["/usr/bin/openssl", "req", "-new", "-x509", "-newkey", "rsa:2048", "-nodes", "-days","1",
                            "-config", str(config), "-keyout", str(key), "-out", str(cert)], cwd=root,
                           stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=True, timeout=15)
            server = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            server.load_cert_chain(cert, key)
            def get(url, ctx, timeout):
                host = urlsplit(url).hostname
                ci, co, si, so = (ssl.MemoryBIO() for _ in range(4))
                client = ctx.wrap_bio(ci, co, server_side=False, server_hostname=host)
                peer = server.wrap_bio(si, so, server_side=True)
                done = set()
                for _ in range(20):  # real TLS protocol, entirely in memory
                    for endpoint in (client, peer):
                        if endpoint not in done:
                            try:
                                endpoint.do_handshake()
                                done.add(endpoint)
                            except ssl.SSLWantReadError:
                                pass
                    for output, incoming in ((co, si), (so, ci)):
                        if output.pending: incoming.write(output.read())
                    if len(done) == 2: break
                self.assertEqual(len(done), 2)
                request = b"GET /image HTTP/1.1\r\nHost: assets.example.test\r\n\r\n"
                client.write(request); si.write(co.read()); self.assertEqual(peer.read(1024), request)
                peer.write(b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\npublic")
                ci.write(so.read())
                body = client.read(1024)
                class Channel:
                    def makefile(self, _): return io.BytesIO(body)
                res = http.client.HTTPResponse(Channel()); res.begin()
                return res
            def request(host):
                target = io.BytesIO()
                transfer("https://" + host + "/image", {host}, size_limit=128, minimum_rate=128, redirects=0, response=get,
                         dns_probe=lambda: True, https_probe=lambda *args: True, enough_space=lambda n: True,
                         context_factory=lambda: ssl.create_default_context(cafile=str(cert)), sink=lambda: nullcontext(target))
                return target.getvalue()
            self.assertEqual(request("assets.example.test"), b"public")
            with self.assertRaisesRegex(ValueError, "TLS"):
                request("wrong.example.test")


class UfmImageDeclarationTests(unittest.TestCase):
    def test_uncatalogued_ufm_check_does_not_read_disabled_family_or_require_project_yaml(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder)
            report = io.StringIO()
            with mock.patch.object(TOOL, "SITE_CATALOG", path/"no-site"), mock.patch.object(os, "geteuid", return_value=0), \
                    mock.patch("socket.socket", side_effect=AssertionError("check must be offline")), redirect_stdout(report), redirect_stderr(report):
                rc = TOOL.main(["--check", "--component-type", "ufm", "--all-declared", "--project-dir", str(path)])
            self.assertEqual(rc, 0)
            self.assertIn("关闭", report.getvalue())
            self.assertEqual(list(path.iterdir()), [])

    def test_local_ufm_tar_import_and_read_only_prior_record_recheck(self):
        import json, tarfile
        with tempfile.TemporaryDirectory() as spelling:
            root = Path(spelling); http = root / "http"; image = http / "image"; image.mkdir(parents=True)
            project = root / "project"; project.mkdir()
            (project / "01-global.yaml").write_text('servers: [{ufm: {version: "2.6.0"}}]')
            policy = root / "site.json"; policy.write_text(json.dumps({"enabled":{"ufm":True}}))
            name = "ufm-appliance-2.6.0-omu.x86_64.tar"; incoming = root / name
            with tarfile.open(incoming, "w") as tar:
                item = tarfile.TarInfo("public-note"); item.size=6
                tar.addfile(item, io.BytesIO(b"public"))
            state = root / "owned"
            def run(*mode):
                out = io.StringIO()
                with redirect_stdout(out), redirect_stderr(out):
                    rc = TOOL.main(["--component-type", "ufm", "--all-declared", "--project-dir", str(project), "--catalog", str(policy), *mode])
                return rc, out.getvalue()
            with mock.patch.object(TOOL, "HTTP_ROOT", http), mock.patch.object(TOOL, "STATE_ROOT", state), \
                    mock.patch.object(os, "geteuid", return_value=0), mock.patch("socket.socket", side_effect=AssertionError("offline only")):
                self.assertNotEqual(run("--check")[0], 0)
                self.assertFalse(state.exists())
                self.assertEqual(run("--import", str(incoming))[0], 0)
                records = (state / "records.jsonl").read_bytes()
                rc, text = run("--check")
                self.assertEqual(rc, 0)
                self.assertIn("已核对", text)
                real = image / name
                with real.open("r+b") as f:
                    f.seek(512); f.write(b"edited")
                rc, text = run("--check")
                self.assertNotEqual(rc, 0)
                self.assertIn("不符", text)
                self.assertEqual(records, (state / "records.jsonl").read_bytes())

    def test_offline_check_distinguishes_registered_missing_local_unverified_and_placeholder(self):
        import json
        name = "ufm-appliance-2.6.1-8-omu.x86_64.tar"
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            project = root / "project"
            project.mkdir()
            http = root / "public"
            (http / "image").mkdir(parents=True)
            (project / "01-global.yaml").write_text('servers: [{ufm: {version: "2.6.1-8"}}]')
            private = root / "site.json"
            url = "https://assets.example.test/public/" + name + "?ticket=private-marker"
            def check(enabled, source, markers):
                private.write_text(json.dumps({"enabled": {"ufm": enabled}, "allowed_hosts": ["assets.example.test"],
                    "ufm": {"2.6.1-8": {"url": source}}}))
                report = io.StringIO()
                with mock.patch.object(TOOL, "HTTP_ROOT", http, create=True), mock.patch.object(os, "geteuid", return_value=0), \
                        mock.patch("socket.socket", side_effect=AssertionError("check must be offline")), \
                        redirect_stdout(report), redirect_stderr(report):
                    rc = TOOL.main(["--check", "--component-type", "ufm", "--all-declared", "--project-dir", str(project), "--catalog", str(private)])
                for mark in markers:
                    self.assertIn(mark, report.getvalue())
                self.assertNotIn("private-marker", report.getvalue())
                return rc
            self.assertEqual(check(False, url, ["关闭"]), 0)
            self.assertNotEqual(check(True, url, [name, "缺包", "已登记"]), 0)
            self.assertNotEqual(check(True, url.replace("2.6.1-8", "2.6.1-9"), ["文件名不匹配"]), 0)
            self.assertNotEqual(check(True, url.replace("assets.example.test", "other.example.test"), ["白名单"]), 0)
            self.assertNotEqual(check(True, url.replace("https:", "http:"), ["HTTPS"]), 0)
            self.assertFalse(list((http / "image").iterdir()))
            target = http / "image" / name
            target.write_bytes(b"public synthetic bytes only")
            identity = (target.stat().st_ino, target.stat().st_mtime_ns, target.read_bytes())
            self.assertNotEqual(check(True, url, [name, "已存在", "未验证"]), 0)
            self.assertEqual((target.stat().st_ino,target.stat().st_mtime_ns,target.read_bytes()), identity)
            target.write_bytes(b"")
            self.assertNotEqual(check(True, url, ["占位"]), 0)
            self.assertEqual(target.stat().st_size, 0)

    def test_explicit_check_shows_target_without_network_or_writing_project(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "project"; p.mkdir(); global_yaml = p / "01-global.yaml"
            site = Path(tmp) / "site.json"; site.write_text('{"enabled":{"ufm":true}}', encoding="utf-8")
            fixture = 'servers:\n  - ufm: {version: "2.6.1-8"}\n'
            global_yaml.write_text(fixture, encoding="utf-8")
            report = io.StringIO()
            with redirect_stdout(report), redirect_stderr(report), mock.patch.object(os, "geteuid", return_value=0), \
                    mock.patch("socket.socket", side_effect=AssertionError("check must not open a socket")):
                TOOL.main(["--check", "--component-type", "ufm", "--all-declared", "--project-dir", str(p), "--catalog", str(site)])
            self.assertIn("ufm-appliance-2.6.1-8-omu.x86_64.tar", report.getvalue())
            self.assertEqual(list(p.iterdir()), [global_yaml])
            self.assertEqual(global_yaml.read_text(encoding="utf-8"), fixture)

    def test_quoted_26_release_finds_only_declared_os_archive(self):
        document = 'servers:\n  - other: {}\n  - ufm:\n      version: "2.6.1-8"\n'
        self.assertEqual(TOOL.declared_ufm_image(io.StringIO(document)),
                         "ufm-appliance-2.6.1-8-omu.x86_64.tar")

    def test_duplicate_version_duplicate_ufm_untyped_or_path_value_is_not_a_target(self):
        for policy in ('ufm: {version: "2.6.1", version: "2.6.2"}',
                       'ufm: {version: "2.6.1"}\n  - ufm: {version: "2.6.2"}',
                       'ufm: {version: 2.6}', 'ufm: {version: "../image"}'):
            with self.subTest(policy=policy), self.assertRaises(ValueError):
                TOOL.declared_ufm_image(io.StringIO("servers:\n  - " + policy + "\n"))

    def test_ufm_version_pattern_matches_current_consumer_without_importing_it(self):
        def declared_regex(path):
            for stmt in ast.parse(path.read_text(encoding="utf-8")).body:
                if (isinstance(stmt, ast.Assign) and len(stmt.targets) == 1
                        and isinstance(stmt.targets[0], ast.Name) and stmt.targets[0].id == "VERSION_RE"
                        and isinstance(stmt.value, ast.Call) and isinstance(stmt.value.func, ast.Attribute)
                        and stmt.value.func.attr == "compile" and len(stmt.value.args) == 1):
                    return ast.literal_eval(stmt.value.args[0])
            return None
        expected = declared_regex(UFM)
        self.assertIsInstance(expected, str)
        self.assertEqual(declared_regex(ROOT / "tools/os-image-download.py"), expected)
