"""Workflow: setup creates every UFM input link in the tool's and the monitor's own directory, unsetup
keeps them (Q7: dangling once the pointer is gone), and the contract tables know them (owner principle 1,
2026-10-22: a script's default inputs are links in its own directory, created ahead by setup).

The expected link texts are the ones the owner's environment test used (UFM-环境测试-20261022
step0-links.sh), written out here independently of tools/project_contract.py.  Those are the runtime
specification's direct texts; since v3.1.1 WP-3 setup writes a project row through the pointer instead,
relpath("DAY0-Prepare/activate-project/<name>", link dir) (R-016 §2; O4 left column)."""

from __future__ import annotations

from contextlib import ExitStack, redirect_stdout
import io
import os
from pathlib import Path
import shutil
import tempfile
from types import SimpleNamespace
import unittest
from unittest import mock

from test_cases.module_loader import load_script

ROOT = Path(__file__).resolve().parents[1]
SETUP = load_script("ufm_links_setup_flow", ROOT / "DAY0-Prepare/01-a-setup.py")
UNSETUP = load_script("ufm_links_unsetup_flow", ROOT / "DAY0-Prepare/02-unsetup.py")
CONTRACT = SETUP.sys.modules["project_contract"]
PACKAGE = load_script("ufm_links_package_common", ROOT / "tools/_package_common.py")
AUDIT = load_script("ufm_links_public_audit", ROOT / "test_cases/audit_public_tree.py")

PROJECT = "site-a"
TOOL = "infiniband/bringup/ufm-setup-upgrade"
# link -> (exact link text, what it must resolve to: project-relative path, or "/image" for http/image)
EXPECTED_LINKS = {
    f"{TOOL}/ib.csv": (f"../../../DAY0-Prepare/{PROJECT}/ib.csv", "ib.csv"),
    f"{TOOL}/p2p.xlsx": ("../../p2p.xlsx", "p2p.xlsx"),
    f"{TOOL}/ufm-setup-upgrade-logs": (
        f"../../../DAY0-Prepare/{PROJECT}/99-output-ib_nvl/bringup/ufm-setup-upgrade-logs",
        "99-output-ib_nvl/bringup/ufm-setup-upgrade-logs"),
    f"{TOOL}/image": ("../../../image", "/image"),
    "infiniband/monitor/ufm-info": (
        f"../../DAY0-Prepare/{PROJECT}/99-output-monitor/infiniband/ufm-info",
        "99-output-monitor/infiniband/ufm-info"),
    "infiniband/monitor/ufm-ibdiagnet": (
        f"../../DAY0-Prepare/{PROJECT}/99-output-monitor/infiniband/ufm-ibdiagnet",
        "99-output-monitor/infiniband/ufm-ibdiagnet"),
    "infiniband/monitor/01-global.yaml": ("../01-global.yaml", "01-global.yaml"),
    "infiniband/monitor/99-output-p2p": (f"../../DAY0-Prepare/{PROJECT}/99-output-p2p", "99-output-p2p"),
    "ztp/config/nvos/template/P2P/02-devices_config.csv": (
        f"../../../../../DAY0-Prepare/{PROJECT}/02-devices_config.csv", "02-devices_config.csv"),
}
# Tracked repository bridges, like xdr-initial-setup's: never created or removed by setup/unsetup.
BRIDGES = {f"{TOOL}/01-global.yaml": "../../01-global.yaml", f"{TOOL}/publickey": "../../publickey"}


def build_tree(root: Path) -> Path:
    project = root / "DAY0-Prepare" / PROJECT
    (project / "99-output-p2p").mkdir(parents=True)
    (project / "01-global.yaml").write_bytes(b"servers:\n  - ufm:\n      vip: 192.0.2.10\n")
    (project / "02-devices_config.csv").write_bytes(b"hostname,type\nufm01.example.test,server_ufm\n")
    (project / "p2p.xlsx").write_bytes(b"fixture workbook\n")
    (root / "infra").mkdir()                      # unsetup's log-root gate expects a checkout layout
    (root / "image").mkdir()
    (root / "image/ufm.lic").write_bytes(b"fixture license\n")
    infiniband = root / "infiniband"
    (infiniband / "publickey").mkdir(parents=True)
    # The P2P input alias and the workspace global as setup leaves them (R-016 §2: through the pointer).
    (infiniband / "p2p.xlsx").symlink_to("../DAY0-Prepare/activate-project/p2p.xlsx")
    (infiniband / "01-global.yaml").symlink_to("../DAY0-Prepare/activate-project/01-global.yaml")
    tool = root / TOOL
    tool.mkdir(parents=True)
    for name, text in BRIDGES.items():
        (root / name).symlink_to(text)
    (root / "ztp/config/nvos/template/P2P").mkdir(parents=True)
    return project


def setup_patches(root: Path) -> dict:
    """Every module-level table of 01-a-setup.py that was computed from the real checkout."""
    def under(pairs):
        return [(os.path.join(root, os.path.relpath(path, SETUP.HTTP_BASE)), target) for path, target in pairs]

    return dict(
        HTTP_BASE=str(root), HERE=str(root / "DAY0-Prepare"), ZTP=str(root / "ztp"),
        IMAGE_DIR=str(root / "image"), MANIFEST_FILE=str(root / "ztp/.setup_manifest"),
        _DRY_RUN=False, _AUTO_YES=True, _LINK_ERRORS=0, TEMPLATE_DIR=str(ROOT / "DAY0-Prepare/template"),
        P2P_INPUT_LINKS=[str(root / name) for name in CONTRACT.P2P_INPUT_PATHS],
        P2P_OUTPUT_LINKS=[str(root / name) for name in CONTRACT.P2P_OUTPUT_PATHS],
        P2P_AIR_JSON_LINK=str(root / CONTRACT.P2P_AIR_PATH),
        BRINGUP_OUTPUT_MAPPINGS=under(SETUP.BRINGUP_OUTPUT_MAPPINGS),
        ANALYZER_INPUT_MAPPINGS=under(SETUP.ANALYZER_INPUT_MAPPINGS),
        ANALYZER_OUTPUT_MAPPINGS=under(SETUP.ANALYZER_OUTPUT_MAPPINGS),
        _NET_CSV_LINKS=under(SETUP._NET_CSV_LINKS),
    )


def setup_text(name: str, text: str, target: str) -> str:
    """What setup writes for an EXPECTED_LINKS entry: a project row through the pointer, else unchanged."""
    return CONTRACT.pointer_link_target(name, target) if f"DAY0-Prepare/{PROJECT}/" in text else text


def run_setup_link_stages(root: Path, project: Path) -> None:
    """The real _setup_impl (v3.1.1 WP-3: one engine call over the whole table, then the switch); input
    validation, the operator key, REQ-19's infra/logs binding (test_req19_*) and the closing hints are inert.
    The project is completed from the real template, which carries the bringup log directories."""
    with ExitStack() as stack:
        stack.enter_context(mock.patch.multiple(SETUP, **setup_patches(root)))
        converter_inputs = [row for row in SETUP.MAPPINGS
                            if row[0] == "config/nvos/template/P2P/02-devices_config.csv"]
        if converter_inputs != [("config/nvos/template/P2P/02-devices_config.csv", "02-devices_config.csv",
                                 "file_csv")]:
            raise AssertionError(f"setup does not map the converter's devices input: {converter_inputs}")
        for name, value in (("_require_r22_subnet_input", (False, False, "fixture")),
                            ("_r22_subnet_source_fingerprint", "fixture"),
                            ("_validate_project", True),
                            ("_select_p2p_source", str(project / "p2p.xlsx"))):
            stack.enter_context(mock.patch.object(SETUP, name, return_value=value))
        for name in ("_prepare_laptop_public_key", "_bind_infra_logs", "_print_next_steps"):
            stack.enter_context(mock.patch.object(SETUP, name))
        stack.enter_context(redirect_stdout(io.StringIO()))
        SETUP._setup_impl(str(project))
        if SETUP._LINK_ERRORS:
            raise AssertionError(f"setup reported {SETUP._LINK_ERRORS} link error(s)")


class SetupCreatesUfmInputLinksWorkflowTest(unittest.TestCase):
    def test_setup_links_every_ufm_input_and_unsetup_removes_them_but_not_the_bridges(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            project = build_tree(root)
            run_setup_link_stages(root, project)

            for name, (text, target) in EXPECTED_LINKS.items():
                link = root / name
                with self.subTest(link=name):
                    self.assertTrue(link.is_symlink(), name)
                    self.assertEqual(setup_text(name, text, target), os.readlink(link))
                    expected = root / "image" if target == "/image" else project / target
                    self.assertEqual(expected.resolve(), link.resolve())
                    self.assertTrue(link.exists(), "the target exists after setup")
            self.assertEqual((root / TOOL / "image/ufm.lic").read_bytes(), b"fixture license\n")
            for name, text in BRIDGES.items():
                self.assertEqual(text, os.readlink(root / name))
            self.assertEqual((project / "01-global.yaml").resolve(), (root / TOOL / "01-global.yaml").resolve())

            # Q5 (review A8): the derived manifest records every UFM link; tracked bridges are not setup output.
            recorded = {os.path.relpath(path, root) for path in
                        (root / "ztp/.setup_manifest").read_text(encoding="utf-8").splitlines()[1:]}
            self.assertLessEqual(set(EXPECTED_LINKS), recorded)
            self.assertFalse(set(BRIDGES) & recorded, "tracked bridges are not setup output")

            # Contract changed by Q7 (R-016 §4.4, §13; owner 2026-11-03 「好的」; O4 left column): unsetup unlinks
            # the pointer and keeps every link; the ones reaching the project dangle, the shared image stays.
            # The setup run above includes its switch step (R-016 §4.2 step 4): the pointer names the project.
            pointer = root / "DAY0-Prepare/activate-project"
            self.assertEqual(PROJECT, os.readlink(pointer))
            texts = {name: os.readlink(root / name) for name in EXPECTED_LINKS}
            with mock.patch.multiple(
                UNSETUP, HTTP_BASE=str(root), HERE=str(root / "DAY0-Prepare"), ZTP=str(root / "ztp"),
                MANIFEST_FILE=str(root / "ztp/.setup_manifest"), _AUTO_YES=True, _DRY_RUN=False,
            ), redirect_stdout(io.StringIO()):
                result = UNSETUP._main_locked(SimpleNamespace(project=None))

            self.assertEqual(0, result)
            self.assertFalse(os.path.lexists(pointer), "R-016 §4.4: unsetup unlinks the pointer")
            for name, (_text, target) in EXPECTED_LINKS.items():
                with self.subTest(kept=name):
                    self.assertEqual(texts[name], os.readlink(root / name), "Q7: the link stays as it was")
                    self.assertEqual(target == "/image", (root / name).exists(),
                                     "Q7: project links dangle; the shared image link still resolves")
            for name, text in BRIDGES.items():
                self.assertEqual(text, os.readlink(root / name), "unsetup keeps tracked bridges")
            self.assertEqual(b"fixture license\n", (root / "image/ufm.lic").read_bytes())
            self.assertTrue((project / "99-output-monitor/infiniband/ufm-ibdiagnet").is_dir(), "data stays")
            self.assertEqual(b"fixture workbook\n", (project / "p2p.xlsx").read_bytes())

    def test_without_a_shared_image_directory_the_image_link_is_skipped_not_dangling(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            project = build_tree(root)
            shutil.rmtree(root / "image")
            run_setup_link_stages(root, project)
            self.assertFalse(os.path.lexists(root / TOOL / "image"))
            self.assertTrue((root / TOOL / "ib.csv").is_symlink())


class UfmLinkContractTest(unittest.TestCase):
    def test_runtime_and_published_specs_name_every_ufm_link_with_its_exact_text(self):
        runtime = dict(CONTRACT.runtime_link_specs())
        for name, (text, target) in EXPECTED_LINKS.items():
            with self.subTest(name=name):
                if target == "/image":
                    # Shared and project independent: not a producer binding; the image build still
                    # denies it through the whole bringup subtree.
                    self.assertNotIn(name, runtime)
                    self.assertTrue(any(name.startswith(tree + "/")
                                        for tree in CONTRACT.IMAGE_HOST_STATE_SUBTREES), name)
                    continue
                self.assertEqual(text.replace(PROJECT, "{project}"), runtime[name])
                self.assertIn(name, CONTRACT.IMAGE_HOST_STATE_PATHS)
        published = {name: (target, project_target)
                     for name, target, project_target in CONTRACT.published_runtime_link_specs()}
        # The monitor runs inside the container too: Docker activation binds these four.
        for name in ("infiniband/monitor/ufm-info", "infiniband/monitor/ufm-ibdiagnet",
                     "infiniband/monitor/01-global.yaml", "infiniband/monitor/99-output-p2p"):
            text, target = EXPECTED_LINKS[name]
            with self.subTest(published=name):
                self.assertEqual((text.replace(PROJECT, "{project}"), target), published[name])
        for name in (f"{TOOL}/ib.csv", f"{TOOL}/p2p.xlsx", f"{TOOL}/image"):
            self.assertNotIn(name, published, "the deployment tool runs on the host only")

    def test_packaging_and_the_public_audit_know_the_tool_links(self):
        # G12 (v3.1.1 WP-1; O4 right column, owner 2026-11-07 「同意你的建议。」 via http dev): the
        # hand-written STATIC_SETUP_MANAGED_LINKS is gone; packaging derives the names from the link table.
        managed = PACKAGE.setup_managed_links()
        for name in (f"{TOOL}/ib.csv", f"{TOOL}/p2p.xlsx", f"{TOOL}/ufm-setup-upgrade-logs", f"{TOOL}/image",
                     *BRIDGES):
            self.assertIn(name, managed)
        for name, text in BRIDGES.items():
            self.assertTrue((ROOT / name).is_symlink(), f"{name} is a repository bridge")
            self.assertEqual(text, os.readlink(ROOT / name))
            self.assertIn(name, AUDIT.SETUP_RUNTIME_BRIDGES)
            self.assertEqual(text, AUDIT.SETUP_RUNTIME_BRIDGES[name][0])


class SetupUfmOutputLinkTest(unittest.TestCase):
    """setup no longer makes <project>/99-output-ufm or its monitor/99-output-ufm link (需求文档 R-013 第 3 条,
    owner 2026-11-03 「现在一起确认 R-013」; v3.1.1 详细工作指导 O4 left column), and never replaces an
    operator-owned regular path where it does make a monitor link.

    Moved from the retired test_ufm_collection_pipeline_workflow (7d5518d:566-607; REQ7 retirement batch 2,
    2026-10-24). The D-70 evidence panel that read the link is gone, and with v3.1.1 WP-8 the link and the
    directory are gone too. At 7d5518d the deleted file held the only test calling setup's _make_link on an
    existing regular path; that guard is kept below on monitor/99-output-monitor, a monitor link setup
    still makes."""

    def test_setup_no_longer_maps_a_project_ufm_output_directory(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            project = root / "project"
            project.mkdir()
            self.assertNotIn("99-output-ufm", SETUP.OUTPUT_DIRS)
            http = root / "http"
            (http / "monitor").mkdir(parents=True)
            with mock.patch.object(SETUP, "HTTP_BASE", str(http)):
                pairs = SETUP._monitor_link_paths(str(project))
            # The link table is what setup writes and records (Q5).
            expected = [str(http / row.path) for row in CONTRACT.SETUP_LINK_SPECS]
            for link, target in pairs:
                with self.subTest(link=link):
                    self.assertNotEqual(str(http / "monitor" / "99-output-ufm"), link)
                    self.assertNotEqual(str(project / "99-output-ufm"), target)
            self.assertNotIn(str(http / "monitor" / "99-output-ufm"), expected)

    def test_setup_leaves_monitor_99_output_ufm_alone_and_never_replaces_a_regular_monitor_path(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            project = root / "legacy-project"
            project.mkdir()
            http = root / "http"
            monitor = http / "monitor"
            monitor.mkdir(parents=True)
            legacy = monitor / "99-output-ufm"
            legacy.write_text("operator-owned marker", encoding="utf-8")
            occupied = monitor / "99-output-monitor"
            occupied.write_text("operator-owned marker", encoding="utf-8")
            with mock.patch.object(SETUP, "HTTP_BASE", str(http)), mock.patch.object(
                SETUP, "_DRY_RUN", False
            ), mock.patch.object(SETUP, "_LINK_ERRORS", 0), redirect_stdout(io.StringIO()):
                pairs = SETUP._monitor_link_paths(str(project))
                self.assertNotIn(str(legacy), [link for link, _target in pairs])
                link, target = next(pair for pair in pairs if pair[0] == str(occupied))
                self.assertEqual(str(project / "99-output-monitor"), target)
                # v3.1.1 WP-2: the one reconcile engine replaced _make_link; same position, same rule.
                self.assertEqual(["error"], SETUP._reconcile_links([(link, os.path.relpath(target, monitor))]))
                self.assertEqual(1, SETUP._LINK_ERRORS)
            self.assertEqual("operator-owned marker", legacy.read_text(encoding="utf-8"))
            self.assertEqual("operator-owned marker", occupied.read_text(encoding="utf-8"))
            self.assertFalse((project / "99-output-ufm").exists())
            self.assertFalse((project / "99-output-monitor").exists())


class SetupInventoryAcceptsServerTypesTest(unittest.TestCase):
    """Owner 2026-10-19: server_ufm uses only the first 7 columns; server_mgmt is the new name of server."""

    def write_project(self, directory: Path, rows: list[list[str]]) -> Path:
        shutil.copy2(ROOT / "DAY0-Prepare/template/01-global.yaml", directory / "01-global.yaml")
        header = (ROOT / "DAY0-Prepare/template/02-devices_config.csv").read_text(
            encoding="utf-8-sig").splitlines()[0]
        cols = header.split(",")
        width = len(cols)
        built_rows = []
        for row in rows:
            padded = list(row) + [""] * max(0, 7 - len(row))
            full = [""] * width
            for col_name, col_val in (
                ("hostname", padded[0]),
                ("type", padded[1]),
                ("template", padded[2]),
                ("eth0_ip", padded[3]),
                ("eth0_gw", padded[5]),
                ("eth0_mac", padded[6]),
            ):
                full[cols.index(col_name)] = col_val
            full[cols.index("eth0_ip") + 1] = padded[4]
            built_rows.append(",".join(full))
        lines = [header] + built_rows
        path = directory / "02-devices_config.csv"
        path.write_text("\n".join(lines) + "\n", encoding="utf-8")
        return path

    def errors_for(self, rows):
        with tempfile.TemporaryDirectory() as directory:
            path = self.write_project(Path(directory), rows)
            with redirect_stdout(io.StringIO()):
                errors, _warnings = SETUP._validate_eth_csv(str(path))
        return errors

    UFM = ["ufm01.example.test", "server_ufm", "", "192.0.2.21", "24", "192.0.2.1", "02:00:00:00:00:21"]
    MGMT = ["mgmt01.example.test", "server_mgmt", "", "192.0.2.31", "24", "192.0.2.1", "02:00:00:00:00:31"]

    def test_server_ufm_and_server_mgmt_rows_with_only_seven_columns_are_valid(self):
        second = ["ufm02.example.test", "server_ufm", "", "192.0.2.22", "/24", "192.0.2.1", "02:00:00:00:00:22"]
        self.assertEqual([], self.errors_for([self.UFM, second, self.MGMT]))

    def test_server_ufm_rows_are_still_format_checked(self):
        cases = {
            "eth0_mac": self.UFM[:6] + ["not-a-mac"],
            "eth0_gw": self.UFM[:5] + ["", self.UFM[6]],
            "netmask": self.UFM[:4] + ["", *self.UFM[5:]],
            "eth0_ip": self.UFM[:3] + ["192.0.2.21/24", *self.UFM[4:]],
        }
        for field, row in cases.items():
            with self.subTest(field=field):
                errors = self.errors_for([row])
                self.assertTrue(any(field in error for error in errors), errors)
        duplicate = self.MGMT[:6] + [self.UFM[6]]
        errors = self.errors_for([self.UFM, duplicate])
        self.assertTrue(any("eth0_mac 重复" in error for error in errors), errors)

    def test_an_unknown_type_is_still_rejected(self):
        errors = self.errors_for([["ufm01.example.test", "ufm", "", "192.0.2.21", "24", "192.0.2.1",
                                   "02:00:00:00:00:21"]])
        self.assertTrue(any("type 无效" in error for error in errors), errors)


if __name__ == "__main__":
    unittest.main()
