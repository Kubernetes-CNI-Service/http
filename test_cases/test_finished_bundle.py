#!/usr/bin/env python3
"""Direct contracts for producing and verifying finished-project bundles."""

from __future__ import annotations

from contextlib import redirect_stderr, redirect_stdout
import errno
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import tarfile
import tempfile
import tracemalloc
import types
import unittest
from unittest import mock

from tools import finished_bundle


ROOT = Path(__file__).resolve().parents[1]
IMPORTER_PATH = ROOT / "tools/import-from-download.py"


def load_importer():
    spec = importlib.util.spec_from_file_location(
        "finished_bundle_importer", IMPORTER_PATH,
    )
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def write_source_manifest(source: Path, manifest: Path, paths: list[str]) -> Path:
    """Write a deployment source manifest in the builder's published shape.

    The shape is the one `infra/docker/activate.py build-source-manifest`
    writes for tar-for-upload and sync-code: schema_version 1 and one row per
    member with path, type (file or symlink), the link text and the sha256 of
    the resolved bytes.
    """
    rows = []
    for relative in paths:
        path = source / relative
        if path.is_symlink():
            rows.append({
                "path": relative, "type": "symlink", "target": os.readlink(path),
                "sha256": hashlib.sha256(path.resolve().read_bytes()).hexdigest(),
            })
        else:
            rows.append({
                "path": relative, "type": "file", "target": None,
                "sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
            })
    manifest.write_text(
        json.dumps({"schema_version": 1, "files": rows}, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    return manifest


def nested_members(bundle: Path, component: str) -> dict[str, tarfile.TarInfo]:
    with tarfile.open(bundle, "r:gz") as outer:
        stream = outer.extractfile(f"http-ztp-finished/{component}")
        assert stream is not None
        with stream, tarfile.open(fileobj=io.BytesIO(stream.read()), mode="r:gz") as inner:
            return {member.name: member for member in inner.getmembers()}


def nested_bytes(bundle: Path, component: str, member: str) -> bytes:
    with tarfile.open(bundle, "r:gz") as outer:
        stream = outer.extractfile(f"http-ztp-finished/{component}")
        assert stream is not None
        with stream, tarfile.open(fileobj=io.BytesIO(stream.read()), mode="r:gz") as inner:
            handle = inner.extractfile(member)
            assert handle is not None
            return handle.read()


# N30（指导 :475 第 1 步）：允许的锁定项目受管输入，逐路径独立列出。
ALLOWED_PROJECT_FILES = {
    "01-global.yaml": b"common: {}\n",
    "02-devices_config.csv": b"hostname,type\nleaf01,cumulus\n",
    "02-dhcp-subnet_config.csv": b"subnet,netmask\n192.0.2.0,255.255.255.0\n",
    "02-site-extra.csv": b"name\nx\n",
    "p2p.xlsx": b"PK-p2p-workbook",
    "Site-P2P-v1.2.xlsx": b"PK-original-p2p",
    "03-air-topology-policy.json": b"{}\n",
    "04-air-mini-devices.txt": b"leaf01\n",
    "04-device-aliases.csv": b"alias,hostname\nspine-a,spine01\n",
    "laptop.pub": b"ssh-ed25519 AAAAexample operator@laptop\n",
}
ALLOWED_PROJECT_LINKS = {"ib.csv": "02-devices_config.csv"}
SENTINEL = b"N30-SENTINEL-MUST-NOT-ENTER-BUNDLE\n"
ESCAPE_BYTES = b"print('outside the code tree')\n"


def build_whitelist_project(project: Path, outside: Path) -> dict[str, str]:
    """Create allowed inputs plus one sentinel per rejected class.

    Returns the rejected sentinel paths with a short class label.
    """
    project.mkdir(parents=True)
    outside.mkdir(parents=True, exist_ok=True)
    for relative, payload in ALLOWED_PROJECT_FILES.items():
        (project / relative).write_bytes(payload)
    for relative, target in ALLOWED_PROJECT_LINKS.items():
        (project / relative).symlink_to(target)
    sentinels = {
        "99-output-ztp/result.txt": "unselected output group",
        "99-output-p2p/topology.html": "unselected output group",
        "99-backup-all/backup.tar": "result data",
        "old/01-global.yaml": "legacy",
        "notes.txt": "not whitelisted",
        "01-global.yaml.bak": "manual backup",
        "cre.json": "credential",
        "id_ed25519": "credential",
        "site.key": "credential",
        ".management-pubkeys": "runtime security marker",
        "mgmt-server.pub": "managed public key",
        "switch-os.bin": "switch image",
        ".DS_Store": "metadata",
        "~$Site-P2P-v1.2.xlsx": "office lock file",
        "._Site-P2P-v1.2.xlsx": "metadata",
    }
    for relative in sentinels:
        path = project / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(SENTINEL)
    (project / ".management-pubkeys").write_text("mgmt-server.pub\n", encoding="utf-8")
    (outside / "outside.csv").write_bytes(SENTINEL)
    os.link(outside / "outside.csv", project / "02-hardlinked.csv")
    sentinels["02-hardlinked.csv"] = "hard link"
    (project / "02-dangling.csv").symlink_to("missing.csv")
    sentinels["02-dangling.csv"] = "dangling link"
    (project / "02-escape.csv").symlink_to("../outside/outside.csv")
    sentinels["02-escape.csv"] = "escaping link"
    (project / "02-absolute.csv").symlink_to(outside / "outside.csv")
    sentinels["02-absolute.csv"] = "absolute link"
    (project / "02-chain.csv").symlink_to("ib.csv")
    sentinels["02-chain.csv"] = "link chain"
    (project / "02-to-rejected.csv").symlink_to("notes.txt")
    sentinels["02-to-rejected.csv"] = "link to rejected member"
    os.mkfifo(project / "02-fifo.csv")
    sentinels["02-fifo.csv"] = "special file"
    return sentinels


def covered(path: str, rejected: dict[str, str]) -> bool:
    return any(path == item or path.startswith(item + "/") for item in rejected)


class FinishedBundleWhitelistTests(unittest.TestCase):
    """N30 / 指导 WP-5（:468-488）：finish 只打本项目受管输入和必要代码。"""

    def _source(self, root: Path) -> tuple[Path, Path]:
        source = root / "source"
        for relative, payload in {
            "tools/run.py": b"print('run')\n",
            "ztp/x.sh": b"echo x\n",
            "image/os.bin": SENTINEL,
            "apps/pkg.deb": SENTINEL,
            "firmware/fw.bin": SENTINEL,
            "DAY0-Prepare/other/01-global.yaml": SENTINEL,
            "DAY0-Prepare/customer/02-devices_config.csv": SENTINEL,
            "monitor/99-output-monitor/report.json": SENTINEL,
            "tools/id_rsa": SENTINEL,
            "Finished-projects/customer/record.json": SENTINEL,
        }.items():
            path = source / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(payload)
        (source / "infra").mkdir()
        (source / "infra/run-link.py").symlink_to("../tools/run.py")
        manifest = write_source_manifest(
            source, root / "source-manifest.json",
            ["infra/run-link.py", "tools/run.py", "ztp/x.sh"],
        )
        return source, manifest

    def _create(self, root: Path, pre: Path, post: Path, source: Path, manifest: Path,
                output: Path | None = None):
        return finished_bundle.create_finished_bundle(
            project="customer",
            transaction_id="finish-20261130T080000Z-n30whitelist0001",
            runtime="native",
            created_at="2026-11-30T08:00:00Z",
            pre_stop_project=pre,
            post_stop_project=post,
            deployment_source=source,
            deployment_source_manifest=manifest,
            host_state={"runtime_stopped": True},
            deployment_footprint={"schema_version": 1, "paths": []},
            deletion_plan={"schema_version": 1, "automatic_deletion": False},
            output=output or root / "finished.tar.gz",
        )

    def test_each_allowed_project_input_is_selected(self):
        with tempfile.TemporaryDirectory() as name:
            root = Path(name)
            project = root / "project"
            build_whitelist_project(project, root / "outside")
            selected, _rejected = finished_bundle.project_inventory(project)
            for relative in [*ALLOWED_PROJECT_FILES, *ALLOWED_PROJECT_LINKS]:
                with self.subTest(path=relative):
                    self.assertIn(relative, selected)
            # 受管输入链接按 upload 同一合同（R-014 第 3 条）作为目标内容的普通文件携带；rehydrate 不接受工作输入链接。
            self.assertEqual("file", selected["ib.csv"]["type"])
            self.assertEqual(selected["02-devices_config.csv"]["sha256"], selected["ib.csv"]["sha256"])

    def test_each_rejected_project_path_is_excluded_with_a_reason(self):
        with tempfile.TemporaryDirectory() as name:
            root = Path(name)
            project = root / "project"
            sentinels = build_whitelist_project(project, root / "outside")
            selected, rejected = finished_bundle.project_inventory(project)
            for relative, label in sentinels.items():
                with self.subTest(path=relative, kind=label):
                    self.assertNotIn(relative, selected)
                    self.assertTrue(covered(relative, rejected), rejected)
            for relative, reason in rejected.items():
                with self.subTest(reason_of=relative):
                    self.assertIsInstance(reason, str)
                    self.assertTrue(reason)
            self.assertEqual(
                set(ALLOWED_PROJECT_FILES) | set(ALLOWED_PROJECT_LINKS), set(selected),
            )

    def test_p2p_user_link_keeps_its_workbook_target_only(self):
        with tempfile.TemporaryDirectory() as name:
            project = Path(name) / "project"
            (project / "p2p").mkdir(parents=True)
            (project / "01-global.yaml").write_bytes(b"common: {}\n")
            (project / "p2p/Site-P2P-v2.xlsx").write_bytes(b"PK-user-workbook")
            (project / "p2p/unrelated.docx").write_bytes(SENTINEL)
            (project / "p2p.xlsx").symlink_to("p2p/Site-P2P-v2.xlsx")
            selected, rejected = finished_bundle.project_inventory(project)
            self.assertIn("p2p.xlsx", selected)
            self.assertIn("p2p/Site-P2P-v2.xlsx", selected)
            self.assertEqual("directory", selected["p2p"]["type"])
            self.assertNotIn("p2p/unrelated.docx", selected)
            self.assertTrue(covered("p2p/unrelated.docx", rejected))

    def test_empty_project_selects_nothing(self):
        with tempfile.TemporaryDirectory() as name:
            project = Path(name) / "project"
            project.mkdir()
            self.assertEqual(({}, {}), finished_bundle.project_inventory(project))

    def test_project_root_must_be_a_real_directory(self):
        with tempfile.TemporaryDirectory() as name:
            root = Path(name)
            (root / "real").mkdir()
            (root / "alias").symlink_to("real", target_is_directory=True)
            with self.assertRaises(finished_bundle.BundleError):
                finished_bundle.project_inventory(root / "alias")

    def test_rejection_reasons_name_the_rejected_class(self):
        expected = {
            "99-output-ztp": "output",
            "99-output-p2p": "output",
            "cre.json": "credential",
            "id_ed25519": "credential",
            "site.key": "credential",
            "id_rsa.pub": "credential",
            "mgmt-server.pub": "public key",
            ".management-pubkeys": "public key marker",
            "switch-os.bin": "image",
            "02-hardlinked.csv": "hard link",
            "02-dangling.csv": "link",
            "02-escape.csv": "link",
            "02-absolute.csv": "link",
            "02-chain.csv": "link",
            "02-fifo.csv": "special",
            "notes.txt": "whitelist",
            "~$Site-P2P-v1.2.xlsx": "office lock",
            "._Site-P2P-v1.2.xlsx": "metadata",
        }
        with tempfile.TemporaryDirectory() as name:
            root = Path(name)
            project = root / "project"
            build_whitelist_project(project, root / "outside")
            (project / "id_rsa.pub").write_bytes(SENTINEL)
            selected, rejected = finished_bundle.project_inventory(project)
            for relative, fragment in expected.items():
                with self.subTest(path=relative):
                    self.assertNotIn(relative, selected)
                    self.assertIn(fragment, rejected.get(relative, ""))

    def test_directory_named_like_an_input_is_not_walked(self):
        with tempfile.TemporaryDirectory() as name:
            project = Path(name) / "project"
            for directory in ("02-folder.csv", "notes.pub", "p2p.xlsx"):
                (project / directory).mkdir(parents=True)
                (project / directory / "inside.txt").write_bytes(SENTINEL)
            selected, rejected = finished_bundle.project_inventory(project)
            self.assertEqual({}, selected)
            for directory in ("02-folder.csv", "notes.pub", "p2p.xlsx"):
                with self.subTest(directory=directory):
                    self.assertIn(directory, rejected)
                    self.assertNotIn(f"{directory}/inside.txt", rejected)

    def test_allowed_tree_row_carries_a_whole_directory_subject_to_rejections(self):
        # P1-0 补 `p2p-rules/` 一行（指导 :475「P1-0 之后的 `p2p-rules/`」）：目录行整树允许，逐路径拒绝表与凭据仍先生效。
        with tempfile.TemporaryDirectory() as name:
            root = Path(name)
            project = root / "project"
            (project / "p2p-rules/profiles").mkdir(parents=True)
            (project / "p2p-rules/rules.yaml").write_bytes(b"rules: []\n")
            (project / "p2p-rules/profiles/server.csv").write_bytes(b"profile\n")
            (project / "p2p-rules/token.key").write_bytes(SENTINEL)
            (project / "p2p-rules/99-output-x").mkdir()
            (project / "p2p-rules/99-output-x/r.txt").write_bytes(SENTINEL)
            rows = tuple(finished_bundle.PROJECT_ALLOWED_PATHS)
            self.assertEqual(1, sum(path == "p2p-rules/" for path, _ in rows))
            rejects = tuple(finished_bundle.PROJECT_REJECTED_PATHS) + (
                ("p2p-rules/99-output-*/", "nested output"),
            )
            with mock.patch.object(finished_bundle, "PROJECT_REJECTED_PATHS", rejects):
                selected, rejected = finished_bundle.project_inventory(project)
            self.assertEqual(
                {"p2p-rules", "p2p-rules/profiles", "p2p-rules/profiles/server.csv",
                 "p2p-rules/rules.yaml"},
                set(selected),
            )
            self.assertEqual("credential", rejected["p2p-rules/token.key"])
            self.assertEqual("nested output", rejected["p2p-rules/99-output-x"])
            # WP-7 now ships the allow row. Remove just that row for the negative control.
            absent = tuple(row for row in rows if row[0] != "p2p-rules/")
            with mock.patch.object(finished_bundle, "PROJECT_ALLOWED_PATHS", absent):
                without, rejected_without = finished_bundle.project_inventory(project)
            self.assertEqual({}, without)
            self.assertIn("p2p-rules", rejected_without)

    def test_p1_0_finish_keeps_real_project_rules_without_unselected_outputs(self):
        # r1089 WP-5 :475 + WP-7 :565: carry this project's real rules after P1-0,
        # but never let the new directory allow row shadow an old output rejection.
        guard = AssertionError("P1-0 inventory must not execute a command or connect")
        with tempfile.TemporaryDirectory(prefix="p10-finish-rules-") as directory:
            owned = Path(directory).resolve(strict=True)
            self.assertEqual(os.geteuid(), owned.stat().st_uid)
            self.assertEqual(0o700, owned.stat().st_mode & 0o777)
            project = owned / "project"
            rules = (
                "p2p-rules/01-inventory.log",
                "p2p-rules/02-port-mapping.log",
                "p2p-rules/profiles/server-99-output-note.csv",
            )
            output_folders = (
                "p2p-rules/99-output-local",
                "p2p-rules/profiles/99-output-nested",
                "99-output-ztp",
            )
            output_file = "p2p-rules/profiles/99-output-local.txt"
            for relative in (
                "01-global.yaml", *rules, "p2p-rules-other/01-inventory.log",
                output_file, *(f"{folder}/probe.txt" for folder in output_folders),
            ):
                file = project / relative
                file.parent.mkdir(parents=True, exist_ok=True)
                file.write_bytes(b"synthetic P1-0 file\n")
            other = owned / "other-project"
            other.mkdir()
            (other / "p2p-rules").symlink_to("../project/p2p-rules")

            with mock.patch("subprocess.run", side_effect=guard), \
                    mock.patch("subprocess.Popen", side_effect=guard), \
                    mock.patch("os.system", side_effect=guard), \
                    mock.patch("socket.create_connection", side_effect=guard), \
                    mock.patch("socket.socket", side_effect=guard):
                selected, rejected = finished_bundle.project_inventory(project)
                other_selected, other_rejected = finished_bundle.project_inventory(other)

            with self.subTest(policy="real selected-project rules"):
                expected = {
                    "01-global.yaml": "file",
                    "p2p-rules": "directory",
                    "p2p-rules/profiles": "directory",
                    **{relative: "file" for relative in rules},
                }
                self.assertEqual(expected, {
                    relative: selected.get(relative, {}).get("type") for relative in expected
                })
            for relative in output_folders:
                with self.subTest(policy="unselected output directory pruned", relative=relative):
                    self.assertNotIn(relative, selected)
                    self.assertNotIn(f"{relative}/probe.txt", selected)
                    self.assertEqual("unselected project output group", rejected.get(relative))
                    self.assertNotIn(f"{relative}/probe.txt", rejected)
            with self.subTest(policy="unselected output file refused"):
                self.assertNotIn(output_file, selected)
                self.assertEqual("unselected project output group", rejected.get(output_file))
            self.assertIn("p2p-rules-other", rejected)
            self.assertNotIn("p2p-rules-other/01-inventory.log", rejected)
            self.assertEqual({}, other_selected)
            self.assertIn("p2p-rules", other_rejected)

    def test_existing_output_is_kept_and_no_partial_is_left(self):
        # 指导 :476「清自己的临时文件，保旧 bundle」。
        with tempfile.TemporaryDirectory() as name:
            root = Path(name)
            pre = root / "pre"
            pre.mkdir()
            (pre / "01-global.yaml").write_bytes(b"common: {}\n")
            source, manifest = self._source(root)
            published = root / "published"
            published.mkdir()
            output = published / "finished.tar.gz"
            output.write_bytes(b"older bundle")
            with self.assertRaises((OSError, finished_bundle.BundleError)):
                self._create(root, pre, pre, source, manifest, output)
            self.assertEqual(b"older bundle", output.read_bytes())
            self.assertEqual(["finished.tar.gz"], sorted(os.listdir(published)))
            output.unlink()
            with mock.patch.object(
                finished_bundle.os, "link",
                side_effect=OSError(errno.ENOSPC, "No space left on device"),
            ):
                with self.assertRaises(OSError):
                    self._create(root, pre, pre, source, manifest, output)
            self.assertEqual([], sorted(os.listdir(published)))

    def test_link_to_a_link_is_refused_in_either_name_order(self):
        # N30-3「链到链接一律拒绝」：`02-chain.csv` 排在 `ib.csv` 之前，`p2p.xlsx` 排在之后，结果相同。
        with tempfile.TemporaryDirectory() as name:
            project = Path(name) / "project"
            project.mkdir()
            (project / "02-devices_config.csv").write_bytes(b"hostname\nleaf01\n")
            (project / "ib.csv").symlink_to("02-devices_config.csv")
            (project / "02-chain.csv").symlink_to("ib.csv")
            (project / "p2p.xlsx").symlink_to("ib.csv")
            selected, rejected = finished_bundle.project_inventory(project)
            self.assertEqual({"02-devices_config.csv", "ib.csv"}, set(selected))
            for relative in ("02-chain.csv", "p2p.xlsx"):
                with self.subTest(link=relative):
                    self.assertIn("link", rejected[relative])

    def test_capacity_budget_covers_the_measured_disk_peak(self):
        # 审阅 S1 场景：pre/post 各一本 24 MiB 不可压缩工作簿（内容不同），代码一个 24 MiB 不可压缩文件；
        # 临时目录与输出同一文件系统时，发布瞬间实测占用不超过 temporary＋output 预算（:476「临时＋包＋必要副本」）。
        size = 24 * 1024 * 1024
        with tempfile.TemporaryDirectory() as name:
            root = Path(name)
            pre, post, source = root / "pre", root / "post", root / "source"
            for item in (pre, post, source / "tools"):
                item.mkdir(parents=True)
            for tree in (pre, post):
                (tree / "01-global.yaml").write_bytes(b"common: {}\n")
                (tree / "Site-P2P-v1.2.xlsx").write_bytes(os.urandom(size))
            (source / "tools/blob.py").write_bytes(os.urandom(size))
            manifest = write_source_manifest(source, root / "manifest.json", ["tools/blob.py"])
            out_dir = root / "out"
            out_dir.mkdir()
            temporary = Path(tempfile.gettempdir())
            self.assertEqual(os.stat(temporary).st_dev, os.stat(out_dir).st_dev)

            def used(tree: Path) -> int:
                return sum(
                    os.lstat(os.path.join(directory, item)).st_blocks * 512
                    for directory, _dirs, files in os.walk(tree) for item in files
                )

            pre_rows, _ = finished_bundle.project_inventory(pre)
            post_rows, _ = finished_bundle.project_inventory(post)
            rows, payload = finished_bundle.read_deployment_source_manifest(source, manifest)
            need = finished_bundle.bundle_capacity(
                pre=pre_rows, post=post_rows, source_rows=rows, manifest_size=len(payload),
            )
            baseline = used(temporary)
            peaks = []
            real_link = os.link

            def measuring_link(*args, **kwargs):
                peaks.append(used(temporary) - baseline)
                return real_link(*args, **kwargs)

            with mock.patch.object(finished_bundle.os, "link", measuring_link):
                self._create(root, pre, post, source, manifest, out_dir / "finished.tar.gz")
            self.assertTrue(peaks)
            self.assertLessEqual(max(peaks), need["temporary"] + need["output"])

    def test_rejected_paths_table_is_consulted_per_path(self):
        # LR 合入时在拒绝一侧加 `99-output-ztp/load-records/`（指导 :475「LR 的 `load-records/`（R4-2，LR 合入时加）」）：
        # 拒绝表逐路径生效，且先于允许表。
        with tempfile.TemporaryDirectory() as name:
            root = Path(name)
            project = root / "project"
            build_whitelist_project(project, root / "outside")
            rows = tuple(finished_bundle.PROJECT_REJECTED_PATHS) + (
                ("02-site-extra.csv", "added reject row"),
            )
            with mock.patch.object(finished_bundle, "PROJECT_REJECTED_PATHS", rows):
                selected, rejected = finished_bundle.project_inventory(project)
            self.assertNotIn("02-site-extra.csv", selected)
            self.assertEqual("added reject row", rejected["02-site-extra.csv"])
            self.assertIn("02-devices_config.csv", selected)

    def test_bundle_project_and_delta_carry_only_whitelisted_members(self):
        with tempfile.TemporaryDirectory() as name:
            root = Path(name)
            pre = root / "pre"
            post = root / "post"
            sentinels = build_whitelist_project(pre, root / "outside")
            build_whitelist_project(post, root / "outside-post")
            (post / "01-global.yaml").write_bytes(b"common: {changed: true}\n")
            (post / "99-output-ztp/after-stop.txt").write_bytes(SENTINEL)
            (post / "cre.json").write_bytes(SENTINEL + b"changed\n")
            source, manifest = self._source(root)
            result = self._create(root, pre, post, source, manifest)

            members = nested_members(result.path, "pre-stop/project.tar.gz")
            files = {
                name.split("/", 1)[1] for name, member in members.items()
                if not member.isdir()
            }
            self.assertEqual(set(ALLOWED_PROJECT_FILES) | set(ALLOWED_PROJECT_LINKS), files)
            for relative in sentinels:
                with self.subTest(path=relative):
                    self.assertNotIn(f"project/{relative}", members)
            delta = json.loads(_outer_bytes(result.path, "final-delta/delta-manifest.json"))
            self.assertEqual(
                [("01-global.yaml", "replace")],
                [(row["path"], row["action"]) for row in delta["changes"]],
            )
            delta_members = nested_members(result.path, "final-delta/delta.tar.gz")
            self.assertEqual({"delta", "delta/01-global.yaml"}, set(delta_members))

    def test_deployment_source_is_exactly_the_manifest_members(self):
        with tempfile.TemporaryDirectory() as name:
            root = Path(name)
            pre = root / "pre"
            pre.mkdir()
            (pre / "01-global.yaml").write_bytes(b"common: {}\n")
            source, manifest = self._source(root)
            result = self._create(root, pre, pre, source, manifest)
            members = nested_members(result.path, "pre-stop/deployment-source.tar.gz")
            non_directories = {
                name for name, member in members.items() if not member.isdir()
            }
            self.assertEqual({
                "source/infra/run-link.py",
                "source/tools/run.py",
                "source/ztp/x.sh",
                "source/infra/docker/deployment-source-manifest.json",
            }, non_directories)
            self.assertTrue(members["source/infra/run-link.py"].issym())
            self.assertEqual("../tools/run.py", members["source/infra/run-link.py"].linkname)
            self.assertEqual(
                manifest.read_bytes(),
                nested_bytes(
                    result.path, "pre-stop/deployment-source.tar.gz",
                    "source/infra/docker/deployment-source-manifest.json",
                ),
            )
            for name_ in members:
                for forbidden in (
                    "source/image", "source/apps", "source/firmware",
                    "source/DAY0-Prepare", "source/Finished-projects",
                    "source/monitor/99-output", "source/tools/id_rsa",
                ):
                    with self.subTest(member=name_, forbidden=forbidden):
                        self.assertFalse(name_.startswith(forbidden))

    def test_unsafe_source_manifest_rows_fail_closed_before_output(self):
        cases = {
            "image": ["image/os.bin"],
            "apps": ["apps/pkg.deb"],
            "firmware": ["firmware/fw.bin"],
            "other project": ["DAY0-Prepare/other/01-global.yaml"],
            "project inside DAY0": ["DAY0-Prepare/customer/02-devices_config.csv"],
            "output group": ["monitor/99-output-monitor/report.json"],
            "credential": ["tools/id_rsa"],
            "finished records": ["Finished-projects/customer/record.json"],
        }
        for label, paths in cases.items():
            with self.subTest(case=label), tempfile.TemporaryDirectory() as name:
                root = Path(name)
                pre = root / "pre"
                pre.mkdir()
                source, _manifest = self._source(root)
                manifest = write_source_manifest(source, root / "bad.json", paths)
                output = root / "finished.tar.gz"
                with self.assertRaises(finished_bundle.BundleError):
                    self._create(root, pre, pre, source, manifest, output)
                self.assertFalse(os.path.lexists(output))
        with self.subTest(case="link listed as a file"), tempfile.TemporaryDirectory() as name:
            # 链接文字长度等于源树外目标的大小：清单期「必须是单个普通文件」是唯一一道关。
            root = Path(name)
            pre = root / "pre"
            pre.mkdir()
            source, _manifest = self._source(root)
            outside = b"OUTSIDE-SECRET-17"
            (root / "outside.txt").write_bytes(outside)
            link_text = "../../outside.txt"
            self.assertEqual(len(outside), len(link_text))
            (source / "tools/evil.py").symlink_to(link_text)
            manifest = root / "link-as-file.json"
            manifest.write_text(json.dumps({"schema_version": 1, "files": [
                {"path": "tools/evil.py", "type": "file", "target": None,
                 "sha256": hashlib.sha256(outside).hexdigest()},
                {"path": "tools/run.py", "type": "file", "target": None,
                 "sha256": hashlib.sha256((source / "tools/run.py").read_bytes()).hexdigest()},
            ]}), encoding="utf-8")
            output = root / "finished.tar.gz"
            with self.assertRaisesRegex(finished_bundle.BundleError, "not one regular file"):
                self._create(root, pre, pre, source, manifest, output)
            self.assertFalse(os.path.lexists(output))

    def test_malformed_or_changed_source_manifest_fails_closed(self):
        def rows_of(manifest: Path) -> dict:
            return json.loads(manifest.read_text(encoding="utf-8"))

        mutations = {
            "duplicate": lambda data: data["files"].append(dict(data["files"][1])),
            "traversal": lambda data: data["files"].append(
                {"path": "../escape.py", "type": "file", "target": None,
                 "sha256": hashlib.sha256(ESCAPE_BYTES).hexdigest()}),
            "absolute": lambda data: data["files"].append(
                {"path": "/abs.py", "type": "file", "target": None, "sha256": "0" * 64}),
            "source changed": lambda data: data["files"][2].update(sha256="f" * 64),
            "directory as file": lambda data: data["files"].append(
                {"path": "tools", "type": "file", "target": None, "sha256": "0" * 64}),
            "missing member": lambda data: data["files"].append(
                {"path": "tools/missing.py", "type": "file", "target": None, "sha256": "0" * 64}),
            "type mismatch": lambda data: data["files"][1].update(type="symlink", target="x"),
            "link escapes": lambda data: data["files"][0].update(target="../../outside.py"),
            "unknown schema": lambda data: data.update(schema_version=2),
            "empty": lambda data: data.update(files=[]),
        }
        for label, mutate in mutations.items():
            with self.subTest(case=label), tempfile.TemporaryDirectory() as name:
                root = Path(name)
                pre = root / "pre"
                pre.mkdir()
                source, manifest = self._source(root)
                (root / "escape.py").write_bytes(ESCAPE_BYTES)
                data = rows_of(manifest)
                mutate(data)
                manifest.write_text(json.dumps(data), encoding="utf-8")
                output = root / "finished.tar.gz"
                with self.assertRaises(finished_bundle.BundleError):
                    self._create(root, pre, pre, source, manifest, output)
                self.assertFalse(os.path.lexists(output))

    def test_source_link_must_point_at_a_listed_member(self):
        with tempfile.TemporaryDirectory() as name:
            root = Path(name)
            pre = root / "pre"
            pre.mkdir()
            source, _manifest = self._source(root)
            manifest = write_source_manifest(
                source, root / "link-only.json", ["infra/run-link.py", "ztp/x.sh"],
            )
            output = root / "finished.tar.gz"
            with self.assertRaises(finished_bundle.BundleError):
                self._create(root, pre, pre, source, manifest, output)
            self.assertFalse(os.path.lexists(output))

    def test_bundle_memory_does_not_grow_with_member_size(self):
        # 指导 :476「分块读写与验包」；:479「流式上界（内存不随包大小线性增长…`tracemalloc`…）」。
        size = 48 * 1024 * 1024
        with tempfile.TemporaryDirectory() as name:
            root = Path(name)
            pre = root / "pre"
            pre.mkdir()
            (pre / "01-global.yaml").write_bytes(b"common: {}\n")
            with (pre / "02-large.csv").open("wb") as stream:
                stream.truncate(size)
            source, manifest = self._source(root)
            tracemalloc.start()
            try:
                result = self._create(root, pre, pre, source, manifest)
                finished_bundle.verify_finished_bundle(
                    result.path,
                    expected_project="customer",
                    expected_transaction_id="finish-20261130T080000Z-n30whitelist0001",
                    expected_runtime="native",
                    expected_created_at="2026-11-30T08:00:00Z",
                )
                _current, peak = tracemalloc.get_traced_memory()
            finally:
                tracemalloc.stop()
            self.assertLess(peak, 16 * 1024 * 1024, f"peak={peak}")
            members = nested_members(result.path, "pre-stop/project.tar.gz")
            self.assertEqual(size, members["project/02-large.csv"].size)

    def test_capacity_estimate_covers_each_written_artifact(self):
        # 指导 :479「容量上下界」：估算覆盖实际写出的临时组件和包，且不过分放大。
        with tempfile.TemporaryDirectory() as name:
            root = Path(name)
            pre = root / "pre"
            pre.mkdir()
            (pre / "01-global.yaml").write_bytes(b"common: {}\n")
            (pre / "02-random.csv").write_bytes(os.urandom(2 * 1024 * 1024))
            source, manifest = self._source(root)
            result = self._create(root, pre, pre, source, manifest)
            selected, _rejected = finished_bundle.project_inventory(pre)
            rows, payload = finished_bundle.read_deployment_source_manifest(source, manifest)
            need = finished_bundle.bundle_capacity(
                pre=selected, post=selected, source_rows=rows, manifest_size=len(payload),
            )
            actual = result.path.stat().st_size
            components = sum(
                len(_outer_bytes(result.path, component)) for component in (
                    "pre-stop/project.tar.gz", "pre-stop/deployment-source.tar.gz",
                    "final-delta/delta.tar.gz",
                )
            )
            self.assertGreaterEqual(need["output"], actual)
            self.assertGreaterEqual(need["temporary"], components)
            self.assertLessEqual(need["output"], 2 * actual + 2 * 1024 * 1024)

    def test_targets_on_one_filesystem_add_up(self):
        with tempfile.TemporaryDirectory() as name:
            root = Path(name)
            (root / "a").mkdir()
            targets = finished_bundle.free_space_targets({
                root / "a": 10, root / "missing/child": 20,
            })
            self.assertEqual(1, len(targets))
            self.assertEqual(30, targets[0]["required_bytes"])
            with mock.patch.object(finished_bundle.os, "statvfs",
                                   return_value=types.SimpleNamespace(f_bavail=29, f_frsize=1)):
                short = finished_bundle.free_space_targets({root / "a": 10, root: 20})
            with self.assertRaisesRegex(finished_bundle.BundleError, "space"):
                finished_bundle.require_free_space(short)

    def test_capacity_shortage_refuses_before_any_output(self):
        # 指导 :476「真正写之前按受控目标算剩余空间（临时＋包＋必要副本），ENOSPC 与源变化 fail closed，清自己的临时文件」。
        with tempfile.TemporaryDirectory() as name:
            root = Path(name)
            pre = root / "pre"
            pre.mkdir()
            (pre / "01-global.yaml").write_bytes(b"common: {}\n")
            source, manifest = self._source(root)
            output = root / "finished.tar.gz"
            short = types.SimpleNamespace(f_bavail=0, f_frsize=4096, f_bsize=4096)
            temporary = Path(tempfile.gettempdir())
            before = sorted(item.name for item in temporary.glob("http-finished-*"))
            with mock.patch.object(finished_bundle.os, "statvfs", return_value=short):
                with self.assertRaisesRegex(finished_bundle.BundleError, "space"):
                    self._create(root, pre, pre, source, manifest, output)
            self.assertFalse(os.path.lexists(output))
            self.assertEqual(
                before, sorted(item.name for item in temporary.glob("http-finished-*")),
            )

    def test_late_enospc_cleans_temporary_files_and_leaves_no_output(self):
        with tempfile.TemporaryDirectory() as name:
            root = Path(name)
            pre = root / "pre"
            pre.mkdir()
            (pre / "01-global.yaml").write_bytes(b"common: {}\n")
            source, manifest = self._source(root)
            output = root / "finished.tar.gz"
            temporary = Path(tempfile.gettempdir())
            before = sorted(item.name for item in temporary.glob("http-finished-*"))
            beside_output = sorted(os.listdir(output.parent))
            original = tarfile.TarFile.addfile
            calls = []

            def addfile(archive, info, fileobj=None):
                calls.append(info.name)
                if info.name.startswith("http-ztp-finished/") and info.name.endswith("SHA256SUMS"):
                    raise OSError(errno.ENOSPC, "No space left on device")
                return original(archive, info, fileobj)

            with mock.patch.object(tarfile.TarFile, "addfile", addfile):
                with self.assertRaises((OSError, finished_bundle.BundleError)):
                    self._create(root, pre, pre, source, manifest, output)
            self.assertTrue(any(item.endswith("SHA256SUMS") for item in calls))
            self.assertFalse(os.path.lexists(output))
            self.assertEqual(
                before, sorted(item.name for item in temporary.glob("http-finished-*")),
            )
            # 外层包写在输出旁的 partial 名下：写失败后输出目录不留 `.<名>.partial-*`。
            self.assertEqual(beside_output, sorted(os.listdir(output.parent)))


def _outer_bytes(bundle: Path, component: str) -> bytes:
    with tarfile.open(bundle, "r:gz") as outer:
        stream = outer.extractfile(f"http-ztp-finished/{component}")
        assert stream is not None
        with stream:
            return stream.read()


class FinishedBundleTests(unittest.TestCase):
    def test_final_delta_records_create_replace_delete_and_mode_change(self):
        with tempfile.TemporaryDirectory() as name:
            root = Path(name)
            before = root / "before"
            after = root / "after"
            output = root / "delta"
            before.mkdir()
            after.mkdir()
            (before / "keep.txt").write_text("keep\n", encoding="utf-8")
            (before / "delete.txt").write_text("old\n", encoding="utf-8")
            (before / "replace.txt").write_text("before\n", encoding="utf-8")
            (before / "mode.txt").write_text("mode\n", encoding="utf-8")
            (after / "keep.txt").write_text("keep\n", encoding="utf-8")
            (after / "replace.txt").write_text("after\n", encoding="utf-8")
            (after / "mode.txt").write_text("mode\n", encoding="utf-8")
            (after / "mode.txt").chmod(0o755)
            (after / "create.txt").write_text("new\n", encoding="utf-8")

            manifest_path, archive_path = finished_bundle.build_final_delta(
                before, after, output,
            )

            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
            actions = {
                row["path"]: row["action"] for row in manifest["changes"]
            }
            self.assertEqual({
                "create.txt": "create",
                "delete.txt": "delete",
                "mode.txt": "replace",
                "replace.txt": "replace",
            }, actions)
            with tarfile.open(archive_path, "r:gz") as archive:
                self.assertEqual(
                    {"delta", "delta/create.txt", "delta/mode.txt", "delta/replace.txt"},
                    set(archive.getnames()),
                )

    def test_bundle_generated_from_pre_and_post_views_is_importer_compatible(self):
        importer = load_importer()
        with tempfile.TemporaryDirectory() as name:
            root = Path(name)
            project = root / "project"
            post = root / "post"
            source = root / "source"
            project.mkdir()
            post.mkdir()
            source.mkdir()
            (project / "02-devices_config.csv").write_text(
                "hostname,type\nleaf01,cumulus\n", encoding="utf-8",
            )
            (project / "99-output-ztp").mkdir()
            (project / "99-output-ztp/status.json").write_text(
                '{"phase":"running"}\n', encoding="utf-8",
            )
            (post / "02-devices_config.csv").write_text(
                "hostname,type\nleaf01,cumulus\nleaf02,cumulus\n", encoding="utf-8",
            )
            (post / "99-output-ztp").mkdir()
            (post / "99-output-ztp/status.json").write_text(
                '{"phase":"stopped"}\n', encoding="utf-8",
            )
            (source / "tool.py").write_text("print('frozen')\n", encoding="utf-8")
            destination = root / "finished.tar.gz"
            manifest = write_source_manifest(source, root / "source-manifest.json", ["tool.py"])

            result = finished_bundle.create_finished_bundle(
                project="customer",
                transaction_id="finish-20260916T081150Z-001",
                runtime="native",
                created_at="2026-09-16T08:11:50Z",
                pre_stop_project=project,
                post_stop_project=post,
                deployment_source=source,
                deployment_source_manifest=manifest,
                host_state={"runtime": "native", "stopped": True},
                deployment_footprint={"schema_version": 1, "paths": []},
                deletion_plan={"schema_version": 1, "items": []},
                output=destination,
            )
            self.assertEqual(destination, result.path)
            self.assertTrue(result.record_id.startswith("20260916T081150Z-"))

            review = root / "review"
            finished = root / "records"
            output = io.StringIO()
            with mock.patch.object(importer, "ROOT", root), \
                    mock.patch.object(importer, "DAY0", root / "DAY0-Prepare"), \
                    mock.patch.object(importer, "FINISHED_ROOT", finished), \
                    redirect_stdout(output), redirect_stderr(output):
                (root / "DAY0-Prepare").mkdir()
                code = importer.main([
                    str(destination), "--review-root", str(review), "--review-only",
                ])
            self.assertEqual(0, code, output.getvalue())
            reconstructed = next(review.iterdir()) / "reconstructed-final"
            # 指导 :475「拒绝（逐路径）= … `99-output-*`（已选组除外）」与 :481「`test_finished_bundle` 中钉
            # 「整树成员」的断言逐条列」：原断言钉 reconstructed `99-output-ztp/status.json` 为停后内容（整树成员），
            # 改为受管输入的停后内容经 pre＋delta 重建得到（pre 与 post 字节不同）、未选输出组不入包。
            self.assertNotEqual(
                (project / "02-devices_config.csv").read_bytes(),
                (post / "02-devices_config.csv").read_bytes(),
            )
            self.assertEqual(
                (post / "02-devices_config.csv").read_bytes(),
                (reconstructed / "02-devices_config.csv").read_bytes(),
            )
            self.assertFalse(os.path.lexists(reconstructed / "99-output-ztp"))

    def test_archive_rejects_hardlinks_and_escaping_symlinks(self):
        with tempfile.TemporaryDirectory() as name:
            root = Path(name)
            project = root / "project"
            project.mkdir()
            primary = project / "input.txt"
            primary.write_text("input\n", encoding="utf-8")
            os.link(primary, project / "hardlink.txt")
            with self.assertRaisesRegex(finished_bundle.BundleError, "hard link"):
                finished_bundle.inventory_tree(project)
            (project / "hardlink.txt").unlink()
            (project / "escape").symlink_to(root / "outside")
            with self.assertRaisesRegex(finished_bundle.BundleError, "symlink"):
                finished_bundle.inventory_tree(project)

    def test_published_bundle_can_be_reverified_without_trusting_receipt(self):
        with tempfile.TemporaryDirectory() as name:
            root = Path(name)
            before = root / "before"
            after = root / "after"
            source = root / "source"
            before.mkdir()
            after.mkdir()
            source.mkdir()
            (before / "input.txt").write_text("before\n", encoding="utf-8")
            (after / "input.txt").write_text("after\n", encoding="utf-8")
            (source / "tool.py").write_text("pass\n", encoding="utf-8")
            output = root / "finished.tar.gz"
            manifest = write_source_manifest(source, root / "source-manifest.json", ["tool.py"])
            created = finished_bundle.create_finished_bundle(
                project="customer",
                transaction_id="finish-20260916T082220Z-verify0000000001",
                runtime="native",
                created_at="2026-09-16T08:22:20Z",
                pre_stop_project=before,
                post_stop_project=after,
                deployment_source=source,
                deployment_source_manifest=manifest,
                host_state={"runtime_stopped": True},
                deployment_footprint={"schema_version": 1, "paths": []},
                deletion_plan={"schema_version": 1, "automatic_deletion": False},
                output=output,
            )

            verified = finished_bundle.verify_finished_bundle(
                output,
                expected_project="customer",
                expected_transaction_id="finish-20260916T082220Z-verify0000000001",
                expected_runtime="native",
                expected_created_at="2026-09-16T08:22:20Z",
            )
            self.assertEqual(created, verified)
            output.write_bytes(output.read_bytes() + b"tampered")
            with self.assertRaises(finished_bundle.BundleError):
                finished_bundle.verify_finished_bundle(
                    output,
                    expected_project="customer",
                    expected_transaction_id="finish-20260916T082220Z-verify0000000001",
                    expected_runtime="native",
                    expected_created_at="2026-09-16T08:22:20Z",
                )


if __name__ == "__main__":
    unittest.main()
