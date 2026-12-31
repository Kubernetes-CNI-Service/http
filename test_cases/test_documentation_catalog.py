#!/usr/bin/env python3
"""Contracts for directly-maintained v3.1.23 documentation, user-manual.html, and REAL_ENVIRONMENT cards."""

from __future__ import annotations

import fnmatch
import html
from html.parser import HTMLParser
import importlib.util
import ipaddress
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import stat
import subprocess
import sys
import unittest


ROOT = Path(__file__).resolve().parents[1]
MANUAL_PATH = ROOT / "user-manual.html"

RETIRED_DOC_GENERATOR_PATHS = (
    "tools/update-user-manual.py",
    "tools/update-root-readme.py",
    "test_cases/user_manual_contract.json",
)

IMPORT_ONLY_SHARED_LIBRARIES = (
    "ztp/tools/_bounded_process.py",
    "ztp/tools/_bounded_process_launcher.py",
    "tools/os_image_transfer.py",
    "ztp/tools/config_sync_authority.py",
    "tools/login_path.py",
    "tools/project_pointer.py",
    "tools/etc_hosts.py",
    "tools/h4_host_role.py",
    "tools/load_invocation.py",
    "tools/load_record_store.py",
    "tools/p2p_project_rules.py",
)

ALLOWED_DOC_IPV4_NETWORKS = (
    ipaddress.ip_network("192.0.2.0/24"),
    ipaddress.ip_network("198.51.100.0/24"),
    ipaddress.ip_network("203.0.113.0/24"),
    ipaddress.ip_network("127.0.0.0/8"),
)

_SYSTEM_GIT = shutil.which("git", path=os.confstr("CS_PATH") or "/usr/bin:/bin")
if not _SYSTEM_GIT:
    raise RuntimeError("trusted system Git executable is unavailable")
GIT_BINARY = str(Path(_SYSTEM_GIT).resolve())


def _canonical_git(root: Path, *args: str, text: bool = False):
    environment = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    environment.update({
        "GIT_CONFIG": os.devnull,
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_NO_REPLACE_OBJECTS": "1",
    })
    return subprocess.run(
        [
            GIT_BINARY,
            "--no-replace-objects",
            "-c",
            f"core.hooksPath={os.devnull}",
            "-C",
            str(root),
            *args,
        ],
        env=environment,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=text,
        check=False,
    )


class _ManualNode:
    """Small HTML tree used to keep the manual contract tests dependency-free."""

    def __init__(self, tag: str = "root", attrs=(), parent=None):
        self.tag = tag
        self.attrs = dict(attrs)
        self.parent = parent
        self.children: list[_ManualNode] = []
        self.fragments: list[str] = []

    def walk(self):
        yield self
        for child in self.children:
            yield from child.walk()

    def text(self) -> str:
        pieces = list(self.fragments)
        for child in self.children:
            pieces.append(child.text())
        return " ".join(" ".join(pieces).split())


class _ManualParser(HTMLParser):
    _VOID = {
        "area", "base", "br", "col", "embed", "hr", "img", "input",
        "link", "meta", "param", "source", "track", "wbr",
    }

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.root = _ManualNode()
        self.stack = [self.root]

    def handle_starttag(self, tag, attrs):
        node = _ManualNode(tag, attrs, self.stack[-1])
        self.stack[-1].children.append(node)
        if tag not in self._VOID:
            self.stack.append(node)

    def handle_startendtag(self, tag, attrs):
        self.handle_starttag(tag, attrs)
        if tag not in self._VOID:
            self.stack.pop()

    def handle_endtag(self, tag):
        for index in range(len(self.stack) - 1, 0, -1):
            if self.stack[index].tag == tag:
                del self.stack[index:]
                return

    def handle_data(self, data):
        if data.strip():
            self.stack[-1].fragments.append(data)


def load_path(name: str, path: Path):
    """Load one repository script without depending on its filename syntax."""
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot import {path}")
    module = importlib.util.module_from_spec(spec)
    previous = sys.modules.get(name)
    sys.modules[name] = module
    parent = str(path.parent)
    inserted = parent not in sys.path
    if inserted:
        sys.path.insert(0, parent)
    try:
        spec.loader.exec_module(module)
    finally:
        if inserted:
            sys.path.remove(parent)
        if previous is None:
            sys.modules.pop(name, None)
        else:
            sys.modules[name] = previous
    return module


def bash_commands(text: str) -> list[str]:
    """Return logical, non-comment commands from fenced shell examples."""
    commands = []
    for block in re.findall(r"```(?:bash|sh)\n(.*?)```", text, re.DOTALL):
        logical = re.sub(r"\\\n[ \t]*", " ", block)
        for line in logical.splitlines():
            command = line.split("#", 1)[0].strip()
            if command:
                commands.append(command)
    return commands


class DocumentationCatalogTests(unittest.TestCase):
    def test_retired_doc_generators_and_contract_are_absent(self) -> None:
        """v3.1.23 DOC-RETIRE: legacy doc generators & registry JSON are retired cleanly."""
        for rel in RETIRED_DOC_GENERATOR_PATHS:
            with self.subTest(retired=rel):
                self.assertFalse((ROOT / rel).exists(), f"{rel} must be retired")

        manual = MANUAL_PATH.read_text(encoding="utf-8")
        for needle in (
            "update-user-manual.py",
            "update-root-readme.py",
            "user_manual_contract.json",
            "BEGIN GENERATED USER MANUAL",
        ):
            with self.subTest(manual_needle=needle):
                self.assertNotIn(needle, manual)

        for md_path in sorted((ROOT / "docs").rglob("*.md")):
            text = md_path.read_text(encoding="utf-8")
            for needle in ("update-user-manual.py", "update-root-readme.py", "user_manual_contract.json"):
                with self.subTest(doc=md_path.relative_to(ROOT).as_posix(), needle=needle):
                    self.assertNotIn(needle, text)

    def test_req10b_real_environment_requires_fresh_exact_tree_proofs(self) -> None:
        """Historical full runs cannot authorize a newly edited AIR candidate."""
        document = (ROOT / "test_cases/REAL_ENVIRONMENT.md").read_text(encoding="utf-8")
        marker = "## TC-REAL-REQ10B-DAY0-KEYS-001"
        self.assertEqual(1, document.count(marker))
        card = document.split(marker, 1)[1].split("\n## ", 1)[0]
        self.assertIn("OPEN / NOT RUN / REAL_ENV REQUIRED", card)

        prerequisites = [
            line for line in card.splitlines() if line.startswith("- 自动化先决：")
        ]
        self.assertEqual(1, len(prerequisites))
        prerequisite = prerequisites[0]
        for required in (
            "当前", "逐字节", "Codex", "Claude", "full/check",
            "--no-approve", "必须先取得",
        ):
            with self.subTest(required=required):
                self.assertIn(required, prerequisite)
        self.assertNotRegex(prerequisite, r"已通过|已经通过|已完成")
        self.assertIn("旧候选", prerequisite)

    def test_d15_cards_run_at_prod_or_an_ib_sw_site_and_verification_is_read_only(self) -> None:
        text = (ROOT / "test_cases/REAL_ENVIRONMENT.md").read_text(encoding="utf-8")
        for card in ("TC-REAL-D1C-PENDING-DETACH-001", "TC-REAL-D1D-LINUX-HOSTNAME-001"):
            with self.subTest(card=card):
                start = text.index(f"\n## {card} ")
                body = text[start:text.index("\n## ", start + 1)]
                prerequisite = [line for line in body.splitlines() if line.startswith("- 前置条件与输入：")]
                self.assertEqual(1, len(prerequisite))
                self.assertIn("prod 或有 IB-SW 的现场，由 owner 或授权人员执行、验证 AI 只读", prerequisite[0])
                self.assertNotIn("另行批准的 AIR 隔离项目和写窗口", body)
                self.assertNotIn("获准的 AIR 测试设备", body)

    def test_user_manual_html_structure_unique_ids_and_valid_anchors(self) -> None:
        manual = MANUAL_PATH.read_text(encoding="utf-8")
        self.assertNotRegex(manual, r'<(?:script|link)[^>]+(?:src|href)=["\']https?://')
        self.assertIn('<input id="manual-search"', manual)
        self.assertIn('id="page-toc"', manual)
        self.assertIn('id="empty-search"', manual)
        self.assertIn('data-tree-action="expand"', manual)
        self.assertIn('data-tree-action="collapse"', manual)

        parser = _ManualParser()
        parser.feed(manual)
        nodes = list(parser.root.walk())
        ids = [node.attrs["id"] for node in nodes if node.attrs.get("id")]
        self.assertEqual(len(ids), len(set(ids)), "manual element IDs must be globally unique")
        by_id = set(ids)

        chapters = [
            node for node in nodes
            if node.tag == "section" and "data-chapter" in node.attrs
        ]
        self.assertGreaterEqual(len(chapters), 6, "manual must organize all 6+ v3.1.23 chapters")
        for sec in chapters:
            sec_id = sec.attrs.get("id", "")
            self.assertTrue(sec_id, "every section[data-chapter] must carry an id")
            h2_nodes = [ch for ch in sec.children if ch.tag == "h2"]
            self.assertEqual(1, len(h2_nodes), f"section #{sec_id} must contain one <h2>")

        sidebar_trees = [node for node in nodes if "chapter-tree" in node.attrs.get("class", "").split()]
        self.assertGreaterEqual(len(sidebar_trees), 1)
        sidebar_hrefs = [
            link.attrs["href"].removeprefix("#")
            for link in sidebar_trees[0].walk()
            if link.tag == "a" and link.attrs.get("href", "").startswith("#")
        ]
        self.assertEqual([sec.attrs["id"] for sec in chapters], sidebar_hrefs)

        allowed_runtime_hrefs = {"monitor/monitor.html"}
        for link in (node for node in nodes if node.tag == "a"):
            href = link.attrs.get("href", "").strip()
            if not href:
                continue
            if href.startswith("#"):
                self.assertIn(href[1:], by_id, f"broken internal anchor {href!r}")
                continue
            if href.startswith(("http://", "https://", "mailto:")):
                continue
            rel_target = href.split("#", 1)[0]
            if rel_target in allowed_runtime_hrefs:
                continue
            self.assertTrue((ROOT / rel_target).exists(), f"broken relative manual link {href!r}")

    def test_user_manual_cites_no_git_ignored_document_as_authority(self) -> None:
        known_ignored = _canonical_git(
            ROOT, "check-ignore", "--no-index", "--quiet", "--", "USER_MANUAL.md",
        )
        self.assertEqual(
            0, known_ignored.returncode,
            "git check-ignore must be available and recognize a known ignored path",
        )
        parser = _ManualParser()
        manual = MANUAL_PATH.read_text(encoding="utf-8")
        parser.feed(manual)
        authority_words = ("权威", "依据", "约束")
        for node in parser.root.walk():
            text = node.text()
            if node.tag not in {"p", "td", "dd", "div", "summary"}:
                continue
            if not any(word in text for word in authority_words):
                continue
            for code in (item for item in node.walk() if item.tag == "code"):
                candidate = code.text().strip()
                if not candidate or any(mark in candidate for mark in "<>*[] "):
                    continue
                if not candidate.lower().endswith(
                    (".md", ".markdown", ".txt", ".rst", "readme")
                ):
                    continue
                ignored = _canonical_git(
                    ROOT, "check-ignore", "--no-index", "--quiet", "--", candidate,
                )
                self.assertIn(
                    ignored.returncode, {0, 1},
                    f"git check-ignore failed for {candidate!r}",
                )
                self.assertNotEqual(
                    0, ignored.returncode,
                    f"manual cites git-ignored authority {candidate!r}: {text}",
                )
        self.assertNotIn("由该目录的 README", manual)

    def test_user_manual_privacy_and_internal_library_boundary(self) -> None:
        from test_cases import test_change_aware_test_runner as RUNNER_TESTS

        manual = MANUAL_PATH.read_text(encoding="utf-8")
        self.assertNotIn("test_cases/", manual)
        self.assertIsNone(
            re.search(r"(?<![A-Za-z0-9_-])_[A-Za-z0-9_]+\.py\b", manual),
            "private _*.py modules must not be listed in user-manual.html",
        )
        self.assertNotIn("--_h4-receipt", manual)

        for relative in (*RUNNER_TESTS.RETIRED_UFM_LOCAL_SOURCE_PATHS, *IMPORT_ONLY_SHARED_LIBRARIES):
            with self.subTest(path=relative):
                self.assertNotIn(f'data-script-reference="{relative}"', manual)
                self.assertNotIn(f"python3 -B {relative}", manual)
                self.assertNotIn(f"python3 {relative}", manual)

        # Every IPv4 address in user-manual.html must be RFC 5737 documentation or 127.0.0.0/8 loopback
        for raw_ip in re.findall(r"(?<![0-9.])(?:\d{1,3}\.){3}\d{1,3}(?![0-9.])", manual):
            try:
                ip_obj = ipaddress.IPv4Address(raw_ip)
            except ipaddress.AddressValueError:
                continue
            if raw_ip.startswith("255."):
                continue
            with self.subTest(ipv4=raw_ip):
                self.assertTrue(
                    any(ip_obj in net for net in ALLOWED_DOC_IPV4_NETWORKS),
                    f"non-documentation IPv4 {raw_ip} in user-manual.html",
                )

        # Every MAC address in user-manual.html must use locally administered 02:xx:... space
        for raw_mac in re.findall(r"(?i)(?<![0-9a-f])(?:[0-9a-f]{2}:){5}[0-9a-f]{2}(?![0-9a-f])", manual):
            first_octet = int(raw_mac.split(":", 1)[0], 16)
            with self.subTest(mac=raw_mac):
                self.assertTrue(
                    bool(first_octet & 0x02),
                    f"globally administered MAC {raw_mac} is forbidden in user-manual.html",
                )

    def test_v3_current_guides_bind_copyable_load_commands_to_host_role(self) -> None:
        load = load_path("manual_v3_guide_parser", ROOT / "DAY0-Prepare/11-load.py")
        load_guide = ROOT / "docs/scripts/DAY0-Prepare/11-load.md"
        text = load_guide.read_text(encoding="utf-8")
        commands = [
            command
            for command in bash_commands(text)
            if "DAY0-Prepare/11-load.py" in command and "[" not in command
        ]
        self.assertTrue(commands, load_guide.as_posix())
        observed_roles: set[str] = set()
        for command in commands:
            sanitized = (
                command.replace("<project>", "sample-proj")
                .replace("<sha256>", "a" * 64)
                .replace("<hosts>", "eth-leaf-01")
                .replace("<expr>", "eth-leaf-01")
            )
            tokens = shlex.split(sanitized)
            if "DAY0-Prepare/11-load.py" not in tokens:
                continue
            index = tokens.index("DAY0-Prepare/11-load.py")
            tail = tokens[index + 1:]
            if "--help" in tail or "-h" in tail:
                continue
            with self.subTest(guide="docs/scripts/DAY0-Prepare/11-load.md", command=command):
                args = load.parse_args(tail)
                if not (args.diff or args.refresh_topology or args.replace_device):
                    role = load.resolve_host_role(args.host_role, "Linux")
                    self.assertIn(role, {"workstation", "management-server"})
                    observed_roles.add(role)
        self.assertEqual({"workstation", "management-server"}, observed_roles)

        # Also validate all concrete 11-load.py commands inside <pre><code> blocks of user-manual.html
        manual = MANUAL_PATH.read_text(encoding="utf-8")
        for block in re.findall(r"<pre><code>(.*?)</code></pre>", manual, flags=re.DOTALL):
            unescaped = html.unescape(block)
            logical = re.sub(r"\\\n[ \t]*", " ", unescaped)
            for line in logical.splitlines():
                cmd = line.split("#", 1)[0].strip()
                if "DAY0-Prepare/11-load.py" not in cmd or "[" in cmd:
                    continue
                sanitized = (
                    cmd.replace("<project>", "sample-proj")
                    .replace("<sha256>", "a" * 64)
                    .replace("<hosts>", "eth-leaf-01")
                    .replace("<expr>", "eth-leaf-01")
                )
                tokens = shlex.split(sanitized)
                if "DAY0-Prepare/11-load.py" not in tokens:
                    continue
                idx = tokens.index("DAY0-Prepare/11-load.py")
                tail = tokens[idx + 1:]
                if "--help" in tail or "-h" in tail:
                    continue
                with self.subTest(manual_cmd=cmd):
                    parsed = load.parse_args(tail)
                    if not (parsed.diff or parsed.refresh_topology or parsed.replace_device):
                        self.assertIn(
                            load.resolve_host_role(parsed.host_role, "Linux"),
                            {"workstation", "management-server"},
                        )

    def test_offline_repository_and_test_gate_documentation_are_fail_closed(self) -> None:
        infra_setup_doc = (ROOT / "docs/scripts/infra/infra-setup.md").read_text(encoding="utf-8")
        self.assertIn("repository.meta", infra_setup_doc)
        self.assertNotIn("当前 Ubuntu 24.04 的 amd64/arm64 仓库已分开生成", infra_setup_doc)

        test_readme = (ROOT / "test_cases/README.md").read_text(encoding="utf-8")
        all_position = test_readme.index("run_related_tests.py --all -v")
        check_position = test_readme.index("run_related_tests.py --check")
        self.assertLess(all_position, check_position)
        self.assertNotRegex(test_readme, r"\*\*\d+ 个受管脚本路径\*\*")
        self.assertIn("user-manual.html", test_readme)
        self.assertIn("docs/scripts/README.md", test_readme)

    def test_template_guide_names_distinct_laptop_and_management_key_origins(self) -> None:
        guide = (ROOT / "DAY0-Prepare/template/README.txt").read_text(encoding="utf-8")
        self.assertIn("setup 不从模板复制 laptop.pub", guide)
        self.assertIn("本机 ~/.ssh", guide)
        self.assertIn("server-delegated", guide)
        self.assertIn("管理服务器端准备并校验", guide)
        self.assertNotIn("把这里的全部缺失文件复制到真实项目", guide)
        self.assertNotIn("setup 会复制到真实项目", guide)
        self.assertNotIn("创建项目后必须先替换地址、MAC、凭据、公钥", guide)
        self.assertNotIn("当前执行用户的 `~/.ssh/id_ed25519.pub`", guide)

    def test_documentation_tree_and_manifest_path_governance(self) -> None:
        manifest = json.loads(
            (ROOT / "test_cases/script_test_manifest.json").read_text(encoding="utf-8")
        )
        patterns = tuple(
            pattern
            for rule in manifest["path_rules"]
            for pattern in rule["paths"]
        )
        tracked_support = set(manifest["tracked_support"])
        for relative in ("user-manual.html", "docs/scripts/README.md", "AGENTS.md"):
            with self.subTest(relative=relative):
                metadata = (ROOT / relative).lstat()
                self.assertTrue(stat.S_ISREG(metadata.st_mode), relative)
                self.assertEqual(0o644, stat.S_IMODE(metadata.st_mode), relative)
                ignored = _canonical_git(
                    ROOT, "check-ignore", "--no-index", "--quiet", "--", relative,
                )
                self.assertEqual(1, ignored.returncode, relative)
                self.assertIn(relative, tracked_support)
                self.assertTrue(
                    any(fnmatch.fnmatchcase(relative, pattern) for pattern in patterns),
                    f"published document lacks a path rule: {relative}",
                )

        for relative in ("architecture-flow.md", "index.html"):
            with self.subTest(doc_path_rule=relative):
                metadata = (ROOT / relative).lstat()
                self.assertTrue(stat.S_ISREG(metadata.st_mode), relative)
                self.assertEqual(0o644, stat.S_IMODE(metadata.st_mode), relative)
                ignored = _canonical_git(
                    ROOT, "check-ignore", "--no-index", "--quiet", "--", relative,
                )
                self.assertEqual(1, ignored.returncode, relative)
                self.assertTrue(
                    any(fnmatch.fnmatchcase(relative, pattern) for pattern in patterns),
                    f"published document lacks a path rule: {relative}",
                )

        # v3.1.24: ONLY AGENTS.md, architecture-flow.md, runtime skeleton READMEs (apps/image/firmware), test_cases/*.md, and docs/scripts/**/*.md may exist as .md files
        all_md = sorted(
            p.relative_to(ROOT).as_posix()
            for p in ROOT.rglob("*.md")
            if ".git" not in p.parts
        )
        expected_governance_md = {
            "AGENTS.md",
            "apps/README.md",
            "architecture-flow.md",
            "firmware/README.md",
            "image/README.md",
            "test_cases/CASE_TEMPLATE.md",
            "test_cases/CHANGE_AWARE_TESTING.md",
            "test_cases/README.md",
            "test_cases/REAL_ENVIRONMENT.md",
        }
        script_md = [p for p in all_md if p.startswith("docs/scripts/")]
        self.assertEqual(61, len(script_md))  # 60 public entrypoints and the catalog
        self.assertEqual(sorted([*expected_governance_md, *script_md]), all_md)
        self.assertFalse(os.path.lexists(ROOT / "examples"))
        self.assertTrue((ROOT / "apps/README.md").is_file())
        for md_rel in script_md:
            with self.subTest(script_md=md_rel):
                self.assertTrue(
                    any(fnmatch.fnmatchcase(md_rel, pattern) for pattern in patterns),
                    f"script doc lacks a path rule: {md_rel}",
                )

    def test_public_docs_do_not_link_to_ignored_internal_documents(self) -> None:
        pattern = re.compile(r"\[[^\]]+\]\(([^)]+)\)")
        public_mds = [ROOT / "architecture-flow.md", *sorted((ROOT / "docs").rglob("*.md"))]
        for source in public_mds:
            for raw in pattern.findall(source.read_text(encoding="utf-8")):
                destination = raw.strip().split()[0].strip("<>")
                if not destination or destination.startswith(
                    ("#", "http://", "https://", "mailto:")
                ):
                    continue
                target = (source.parent / destination.split("#", 1)[0]).resolve()
                with self.subTest(source=source.relative_to(ROOT), target=target):
                    self.assertTrue(target.exists())
                    relative = target.relative_to(ROOT).as_posix()
                    ignored = _canonical_git(
                        ROOT, "check-ignore", "--quiet", relative,
                    )
                    self.assertNotEqual(0, ignored.returncode, relative)

    def test_two_layer_documentation_model_and_script_docs_privacy(self) -> None:
        self.assertFalse((ROOT / "docs/README.md").exists())
        scripts_readme_path = ROOT / "docs/scripts/README.md"
        self.assertTrue(scripts_readme_path.is_file(), "docs/scripts/README.md must exist")
        scripts_readme = scripts_readme_path.read_text(encoding="utf-8")
        self.assertIn("../../user-manual.html", scripts_readme)
        self.assertIn("../../architecture-flow.md", scripts_readme)
        self.assertNotIn("../README.md", scripts_readme)

        privacy_checked_docs = [
            ROOT / "architecture-flow.md",
            ROOT / "index.html",
            *sorted((ROOT / "docs/scripts").rglob("*.md")),
        ]
        for md_path in privacy_checked_docs:
            text = md_path.read_text(encoding="utf-8")
            rel = md_path.relative_to(ROOT).as_posix()
            for raw_ip in re.findall(r"(?<![0-9.])(?:\d{1,3}\.){3}\d{1,3}(?![0-9.])", text):
                try:
                    ip_obj = ipaddress.IPv4Address(raw_ip)
                except ipaddress.AddressValueError:
                    continue
                if raw_ip.startswith("255.") or raw_ip == "0.0.0.0":
                    continue
                with self.subTest(doc=rel, ipv4=raw_ip):
                    self.assertTrue(
                        any(ip_obj in net for net in ALLOWED_DOC_IPV4_NETWORKS),
                        f"non-documentation IPv4 {raw_ip} in {rel}",
                    )
            for raw_mac in re.findall(r"(?i)(?<![0-9a-f])(?:[0-9a-f]{2}:){5}[0-9a-f]{2}(?![0-9a-f])", text):
                if raw_mac in {"00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff", "FF:FF:FF:FF:FF:FF"}:
                    continue
                if raw_mac.lower().startswith("00:00:5e:00:"):
                    continue
                first_octet = int(raw_mac.split(":", 1)[0], 16)
                with self.subTest(doc=rel, mac=raw_mac):
                    self.assertTrue(
                        bool(first_octet & 0x02) or bool(first_octet & 0x01),
                        f"globally administered MAC {raw_mac} is forbidden in {rel}",
                    )


class Version315OperatorReadmeAndTemplateTests(unittest.TestCase):
    """Preserved operator README and template contracts for initial-setup & NVOS links."""

    def test_initial_setup_replace_contract_in_readme_and_template(self) -> None:
        readme = (
            ROOT / "docs/scripts/infiniband/bringup/xdr-initial-setup/initial-setup.md"
        ).read_text(encoding="utf-8")
        _, _, usage = readme.partition("## 5. 命令行参数、输入源与输出产物契约")
        self.assertTrue(usage)
        readme_body = readme.partition("## 6. 安全边界、幂等性与排障要点")[0].replace(chr(96), "")
        paragraphs = re.split(r"\n\s*\n", readme_body)

        for phrase in (
            "YAML_MISSING_OR_INVALID", "不回退到 patch", "verdict", "file", "sha256", "reason",
            "writes_attempted", "verified_complete", "FAILED_DETACHED", "FAILED_DETACH_FAILED",
            "不自动重放", "仅 patch", "不写设备配置",
        ):
            with self.subTest(phrase=phrase):
                self.assertIn(phrase, readme_body)

        for contract, expected in (
            ("mode selection", ("默认", "--config-mode patch", "--config-mode replace", "管理服务器")),
            ("per-target preview", ("--plan", "只读", "逐台", "整份替换（会清掉 yaml 以外的配置）")),
            ("read-only replace result", ("只读", "replace", "WOULD_REPLACE", "CHECK_ONLY",
                                          "INCOMPLETE", "退出码 2", "不写设备配置")),
            ("release provenance", ("--project-dir", "<脚本目录>/latest_yaml", "99-output-ib_nvl/latest",
                                    ".published-complete", "release-manifest.json", "current-release.json")),
        ):
            with self.subTest(contract=contract):
                self.assertTrue(
                    any(all(part in paragraph for part in expected) for paragraph in paragraphs),
                    expected,
                )

        self.assertRegex(
            readme_body,
            r"核对身份\s*→\s*备份\s*→\s*关闭并核对 ZTP\s*→\s*整份替换"
            r"\s*→\s*应用并保存[^→]*核对完成回执[^→]*→\s*补回缺项\s*→\s*再核对 ZTP"
            r"\s*→\s*公钥\s*→\s*IPv4 就绪",
        )

        full_readme = readme.replace(chr(96), "")
        for expected in (
            "eth0_ip、第一组 netmask 和 eth0_gw 是每台 IB 必填",
            "eth1 可选", "未填写网关时只配置地址", "无效的 eth1 项只记非阻断提示",
            "不是唯一或合法的全局主机名时拒绝", "只有类型以 jump 结尾才是跳板候选",
            "没有邻居条目不预先阻断", "按 EUI-64", "只有符合重试条件的网络失败才改试 CSV IPv4",
            "--force 与默认相同", "真实冲突在写入前拒绝该台",
        ):
            with self.subTest(readme_contract=expected):
                self.assertIn(expected, full_readme)

        template = (ROOT / "DAY0-Prepare/template/README.txt").read_text(encoding="utf-8")
        alias = (
            "infiniband/bringup/xdr-initial-setup/latest_yaml"
            " -----> ztp/config/nvos/latest_yaml"
        )
        rows = [line.strip() for line in template.splitlines()]
        self.assertEqual(1, rows.count(alias))
        nvos_links = template.split(alias, 1)[1].split("99-output-dhcp/", 1)[0]
        self.assertIn("由 setup 创建", nvos_links)
        self.assertIn("由 ZTP 发布器维护", nvos_links)

        # Verify v3.1.23 user-manual.html also documents key initial-setup contracts cleanly
        manual = html.unescape(MANUAL_PATH.read_text(encoding="utf-8"))
        for expected_manual in (
            "--config-mode patch",
            "--config-mode replace",
            "YAML_MISSING_OR_INVALID",
            "--credentials-fd",
            "h4-host-role.json",
        ):
            with self.subTest(manual_contract=expected_manual):
                self.assertIn(expected_manual, manual)


if __name__ == "__main__":
    unittest.main()
