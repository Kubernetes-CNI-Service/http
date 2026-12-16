#!/usr/bin/env python3
"""Contracts for the generated root README module catalog."""

from __future__ import annotations

import importlib.util
import copy
import contextlib
import fnmatch
import html
from html.parser import HTMLParser
import json
import os
from pathlib import Path
import re
import shlex
import subprocess
import stat
import sys
import tempfile
import unittest
from unittest import mock


ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "tools/update-root-readme.py"
USER_MANUAL_SCRIPT = ROOT / "tools/update-user-manual.py"
USER_MANUAL_CONTRACT = ROOT / "test_cases/user_manual_contract.json"


class _ManualNode:
    """Small HTML tree used to keep the manual contract tests dependency-free."""

    def __init__(self, tag="root", attrs=(), parent=None):
        self.tag = tag
        self.attrs = dict(attrs)
        self.parent = parent
        self.children = []
        self.fragments = []

    def walk(self):
        yield self
        for child in self.children:
            yield from child.walk()

    def text(self):
        pieces = list(self.fragments)
        for child in self.children:
            pieces.append(child.text())
        return " ".join(" ".join(pieces).split())

    def ancestor(self, tag=None, attr=None):
        node = self.parent
        while node is not None:
            if (tag is None or node.tag == tag) and (
                attr is None or attr[0] in node.attrs
            ):
                return node
            node = node.parent
        return None


class _ManualParser(HTMLParser):
    _VOID = {"area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta", "param", "source", "track", "wbr"}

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


def _strict_json(path: Path):
    def reject_duplicates(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError(f"duplicate JSON key: {key}")
            result[key] = value
        return result

    return json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=reject_duplicates)


def load_script():
    spec = importlib.util.spec_from_file_location("update_root_readme", SCRIPT)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot import {SCRIPT}")
    module = importlib.util.module_from_spec(spec)
    # Match direct CLI's sibling-import scope without relying on a previous
    # test having inserted tools into this process's global sys.path.
    with mock.patch.object(sys, "path", [str(SCRIPT.parent), *sys.path]):
        spec.loader.exec_module(module)
    return module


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
    @classmethod
    def setUpClass(cls):
        cls.catalog = load_script()

    def test_catalog_loader_is_independent_of_prior_tools_import_paths(self):
        child = r'''
import sys
from pathlib import Path
root = Path.cwd()
sys.path[:] = [entry for entry in sys.path if Path(entry or '.').resolve() != root / 'tools']
from test_cases.test_documentation_catalog import load_script
before = tuple(sys.path)
module = load_script()
assert tuple(sys.path) == before, 'loader leaked a helper import path'
assert callable(module.path_disposition) and module.BEGIN == '<!-- BEGIN GENERATED DOCUMENTATION CATALOG -->'
print('INDEPENDENT_CATALOG_LOADER_OK')
'''
        result = subprocess.run([sys.executable, "-B", "-c", child], cwd=ROOT,
                                capture_output=True, text=True, timeout=10, check=False)
        self.assertEqual(0, result.returncode, result.stdout + result.stderr)
        self.assertEqual("INDEPENDENT_CATALOG_LOADER_OK\n", result.stdout)
        self.assertEqual("", result.stderr)

    def test_req10b_real_environment_requires_fresh_exact_tree_proofs(self):
        """Historical full runs cannot authorize a newly edited AIR candidate."""
        document = (ROOT / "test_cases/REAL_ENVIRONMENT.md").read_text(
            encoding="utf-8"
        )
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

    def test_discovery_excludes_outputs_history_details_and_deduplicates_aliases(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            included = (
                root / "tools/README.md",
                root / "infra/policy/README.md",
                root / "docs/README.md",
                root / "ztp/optimize/issue-tracker/README.md",
            )
            excluded = (
                root / "README.md",
                root / ".hidden/README.md",
                root / "DAY0-Prepare/project/README.md",
                root / "module/99-output-run/README.md",
                root / "outputs/review-evidence/README.md",
                root / "monitor/cabletracker-main/README.md",
                root / "ztp/optimize/issue-tracker/OPT-001-example/README.md",
            )
            for path in included + excluded:
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(f"# {path.parent.name}\n", encoding="utf-8")
            canonical = root / "ethernet/monitor/README.md"
            canonical.parent.mkdir(parents=True)
            canonical.write_text("# Shared monitor\n", encoding="utf-8")
            alias = root / "infiniband/monitor/README.md"
            alias.parent.mkdir(parents=True)
            alias.symlink_to("../../ethernet/monitor/README.md")
            self.assertEqual(
                sorted(path.relative_to(root) for path in included + (canonical,)),
                [path.relative_to(root) for path in self.catalog.source_readmes(root)],
            )
            entries = {
                entry.path.relative_to(root): entry
                for entry in self.catalog.catalog_entries(root)
            }
            self.assertEqual(
                (Path("infiniband/monitor/README.md"),),
                tuple(
                    path.relative_to(root)
                    for path in entries[canonical.relative_to(root)].aliases
                ),
            )

    def test_generated_catalog_is_a_parseable_link_index_not_embedded_source(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / "module/README.md"
            source.parent.mkdir(parents=True)
            source.write_text(
                "# Module title\n\nUNIQUE_BODY_THAT_MUST_NOT_BE_EMBEDDED\n",
                encoding="utf-8",
            )
            catalog = self.catalog.generated_catalog(root)
            self.assertIn("[Module title](module/README.md)", catalog)
            self.assertNotIn("UNIQUE_BODY_THAT_MUST_NOT_BE_EMBEDDED", catalog)
            self.assertEqual(1, catalog.count("module/README.md"))
            rows = [line for line in catalog.splitlines() if line.startswith("| `")]
            self.assertEqual(1, len(rows), catalog)

    def test_render_replaces_only_the_generated_catalog(self):
        current = (
            "# Root\n\nintro\n"
            f"{self.catalog.BEGIN}\n\nold\n{self.catalog.END}\nfooter\n"
        )
        rendered = self.catalog.render_root_readme(
            current, "### `module/README.md`\n\n# Module",
        )
        self.assertEqual(
            "# Root\n\nintro\n"
            f"{self.catalog.BEGIN}\n\n"
            "### `module/README.md`\n\n# Module\n"
            f"{self.catalog.END}\nfooter\n",
            rendered,
        )

    def test_user_manual_generator_replaces_only_its_owned_blocks(self):
        updater = load_path("update_user_manual_direct", USER_MANUAL_SCRIPT)
        current = (
            "prefix\n"
            f"{updater.FILE_BEGIN}\nold file catalog\n{updater.FILE_END}\n"
            "middle\n"
            f"{updater.SCRIPT_BEGIN}\nold script catalog\n{updater.SCRIPT_END}\n"
            "suffix\n"
        )
        rendered = updater.replace_block(
            current, updater.FILE_BEGIN, updater.FILE_END, "new catalog",
        )
        self.assertEqual(
            "prefix\n"
            f"{updater.FILE_BEGIN}\nnew catalog\n{updater.FILE_END}\n"
            "middle\n"
            f"{updater.SCRIPT_BEGIN}\nold script catalog\n{updater.SCRIPT_END}\n"
            "suffix\n",
            rendered,
        )
        with self.assertRaisesRegex(RuntimeError, "exactly one marker pair"):
            updater.replace_block("no markers", updater.FILE_BEGIN, updater.FILE_END, "x")
        with self.assertRaisesRegex(RuntimeError, "exactly one marker pair"):
            updater.replace_block(
                f"{updater.FILE_BEGIN}\na\n{updater.FILE_END}\n{updater.FILE_END}",
                updater.FILE_BEGIN,
                updater.FILE_END,
                "x",
            )

    def test_user_manual_full_render_preserves_registered_sentinels(self):
        updater = load_path("update_user_manual_sentinel", USER_MANUAL_SCRIPT)
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            manual = root / "user-manual.html"
            original = (
                '<article data-manual-version="v2" data-visible-in="v2 v3-dev">\n'
                '<section id="permanent-chapter" data-chapter>sentinel</section>\n'
                f"{updater.FILE_BEGIN}\nold files\n{updater.FILE_END}\n"
                '<div id="permanent-feature"><span id="permanent-feature-steps"></span></div>\n'
                f"{updater.SCRIPT_BEGIN}\nold scripts\n{updater.SCRIPT_END}\n"
                "</article>\n"
            )
            manual.write_text(original, encoding="utf-8")
            with mock.patch.object(updater, "repository_inventory", return_value=[]):
                with mock.patch.object(updater, "render_file_catalog", return_value="new files"):
                    with mock.patch.object(updater, "render_script_reference", return_value="new scripts"):
                        rendered = updater.render_manual(root)
            self.assertEqual(1, rendered.count("permanent-chapter"))
            self.assertEqual(1, rendered.count("permanent-feature-steps"))
            self.assertEqual(
                original.replace("old files", "new files").replace("old scripts", "new scripts"),
                rendered,
            )

    def _assert_user_manual_registry(self, contract, manual, *, use_subtests=True):
        self.assertEqual(1, contract["schema_version"])
        self.assertEqual("user-manual.html", contract["manual"])

        parser = _ManualParser()
        parser.feed(manual)
        nodes = list(parser.root.walk())
        ids = [node.attrs["id"] for node in nodes if node.attrs.get("id")]
        self.assertEqual(len(ids), len(set(ids)), "manual ids must be globally unique")
        by_id = {node.attrs["id"]: node for node in nodes if node.attrs.get("id")}

        articles = {
            node.attrs["data-manual-version"]: node
            for node in nodes
            if node.tag == "article" and node.attrs.get("data-manual-version")
        }
        article_rows = {row["id"]: row for row in contract["articles"]}
        self.assertEqual(3, len(article_rows))
        self.assertEqual(set(article_rows), set(articles))

        chapter_rows = {row["id"]: row for row in contract["chapters"]}
        self.assertEqual(33, len(chapter_rows))
        actual_chapters = {
            node.attrs["id"]: node
            for node in nodes
            if node.tag == "section" and "data-chapter" in node.attrs
        }
        self.assertEqual(set(chapter_rows), set(actual_chapters))
        for chapter_id, row in chapter_rows.items():
            context = (
                self.subTest(chapter=chapter_id)
                if use_subtests else contextlib.nullcontext()
            )
            with context:
                self.assertEqual("active", row["status"])
                self.assertIn(row["introduced_in"], article_rows)
                node = actual_chapters[chapter_id]
                article = node.ancestor("article", ("data-manual-version", None))
                self.assertIsNotNone(article)
                self.assertEqual(row["article"], article.attrs["data-manual-version"])
                heading = next(child for child in node.children if child.tag == "h2")
                self.assertEqual(row["title"], heading.text())

        feature_rows = {row["id"]: row for row in contract["features"]}
        self.assertEqual(28, len(feature_rows))
        actual_features = {
            node.attrs["id"]: node
            for node in nodes
            if node.attrs.get("id")
            and ({"runbook", "scenario"} & set(node.attrs.get("class", "").split()))
        }
        self.assertEqual(set(feature_rows), set(actual_features))
        for feature_id, row in feature_rows.items():
            context = (
                self.subTest(feature=feature_id)
                if use_subtests else contextlib.nullcontext()
            )
            with context:
                node = actual_features[feature_id]
                article = node.ancestor("article", ("data-manual-version", None))
                self.assertIsNotNone(article)
                self.assertEqual(row["article"], article.attrs["data-manual-version"])
                self.assertEqual(row["title"], node.attrs["data-nav-title"])
                self.assertIn(row["introduced_in"], article_rows)
                self.assertIn(row["status"], {"active", "deprecated"})
                anchors = row["anchors"]
                self.assertEqual({"steps", "risk", "rollback"}, set(anchors))
                self.assertEqual(3, len(set(anchors.values())))
                descendants = {
                    descendant.attrs.get("id") for descendant in node.walk()
                }
                self.assertLessEqual(set(anchors.values()), descendants)
                for role, anchor_id in anchors.items():
                    self.assertIn(anchor_id, by_id, role)
                    self.assertEqual(role, by_id[anchor_id].attrs.get("data-manual-role"))
                    self.assertTrue(by_id[anchor_id].attrs.get("aria-label"))
                if row["status"] == "deprecated":
                    replacement = row.get("replacement")
                    self.assertIn(replacement, feature_rows)
                    self.assertEqual("active", feature_rows[replacement]["status"])
                    self.assertIn(row["deprecation_notice"], node.text())

    def test_user_manual_registry_is_strict_complete_and_bidirectional(self):
        contract = _strict_json(USER_MANUAL_CONTRACT)
        manual = (ROOT / contract["manual"]).read_text(encoding="utf-8")
        self._assert_user_manual_registry(contract, manual)

    def test_user_manual_deprecation_contract_accepts_and_rejects_synthetic_states(self):
        contract = _strict_json(USER_MANUAL_CONTRACT)
        manual = (ROOT / contract["manual"]).read_text(encoding="utf-8")
        deprecated = contract["features"][0]
        replacement = contract["features"][1]
        notice = "此功能已弃用，请改用替代功能。"
        deprecated["status"] = "deprecated"
        deprecated["replacement"] = replacement["id"]
        deprecated["deprecation_notice"] = notice
        pattern = rf'(<[^>]+\bid="{re.escape(deprecated["id"])}"[^>]*>)'
        rendered, count = re.subn(pattern, rf"\1<span>{notice}</span>", manual, count=1)
        self.assertEqual(1, count)
        self._assert_user_manual_registry(contract, rendered, use_subtests=False)

        missing_replacement = copy.deepcopy(contract)
        missing_replacement["features"][0].pop("replacement")
        with self.assertRaises(AssertionError):
            self._assert_user_manual_registry(
                missing_replacement, rendered, use_subtests=False,
            )

        deprecated_replacement = copy.deepcopy(contract)
        second = deprecated_replacement["features"][1]
        third = deprecated_replacement["features"][2]
        second_notice = "此替代功能也已弃用，请改用第三项功能。"
        second["status"] = "deprecated"
        second["replacement"] = third["id"]
        second["deprecation_notice"] = second_notice
        second_pattern = rf'(<[^>]+\bid="{re.escape(second["id"])}"[^>]*>)'
        deprecated_rendered, count = re.subn(
            second_pattern, rf"\1<span>{second_notice}</span>", rendered, count=1,
        )
        self.assertEqual(1, count)
        with self.assertRaises(AssertionError):
            self._assert_user_manual_registry(
                deprecated_replacement, deprecated_rendered, use_subtests=False,
            )

        with self.assertRaises(AssertionError):
            self._assert_user_manual_registry(contract, manual, use_subtests=False)

    def test_user_manual_profiles_compose_articles_and_complete_navigation(self):
        contract = _strict_json(USER_MANUAL_CONTRACT)
        parser = _ManualParser()
        parser.feed((ROOT / contract["manual"]).read_text(encoding="utf-8"))
        nodes = list(parser.root.walk())
        profiles = {row["id"]: row["articles"] for row in contract["profiles"]}
        self.assertEqual(
            {"v1": ["v1"], "v2": ["v2"], "v3-dev": ["v2", "v3-dev"]},
            profiles,
        )
        articles = {
            node.attrs["data-manual-version"]: node
            for node in nodes
            if node.tag == "article" and node.attrs.get("data-manual-version")
        }
        for article_id, article in articles.items():
            expected = {
                profile_id
                for profile_id, members in profiles.items()
                if article_id in members
            }
            self.assertEqual(
                expected,
                set(article.attrs.get("data-visible-in", "").split()),
                article_id,
            )

        chapters = contract["chapters"]
        trees = {
            node.attrs["data-version-nav"]: node
            for node in nodes
            if node.attrs.get("data-version-nav")
        }
        for profile_id, article_ids in profiles.items():
            expected = [
                row["id"] for article_id in article_ids
                for row in chapters if row["article"] == article_id
            ]
            actual = [
                descendant.attrs["href"].removeprefix("#")
                for descendant in trees[profile_id].walk()
                if descendant.tag == "a" and descendant.attrs.get("href", "").startswith("#")
            ]
            self.assertEqual(expected, actual, profile_id)

        article_profiles = {
            article_id: {
                profile_id for profile_id, members in profiles.items()
                if article_id in members
            }
            for article_id in articles
        }
        by_id = {node.attrs["id"]: node for node in nodes if node.attrs.get("id")}
        for link in (node for node in nodes if node.tag == "a"):
            href = link.attrs.get("href", "")
            if not href.startswith("#"):
                continue
            target = by_id.get(href[1:])
            self.assertIsNotNone(target, href)
            source_article = link.ancestor("article", ("data-manual-version", None))
            target_article = target.ancestor("article", ("data-manual-version", None))
            if source_article is not None and target_article is not None:
                self.assertLessEqual(
                    article_profiles[source_article.attrs["data-manual-version"]],
                    article_profiles[target_article.attrs["data-manual-version"]],
                    href,
                )

    def test_user_manual_javascript_uses_profile_composition_everywhere(self):
        manual = (ROOT / "user-manual.html").read_text(encoding="utf-8")
        script = re.search(r"<script>\s*(.*?)\s*</script>", manual, re.DOTALL)
        self.assertIsNotNone(script)
        source = script.group(1)
        self.assertIn("function currentArticles()", source)
        self.assertIn("article.dataset.visibleIn.split", source)
        self.assertIn("currentArticles().flatMap", source)
        self.assertIn("currentArticles().forEach", source)
        self.assertIn("const first = visibleSections()[0]", source)
        self.assertNotIn("function currentArticle()", source)
        self.assertNotIn("article.dataset.manualVersion !== version", source)

    def test_user_manual_cites_no_git_ignored_document_as_authority(self):
        from test_cases import test_public_publication_contract as publication

        known_ignored = publication._canonical_git(
            ROOT, "check-ignore", "--no-index", "--quiet", "--", "USER_MANUAL.md",
        )
        self.assertEqual(
            0, known_ignored.returncode,
            "git check-ignore must be available and recognize a known ignored path",
        )
        parser = _ManualParser()
        manual = (ROOT / "user-manual.html").read_text(encoding="utf-8")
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
                ignored = publication._canonical_git(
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

    def test_user_manual_atomic_writer_rejects_symlink_and_hardlink_targets(self):
        updater = load_path("update_user_manual_writer", USER_MANUAL_SCRIPT)
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            target = root / "manual.html"
            target.write_text("original\n", encoding="utf-8")
            hardlink = root / "manual-hardlink.html"
            os.link(target, hardlink)
            with self.assertRaisesRegex(RuntimeError, "unsafe manual target"):
                updater.atomic_write(target, "replacement\n")
            self.assertEqual("original\n", target.read_text(encoding="utf-8"))
            hardlink.unlink()
            link = root / "manual-link.html"
            link.symlink_to(target.name)
            with self.assertRaisesRegex(RuntimeError, "unsafe manual target"):
                updater.atomic_write(link, "replacement\n")
            self.assertEqual("original\n", target.read_text(encoding="utf-8"))

    def test_user_manual_exhaustively_describes_maintained_files_and_scripts(self):
        from test_cases import test_public_publication_contract as publication

        inventory_result = publication._canonical_git(
            ROOT, "ls-files", "--cached", "--others", "--exclude-standard", "-z",
        )
        self.assertEqual(0, inventory_result.returncode, inventory_result.stderr)
        inventory = inventory_result.stdout.decode("utf-8").split("\0")
        maintained = {path for path in inventory if path}
        scripts = {
            path for path in maintained
            if Path(path).suffix.lower() in {".py", ".sh", ".cgi"}
        }
        manual = (ROOT / "user-manual.html").read_text(encoding="utf-8")
        file_rows = {
            match.group(1): match.group(2)
            for match in re.finditer(
                r'<tr data-file-path="([^"]+)">(.*?)</tr>',
                manual,
                flags=re.DOTALL,
            )
        }
        script_entries = {
            match.group(1): match.group(2)
            for match in re.finditer(
                r'<details[^>]*data-script-reference="([^"]+)"[^>]*>(.*?)</details>',
                manual,
                flags=re.DOTALL,
            )
        }
        self.assertEqual(maintained, set(file_rows))
        self.assertEqual(scripts, set(script_entries))

        for path, row in file_rows.items():
            plain = " ".join(re.sub(r"<[^>]+>", " ", row).split())
            with self.subTest(file=path):
                self.assertIn("类别：", plain)
                self.assertIn("作用：", plain)
                self.assertIn("维护/生成责任：", plain)
                self.assertGreaterEqual(len(plain), 55)

        required_fields = (
            "作用：", "是否直接运行：", "运行环境：", "使用场景：",
            "前置条件：", "语法/调用方式：", "主要参数：", "输入：",
            "输出/状态：", "成功判据：", "失败恢复：", "示例：",
        )
        for path, entry in script_entries.items():
            plain = " ".join(re.sub(r"<[^>]+>", " ", entry).split())
            with self.subTest(script=path):
                for field in required_fields:
                    self.assertIn(field, plain)
                self.assertGreaterEqual(len(plain), 240)

        required_runtime_patterns = {
            "DAY0-Prepare/<project>/", "DAY0-Prepare/dumps/*", "image/*",
            "apps/ubuntu-24.04/<arch>/", "outputs/*", "download/*",
            "package-imports/*", "firmware/*", "monitor/status/*",
            "Finished-projects/*",
            # v3.1.2 BF-8 (v3.1.1 deviation H09; v3.1.1 agentWP7 report :156 open point 3; plan row :154,
            # owner (a)): the active-project pointer is a host runtime link the manual must name.
            "DAY0-Prepare/activate-project",
        }
        self.assertEqual(
            required_runtime_patterns,
            {
                html.unescape(value)
                for value in re.findall(r'data-path-pattern="([^"]+)"', manual)
            },
        )

    def test_user_manual_does_not_truncate_options_or_hide_load_type_alias(self):
        updater = load_path("manual_complete_options", USER_MANUAL_SCRIPT)
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "synthetic.py"
            expected = tuple(f"--option-{i}" for i in range(24))
            path.write_text("\n".join(f"parser.add_argument({option!r})" for option in expected))
            self.assertEqual(expected, updater.script_options(path))
        for option in ("--p2p-legacy-columns", "--ztp-monitor-scope", "--type"):
            self.assertIn(option, updater.script_options(ROOT / "DAY0-Prepare/11-load.py"))
        manual = (ROOT / "user-manual.html").read_text(encoding="utf-8")
        entry = re.search(r'<details[^>]*data-script-reference="DAY0-Prepare/11-load.py"[^>]*>(.*?)</details>', manual, re.DOTALL)
        self.assertIsNotNone(entry)
        self.assertIn("--type", html.unescape(entry.group(1)))

    def test_user_manual_validation_entrypoints_use_their_real_cli(self):
        manual = (ROOT / "user-manual.html").read_text(encoding="utf-8")

        def script_entry(relative: str) -> str:
            match = re.search(
                rf'<details[^>]*data-script-reference="{re.escape(relative)}"[^>]*>'
                r'(.*?)</details>',
                manual,
                flags=re.DOTALL,
            )
            self.assertIsNotNone(match, relative)
            return html.unescape(
                " ".join(re.sub(r"<[^>]+>", " ", match.group(1)).split())
            )

        runner = script_entry("test_cases/run_related_tests.py")
        self.assertIn(
            "语法/调用方式： python3 -B test_cases/run_related_tests.py [options]",
            runner,
        )
        self.assertIn("--all", runner)
        self.assertIn("--check", runner)
        self.assertIn("--require-full", runner)
        self.assertNotIn("-m unittest -v test_cases.run_related_tests", runner)
        # v3.1.3 guide WP-4 (O2): the ISSUE-0016 phrases left with the REQ10C exception; the
        # manual still says validation-only is not a release permit.
        for required in (
            "--validation-only", "AIR/prod", "非 dry-run",
            "无其他 failure/error/新增 skip",
            "普通发布证明检查必须拒绝",
        ):
            self.assertIn(required, runner)

        validator = script_entry("test_cases/run_vm_validation.py")
        self.assertIn(
            "语法/调用方式： sudo python3 -B test_cases/run_vm_validation.py "
            "<project> [options]",
            validator,
        )
        self.assertIn("--full-systemd", validator)
        self.assertIn("只读验收", validator)
        self.assertNotIn("-m unittest -v test_cases.run_vm_validation", validator)

        validation_helper = script_entry("test_cases/validation_unittest.py")
        self.assertIn(
            "语法/调用方式： python3 -B -m test_cases.validation_unittest "
            "REPORT_PATH [-v]", validation_helper,
        )
        self.assertIn("REPORT_PATH", validation_helper)
        self.assertIn("机器可读", validation_helper)
        self.assertNotIn("-m unittest -v test_cases.validation_unittest", validation_helper)

    def test_validation_only_manual_body_states_the_narrow_non_release_exception(self):
        updater = load_path("manual_validation_only_contract", USER_MANUAL_SCRIPT)
        runner = updater.script_profile(ROOT, "test_cases/run_related_tests.py")
        body = " ".join(runner.values())
        # v3.1.3 guide WP-4 (O2): same intent without the retired ISSUE-0016 phrases.
        for required in (
            "--validation-only", "AIR/prod", "非 dry-run",
            "无其他 failure/error/新增 skip", "普通发布证明", "拒绝",
        ):
            self.assertIn(required, body)

        helper = updater.script_profile(ROOT, "test_cases/validation_unittest.py")
        self.assertEqual(
            "python3 -B -m test_cases.validation_unittest REPORT_PATH [-v]",
            helper["syntax"],
        )
        self.assertIn("JSON", helper["outputs"])
        self.assertNotIn("-m unittest -v test_cases.validation_unittest", helper["example"])

    def test_retired_f01_helper_and_ufm_local_source_files_leave_the_manual(self):
        # v3.1.10 H2 (guide :421 "钉 f01 的断言先改成新预期（不再出现这些路径）", :412 update-user-manual.py::
        # script_profile; D-6, OD-2 = A): the SDK venv helper, the f01 tools and the UFM local source bridges
        # leave the file catalog and the script reference, and the generator no longer special-cases the helper.
        from test_cases import test_change_aware_test_runner as RUNNER_TESTS
        updater = load_path("manual_retired_ufm_local_source", USER_MANUAL_SCRIPT)
        rendered = updater.render_manual(ROOT)
        for relative in RUNNER_TESTS.RETIRED_UFM_LOCAL_SOURCE_PATHS:
            with self.subTest(path=relative):
                self.assertFalse(f'data-script-reference="{relative}"' in rendered, "script reference left")
                self.assertFalse(f'data-file-path="{relative}"' in rendered, "file catalog row left")
        self.assertIsNone(RUNNER_TESTS.retired_ufm_local_source_pattern().search(
            USER_MANUAL_SCRIPT.read_text(encoding="utf-8")))
        self.assertEqual((ROOT / "user-manual.html").read_text(encoding="utf-8"), rendered,
                         "generated manual must be current")

    def test_d15_cards_run_at_prod_or_an_ib_sw_site_and_verification_is_read_only(self):
        # v3.1.10 guide :819 (WP-15 step 3, D15; owner 11-20: AIR has no IB-SW by default), carried by H2 (:429).
        text = (ROOT / "test_cases/REAL_ENVIRONMENT.md").read_text(encoding="utf-8")
        for card in ("TC-REAL-D1C-PENDING-DETACH-001", "TC-REAL-D1D-LINUX-HOSTNAME-001"):
            with self.subTest(card=card):
                start = text.index(f"\n## {card} ")
                body = text[start:text.index("\n## ", start + 1)]
                prerequisite = [line for line in body.splitlines() if line.startswith("- 前置条件与输入：")]
                self.assertEqual(1, len(prerequisite))
                self.assertIn("prod 或有 IB-SW 的现场，由 owner 或授权人员执行、验证 AI 只读", prerequisite[0])
                self.assertNotIn("另行批准的 AIR 隔离项目和写窗口", body)
                self.assertNotIn("获准的 AIR 测试设备", body)  # fault injection follows the new site

    def test_backup_bounded_peers_are_not_advertised_as_operator_clis(self):
        updater = load_path("manual_backup_fixed_peers", USER_MANUAL_SCRIPT)
        for relative in ("ztp/tools/_bounded_process.py",
                         "ztp/tools/_bounded_process_launcher.py"):
            with self.subTest(module=relative):
                profile = updater.script_profile(ROOT, relative)
                self.assertTrue(profile["direct"].startswith("否"))
                self.assertIn("yaml-collect.py", profile["syntax"])
                self.assertIn("无独立 CLI", profile["parameters"])
                self.assertIn("FD", profile["inputs"])
                self.assertIn("-I -B", profile["prerequisite"])
                self.assertNotIn(f"python3 -B {relative}", profile["syntax"])
                self.assertNotIn(f"python3 -B {relative}", profile["example"])
                self.assertIn("test_backup_bounded_process_workflow", profile["example"])

    def test_generated_backup_peer_entries_preserve_internal_boundary(self):
        updater = load_path("manual_backup_fixed_peer_render", USER_MANUAL_SCRIPT)
        rendered = updater.render_manual(ROOT)
        for relative in ("ztp/tools/_bounded_process.py",
                         "ztp/tools/_bounded_process_launcher.py"):
            with self.subTest(module=relative):
                match = re.search(
                    rf'<details[^>]*data-script-reference="{re.escape(relative)}"[^>]*>'
                    r'(.*?)</details>', rendered, flags=re.DOTALL,
                )
                self.assertIsNotNone(match, relative)
                body = html.unescape(" ".join(re.sub(r"<[^>]+>", " ", match.group(1)).split()))
                for literal in ("是否直接运行： 否", "yaml-collect.py", "无独立 CLI",
                                "FD", "-I -B", "test_backup_bounded_process_workflow"):
                    self.assertIn(literal, body)
                self.assertNotIn(f"python3 -B {relative}", body)
        self.assertEqual((ROOT / "user-manual.html").read_text(encoding="utf-8"),
                         rendered, "generated manual must be current")

    def test_img_download_is_the_operator_cli_and_transfer_is_import_only(self):
        updater = load_path("manual_img_transfer_boundary", USER_MANUAL_SCRIPT)
        entry = updater.script_profile(ROOT, "tools/os-image-download.py")
        self.assertTrue(entry["direct"].startswith("是"))
        self.assertIn("--check", entry["parameters"])
        helper = "tools/os_image_transfer.py"
        profile = updater.script_profile(ROOT, helper)
        self.assertTrue(profile["direct"].startswith("否"))
        self.assertIn("导入", profile["syntax"])
        self.assertIn("无受支持的独立 CLI", profile["parameters"])
        self.assertNotIn(f"python3 -B {helper}", profile["example"])

    def test_f02_generation_authority_is_a_library_not_an_operator_cli(self):
        updater = load_path("manual_f02_generation_library", USER_MANUAL_SCRIPT)
        profile = updater.script_profile(ROOT, "ztp/tools/config_sync_authority.py")
        self.assertTrue(profile["direct"].startswith("否"))
        self.assertIn("共享库", profile["direct"])
        self.assertIn("无受支持的独立 CLI", profile["parameters"])
        self.assertIn("由上层 Python 模块导入", profile["syntax"])
        self.assertNotIn("python3 -B ztp/tools/config_sync_authority.py", profile["syntax"])

    def test_login_path_and_project_pointer_are_imported_libraries_not_clis(self):
        updater = load_path("manual_v314_shared_libraries", USER_MANUAL_SCRIPT)
        for relative in ("tools/login_path.py", "tools/project_pointer.py"):
            with self.subTest(library=relative):
                profile = updater.script_profile(ROOT, relative)
                self.assertEqual("否；这是共享库/安全边界，由其列出的生产入口导入。",
                                 profile["direct"])
                self.assertEqual(f"由上层 Python 模块导入 {relative} 中的公开函数/类",
                                 profile["syntax"])
                self.assertIn("无受支持的独立 CLI", profile["parameters"])
                self.assertNotIn(f"python3 -B {relative}", profile["example"])

    def test_h4_manual_keeps_private_handoff_out_of_operator_parameters(self):
        updater = load_path("manual_h4_operator_options", USER_MANUAL_SCRIPT)
        relative = "infiniband/bringup/xdr-initial-setup/initial-setup.py"
        options = updater.script_profile(ROOT, relative)["parameters"].split(", ")
        self.assertIn("--apply", options)
        self.assertIn("--credentials-fd", options)
        self.assertNotIn("--_h4-receipt", options)

    def test_h4_manual_identifies_both_helpers_as_import_only(self):
        updater = load_path("manual_h4_shared_libraries", USER_MANUAL_SCRIPT)
        for relative in ("tools/etc_hosts.py", "tools/h4_host_role.py"):
            with self.subTest(library=relative):
                profile = updater.script_profile(ROOT, relative)
                self.assertTrue(profile["direct"].startswith("否"))
                self.assertIn("导入", profile["syntax"])
                self.assertIn("无受支持的独立 CLI", profile["parameters"])
                self.assertNotIn(f"python3 -B {relative}", profile["example"])

    def test_lr_native_reader_and_import_only_helpers(self):
        updater = load_path("manual_lr_native_reader", USER_MANUAL_SCRIPT)
        cli = updater.script_profile(ROOT, "tools/load-record.py")
        self.assertEqual("python3 -B tools/load-record.py show [--json]", cli["syntax"])
        self.assertEqual("python3 -B tools/load-record.py show --json", cli["example"])
        self.assertIn("不证明服务", cli["success"])
        for relative in ("tools/load_invocation.py", "tools/load_record_store.py"):
            with self.subTest(relative=relative):
                profile = updater.script_profile(ROOT, relative)
                self.assertTrue(profile["direct"].startswith("否"))
                self.assertIn("导入", profile["syntax"])
                self.assertIn("无受支持的独立 CLI", profile["parameters"])

    def test_p10_project_rules_reader_is_an_import_not_an_operator_command(self):
        relative = "tools/p2p_project_rules.py"
        updater = load_path("manual_p10_project_rules_reader", USER_MANUAL_SCRIPT)
        profile = updater.script_profile(ROOT, relative)
        self.assertTrue(profile["direct"].startswith("否"), profile["direct"])
        self.assertIn("导入", profile["syntax"])
        self.assertIn("无受支持的独立 CLI", profile["parameters"])
        manual = (ROOT / "user-manual.html").read_text(encoding="utf-8")
        start = manual.index(f'<details data-script-reference="{relative}"')
        card = manual[start:manual.index("</details>", start)]
        self.assertIn("无受支持的独立 CLI", card)
        self.assertNotIn(f"python3 -B {relative}", card)

    def test_v3_generated_load_guidance_declares_the_real_host_role(self):
        updater = load_path("manual_v3_host_role", USER_MANUAL_SCRIPT)
        load = load_path("manual_v3_load_parser", ROOT / "DAY0-Prepare/11-load.py")

        def assert_role(command: str, expected: str) -> None:
            tokens = shlex.split(command)
            script_index = tokens.index("DAY0-Prepare/11-load.py")
            args = load.parse_args(tokens[script_index + 1:])
            self.assertEqual(expected, load.resolve_host_role(args.host_role, "Linux"))

        project_computer = updater.script_profile(ROOT, "DAY0-Prepare/11-load.py")
        self.assertIn("项目电脑", project_computer["environment"])
        assert_role(project_computer["example"], "workstation")

        native_worker = updater.script_profile(ROOT, "monitor/manual-ztp-worker.py")
        self.assertIn("上层生命周期", native_worker["scenario"])
        assert_role(native_worker["example"], "management-server")

        # Removing the role must be caught even when argparse accepts the command.
        missing_role = project_computer["example"].replace(
            "--host-role=workstation", "",
        )
        with self.assertRaisesRegex(load.LoadError, "explicit --host-role"):
            assert_role(missing_role, "workstation")

    def test_v3_current_guides_bind_copyable_load_commands_to_host_role(self):
        load = load_path("manual_v3_guide_parser", ROOT / "DAY0-Prepare/11-load.py")
        guides = (
            ("docs/deployment/BUNDLE_WORKFLOWS.md", "management-server"),
            ("ztp/templates/README.md", "workstation"),
        )
        for relative, expected in guides:
            text = (ROOT / relative).read_text(encoding="utf-8")
            commands = [
                command for command in bash_commands(text)
                if "DAY0-Prepare/11-load.py" in command
            ]
            self.assertTrue(commands, relative)
            for command in commands:
                with self.subTest(guide=relative, command=command):
                    tokens = shlex.split(command)
                    index = tokens.index("DAY0-Prepare/11-load.py")
                    args = load.parse_args(tokens[index + 1:])
                    self.assertEqual(
                        expected, load.resolve_host_role(args.host_role, "Linux"),
                    )

    def test_v3_generated_manual_workflow_keeps_role_bound_examples(self):
        updater = load_path("manual_v3_render_role", USER_MANUAL_SCRIPT)
        rendered = updater.render_manual(ROOT)
        current = (ROOT / "user-manual.html").read_text(encoding="utf-8")
        self.assertEqual(current, rendered, "generated manual must be current")
        generated = rendered.split(updater.SCRIPT_BEGIN, 1)[1].split(
            updater.SCRIPT_END, 1,
        )[0]
        examples = re.findall(
            r"<pre><code>([^<]*DAY0-Prepare/11-load\.py[^<]*)</code></pre>",
            generated,
        )
        self.assertTrue(examples)
        for example in examples:
            with self.subTest(example=example):
                self.assertRegex(html.unescape(example), r"--host-role=(?:workstation|management-server)")

    def test_offline_repository_and_test_gate_documentation_are_fail_closed(self):
        apps = (ROOT / "apps/README.md").read_text(encoding="utf-8")
        self.assertIn("repository.meta", apps)
        self.assertNotIn("当前 Ubuntu 24.04 的 amd64/arm64 仓库已分开生成", apps)

        test_readme = (ROOT / "test_cases/README.md").read_text(encoding="utf-8")
        all_position = test_readme.index("run_related_tests.py --all -v")
        check_position = test_readme.index("run_related_tests.py --check")
        self.assertLess(all_position, check_position)
        self.assertNotRegex(test_readme, r"\*\*\d+ 个受管脚本路径\*\*")

    def test_template_guide_names_distinct_laptop_and_management_key_origins(self):
        guide = (ROOT / "DAY0-Prepare/template/README.txt").read_text(
            encoding="utf-8",
        )
        self.assertIn("setup 不从模板复制 laptop.pub", guide)
        self.assertIn("本机 ~/.ssh", guide)
        self.assertIn("server-delegated", guide)
        self.assertIn("管理服务器端准备并校验", guide)
        self.assertNotIn("把这里的全部缺失文件复制到真实项目", guide)
        self.assertNotIn("setup 会复制到真实项目", guide)
        self.assertNotIn("创建项目后必须先替换地址、MAC、凭据、公钥", guide)
        self.assertNotIn("当前执行用户的 `~/.ssh/id_ed25519.pub`", guide)

    def test_documentation_tree_and_manifest_path_governance(self):
        from test_cases import test_public_publication_contract as publication

        published_q01 = (
            "docs/README.md",
            "docs/architecture/README.md",
            "docs/deployment/BUNDLE_WORKFLOWS.md",
            "docs/deployment/README.md",
            "docs/operations/README.md",
            "docs/reference/README.md",
            "docs/validation/README.md",
            "infra/docker/README.md",
        )
        manifest = json.loads(
            (ROOT / "test_cases/script_test_manifest.json").read_text(
                encoding="utf-8"
            )
        )
        patterns = tuple(
            pattern
            for rule in manifest["path_rules"]
            for pattern in rule["paths"]
        )
        tracked_support = set(manifest["tracked_support"])
        for relative in published_q01:
            with self.subTest(relative=relative):
                result = publication._canonical_git(
                    ROOT, "ls-files", "--error-unmatch", "-z", "--", relative,
                )
                self.assertEqual(relative.encode("utf-8") + b"\0", result.stdout)
                self.assertEqual(0, result.returncode, result.stderr)
                metadata = (ROOT / relative).lstat()
                self.assertTrue(stat.S_ISREG(metadata.st_mode), relative)
                self.assertEqual(0o644, stat.S_IMODE(metadata.st_mode), relative)
                ignored = publication._canonical_git(
                    ROOT, "check-ignore", "--no-index", "--quiet", "--", relative,
                )
                self.assertEqual(1, ignored.returncode, relative)
                self.assertIn(relative, tracked_support)
                self.assertTrue(
                    any(fnmatch.fnmatchcase(relative, pattern) for pattern in patterns),
                    f"published document lacks a path rule: {relative}",
                )

    def test_public_docs_do_not_link_to_ignored_internal_documents(self):
        from test_cases import test_public_publication_contract as publication

        pattern = re.compile(r"\[[^\]]+\]\(([^)]+)\)")
        for source in sorted((ROOT / "docs").rglob("*.md")):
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
                    ignored = publication._canonical_git(
                        ROOT, "check-ignore", "--quiet", relative,
                    )
                    self.assertNotEqual(0, ignored.returncode, relative)

class ManualPF2InvocationFactsTests(unittest.TestCase):
    """Literal expectations for one manual-render invocation, not an implementation oracle."""

    MAIN = (
        '"""Launch card."""\n'
        'import argparse\n'
        'p = argparse.ArgumentParser()\n'
        'p.add_argument("--alpha", "-a")\n'
        'if __name__ == "__main__":\n'
        '    pass\n'
    )
    CGI = '# CGI endpoint\np.add_argument("--mode")\n'
    SHELL = "#!/bin/sh\n# Manual operator helper\nprintf '%s' --dry-run\n"
    NOTES = "# Field Notes\n"
    BROKEN = "# Broken syntax note\nif (\n"
    INVENTORY = (
        "main.py", "handler.cgi", "ops.sh", "notes.md", "broken.py", "alias.py",
    )

    @classmethod
    def setUpClass(cls):
        cls.updater = load_path("update_user_manual_pf2_direct", USER_MANUAL_SCRIPT)

    def _fixture(self, root: Path) -> None:
        (root / "main.py").write_text(self.MAIN, encoding="utf-8")
        (root / "handler.cgi").write_text(self.CGI, encoding="utf-8")
        (root / "ops.sh").write_text(self.SHELL, encoding="utf-8")
        (root / "notes.md").write_text(self.NOTES, encoding="utf-8")
        (root / "broken.py").write_text(self.BROKEN, encoding="utf-8")
        (root / "alias.py").symlink_to("main.py")
        (root / "user-manual.html").write_text(
            "prelude\n"
            "        <!-- BEGIN GENERATED USER MANUAL FILE CATALOG -->\n"
            "old file rows\n"
            "        <!-- END GENERATED USER MANUAL FILE CATALOG -->\n"
            "between\n"
            "        <!-- BEGIN GENERATED USER MANUAL SCRIPT REFERENCE -->\n"
            "old script rows\n"
            "        <!-- END GENERATED USER MANUAL SCRIPT REFERENCE -->\n"
            "epilogue\n",
            encoding="utf-8",
        )

    def _render_observed(self, root: Path):
        reads = []
        parses = []
        original_read = Path.read_text
        original_parse = self.updater.ast.parse

        def observed_read(path, *args, **kwargs):
            reads.append(Path(path))
            return original_read(path, *args, **kwargs)

        def observed_parse(source, *args, **kwargs):
            parses.append(source)
            return original_parse(source, *args, **kwargs)

        with mock.patch.object(
            self.updater, "repository_inventory", return_value=self.INVENTORY,
        ), mock.patch.object(
            Path, "read_text", observed_read,
        ), mock.patch.object(
            self.updater.ast, "parse", observed_parse,
        ):
            rendered = self.updater.render_manual(root)
        return rendered, reads, parses

    def test_pf2_one_parse_per_python_source_in_one_render(self):
        with tempfile.TemporaryDirectory(prefix="pf2-direct-") as directory:
            root = Path(directory)
            self._fixture(root)
            _rendered, _reads, parses = self._render_observed(root)
            self.assertEqual(1, parses.count(self.MAIN))
            self.assertEqual(1, parses.count(self.CGI))
            self.assertLessEqual(parses.count(self.BROKEN), 1)
            self.assertEqual(0, parses.count(self.SHELL))
            self.assertEqual(0, parses.count(self.NOTES))

    def test_pf2_one_read_per_ordinary_source_and_no_alias_read(self):
        with tempfile.TemporaryDirectory(prefix="pf2-direct-") as directory:
            root = Path(directory)
            self._fixture(root)
            _rendered, reads, _parses = self._render_observed(root)
            for relative in ("main.py", "handler.cgi", "ops.sh", "notes.md", "broken.py"):
                with self.subTest(relative=relative):
                    self.assertEqual(1, reads.count(root / relative))
            self.assertEqual(0, reads.count(root / "alias.py"))
            self.assertEqual(1, reads.count(root / "user-manual.html"))

    def test_pf2_literal_fields_and_legacy_direct_apis(self):
        with tempfile.TemporaryDirectory(prefix="pf2-direct-") as directory:
            root = Path(directory)
            self._fixture(root)
            summary = self.updater.source_summary
            options = self.updater.script_options
            main = self.updater.is_python_main
            self.assertEqual("Launch card。", summary(root / "main.py"))
            self.assertEqual(("--alpha", "-a"), options(root / "main.py"))
            self.assertIs(True, main(root / "main.py"))
            self.assertEqual("CGI endpoint。", summary(root / "handler.cgi"))
            self.assertEqual(("--mode",), options(root / "handler.cgi"))
            self.assertIs(False, main(root / "handler.cgi"))
            self.assertEqual("Manual operator helper。", summary(root / "ops.sh"))
            self.assertEqual(("--dry-run",), options(root / "ops.sh"))
            self.assertEqual("文档：Field Notes。", summary(root / "notes.md"))
            self.assertEqual("Broken syntax note。", summary(root / "broken.py"))
            self.assertEqual((), options(root / "broken.py"))
            self.assertIs(False, main(root / "broken.py"))
            self.assertEqual(
                "相对软链接入口，canonical target 为 main.py。",
                summary(root / "alias.py"),
            )
            self.assertEqual((), options(root / "alias.py"))
            self.assertIs(False, main(root / "alias.py"))
            profile = self.updater.script_profile(root, "main.py")
            self.assertEqual("Launch card。", profile["purpose"])
            self.assertEqual("--alpha, -a", profile["parameters"])
            self.assertEqual("python3 -B main.py --help", profile["example"])
            rendered, _reads, _parses = self._render_observed(root)
            for literal in ("prelude", "between", "epilogue", "Launch card。", "--alpha, -a"):
                with self.subTest(literal=literal):
                    self.assertIn(literal, rendered)
            self.assertIn('data-file-path="alias.py"', rendered)
            self.assertIn('data-script-reference="main.py"', rendered)

    def test_pf2_new_render_sees_rewritten_source_without_cross_call_cache(self):
        with tempfile.TemporaryDirectory(prefix="pf2-direct-") as directory:
            root = Path(directory)
            self._fixture(root)
            before, _reads, _parses = self._render_observed(root)
            self.assertIn("Launch card。", before)
            self.assertIn("--alpha", before)
            changed = self.MAIN.replace("Launch card.", "Updated card.").replace(
                "--alpha", "--beta",
            )
            (root / "main.py").write_text(changed, encoding="utf-8")
            after, _reads, _parses = self._render_observed(root)
            self.assertIn("Updated card。", after)
            self.assertIn("--beta", after)
            self.assertNotIn("Launch card。", after)
            self.assertNotIn("--alpha", after)

    def test_pf2_render_keeps_module_globals_unchanged(self):
        with tempfile.TemporaryDirectory(prefix="pf2-direct-") as directory:
            root = Path(directory)
            self._fixture(root)
            before_keys = set(vars(self.updater))
            before_containers = {
                key: (id(value), copy.deepcopy(value))
                for key, value in vars(self.updater).items()
                if not key.startswith("__") and isinstance(value, (dict, list, set))
            }
            self._render_observed(root)
            self.assertEqual(before_keys, set(vars(self.updater)))
            after_containers = {
                key: (id(value), copy.deepcopy(value))
                for key, value in vars(self.updater).items()
                if not key.startswith("__") and isinstance(value, (dict, list, set))
            }
            self.assertEqual(before_containers, after_containers)


class PF2ReadFailureContracts(unittest.TestCase):
    PURPOSE="属于“HTTP ZTP 仓库根级支持”的 item.py；具体边界由当前文件、已跟踪的上层入口和测试合同共同约束。"

    @classmethod
    def setUpClass(cls):
        cls.updater=load_path("update_user_manual_pf2_errors", USER_MANUAL_SCRIPT)

    def _seed(self, root, invalid_utf8):
        (root/"user-manual.html").write_text(
            "before\n"
            "        <!-- BEGIN GENERATED USER MANUAL FILE CATALOG -->\n"
            "old files\n"
            "        <!-- END GENERATED USER MANUAL FILE CATALOG -->\n"
            "middle\n"
            "        <!-- BEGIN GENERATED USER MANUAL SCRIPT REFERENCE -->\n"
            "old scripts\n"
            "        <!-- END GENERATED USER MANUAL SCRIPT REFERENCE -->\n"
            "after\n",encoding="utf-8")
        if invalid_utf8:
            (root/"item.py").write_bytes(b"\xff")

    def _render_failure_and_recovery(self, invalid_utf8):
        with tempfile.TemporaryDirectory(prefix="pf2-error-") as directory:
            root=Path(directory)
            self._seed(root,invalid_utf8)
            seen=[]
            original=Path.read_text
            def observed(path,*args,**kwargs):
                seen.append(Path(path))
                return original(path,*args,**kwargs)
            with mock.patch.object(self.updater,"repository_inventory",return_value=("item.py",)),mock.patch.object(Path,"read_text",observed):
                rendered=self.updater.render_manual(root)
            self.assertIn(self.PURPOSE,rendered)
            self.assertIn('data-file-path="item.py"',rendered)
            self.assertIn('data-script-reference="item.py"',rendered)
            self.assertEqual(1,seen.count(root/"item.py"))
            self.assertEqual(1,seen.count(root/"user-manual.html"))
            (root/"item.py").write_text('"""Recovered title."""\n',encoding="utf-8")
            with mock.patch.object(self.updater,"repository_inventory",return_value=("item.py",)):
                recovered=self.updater.render_manual(root)
            self.assertIn("Recovered title。",recovered)
            self.assertNotIn(self.PURPOSE,recovered)

    def _legacy_failure(self,invalid_utf8):
        with tempfile.TemporaryDirectory(prefix="pf2-legacy-error-") as directory:
            root=Path(directory)
            self._seed(root,invalid_utf8)
            path=root/"item.py"
            self.assertIsNone(self.updater.source_summary(path))
            self.assertEqual((),self.updater.script_options(path))
            self.assertIs(False,self.updater.is_python_main(path))
            profile=self.updater.script_profile(root,"item.py")
            self.assertEqual(self.PURPOSE,profile["purpose"])
            self.assertEqual("该入口没有可静态提取的长选项；以文件头、所属 README 和实际 --help 为准。",profile["parameters"])
            self.assertEqual("python3 -B -m py_compile item.py  # 仅语法验证；实际运行由上层流程负责",profile["example"])

    def test_missing_source_one_render_fallback_and_next_render_recovery(self):
        self._render_failure_and_recovery(False)

    def test_invalid_utf8_one_render_fallback_and_next_render_recovery(self):
        self._render_failure_and_recovery(True)

    def test_missing_source_legacy_default_apis_keep_fallbacks(self):
        self._legacy_failure(False)

    def test_invalid_utf8_legacy_default_apis_keep_fallbacks(self):
        self._legacy_failure(True)


class ManualPF2CurrentCliWorkflowTests(unittest.TestCase):
    """Real current updater CLIs; literal documents, never renderer-made oracles."""

    INVENTORY = (
        "README.md", "module/README.md", "tools/login_path.py", "tools/project_contract.py",
        "tools/project_pointer.py",
        "tools/update-root-readme.py", "tools/update-user-manual.py",
        "user-manual.html",
    )
    README = (
        "# Mini source reference\n\n"
        "This is a private documentation fixture, not a deployment guide.\n\n"
        "<!-- BEGIN GENERATED DOCUMENTATION CATALOG -->\n\n"
        "此表由 `tools/update-root-readme.py` 生成；源 README 保持在所属模块，"
        "这里仅保留去重后的入口。历史 issue 详情由各自索引导航，"
        "不在根文档重复展开。\n\n"
        "| 分类 | 文档 | 兼容别名 |\n"
        "|---|---|---|\n"
        "| `其他` | [Module title](module/README.md) | — |\n"
        "<!-- END GENERATED DOCUMENTATION CATALOG -->\n\n"
        "Fixture footer sentinel.\n\n"
    )
    STALE_MANUAL = (
        "<!doctype html>\n<html><body>\n"
        "<p>Unowned manual prelude sentinel.</p>\n"
        "        <!-- BEGIN GENERATED USER MANUAL FILE CATALOG -->\n"
        "<p>Independently stale file catalog sentinel.</p>\n"
        "        <!-- END GENERATED USER MANUAL FILE CATALOG -->\n"
        "<p>Unowned middle sentinel.</p>\n"
        "        <!-- BEGIN GENERATED USER MANUAL SCRIPT REFERENCE -->\n"
        "<p>Independently stale script reference sentinel.</p>\n"
        "        <!-- END GENERATED USER MANUAL SCRIPT REFERENCE -->\n"
        "<p>Unowned manual footer sentinel.</p>\n</body></html>\n"
    )

    def _environment(self, root):
        return {
            "HOME": str(root), "PATH": "/usr/bin:/bin", "LANG": "C", "LC_ALL": "C",
            "TMPDIR": str(root / "fixture-tmp"),
            "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_TERMINAL_PROMPT": "0",
        }

    def _git(self, root, *arguments):
        return subprocess.run(
            ["/usr/bin/git", "-c", "core.hooksPath=/dev/null", "-C", str(root), *arguments],
            env=self._environment(root), stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=10.0, check=True,
        ).stdout

    def _fixture(self, root):
        (root / "fixture-tmp").mkdir(mode=0o700)
        for relative in self.INVENTORY:
            leaf = root / relative
            leaf.parent.mkdir(parents=True, exist_ok=True)
            if relative.startswith("tools/"):
                source = ROOT / relative
                self.assertFalse(source.is_symlink())
                leaf.write_bytes(source.read_bytes())
                leaf.chmod(stat.S_IMODE(source.stat().st_mode))
            elif relative == "README.md":
                leaf.write_text(self.README, encoding="utf-8")
            elif relative == "module/README.md":
                leaf.write_text(
                    "# Module title\n\nUNIQUE_BODY_THAT_MUST_NOT_BE_EMBEDDED\n",
                    encoding="utf-8",
                )
            else:
                leaf.write_text(self.STALE_MANUAL, encoding="utf-8")
        self._git(root, "init", "-q")
        self._git(root, "add", "--", *self.INVENTORY)
        tracked = self._git(root, "ls-files", "--cached", "-z").decode().split("\0")
        self.assertEqual(list(self.INVENTORY), [name for name in tracked if name])

    def _check_pair(self, root, expected):
        import yaml
        before = {relative: (root / relative).read_bytes() for relative in self.INVENTORY}
        index = (root / ".git/index").read_bytes()
        # -s hides the user site-packages; on the formal CLT interpreter PyYAML
        # (needed by tools/project_contract.py) is installed only there, so the
        # child gets exactly that dependency directory as a declared PYTHONPATH.
        environment = {
            **self._environment(root),
            "PYTHONPATH": str(Path(yaml.__file__).resolve().parents[1]),
        }
        for script, code, message in expected:
            with self.subTest(script=script, expected_exit=code):
                result = subprocess.run(
                    # Keep the real CLI's sibling-import path; -I removes it.
                    # HOME/PATH/Git configuration are private and fixed above.
                    [sys.executable, "-s", "-B", str(root / "tools" / script), "--check"],
                    cwd=root, env=environment, stdin=subprocess.DEVNULL,
                    stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=30.0,
                )
                self.assertEqual(code, result.returncode, result.stdout + result.stderr)
                self.assertIn(message, result.stdout)
                self.assertEqual(b"", result.stderr)
                self.assertEqual(before, {
                    relative: (root / relative).read_bytes() for relative in self.INVENTORY
                })
                self.assertEqual(index, (root / ".git/index").read_bytes())
                self.assertFalse((root / "test_cases/script_test_approved_hashes.json").exists())

    def test_current_two_script_check_accepts_literal_readme_and_rejects_stale_manual(self):
        with tempfile.TemporaryDirectory(prefix="pf2-current-cli-") as directory:
            root = Path(directory)
            self._fixture(root)
            self._check_pair(root, (
                ("update-root-readme.py", 0, b"README catalog is current"),
                ("update-user-manual.py", 1, b"user-manual.html is stale"),
            ))

    def test_current_two_script_check_rejects_stale_inputs_without_rewriting_documents(self):
        with tempfile.TemporaryDirectory(prefix="pf2-current-cli-stale-") as directory:
            root = Path(directory)
            self._fixture(root)
            (root / "module/README.md").write_text(
                "# Changed module title\n\nNEW_BODY_MUST_NOT_BE_EMBEDDED\n", encoding="utf-8",
            )
            self._check_pair(root, (
                ("update-root-readme.py", 1, b"README catalog is stale"),
                ("update-user-manual.py", 1, b"user-manual.html is stale"),
            ))

    def test_current_manual_cli_documents_libraries_and_checks_from_another_directory(self):
        with tempfile.TemporaryDirectory(prefix="v314-library-manual-cli-") as directory:
            space = Path(directory)
            root = space / "repository"
            root.mkdir()
            elsewhere = space / "another-working-directory"
            elsewhere.mkdir()
            self._fixture(root)
            before = {relative: (root / relative).read_bytes()
                      for relative in self.INVENTORY if relative != "user-manual.html"}
            index = (root / ".git/index").read_bytes()
            generated = subprocess.run(
                [sys.executable, "-s", "-B", str(root / "tools/update-user-manual.py")],
                cwd=root, env=self._environment(root), stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=30.0,
            )
            self.assertEqual(0, generated.returncode, generated.stdout + generated.stderr)
            self.assertIn(b"updated user-manual.html", generated.stdout)
            self.assertEqual(b"", generated.stderr)
            manual = (root / "user-manual.html").read_bytes()
            checked = subprocess.run(
                [sys.executable, "-s", "-B", str(root / "tools/update-user-manual.py"), "--check"],
                cwd=elsewhere, env=self._environment(root), stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=30.0,
            )
            self.assertEqual(0, checked.returncode, checked.stdout + checked.stderr)
            self.assertIn(b"user-manual.html exhaustive catalog is current", checked.stdout)
            self.assertEqual(b"", checked.stderr)
            self.assertEqual(manual, (root / "user-manual.html").read_bytes())
            self.assertEqual(before, {relative: (root / relative).read_bytes() for relative in before})
            self.assertEqual(index, (root / ".git/index").read_bytes())
            self.assertFalse((root / "test_cases/script_test_approved_hashes.json").exists())
            self._check_pair(root, (
                ("update-root-readme.py", 0, b"README catalog is current"),
                ("update-user-manual.py", 0, b"user-manual.html exhaustive catalog is current"),
            ))
            for relative in ("tools/login_path.py", "tools/project_pointer.py"):
                with self.subTest(library=relative):
                    entries = re.findall(
                        rf'<details[^>]*data-script-reference="{re.escape(relative)}"[^>]*>'
                        r'(.*?)</details>', manual.decode("utf-8"), flags=re.DOTALL,
                    )
                    self.assertEqual(1, len(entries), relative)
                    body = html.unescape(" ".join(re.sub(r"<[^>]+>", " ", entries[0]).split()))
                    self.assertIn("是否直接运行： 否；这是共享库/安全边界", body)
                    self.assertIn(f"由上层 Python 模块导入 {relative} 中的公开函数/类", body)
                    self.assertIn("无受支持的独立 CLI", body)
                    self.assertNotIn(f"python3 -B {relative}", body)


class Version314DocumentationTests(unittest.TestCase):
    """Independent closeout expectations from approved v3.1.4 and owner Q060/Q062."""

    def test_upgrade_v2_documents_its_distinct_input_runtime_and_route_contract(self):
        text = (ROOT / "infiniband/bringup/xdr-upgrade/README.md").read_text(encoding="utf-8")
        current = text.split("## 当前入口：", 1)[0]
        # v3.1.9 A6 (guide WP-4 :266 「README 只留 v2」): "v1 仍是默认" left the expectations when v1 retired.
        for expected in (
            "~/.venvs/http/ibsw-upgrade", "~/.venv-upgrade",
            "--inventory-checked", "[RUN] evidence:", "OS_PACKAGE_ROUTE_UNAVAILABLE",
            "[LOCK] WARN", "INPUT_CHANGED", "ALREADY_RUNNING", "canary-routes.jsonl",
            "VERIFIED", "AT_TARGET", "CSV", "O_APPEND", "fsync",
        ):
            with self.subTest(expected=expected):
                self.assertTrue(expected in current, "v2 README missing " + expected)
        self.assertFalse("输入、凭据、金丝雀规则、预检和验证标准与 `upgrade.py` 相同" in current,
                         "v2 README must not claim all v1 inputs and canary rules are identical")
        self.assertIn("真实设备验收 NOT RUN", current)

    def test_initial_and_manual_explain_separate_environment_and_business_channels(self):
        readme = (ROOT / "infiniband/bringup/xdr-initial-setup/README.md").read_text(encoding="utf-8")
        manual = html.unescape((ROOT / "user-manual.html").read_text(encoding="utf-8"))
        for name, text in (("README", readme), ("manual", manual)):
            with self.subTest(document=name):
                for expected in ("独立环境管道", "argv", "credentials_fd", "128", "PAM", "NOT RUN"):
                    self.assertTrue(expected in text, name + " missing " + expected)
                self.assertFalse("本版不改这一点" in text, name + " retains the superseded argv limitation")
                self.assertFalse("环境变量以「名字=值」写在" in text, name + " still describes values in argv")
        self.assertIn("HTTP_ZTP_ROOT_PARENT", readme)
        self.assertIn("NVOS_INITIAL_PASSWORD", readme)

    def test_design_does_not_claim_the_canceled_icmp_measurement_or_code_tree_output(self):
        text = (ROOT / "infiniband/bringup/xdr-upgrade/DESIGN.md").read_text(encoding="utf-8")
        self.assertFalse("ICMP 已确认全部放通" in text, "ICMP owner assumption is not a measurement")
        for expected in ("默认现场可 ping", "额外最小实测已取消", "当前激活项目", "[RUN] evidence:",
                         "ALREADY_RUNNING", "canary-routes.jsonl", "Family.segments", "VERIFIED"):
            with self.subTest(expected=expected):
                self.assertTrue(expected in text, "v2 design missing " + expected)

    def test_new_field_cards_remain_open_and_do_not_turn_local_models_into_site_proof(self):
        text = (ROOT / "test_cases/REAL_ENVIRONMENT.md").read_text(encoding="utf-8")
        cards = (
            "TC-REAL-I004-HOSTKEY-REFRESH-001",
            "TC-REAL-I013-JUMP-MULTIPLEX-001",
            "TC-REAL-I013-JUMP-BLOCKED-001",
            "TC-REAL-I013-IPV4-READINESS-001",
            "TC-REAL-IBSW-UPGRADE-CANARY-ROUTES-001",
        )
        for case_id in cards:
            with self.subTest(case_id=case_id):
                match = re.search(r"^## " + re.escape(case_id) + r"[^\n]*\n(.*?)(?=^## |\Z)", text, re.M | re.S)
                self.assertIsNotNone(match, case_id)
                first_line = next(line for line in match.group(1).splitlines() if line.strip())
                self.assertIn("状态 **OPEN / NOT RUN**", first_line)
                for expected in ("前置", "步骤", "预期", "证据", "清理", "风险", "OPEN", "NOT RUN"):
                    self.assertIn(expected, match.group(1))

    def test_readiness_wait_totals_are_conditional_on_network_change_and_nine_attempts(self):
        for relative in ("infiniband/bringup/xdr-initial-setup/README.md", "user-manual.html", "test_cases/REAL_ENVIRONMENT.md"):
            with self.subTest(document=relative):
                text = (ROOT / relative).read_text(encoding="utf-8")
                self.assertTrue("有改动95秒、无改动80秒" in text, "conditional nine-attempt waits missing in " + relative)
                self.assertTrue("提前就绪" in text, "early readiness must not imply all waits occurred in " + relative)

    def test_intro_readiness_summary_agrees_with_the_current_nine_attempt_policy(self):
        text = (ROOT / "infiniband/bringup/xdr-initial-setup/README.md").read_text(encoding="utf-8")
        line = next(line for line in text.splitlines() if "**IPv4 就绪**" in line)
        self.assertRegex(line, r"最多\s*9\s*次")
        for expected in ("Network", "15", "10"):
            self.assertIn(expected, line)


class Version315D7DocumentationTests(unittest.TestCase):
    """Operator-facing D7 contract from the approved v3.1.5 guidance."""

    def test_initial_setup_replace_contract_in_readme_manual_and_template(self):
        readme = (ROOT / "infiniband/bringup/xdr-initial-setup/README.md").read_text(encoding="utf-8")
        _, _, usage = readme.partition("## 使用方法")
        self.assertTrue(usage)
        parser = _ManualParser()
        parser.feed((ROOT / "user-manual.html").read_text(encoding="utf-8"))
        headings = [node for node in parser.root.walk()
                    if node.tag == "h3" and node.attrs.get("id") == "v2-initial-setup"]
        self.assertEqual(1, len(headings))
        manual = headings[0].parent
        self.assertIn("callout", manual.attrs.get("class", "").split())
        readme_body = readme.partition("## 安全规则")[0].replace(chr(96), "")
        documentation = (
            ("README", readme_body, re.split(r"\n\s*\n", readme_body)),
            ("manual", manual.text(), [node.text() for node in manual.children if node.tag == "p"]),
        )
        for name, body, paragraphs in documentation:
            for phrase in (
                "YAML_MISSING_OR_INVALID", "不回退到 patch", "verdict", "file", "sha256", "reason",
                "writes_attempted", "verified_complete", "FAILED_DETACHED", "FAILED_DETACH_FAILED",
                "不自动重放", "仅 patch", "不写设备配置",
            ):
                with self.subTest(document=name, phrase=phrase):
                    self.assertIn(phrase, body)
            for contract, expected in (
                ("mode selection", ("默认", "--config-mode patch", "--config-mode replace", "管理服务器")),
                ("per-target preview", ("--plan", "只读", "逐台", "整份替换（会清掉 yaml 以外的配置）")),
                ("read-only replace result", ("只读", "replace", "WOULD_REPLACE", "CHECK_ONLY",
                                              "INCOMPLETE", "退出码 2", "不写设备配置")),
                ("release provenance", ("--project-dir", "<脚本目录>/latest_yaml", "99-output-ib_nvl/latest",
                                        ".published-complete", "release-manifest.json", "current-release.json")),
            ):
                with self.subTest(document=name, contract=contract):
                    self.assertTrue(any(all(part in paragraph for part in expected)
                                        for paragraph in paragraphs), expected)
            with self.subTest(document=name, contract="device stage order"):
                self.assertRegex(body, r"核对身份\s*→\s*备份\s*→\s*关闭并核对 ZTP\s*→\s*整份替换"
                                       r"\s*→\s*应用并保存[^→]*核对完成回执[^→]*→\s*补回缺项\s*→\s*再核对 ZTP"
                                       r"\s*→\s*公钥\s*→\s*IPv4 就绪")
        template = (ROOT / "DAY0-Prepare/template/README.txt").read_text(encoding="utf-8")
        alias = ("infiniband/bringup/xdr-initial-setup/latest_yaml"
                 " -----> ztp/config/nvos/latest_yaml")
        rows = [line.strip() for line in template.splitlines()]
        self.assertEqual(1, rows.count(alias))
        nvos_links = template.split(alias, 1)[1].split("99-output-dhcp/", 1)[0]
        self.assertIn("由 setup 创建", nvos_links)
        self.assertIn("由 ZTP 发布器维护", nvos_links)


class Version315OperatorDocumentationRecoveryTests(unittest.TestCase):
    """r757 WP-1, WP-3, WP-6/7 and C4 operator facts; only authored sections count."""

    def initial_docs(self):
        from html import unescape

        readme = (ROOT / "infiniband/bringup/xdr-initial-setup/README.md").read_text(encoding="utf-8")
        parser = _ManualParser()
        source = (ROOT / "user-manual.html").read_text(encoding="utf-8")
        parser.feed(source)
        (heading,) = [node for node in parser.root.walk()
                      if node.tag == "h3" and node.attrs.get("id") == "v2-initial-setup"]
        self.assertIn("callout", heading.parent.attrs.get("class", "").split())
        (_, body), = re.findall(r'(<h3 id="v2-initial-setup"[^>]*>)(.*?)(?=<h3 id=)', source, re.S)
        ordered = " ".join(unescape(re.sub(r"<[^>]+>", " ", body)).split())
        return readme.replace(chr(96), ""), ordered, parser.root

    def test_ib_input_rejects_bad_required_fields_but_not_absent_optional_gateway(self):
        readme, _, _ = self.initial_docs()
        for expected in (
            "eth0_ip、第一组 netmask 和 eth0_gw 是每台 IB 必填",
            "eth1 可选", "未填写网关时只配置地址", "无效的 eth1 项只记非阻断提示",
            "不是唯一或合法的全局主机名时拒绝", "只有类型以 jump 结尾才是跳板候选",
            "没有邻居条目不预先阻断",
        ):
            with self.subTest(contract=expected):
                self.assertIn(expected, readme)

    def test_route_and_leaf_cache_contract_is_visible_in_both_documents(self):
        readme, manual, _ = self.initial_docs()
        for name, text in (("README", readme), ("manual", manual)):
            for expected in ("按 EUI-64", "只有符合重试条件的网络失败才改试 CSV IPv4",
                             "版本 6", "同目录", "hostname_ranges.py", "device_identity.py", "login_path.py",
                             "没有 P2P 管理连线本身不算失败"):
                with self.subTest(document=name, contract=expected):
                    self.assertIn(expected, text)

    def test_default_patch_selection_and_readonly_result_are_documented_in_both(self):
        readme, manual, _ = self.initial_docs()
        for name, text in (("README", readme), ("manual", manual)):
            for expected in ("--force 与默认相同", "真实冲突在写入前拒绝该台",
                             "--devices", "records", "selection.unmapped",
                             "有公钥时只读核对一次", "无公钥不读取",
                             "不回传 authorized_keys", "不写设备配置"):
                with self.subTest(document=name, contract=expected):
                    self.assertIn(expected, text)

    def test_manual_monitor_status_preserves_raw_health_and_inventory_boundary(self):
        _, _, root = self.initial_docs()
        status = [node.text() for node in root.walk() if node.tag == "li"
                  and "Switch Status" in node.text() and "Effective-Error" in node.text()]
        self.assertEqual(1, len(status))
        for expected in ("QP1 Receive / Transmit", "NOT OK", "标签不改变原始健康",
                         "NVLink 仍受当前清单过滤", "Actual FW"):
            with self.subTest(contract=expected):
                self.assertIn(expected, status[0])


if __name__ == "__main__":
    unittest.main()
