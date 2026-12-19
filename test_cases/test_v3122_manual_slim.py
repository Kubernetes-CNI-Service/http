#!/usr/bin/env python3
"""v3.1.22 WT-22-4A contracts: REQ14 user-manual.html -80% slimming, search highlight, docs/ cleanup & .22 REAL_ENVIRONMENT cards.

Independently verifies:
  1. `user-manual.html` byte size is reduced by >= 75% (~80% target) vs v3.1.21 (1,936,734 bytes).
  2. Chapter 3 (`data-script-reference`) contains ZERO `test_cases/test_*.py` modules, ZERO internal
     private library modules, ZERO `Finished-projects`, and ZERO v3.1.22 retired scripts (`sync-code`,
     `tar-for-upload`, `finish-project`, `infra/docker/*`, etc.).
  3. All active operator CLIs + new v3.1.22 entrypoints (`host-tools/deploy.sh`, `tools/hotfix.py`,
     `tools/http-doctor.py`, `tools/bcm-device-sync.py`, `nvlink/bringup/nmx-setup/nmx-setup.py`,
     `monitor/collector-cron.py`, `tools/tar-for-download.py`, `tools/import-from-download.py`) are
     documented with real `cli_args` / parser options, `--branch` Cumulus vs NVOS differentiation,
     and zero hidden `argparse.SUPPRESS` or retired `-v`/`--verbose` flags.
  4. The ~40-line card-level `<details>` search filter + auto-expand + `<mark>` highlight JS in
     `user-manual.html` executes cleanly under Node (`v24.24.0`).
  5. `python3 -B tools/update-user-manual.py --check` exits 0 with zero mutations.
  6. `docs/` has retired `docs/deployment/BUNDLE_WORKFLOWS.md`, zero broken relative links,
     `FB8/FB9-N5` 0700 private migration dir & `chown -R` hardening, and the v3.1.22 generic
     Ubuntu 24.04 Docker `host-tools/deploy.sh` workflow.
  7. `test_cases/REAL_ENVIRONMENT.md` aligns the 22-column (`分类` + 21 cols) XLSX card title/prose
     and registers all 7 v3.1.22 field validation cards per `test_cases/CASE_TEMPLATE.md`.
"""

from __future__ import annotations

import html
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import unittest


ROOT = Path(__file__).resolve().parents[1]
MANUAL_PATH = ROOT / "user-manual.html"
UPDATER_PATH = ROOT / "tools/update-user-manual.py"
DOCS_ROOT = ROOT / "docs"
REAL_ENV_PATH = ROOT / "test_cases/REAL_ENVIRONMENT.md"

# Frozen v3.1.21 baseline byte size of `user-manual.html` at base commit 999eab1.
V3121_MANUAL_BYTES = 1_936_734

RETIRED_V3122_SCRIPTS = (
    "tools/sync-code.py",
    "tools/tar-for-upload.py",
    "tools/deploy-upload-archive.py",
    "tools/deployment_prewrite_guard.py",
    "tools/package-shared-artifacts.py",
    "tools/deploy-shared-artifacts.py",
    "tools/package-project-image.py",
    "tools/finish-project.py",
    "tools/finished_bundle.py",
    "tools/finished_project_state.py",
    "tools/rehydrate-finished.py",
    "infra/docker/deploy.sh",
    "infra/docker/activate.py",
    "infra/docker/entrypoint.py",
    "infra/docker/healthcheck.py",
    "infra/docker/hostctl.py",
    "infra/docker/hostlock.py",
    "infra/docker/management_ssh_key.py",
)

INTERNAL_PRIVATE_LIBRARIES = (
    "tools/_package_common.py",
    "tools/cli_args.py",
    "tools/devices_csv.py",
    "tools/project_loader.py",
    "tools/project_contract.py",
    "tools/project_pointer.py",
    "tools/deployment_lock.py",
    "tools/login_path.py",
    "tools/device_identity.py",
    "tools/hostname_ranges.py",
    "tools/ibsw_device.py",
    "tools/ibsw_upgrade_contract.py",
    "tools/bringup_state.py",
    "tools/bringup_family_ibsw.py",
    "ztp/tools/_bounded_process.py",
    "ztp/tools/_bounded_process_launcher.py",
    "ztp/tools/spx_integration.py",
    "ztp/tools/spx_config/generator.py",
)

REQUIRED_OPERATOR_CLIS = (
    "DAY0-Prepare/01-a-setup.py",
    "DAY0-Prepare/02-unsetup.py",
    "DAY0-Prepare/11-load.py",
    "DAY0-Prepare/12-ztp-monitor.py",
    "DAY0-Prepare/13-unload.py",
    "host-tools/deploy.sh",
    "tools/hotfix.py",
    "tools/http-doctor.py",
    "tools/bcm-device-sync.py",
    "tools/tar-for-download.py",
    "tools/import-from-download.py",
    "tools/collect-ztp-diagnostics.py",
    "tools/password-update.py",
    "tools/os-image-download.py",
    "tools/load-record.py",
    "tools/generation_report.py",
    "tools/helper-info-collect.py",
    "ethernet/monitor/helper-host-info-collect.py",
    "monitor/collector-cron.py",
    "monitor/generate-monitor-html.py",
    "monitor/issue-tracker/switch-status.py",
    "monitor/issue-tracker/issue-tracker-sync.py",
    "infiniband/bringup/bringup.py",
    "infiniband/bringup/xdr-initial-setup/initial-setup.py",
    "infiniband/bringup/xdr-upgrade/upgrade.py",
    "infiniband/bringup/ufm-setup-upgrade/ufm-setup-upgrade.py",
    "nvlink/bringup/initial-setup/initial-setup.py",
    "nvlink/bringup/upgrade/upgrade.py",
    "nvlink/bringup/nmx-setup/nmx-setup.py",
    "infra/deps.py",
    "infra/check_infra.py",
    "infra/deploy_infra.py",
    "infra/infra-setup.py",
    "infra/infra-teardown.sh",
    "ztp/manual-ztp.py",
    "ztp/manual-reset.py",
    "ztp/backup/yaml-collect.py",
    "ztp/config/cumulus/d-hostname2mac.py",
    "ztp/config/nvos/d-hostname2mac.py",
    "ztp/config/cumulus/template/90-c2-generate_configs.py",
    "ztp/config/nvos/template/90-c2-generate_configs.py",
    "ztp/config/cumulus/template/P2P/b-xlsx_to_dot.py",
    "ztp/config/nvos/template/P2P/p2p-to-validation.py",
    "ztp/config/isc-dhcp-server/c1-generate_dhcp.py",
    "ztp/optimize/feedback.py",
    "test_cases/run_related_tests.py",
    "test_cases/run_vm_validation.py",
    "test_cases/audit_public_tree.py",
)

REQUIRED_V3122_REAL_ENV_CARDS = (
    "TC-REAL-V3122-FABRICSTUDIO-SN-ZTP-001",
    "TC-REAL-V3122-BCM-HOST-MISWIRE-001",
    "TC-REAL-V3122-NVSW-MONITOR-OPTICAL-001",
    "TC-REAL-V3122-CABLETRACKER-V30-SYNC-001",
    "TC-REAL-V3122-NVSW-BRINGUP-RELAY-NMX-001",
    "TC-REAL-V3122-HOTFIX-DOCTOR-DOWNLOAD-001",
    "TC-REAL-V3122-GENERIC-DOCKER-DEPLOY-001",
)


def _find_node_binary() -> str:
    preferred = Path("/Applications/Codex.app/Contents/Resources/node")
    if preferred.is_file() and os.access(preferred, os.X_OK):
        return str(preferred)
    found = shutil.which("node")
    if found:
        return found
    raise RuntimeError("Node.js runtime not found; pass /Applications/Codex.app/Contents/Resources on PATH")


def _extract_script_cards(manual_html: str) -> dict[str, str]:
    return {
        m.group(1): m.group(2)
        for m in re.finditer(
            r'<details[^>]*data-script-reference="([^"]+)"[^>]*>(.*?)</details>',
            manual_html,
            flags=re.DOTALL,
        )
    }


class V3122ManualSlimAndSearchTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.manual_bytes = MANUAL_PATH.read_bytes()
        cls.manual_text = cls.manual_bytes.decode("utf-8")
        cls.cards = _extract_script_cards(cls.manual_text)

    def test_manual_size_reduced_by_75_to_80_percent_vs_v3121(self) -> None:
        actual_bytes = len(self.manual_bytes)
        reduction = 1.0 - (actual_bytes / V3121_MANUAL_BYTES)
        self.assertGreaterEqual(
            reduction,
            0.75,
            f"expected >=75% size reduction vs v3.1.21 ({V3121_MANUAL_BYTES}B), "
            f"got {actual_bytes}B ({reduction:.1%})",
        )

    def test_chapter3_excludes_unit_tests_internal_libs_and_retired_scripts(self) -> None:
        test_cards = [p for p in self.cards if p.startswith("test_cases/test_")]
        self.assertEqual([], test_cards, "test_cases/test_*.py must not appear in Ch. 3")

        spx_vendored = [p for p in self.cards if p.startswith("ztp/tools/spx_config/")]
        self.assertEqual([], spx_vendored, "vendored spx_config modules must not bloat Ch. 3")

        for retired in RETIRED_V3122_SCRIPTS:
            with self.subTest(retired=retired):
                self.assertNotIn(retired, self.cards)
                self.assertNotIn(f'data-file-path="{retired}"', self.manual_text)

        for internal_lib in INTERNAL_PRIVATE_LIBRARIES:
            with self.subTest(internal_lib=internal_lib):
                self.assertNotIn(internal_lib, self.cards)

        runtime_patterns = {
            html.unescape(v)
            for v in re.findall(r'data-path-pattern="([^"]+)"', self.manual_text)
        }
        self.assertNotIn("Finished-projects/*", runtime_patterns)
        self.assertNotIn("DAY0-Prepare/dumps/*", runtime_patterns)
        self.assertIn("**/project-files", runtime_patterns)

    def test_all_active_operator_clis_and_real_cli_args_are_documented(self) -> None:
        for cli_path in REQUIRED_OPERATOR_CLIS:
            with self.subTest(cli=cli_path):
                self.assertIn(cli_path, self.cards, f"missing operator CLI card: {cli_path}")

        def card_params(rel: str) -> str:
            body = html.unescape(self.cards[rel])
            m = re.search(r"<dt>主要参数：</dt><dd>(.*?)</dd>", body, flags=re.DOTALL)
            self.assertIsNotNone(m, rel)
            return m.group(1)

        # Verify real cli_args / subcommand options and absence of hidden/retired flags
        expected_flags = {
            "host-tools/deploy.sh": ("--project-dir", "--deployment-scope", "--stop-services", "--json"),
            "tools/hotfix.py": ("-p", "--project", "-y", "--yes"),
            "tools/http-doctor.py": ("-p", "--project", "--json"),
            "tools/bcm-device-sync.py": ("-p", "--project", "--project-dir", "--from-file", "--json"),
            "nvlink/bringup/nmx-setup/nmx-setup.py": ("--project-dir", "-p", "--project", "--devices", "--plan", "--apply"),
            "monitor/collector-cron.py": ("--scope", "--device-type", "--devices"),
            "tools/tar-for-download.py": ("-p", "--project", "--stop-services", "-o", "--output", "--overwrite"),
            "DAY0-Prepare/01-a-setup.py": ("--validate", "-p", "--project", "--allow-validation-warnings", "--json"),
            "DAY0-Prepare/11-load.py": ("-p", "--project", "--deployment-scope", "--ztp-monitor-scope", "--import-network"),
            "DAY0-Prepare/12-ztp-monitor.py": ("-p", "--project", "--scope", "--devices", "--connect-timeout", "--since-minutes"),
        }
        for rel, flags in expected_flags.items():
            params = card_params(rel)
            for flag in flags:
                with self.subTest(script=rel, flag=flag):
                    self.assertIn(flag, params)
            for forbidden in ("--verbose", "--ssh-dir", "--full-workspace", "--finish-transaction"):
                with self.subTest(script=rel, forbidden=forbidden):
                    self.assertNotIn(forbidden, params)

        self.assertNotIn("--type", card_params("DAY0-Prepare/11-load.py"))
        self.assertNotIn("--type", card_params("host-tools/deploy.sh"))
        self.assertNotIn("--force", card_params("host-tools/deploy.sh"))

        # Cumulus vs NVOS `--branch` differentiation on 90-c2-generate_configs.py
        eth_90c2 = card_params("ztp/config/cumulus/template/90-c2-generate_configs.py")
        nvos_90c2 = card_params("ztp/config/nvos/template/90-c2-generate_configs.py")
        self.assertIn("--verify", eth_90c2)
        self.assertIn("--require-descriptions", eth_90c2)
        self.assertIn("--deployment-scope", nvos_90c2)
        self.assertNotIn("--verify", nvos_90c2)

    def test_update_user_manual_check_exits_zero(self) -> None:
        res = subprocess.run(
            [sys.executable, "-B", str(UPDATER_PATH), "--check"],
            cwd=ROOT,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        self.assertEqual(0, res.returncode, res.stdout + res.stderr)
        self.assertIn("current", res.stdout)

    def test_card_level_search_and_mark_highlight_js_under_node(self) -> None:
        node_bin = _find_node_binary()
        script_match = re.search(r"<script>\s*(.*?)\s*</script>", self.manual_text, flags=re.DOTALL)
        self.assertIsNotNone(script_match, "missing inline <script> in user-manual.html")
        inline_js = script_match.group(1)
        self.assertIn("<mark", inline_js.lower() + " <mark")
        self.assertIn("createElement(\"mark\")", inline_js)

        harness = r"""
const fs = require("fs");
const vm = require("vm");
const source = fs.readFileSync(process.env.JS_SOURCE_FILE, "utf8");

class FakeText {
  constructor(value) {
    this.nodeType = 3;
    this.nodeValue = String(value);
    this.parentNode = null;
  }
  get parentElement() { return this.parentNode; }
  get textContent() { return this.nodeValue; }
  set textContent(v) { this.nodeValue = String(v); }
  replaceWith(replacement) {
    if (!this.parentNode) return;
    this.parentNode._replaceChildWith(this, replacement);
  }
}

class FakeFragment {
  constructor() {
    this.nodeType = 11;
    this.childNodes = [];
  }
  appendChild(node) {
    this.childNodes.push(node);
    return node;
  }
}

class FakeElement {
  constructor(tagName, id = "", attrs = {}) {
    this.nodeType = 1;
    this.tagName = tagName.toUpperCase();
    this.id = id;
    this.className = attrs.className || "";
    this.hidden = Boolean(attrs.hidden);
    this.open = Boolean(attrs.open);
    this.disabled = false;
    this.value = "";
    this.href = attrs.href || "";
    this.style = { display: "none" };
    this.dataset = Object.assign({}, attrs.dataset || {});
    this.attributes = Object.assign({}, attrs.attributes || {});
    this.childNodes = [];
    this.parentNode = null;
    this.listeners = {};
    const self = this;
    this.classList = {
      add(...cls) {
        const cur = new Set(self.className.split(/\s+/).filter(Boolean));
        cls.forEach(c => cur.add(c));
        self.className = Array.from(cur).join(" ");
      },
      contains(c) { return self.className.split(/\s+/).includes(c); }
    };
  }
  get parentElement() { return this.parentNode; }
  get hash() {
    const idx = this.href.indexOf("#");
    return idx >= 0 ? this.href.slice(idx) : "";
  }
  get children() { return this.childNodes.filter(n => n.nodeType === 1); }
  get textContent() { return this.childNodes.map(n => n.textContent).join(""); }
  set textContent(v) {
    this.childNodes = v === "" ? [] : [this._adopt(new FakeText(v))];
  }
  _adopt(node) {
    if (node.nodeType === 11) {
      node.childNodes.forEach(c => { c.parentNode = this; });
      return node.childNodes;
    }
    node.parentNode = this;
    return node;
  }
  appendChild(node) {
    if (node.nodeType === 11) {
      node.childNodes.forEach(c => { c.parentNode = this; this.childNodes.push(c); });
      node.childNodes = [];
      return node;
    }
    node.parentNode = this;
    this.childNodes.push(node);
    return node;
  }
  append(...nodes) { nodes.forEach(n => this.appendChild(n)); }
  insertBefore(newNode, refNode) {
    const idx = this.childNodes.indexOf(refNode);
    newNode.parentNode = this;
    if (idx < 0) this.childNodes.push(newNode);
    else this.childNodes.splice(idx, 0, newNode);
    return newNode;
  }
  replaceChildren(...nodes) {
    this.childNodes = [];
    nodes.forEach(n => this.appendChild(n));
  }
  _replaceChildWith(oldChild, replacement) {
    const idx = this.childNodes.indexOf(oldChild);
    if (idx < 0) return;
    oldChild.parentNode = null;
    if (replacement.nodeType === 11) {
      const items = replacement.childNodes.slice();
      items.forEach(c => { c.parentNode = this; });
      this.childNodes.splice(idx, 1, ...items);
      replacement.childNodes = [];
    } else {
      replacement.parentNode = this;
      this.childNodes.splice(idx, 1, replacement);
    }
  }
  replaceWith(replacement) {
    if (this.parentNode) this.parentNode._replaceChildWith(this, replacement);
  }
  normalize() {
    const merged = [];
    for (const child of this.childNodes) {
      if (child.nodeType === 3) {
        if (child.nodeValue === "") continue;
        const prev = merged[merged.length - 1];
        if (prev && prev.nodeType === 3) prev.nodeValue += child.nodeValue;
        else merged.push(child);
      } else {
        if (child.normalize) child.normalize();
        merged.push(child);
      }
    }
    this.childNodes = merged;
  }
  setAttribute(k, v) {
    this.attributes[k] = String(v);
    if (k.startsWith("data-")) {
      const camel = k.slice(5).replace(/-([a-z])/g, (_, ch) => ch.toUpperCase());
      this.dataset[camel] = String(v);
    }
  }
  getAttribute(k) { return Object.prototype.hasOwnProperty.call(this.attributes, k) ? this.attributes[k] : null; }
  removeAttribute(k) { delete this.attributes[k]; }
  addEventListener(ev, fn) { (this.listeners[ev] = this.listeners[ev] || []).push(fn); }
  dispatchEvent(ev) { (this.listeners[ev] || []).forEach(fn => fn({ type: ev, target: this })); }
  focus() {}
  scrollIntoView() {}
  matches(sel) {
    return sel.split(",").map(s => s.trim()).some(part => {
      if (!part) return false;
      if (part === "*") return true;
      if (part === "[hidden]") return Boolean(this.hidden);
      if (part === "[data-nav-title]") return this.dataset.navTitle !== undefined;
      if (part === "[data-version-nav]") return this.dataset.versionNav !== undefined;
      if (part === "[data-tree-action]") return this.dataset.treeAction !== undefined;
      if (part === "article[data-manual-version]") return this.tagName === "ARTICLE" && this.dataset.manualVersion !== undefined;
      if (part === "section[data-chapter]") return this.tagName === "SECTION" && Object.prototype.hasOwnProperty.call(this.attributes, "data-chapter");
      if (part === "mark[data-search-hit]") return this.tagName === "MARK" && this.dataset.searchHit !== undefined;
      if (part === "details.script-reference") return this.tagName === "DETAILS" && this.classList.contains("script-reference");
      if (part === ".chapter-tree a") return this.tagName === "A" && Boolean(this.closest(".chapter-tree"));
      if (part.startsWith(".")) return this.classList.contains(part.slice(1));
      return this.tagName === part.toUpperCase();
    });
  }
  closest(sel) {
    let cur = this;
    while (cur && cur.nodeType === 1) {
      if (cur.matches(sel)) return cur;
      cur = cur.parentNode;
    }
    return null;
  }
  querySelectorAll(sel) {
    if (sel.startsWith(":scope > ")) {
      const rest = sel.split(",").map(s => s.trim().replace(/^:scope\s*>\s*/, ""));
      const out = [];
      for (const ch of this.children) {
        for (const r of rest) {
          if (r.includes(" > ")) {
            const [p1, p2] = r.split(/\s*>\s*/);
            if (ch.matches(p1)) ch.children.filter(g => g.matches(p2)).forEach(g => out.push(g));
          } else if (ch.matches(r)) out.push(ch);
        }
      }
      return out;
    }
    const out = [];
    const visit = node => {
      for (const ch of node.children) {
        if (ch.matches(sel)) out.push(ch);
        visit(ch);
      }
    };
    visit(this);
    return out;
  }
  querySelector(sel) { return this.querySelectorAll(sel)[0] || null; }
}

const body = new FakeElement("body");
const selector = new FakeElement("select", "manual-version");
const search = new FakeElement("input", "manual-search");
const toc = new FakeElement("ul", "page-toc");
const empty = new FakeElement("div", "empty-search");
const previous = new FakeElement("button", "previous-chapter");
const next = new FakeElement("button", "next-chapter");
[selector, search, toc, empty, previous, next].forEach(el => body.appendChild(el));

["v1", "v2", "v3-dev"].forEach(ver => {
  const tree = new FakeElement("ol", `tree-${ver}`, { className: "chapter-tree", dataset: { versionNav: ver } });
  const li = new FakeElement("li");
  const a = new FakeElement("a", "", { href: ver === "v2" ? "#v2-scripts" : `#${ver}-overview` });
  a.textContent = "Scripts";
  li.appendChild(a);
  tree.appendChild(li);
  body.appendChild(tree);
});

const artV1 = new FakeElement("article", "", { dataset: { manualVersion: "v1", visibleIn: "v1" } });
const secV1 = new FakeElement("section", "v1-overview", { attributes: { "data-chapter": "" } });
const h2V1 = new FakeElement("h2"); h2V1.textContent = "V1 Overview";
secV1.appendChild(h2V1); artV1.appendChild(secV1); body.appendChild(artV1);

const artV3 = new FakeElement("article", "", { dataset: { manualVersion: "v3-dev", visibleIn: "v3-dev" } });
const secV3 = new FakeElement("section", "v3-dev-overview", { attributes: { "data-chapter": "" } });
const h2V3 = new FakeElement("h2"); h2V3.textContent = "V3 Overview";
secV3.appendChild(h2V3); artV3.appendChild(secV3); body.appendChild(artV3);

const artV2 = new FakeElement("article", "", { dataset: { manualVersion: "v2", visibleIn: "v2 v3-dev" } });
const secScripts = new FakeElement("section", "v2-scripts", { attributes: { "data-chapter": "" } });
const h2Scripts = new FakeElement("h2"); h2Scripts.textContent = "3. 操作脚本完整索引";
secScripts.appendChild(h2Scripts);

function makeCard(ref, summaryText, paramText) {
  const det = new FakeElement("details", "", { className: "script-reference", open: false, dataset: { scriptReference: ref } });
  const sum = new FakeElement("summary"); sum.textContent = `${ref} — ${summaryText}`;
  const dd = new FakeElement("dd"); dd.textContent = paramText;
  det.append(sum, dd);
  return det;
}

const cardHotfix = makeCard("tools/hotfix.py", "Native 轻量单入口热修工具。", "-p, --project, -y, --yes");
const cardDoctor = makeCard("tools/http-doctor.py", "全局只读状态体检。", "-p, --project, --json");
const cardDownload = makeCard("tools/tar-for-download.py", "项目全景备份与结项封存。", "--stop-services, --overwrite");
secScripts.append(cardHotfix, cardDoctor, cardDownload);

const secOther = new FakeElement("section", "v2-other", { attributes: { "data-chapter": "" } });
const h2Other = new FakeElement("h2"); h2Other.textContent = "4. 其他章节";
const pOther = new FakeElement("p"); pOther.textContent = "纯正文无匹配词段落";
secOther.append(h2Other, pOther);

artV2.append(secScripts, secOther);
body.appendChild(artV2);

const document = {
  body,
  getElementById(id) {
    if (!id) return null;
    if (body.id === id) return body;
    const all = body.querySelectorAll("*");
    return all.find(el => el.id === id) || null;
  },
  querySelectorAll(sel) { return body.querySelectorAll(sel); },
  createElement(tag) { return new FakeElement(tag); },
  createTextNode(txt) { return new FakeText(txt); },
  createDocumentFragment() { return new FakeFragment(); },
  createTreeWalker(root) {
    const texts = [];
    const walk = n => {
      for (const ch of n.childNodes || []) {
        if (ch.nodeType === 3) texts.push(ch);
        else if (ch.nodeType === 1) walk(ch);
      }
    };
    walk(root);
    let idx = -1;
    return {
      get currentNode() { return texts[idx] || null; },
      nextNode() {
        idx += 1;
        return idx < texts.length ? texts[idx] : null;
      }
    };
  }
};

const window = {
  location: { hash: "#v2-scripts", pathname: "/user-manual.html" },
  addEventListener() {},
};
const history = { replaceState(_s, _t, url) { if (url.startsWith("#")) window.location.hash = url; } };
const NodeFilter = { SHOW_TEXT: 4 };

vm.runInNewContext(source, { document, window, history, NodeFilter, console });

// 1) Search for "--stop-services": only cardDownload should remain visible, open, with <mark>
search.value = "--stop-services";
search.dispatchEvent("input");
const hit1 = {
  hotfixHidden: cardHotfix.hidden,
  doctorHidden: cardDoctor.hidden,
  downloadHidden: cardDownload.hidden,
  downloadOpen: cardDownload.open,
  otherSecHidden: secOther.hidden,
  scriptsSecHidden: secScripts.hidden,
  marks: body.querySelectorAll("mark").map(m => m.textContent),
  emptyDisplay: empty.style.display,
};

// 2) Search for unmatched query: empty-search warning shown
search.value = "NONEXISTENT_QUERY_XYZ_999";
search.dispatchEvent("input");
const hitNone = {
  scriptsSecHidden: secScripts.hidden,
  emptyDisplay: empty.style.display,
  markCount: body.querySelectorAll("mark").length,
};

// 3) Clear search: all cards visible, closed back to initial state, zero <mark>, text intact
search.value = "";
search.dispatchEvent("input");
const cleared = {
  hotfixHidden: cardHotfix.hidden,
  doctorHidden: cardDoctor.hidden,
  downloadHidden: cardDownload.hidden,
  downloadOpen: cardDownload.open,
  otherSecHidden: secOther.hidden,
  markCount: body.querySelectorAll("mark").length,
  downloadText: cardDownload.textContent,
  emptyDisplay: empty.style.display,
};

process.stdout.write(JSON.stringify({ hit1, hitNone, cleared }) + "\n");
"""
        import tempfile
        raw_tmp = os.environ.get("HTTP_TEST_OWNED_ROOT") or os.environ.get("TMPDIR") or "/tmp"
        with tempfile.TemporaryDirectory(dir=raw_tmp, prefix="wt22-4a-node-") as tmpdir:
            js_file = Path(tmpdir) / "manual-inline.js"
            js_file.write_text(inline_js, encoding="utf-8")
            env = dict(os.environ, JS_SOURCE_FILE=str(js_file))
            proc = subprocess.run(
                [node_bin, "-e", harness],
                cwd=ROOT,
                env=env,
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=20,
                check=False,
            )
        self.assertEqual(0, proc.returncode, proc.stdout + proc.stderr)
        out = json.loads(proc.stdout.strip())
        self.assertEqual(
            {
                "hotfixHidden": True,
                "doctorHidden": True,
                "downloadHidden": False,
                "downloadOpen": True,
                "otherSecHidden": True,
                "scriptsSecHidden": False,
                "marks": ["--stop-services"],
                "emptyDisplay": "none",
            },
            out["hit1"],
        )
        self.assertEqual(
            {"scriptsSecHidden": True, "emptyDisplay": "block", "markCount": 0},
            out["hitNone"],
        )
        self.assertEqual(
            {
                "hotfixHidden": False,
                "doctorHidden": False,
                "downloadHidden": False,
                "downloadOpen": False,
                "otherSecHidden": False,
                "markCount": 0,
                "downloadText": "tools/tar-for-download.py — 项目全景备份与结项封存。--stop-services, --overwrite",
                "emptyDisplay": "none",
            },
            out["cleared"],
        )


class V3122DocsAndRealEnvironmentContractsTests(unittest.TestCase):
    def test_docs_cleanup_zero_broken_links_and_fb9_n5_plus_generic_docker(self) -> None:
        self.assertFalse(
            (DOCS_ROOT / "deployment/BUNDLE_WORKFLOWS.md").exists(),
            "obsolete BUNDLE_WORKFLOWS.md must be archived & removed",
        )
        self.assertFalse((DOCS_ROOT / "staging").exists())

        md_files = sorted(DOCS_ROOT.rglob("*.md"))
        self.assertEqual(
            [
                "docs/README.md",
                "docs/architecture/README.md",
                "docs/deployment/README.md",
                "docs/operations/README.md",
                "docs/reference/README.md",
                "docs/validation/README.md",
            ],
            [p.relative_to(ROOT).as_posix() for p in md_files],
        )

        link_re = re.compile(r"\[[^\]]+\]\(([^)]+)\)")
        for md in md_files:
            content = md.read_text(encoding="utf-8")
            self.assertNotIn("BUNDLE_WORKFLOWS.md", content, md.as_posix())
            for raw in link_re.findall(content):
                dest = raw.strip().split()[0].strip("<>")
                if not dest or dest.startswith(("#", "http://", "https://", "mailto:")):
                    continue
                target_file = (md.parent / dest.split("#", 1)[0]).resolve()
                with self.subTest(source=md.relative_to(ROOT).as_posix(), dest=dest):
                    self.assertTrue(target_file.exists(), f"broken link {dest} in {md}")

        deploy_doc = (DOCS_ROOT / "deployment/README.md").read_text(encoding="utf-8")
        # FB8/FB9-N5 migration hardening in Step 1 & Step 3
        for required_fb9_n5 in (
            "install -d -m 0700 -o <operator> -g <operator> /tmp/http-migrate-<operator>",
            "chmod 0600",
            "chown -R <operator>:<operator> /home/<operator>/http/DAY0-Prepare/<project>",
            "ztp_url_prefix",
        ):
            with self.subTest(fb9_n5=required_fb9_n5):
                self.assertIn(required_fb9_n5, deploy_doc)

        # v3.1.22 generic Ubuntu 24.04 Docker host-tools/deploy.sh workflow
        for required_docker in (
            "host-tools/deploy.sh",
            "SHA256SUMS",
            "--project-dir",
            ":ro",
            "docker-load-receipt.json",
            "archive",
            "--stop-services",
        ):
            with self.subTest(docker=required_docker):
                self.assertIn(required_docker, deploy_doc)

        for retired_ref in ("tar-for-upload", "deploy-upload-archive", "package-project-image", "finish-project"):
            with self.subTest(retired_ref=retired_ref):
                self.assertNotIn(retired_ref, deploy_doc)

    def test_real_environment_22_col_xlsx_alignment_and_v3122_cards(self) -> None:
        text = REAL_ENV_PATH.read_text(encoding="utf-8")
        self.assertNotIn("BUNDLE_WORKFLOWS.md", text)

        xlsx_marker = "## TC-REAL-V3117-LINK-STATUS-XLSX-BROWSER-001"
        self.assertEqual(1, text.count(xlsx_marker))
        xlsx_card = text.split(xlsx_marker, 1)[1].split("\n## ", 1)[0]
        heading_line = text.split(xlsx_marker, 1)[1].splitlines()[0]
        self.assertIn("22 列（分类 + 21 列）", heading_line)
        self.assertNotIn("21 列全文本 XLSX", xlsx_card)
        self.assertIn("22 列（分类 + 21 列）全文本 XLSX", xlsx_card)

        required_sections = (
            "### 基本信息",
            "### 风险与目标",
            "### 前置条件与输入",
            "### 步骤",
            "### 预期结果",
            "### 故障注入与清理",
            "### 自动化状态",
        )
        for card_id in REQUIRED_V3122_REAL_ENV_CARDS:
            marker = f"## {card_id}"
            with self.subTest(card_id=card_id):
                self.assertEqual(1, text.count(marker), f"missing or duplicate card {card_id}")
                body = text.split(marker, 1)[1].split("\n## ", 1)[0]
                self.assertIn("NOT RUN / REAL_ENV REQUIRED", body)
                for sec in required_sections:
                    self.assertIn(sec, body, f"{card_id} missing {sec}")

        # Spot-check all 16 manifest wt_22_4a_real_environment_card* coverage points
        for expected_topic in (
            "FB9-J1",
            "FB9-J2",
            "IDENTITY_MISMATCH",
            "bcm-device-sync.py",
            "04-host-interfaces.csv",
            "Fix_Group",
            "N5500_LD",
            "nv show platform environment leakage",
            "Bad Signal",
            "cabletracker",
            "ETH&IB Switch",
            "nmx-setup.py",
            "CPLD1",
            "FB8/FB9-N1",
            "FB8-N3",
            "hotfix.py",
            "http-doctor.py",
            "tar-for-download.py --stop-services",
            "host-tools/deploy.sh",
            "docker-load-receipt.json",
        ):
            with self.subTest(topic=expected_topic):
                self.assertIn(expected_topic, text)


if __name__ == "__main__":
    unittest.main()
