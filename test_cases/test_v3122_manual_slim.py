#!/usr/bin/env python3
"""v3.1.22 / v3.1.23 manual, search highlight, docs/ & REAL_ENVIRONMENT contracts (DOC-RETIRE aligned).

Independently verifies:
  1. `user-manual.html` byte size remains slimmed (>= 75% reduction vs v3.1.21 1,936,734 bytes) and
     legacy generators (`update-user-manual.py`, `update-root-readme.py`, `user_manual_contract.json`) are retired.
  2. `user-manual.html` contains ZERO `test_cases/` references, ZERO internal `_*.py` or private library
     modules, ZERO `Finished-projects`, and ZERO retired v3.1.22 / v3.1.23 scripts.
  3. All active operator CLIs (incl. v3.1.23 `tools/exec_trace.py`, `tools/topology_refresh.py`,
     `tools/device_lifecycle.py`, `11-load.py --diff/--expected-input-digest/--refresh-topology/--replace-device`)
     and all 6 v3.1.23 architectural sections are documented with real `cli_args` options.
  4. The client-side card-level `<details>` search filter + auto-expand + `<mark>` highlight JS in
     `user-manual.html` executes cleanly under Node (`v24.24.0`).
  5. `docs/` has zero broken relative links, zero retired generator references, `FB8/FB9-N5` 0700 migration
     hardening, and the Ubuntu 24.04 Docker `host-tools/deploy.sh` workflow.
  6. `test_cases/REAL_ENVIRONMENT.md` aligns the 22-column (`分类` + 21 cols) XLSX card, enriches
     `TC-REAL-V3122-GENERIC-DOCKER-DEPLOY-001` with `FB10` `K4`–`K9`, and registers all 7 v3.1.22 +
     3 v3.1.23 field validation cards per `test_cases/CASE_TEMPLATE.md`.
"""

from __future__ import annotations

import html
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
MANUAL_PATH = ROOT / "user-manual.html"
DOCS_ROOT = ROOT / "docs"
REAL_ENV_PATH = ROOT / "test_cases/REAL_ENVIRONMENT.md"

# Frozen v3.1.21 baseline byte size of `user-manual.html` at base commit 999eab1.
V3121_MANUAL_BYTES = 1_936_734

RETIRED_SCRIPTS = (
    "tools/update-user-manual.py",
    "tools/update-root-readme.py",
    "test_cases/user_manual_contract.json",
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
    "DAY0-Prepare/devices-classify.py",
    "tools/helper-prepare-ssh.py",
    "DAY0-Prepare/01-a-setup.py",
    "DAY0-Prepare/02-unsetup.py",
    "DAY0-Prepare/11-load.py",
    "DAY0-Prepare/12-ztp-monitor.py",
    "DAY0-Prepare/13-unload.py",
    "host-tools/deploy.sh",
    "tools/exec_trace.py",
    "tools/topology_refresh.py",
    "tools/device_lifecycle.py",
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
    "tools/helper-extract-snmac.py",
    "tools/helper-nv-verify.py",
    "tools/helper-info-collect.py",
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
    "infiniband/bringup/bringup.py",
    "infiniband/bringup/xdr-initial-setup/initial-setup.py",
    "infiniband/bringup/xdr-initial-setup/helper-prepare-eth-jump.sh",
    "infiniband/bringup/xdr-upgrade/upgrade.py",
    "infiniband/bringup/ufm-setup-upgrade/ufm-setup-upgrade.py",
    "nvlink/bringup/initial-setup/initial-setup.py",
    "nvlink/bringup/upgrade/upgrade.py",
    "nvlink/bringup/nmx-setup/nmx-setup.py",
    "ethernet/monitor/cron.sh",
    "ethernet/monitor/helper-host-info-collect.py",
    "ethernet/monitor/bcm-info.sh",
    "spectrumX/monitor/cron.sh",
    "spectrumX/monitor/sw-info.sh",
    "spectrumX/monitor/sw-link.sh",
    "spectrumX/monitor/minerva-info.sh",
    "spectrumX/monitor/post-collect.py",
    "monitor/collector-cron.py",
    "monitor/generate-monitor-html.py",
    "monitor/issue-tracker/switch-status.py",
    "monitor/issue-tracker/issue-tracker-sync.py",
    "infra/infra-setup.py",
    "infra/deps.py",
    "infra/deploy_infra.py",
    "infra/check_infra.py",
    "infra/infra-teardown.sh",
)

REQUIRED_SCRIPT_DOC_SECTIONS = (
    "## 1. 在整个项目中的位置与上下游关系",
    "## 2. 核心职责、运行环境与适用场景",
    "## 3. 脚本自身架构与核心数据结构",
    "## 4. 核心逻辑与端到端执行流程",
    "## 5. 命令行参数、输入源与输出产物契约",
    "## 6. 安全边界、幂等性与排障要点",
)


def _script_to_doc_relpath(script_rel: str) -> str:
    stem, _ext = os.path.splitext(script_rel)
    return f"docs/scripts/{stem}.md"

REQUIRED_V3122_REAL_ENV_CARDS = (
    "TC-REAL-V3122-FABRICSTUDIO-SN-ZTP-001",
    "TC-REAL-V3122-BCM-HOST-MISWIRE-001",
    "TC-REAL-V3122-NVSW-MONITOR-OPTICAL-001",
    "TC-REAL-V3122-CABLETRACKER-V30-SYNC-001",
    "TC-REAL-V3122-NVSW-BRINGUP-RELAY-NMX-001",
    "TC-REAL-V3122-HOTFIX-DOCTOR-DOWNLOAD-001",
    "TC-REAL-V3122-GENERIC-DOCKER-DEPLOY-001",
)

REQUIRED_V3123_REAL_ENV_CARDS = (
    "TC-REAL-V3123-EXEC-TRACE-AND-DOCTOR-BUDGET-001",
    "TC-REAL-V3123-INFLIGHT-REFRESH-DHCP-AUDIT-AND-RMA-001",
    "TC-REAL-V3123-UFM-OBS-ARCHIVE-AND-UNHEALTHY-PORT-UI-001",
)


def _find_node_binary() -> str:
    preferred = Path("/Applications/Codex.app/Contents/Resources/node")
    if preferred.is_file() and os.access(preferred, os.X_OK):
        return str(preferred)
    found = shutil.which("node")
    if found:
        return found
    raise RuntimeError("Node.js runtime not found; pass /tmp/v3122-node-bin or Codex node on PATH")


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

    def test_excludes_test_cases_internal_libs_and_retired_scripts(self) -> None:
        self.assertNotIn("test_cases/", self.manual_text, "test_cases/ must not appear in user-manual.html")
        self.assertIsNone(
            re.search(r"(?<![A-Za-z0-9_-])_[A-Za-z0-9_]+\.py\b", self.manual_text),
            "internal _*.py modules must not appear in user-manual.html",
        )

        spx_vendored = [p for p in self.cards if p.startswith("ztp/tools/spx_config/")]
        self.assertEqual([], spx_vendored, "vendored spx_config modules must not bloat CLI cards")

        for retired in RETIRED_SCRIPTS:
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
        self.assertEqual(60, len(REQUIRED_OPERATOR_CLIS))
        self.assertEqual(set(REQUIRED_OPERATOR_CLIS), set(self.cards))
        self.assertIn('href="docs/scripts/README.md"', self.manual_text)
        for cli_path in REQUIRED_OPERATOR_CLIS:
            expected_doc = _script_to_doc_relpath(cli_path)
            with self.subTest(cli=cli_path):
                self.assertIn(cli_path, self.cards, f"missing operator CLI card: {cli_path}")
                if cli_path.startswith("spectrumX/") or cli_path == "ethernet/monitor/bcm-info.sh":
                    for field in ("作用", "是否直接运行", "运行环境", "使用场景", "主要参数"):
                        self.assertRegex(self.cards[cli_path], f"<dt>{field}：</dt><dd>[^<]+</dd>")
                self.assertIn(
                    f'href="{expected_doc}"',
                    self.cards[cli_path],
                    f"CLI card {cli_path} must link to {expected_doc}",
                )

        def card_params(rel: str) -> str:
            body = html.unescape(self.cards[rel])
            m = re.search(r"<dt>主要参数：</dt><dd>(.*?)</dd>", body, flags=re.DOTALL)
            self.assertIsNotNone(m, rel)
            return m.group(1)

        expected_flags = {
            "DAY0-Prepare/devices-classify.py": ("--input-file", "--output-types"),
            "tools/helper-prepare-ssh.py": ("--devices-file", "--device-type", "--devices", "--jobs", "--per-device"),
            "host-tools/deploy.sh": ("--project-dir", "--deployment-scope", "--stop-services", "--json"),
            "tools/exec_trace.py": ("on", "off", "status", "report", "export", "--mode", "--anonymize", "-p", "--project", "--json"),
            "tools/topology_refresh.py": ("-p", "--project", "--scope", "--json"),
            "tools/device_lifecycle.py": ("replace", "--devices", "-p", "--project", "--plan", "--apply", "--reset-state", "-y", "--yes", "--json"),
            "tools/hotfix.py": ("-p", "--project", "-y", "--yes"),
            "tools/http-doctor.py": ("-p", "--project", "--json"),
            "tools/bcm-device-sync.py": ("-p", "--project", "--project-dir", "--from-file", "--json"),
            "nvlink/bringup/nmx-setup/nmx-setup.py": ("--project-dir", "-p", "--project", "--devices", "--plan", "--apply"),
            "ethernet/monitor/bcm-info.sh": ("--pair",),
            "spectrumX/monitor/cron.sh": ("--category all|device|link", "--device-type", "--devices"),
            "spectrumX/monitor/sw-info.sh": ("--category all|device", "--json-fast"),
            "spectrumX/monitor/sw-link.sh": ("--category all|link", "--json-fast"),
            "spectrumX/monitor/minerva-info.sh": ("--help",),
            "spectrumX/monitor/post-collect.py": (
                "--network spx", "--archive", "--scope prod", "--project-dir", "--topology-only",
            ),
            "monitor/collector-cron.py": ("--scope", "--device-type", "--devices"),
            "tools/tar-for-download.py": ("-p", "--project", "--stop-services", "-o", "--output", "--overwrite"),
            "DAY0-Prepare/01-a-setup.py": ("--validate", "-p", "--project", "--allow-validation-warnings", "--json"),
            "DAY0-Prepare/11-load.py": (
                "-p", "--project", "--deployment-scope", "--ztp-monitor-scope", "--import-network",
                "--diff", "--expected-input-digest", "--refresh-topology", "--replace-device",
            ),
            "DAY0-Prepare/12-ztp-monitor.py": ("-p", "--project", "--scope", "--devices", "--connect-timeout", "--since-minutes"),
            "tools/helper-extract-snmac.py": ("-p", "--project", "--csv", "--info", "--scope", "--check", "--overwrite-conflicts", "--json"),
            "tools/helper-nv-verify.py": ("--csv", "--mode", "--cumulus", "--ib", "--nvlink", "--probe-batch", "--dry-run", "--replay"),
            "monitor/issue-tracker/issue-tracker-sync.py": (
                "--project-dir", "-p", "--project", "--only", "--convert-only",
                "--resync", "--precheck-only", "--backfill-eth-asu", "--engine-python",
            ),
        }
        for rel, flags in expected_flags.items():
            params = card_params(rel)
            for flag in flags:
                with self.subTest(script=rel, flag=flag):
                    self.assertIn(flag, params)
            for forbidden in ("--verbose", "--ssh-dir", "--full-workspace", "--finish-transaction"):
                with self.subTest(script=rel, forbidden=forbidden):
                    self.assertNotIn(forbidden, params)

        self.assertNotIn("--pair", card_params("spectrumX/monitor/minerva-info.sh"))
        self.assertNotIn("--type", card_params("DAY0-Prepare/11-load.py"))
        self.assertNotIn("--type", card_params("host-tools/deploy.sh"))
        self.assertNotIn("--force", card_params("host-tools/deploy.sh"))

        eth_90c2 = card_params("ztp/config/cumulus/template/90-c2-generate_configs.py")
        nvos_90c2 = card_params("ztp/config/nvos/template/90-c2-generate_configs.py")
        self.assertIn("--verify", eth_90c2)
        self.assertIn("--require-descriptions", eth_90c2)
        self.assertIn("--deployment-scope", nvos_90c2)
        self.assertNotIn("--verify", nvos_90c2)

    def test_v3123_doc_retire_and_six_pillar_architecture_coverage(self) -> None:
        for retired in ("tools/update-user-manual.py", "tools/update-root-readme.py", "test_cases/user_manual_contract.json"):
            self.assertFalse((ROOT / retired).exists(), f"{retired} must be retired in v3.1.23")

        plain = html.unescape(self.manual_text)
        required_v3123_topics = (
            "v3.1.28",
            "#eth_spx",
            "#spx-link",
            "#spx-val",
            "Unconfirmed",
            "server_bcm",
            "server_minerva",
            "Current Filter",
            "Transceiver Temp",
            "PN",
            "FW",
            "/home/<operator>/http",
            "host-tools/deploy.sh",
            "--require-manifest",
            "runtime-env.json",
            "yaml-file",
            "fabricstudio",
            "execution-trace",
            "ufm.rest",
            "hostname,sn,type,template,eth0_ip",
            "Generator Name",
            "04-host-interfaces.csv",
            "Intra-Rack",
            "--expected-input-digest",
            "--refresh-topology",
            "--replace-device",
            "dhcp_lease_audit.py",
            "ztp_event_timeline.py",
            "yaml_sha256",
            "schema_version: 2",
            "BIOS_AUTO",
            "[CONFIG-DRIFT-NOTICE]",
            "replace-journal.json",
            "storage_budget.py",
            "st_blocks",
            "--anonymize",
            "[ETH0-MAC-MISMATCH]",
            "[SN-MISMATCH]",
            "[HOSTNAME-MISMATCH]",
            "Unhealthy Port",
            "Bad Signal",
            "Fix_Group",
            "Suggested_Action",
            "cabletracker-v3.0",
            "--diff --prod --switch ib",
            "next_apply_command",
        )
        for topic in required_v3123_topics:
            with self.subTest(topic=topic):
                self.assertIn(topic, plain)

    def test_card_level_search_and_mark_highlight_js_under_node(self) -> None:
        node_bin = _find_node_binary()
        script_match = re.search(r"<script>\s*(.*?)\s*</script>", self.manual_text, flags=re.DOTALL)
        self.assertIsNotNone(script_match, "missing inline <script> in user-manual.html")
        inline_js = script_match.group(1)
        self.assertIn('createElement("mark")', inline_js)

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
const search = new FakeElement("input", "manual-search");
const toc = new FakeElement("ul", "page-toc");
const empty = new FakeElement("div", "empty-search");
const previous = new FakeElement("button", "previous-chapter");
const next = new FakeElement("button", "next-chapter");
[search, toc, empty, previous, next].forEach(el => body.appendChild(el));

const tree = new FakeElement("ol", "tree-main", { className: "chapter-tree", dataset: { versionNav: "v3.1.23" } });
const li = new FakeElement("li");
const a = new FakeElement("a", "", { href: "#sec-cli-reference" });
a.textContent = "CLI Reference";
li.appendChild(a);
tree.appendChild(li);
body.appendChild(tree);

const art = new FakeElement("article", "", { dataset: { manualVersion: "v3.1.23", visibleIn: "v3.1.23" } });
const secScripts = new FakeElement("section", "sec-cli-reference", { attributes: { "data-chapter": "" } });
const h2Scripts = new FakeElement("h2"); h2Scripts.textContent = "7. 操作员命令行速查索引";
secScripts.appendChild(h2Scripts);

function makeCard(ref, summaryText, paramText) {
  const det = new FakeElement("details", "", { className: "script-reference", open: false, dataset: { scriptReference: ref } });
  const sum = new FakeElement("summary"); sum.textContent = `${ref} — ${summaryText}`;
  const dd = new FakeElement("dd"); dd.textContent = paramText;
  det.append(sum, dd);
  return det;
}

const cardHotfix = makeCard("tools/hotfix.py", "Native 轻量单入口热修工具。", "-p, --project, -y, --yes");
const cardTrace = makeCard("tools/exec_trace.py", "脚本运行黑匣子工具。", "on, off, status, report, export, --anonymize");
const cardDownload = makeCard("tools/tar-for-download.py", "项目全景备份与结项封存。", "--stop-services, --overwrite");
secScripts.append(cardHotfix, cardTrace, cardDownload);

const secOther = new FakeElement("section", "sec-other", { attributes: { "data-chapter": "" } });
const h2Other = new FakeElement("h2"); h2Other.textContent = "4. 其他章节";
const pOther = new FakeElement("p"); pOther.textContent = "纯正文无匹配词段落";
secOther.append(h2Other, pOther);

art.append(secScripts, secOther);
body.appendChild(art);

const document = {
  body,
  documentElement: body,
  getElementById(id) {
    if (!id) return null;
    if (body.id === id) return body;
    const all = body.querySelectorAll("*");
    return all.find(el => el.id === id) || null;
  },
  querySelector(sel) { return body.querySelector(sel); },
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
  location: { hash: "#sec-cli-reference", pathname: "/user-manual.html" },
  addEventListener() {},
  localStorage: { getItem() { return null; }, setItem() {} },
};
const history = { replaceState(_s, _t, url) { if (url.startsWith("#")) window.location.hash = url; } };
const NodeFilter = { SHOW_TEXT: 4 };

vm.runInNewContext(source, { document, window, history, NodeFilter, console });

search.value = "--stop-services";
search.dispatchEvent("input");
const hit1 = {
  hotfixHidden: cardHotfix.hidden,
  traceHidden: cardTrace.hidden,
  downloadHidden: cardDownload.hidden,
  downloadOpen: cardDownload.open,
  otherSecHidden: secOther.hidden,
  scriptsSecHidden: secScripts.hidden,
  marks: body.querySelectorAll("mark").map(m => m.textContent),
  emptyDisplay: empty.style.display,
};

search.value = "NONEXISTENT_QUERY_XYZ_999";
search.dispatchEvent("input");
const hitNone = {
  scriptsSecHidden: secScripts.hidden,
  emptyDisplay: empty.style.display,
  markCount: body.querySelectorAll("mark").length,
};

search.value = "";
search.dispatchEvent("input");
const cleared = {
  hotfixHidden: cardHotfix.hidden,
  traceHidden: cardTrace.hidden,
  downloadHidden: cardDownload.hidden,
  downloadOpen: cardDownload.open,
  otherSecHidden: secOther.hidden,
  markCount: body.querySelectorAll("mark").length,
  downloadText: cardDownload.textContent,
  emptyDisplay: empty.style.display,
};

process.stdout.write(JSON.stringify({ hit1, hitNone, cleared }) + "\n");
"""
        raw_tmp = os.environ.get("HTTP_TEST_OWNED_ROOT") or os.environ.get("TMPDIR") or "/tmp"
        with tempfile.TemporaryDirectory(dir=raw_tmp, prefix="wt23-4a-node-") as tmpdir:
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
                "traceHidden": True,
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
                "traceHidden": False,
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
            "obsolete BUNDLE_WORKFLOWS.md must remain removed",
        )
        self.assertFalse((DOCS_ROOT / "staging").exists())

        md_files = sorted(DOCS_ROOT.rglob("*.md"))
        expected_docs = sorted([
            "docs/scripts/README.md",
            *(_script_to_doc_relpath(cli) for cli in REQUIRED_OPERATOR_CLIS),
        ])
        self.assertEqual(61, len(expected_docs))
        self.assertEqual(
            expected_docs,
            [p.relative_to(ROOT).as_posix() for p in md_files],
        )

        # Verify repository-wide .md boundary (D-04 & D-06 + v3.1.24 #1 runtime skeleton READMEs)
        all_repo_md = sorted(
            p.relative_to(ROOT).as_posix()
            for p in ROOT.rglob("*.md")
            if ".git" not in p.parts
        )
        expected_all_md = sorted([
            "AGENTS.md",
            "apps/README.md",
            "architecture-flow.md",
            "firmware/README.md",
            "image/README.md",
            "test_cases/CASE_TEMPLATE.md",
            "test_cases/CHANGE_AWARE_TESTING.md",
            "test_cases/README.md",
            "test_cases/REAL_ENVIRONMENT.md",
            *expected_docs,
        ])
        self.assertEqual(70, len(expected_all_md))
        self.assertEqual(expected_all_md, all_repo_md)
        self.assertFalse((ROOT / "examples").exists())

        scripts_index = (DOCS_ROOT / "scripts/README.md").read_text(encoding="utf-8")
        self.assertIn("../../user-manual.html", scripts_index)
        self.assertIn("../../architecture-flow.md", scripts_index)
        self.assertNotIn("docs/README.md", scripts_index)
        self.assertIn("exec_trace", scripts_index)

        link_re = re.compile(r"\[[^\]]+\]\(([^)]+)\)")
        for md in md_files:
            content = md.read_text(encoding="utf-8")
            self.assertNotIn("BUNDLE_WORKFLOWS.md", content, md.as_posix())
            self.assertNotIn("update-user-manual.py", content, md.as_posix())
            self.assertNotIn("update-root-readme.py", content, md.as_posix())
            for raw in link_re.findall(content):
                dest = raw.strip().split()[0].strip("<>")
                if not dest or dest.startswith(("#", "http://", "https://", "mailto:")):
                    continue
                target_file = (md.parent / dest.split("#", 1)[0]).resolve()
                with self.subTest(source=md.relative_to(ROOT).as_posix(), dest=dest):
                    self.assertTrue(target_file.exists(), f"broken link {dest} in {md}")

        for cli_path in REQUIRED_OPERATOR_CLIS:
            doc_rel = _script_to_doc_relpath(cli_path)
            doc_file = ROOT / doc_rel
            rel_from_index = os.path.relpath(doc_file, DOCS_ROOT / "scripts").replace(os.sep, "/")
            rel_to_index = os.path.relpath(DOCS_ROOT / "scripts/README.md", doc_file.parent).replace(os.sep, "/")
            rel_to_manual = os.path.relpath(MANUAL_PATH, doc_file.parent).replace(os.sep, "/")
            doc_text = doc_file.read_text(encoding="utf-8")
            with self.subTest(script_doc=doc_rel):
                self.assertIn(f"({rel_from_index})", scripts_index)
                self.assertIn(rel_to_index, doc_text)
                self.assertIn(rel_to_manual, doc_text)
                positions = []
                for sec_heading in REQUIRED_SCRIPT_DOC_SECTIONS:
                    self.assertIn(sec_heading, doc_text, f"{doc_rel} missing {sec_heading!r}")
                    positions.append(doc_text.index(sec_heading))
                self.assertEqual(sorted(positions), positions, f"out-of-order headings in {doc_rel}")

        manual_plain = html.unescape(MANUAL_PATH.read_text(encoding="utf-8"))
        load_doc = (DOCS_ROOT / "scripts/DAY0-Prepare/11-load.md").read_text(encoding="utf-8")
        deploy_doc = (DOCS_ROOT / "scripts/host-tools/deploy.md").read_text(encoding="utf-8")

        for required_fb9_n5 in (
            "install -d -m 0700 -o <operator> -g <operator> /tmp/http-migrate-<operator>",
            "chmod 0600",
            "chown -R <operator>:<operator> /home/<operator>/http/DAY0-Prepare/<project>",
            "ztp_url_prefix",
        ):
            with self.subTest(fb9_n5=required_fb9_n5):
                self.assertIn(required_fb9_n5, manual_plain)
                self.assertIn(required_fb9_n5, load_doc)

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
                self.assertIn(required_docker, manual_plain)

        for retired_ref in ("tar-for-upload", "deploy-upload-archive", "package-project-image", "finish-project"):
            with self.subTest(retired_ref=retired_ref):
                self.assertNotIn(retired_ref, deploy_doc)
                self.assertNotIn(retired_ref, load_doc)

        # Verify D-01 (-v / --verbose retired/rejected) in the 4 generator/initial-setup docs
        for d01_doc in (
            "docs/scripts/ztp/config/cumulus/template/90-c2-generate_configs.md",
            "docs/scripts/ztp/config/nvos/template/90-c2-generate_configs.md",
            "docs/scripts/infiniband/bringup/xdr-initial-setup/initial-setup.md",
            "docs/scripts/nvlink/bringup/initial-setup/initial-setup.md",
        ):
            d01_text = (ROOT / d01_doc).read_text(encoding="utf-8")
            with self.subTest(d01_doc=d01_doc):
                self.assertIn("-v", d01_text)
                self.assertIn("--verbose", d01_text)

        # Verify D-03 universal exec_trace coverage across all non-helper Python script docs
        for cli_path in REQUIRED_OPERATOR_CLIS:
            if not cli_path.endswith(".py") or os.path.basename(cli_path).startswith("helper-"):
                continue
            doc_rel = _script_to_doc_relpath(cli_path)
            doc_text = (ROOT / doc_rel).read_text(encoding="utf-8")
            with self.subTest(d03_exec_trace=doc_rel):
                self.assertIn("exec_trace", doc_text)

    def test_architecture_flow_md_and_index_html_load_centered_diagram(self) -> None:
        arch_path = ROOT / "architecture-flow.md"
        index_path = ROOT / "index.html"
        self.assertTrue(arch_path.is_file(), "architecture-flow.md must exist at repository root")
        arch_text = arch_path.read_text(encoding="utf-8")
        index_text = index_path.read_text(encoding="utf-8")
        manual_text = MANUAL_PATH.read_text(encoding="utf-8")

        self.assertIn('href="architecture-flow.md"', manual_text)
        self.assertIn('href="architecture-flow.md"', index_text)
        self.assertIn('href="docs/scripts/README.md"', index_text)
        self.assertIn("```mermaid", arch_text)
        self.assertIn("DAY0-Prepare/11-load.py", arch_text)
        self.assertIn("DAY0-Prepare/11-load.py", index_text)
        self.assertIn('id="architecture-flow-diagram"', index_text)

        for badge in (
            "Template Base",
            "Project Inputs",
            "Core Hub 11-load.py",
            "Generated Artifacts",
            "ZTP &amp; Bringup",
            "Fabric &amp; UFM Monitor",
            "Day-2 Ops &amp; Teardown",
        ):
            with self.subTest(badge=badge):
                self.assertIn(badge, index_text)

        for out_dir in (
            "99-output-p2p/",
            "99-output-eth/",
            "99-output-ib_nvl/",
            "99-output-dhcp/",
            "99-output-ztp/",
            "99-output-bringup/",
            "99-output-monitor/",
            "99-output-backup/",
            "99-output-infra/",
            "99-output-trace/",
        ):
            with self.subTest(out_dir=out_dir):
                self.assertIn(out_dir, arch_text)
                self.assertIn(out_dir.rstrip("/"), index_text)

        # Every 1 of the 50 operator script docs must be linked from BOTH architecture-flow.md AND index.html
        for cli_path in REQUIRED_OPERATOR_CLIS:
            doc_rel = _script_to_doc_relpath(cli_path)
            with self.subTest(cli=cli_path):
                self.assertIn(f"({doc_rel})", arch_text, f"architecture-flow.md missing link to {doc_rel}")
                self.assertIn(f'href="{doc_rel}"', index_text, f"index.html missing link to {doc_rel}")

        # Zero broken relative links in architecture-flow.md
        link_re = re.compile(r"\[[^\]]+\]\(([^)]+)\)")
        for raw in link_re.findall(arch_text):
            dest = raw.strip().split()[0].strip("<>")
            if not dest or dest.startswith(("#", "http://", "https://", "mailto:")):
                continue
            target_file = (arch_path.parent / dest.split("#", 1)[0]).resolve()
            with self.subTest(arch_dest=dest):
                self.assertTrue(target_file.exists(), f"broken link {dest} in architecture-flow.md")

        # Zero external CDN links, zero test_cases/ or _*.py private libs, and zero retired scripts
        self.assertNotRegex(index_text, r'<(?:script|link)[^>]+(?:src|href)=["\']https?://')
        self.assertNotIn("test_cases/", index_text)
        self.assertIsNone(re.search(r"(?<![A-Za-z0-9_-])_[A-Za-z0-9_]+\.py\b", index_text))
        forbidden_retired_tokens = (
            "BUNDLE_WORKFLOWS.md",
            "update-user-manual.py",
            "update-root-readme.py",
            "tar-for-upload",
            "deploy-upload-archive",
            "package-project-image",
            "package-shared-artifacts",
            "deploy-shared-artifacts",
            "finish-project",
            "sync-code.py",
            "infra/docker/deploy.sh",
            "Finished-projects",
            "USER_MANUAL.md",
        )
        for token in forbidden_retired_tokens:
            with self.subTest(retired_token=token):
                self.assertNotIn(token, arch_text)
                self.assertNotIn(token, index_text)

    def test_real_environment_22_col_xlsx_and_v3122_v3123_cards(self) -> None:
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
        for card_id in (*REQUIRED_V3122_REAL_ENV_CARDS, *REQUIRED_V3123_REAL_ENV_CARDS):
            marker = f"## {card_id}"
            with self.subTest(card_id=card_id):
                self.assertEqual(1, text.count(marker), f"missing or duplicate card {card_id}")
                body = text.split(marker, 1)[1].split("\n## ", 1)[0]
                self.assertIn("NOT RUN / REAL_ENV REQUIRED", body)
                for sec in required_sections:
                    self.assertIn(sec, body, f"{card_id} missing {sec}")

        # Verify FB10 K4..K9 enrichment inside TC-REAL-V3122-GENERIC-DOCKER-DEPLOY-001
        docker_card = text.split("## TC-REAL-V3122-GENERIC-DOCKER-DEPLOY-001", 1)[1].split("\n## ", 1)[0]
        for k4_k9_item in (
            "--no-cache",
            "passlib",
            "STARTING",
            "runtime-env.json",
            "--monitor-interval 17",
            "supervisorctl stop apache2",
            "deploy.lock",
            "archive --stop-services",
            "--require-manifest",
        ):
            with self.subTest(docker_fb10=k4_k9_item):
                self.assertIn(k4_k9_item, docker_card)

        # Spot-check v3.1.22 + v3.1.23 field validation topics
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
            "exec_trace.py",
            "storage_budget.py",
            "topology_refresh.py",
            "[CONFIG-DRIFT-NOTICE]",
            "dhcp_lease_audit.py",
            "ztp_event_timeline.py",
            "device_lifecycle.py",
            "replace-journal.json",
            "ufm_rest_snapshot.py",
            "Unhealthy Port",
            "hostname,sn,type,template,eth0_ip",
            "[ETH0-MAC-MISMATCH][ERROR]",
            "[SN-MISMATCH][ERROR]",
            "[HOSTNAME-MISMATCH][ERROR]",
            "dhcp-server.status=disabled",
            "transit_dynamic",
            "sw01.eth.",
            "sw01.ib.",
            "nohup",
        ):
            with self.subTest(topic=expected_topic):
                self.assertIn(expected_topic, text)


if __name__ == "__main__":
    unittest.main()
