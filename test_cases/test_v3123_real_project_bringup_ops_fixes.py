#!/usr/bin/env python3
"""TDD direct and workflow tests for v3.1.23 real-project bringup & ops fixes (RP-FIX-C).

Covers:
1. `infiniband/bringup/xdr-initial-setup/initial-setup.py`:
   Ignore `"empty"` / `"NA"` / `"n/a"` / `"none"` / `"null"` / `"-"` / `"tbd"` placeholder
   endpoints in P2P `.xlsx`, `.dot`, and text/CSV link files without breaking malformed-link checks.
2. `infiniband/bringup/ufm-setup-upgrade/ufm-setup-upgrade.py`:
   Multi-IP `common.mgmt.http.address` list support (selecting UFM management subnet match,
   else `addresses[0]`, validating all entries), project-root `*.pub` keys skipping 0-byte
   placeholders & respecting `.management-pubkeys`, and top-level `--inputs-only` defaulting to `check`.
3. `infiniband/bringup/xdr-upgrade/upgrade.py`:
   Preserve `ValueError` details in `invalid upgrade configuration (<path>): <reason>`,
   emit `{"ok": False, "error": ...}` on `stdout` when `--json` is passed, and skip calling
   Linux `ip` cleanly when `shutil.which("ip")` is `None` during `--plan`.
4. `tools/http-doctor.py`:
   Fix off-by-one `cand.parent.parent.parent` `HOME` resolution when checking `~/.venvs/http/<name>`,
   and summarize `dhcp_pools["reservations_count"]` instead of dumping per-device `reservations`.
5. `tools/os-image-download.py`:
   Allow read-only `--check` without `root` (`euid != 0`), while keeping `root` mandatory for
   downloading or `--import`.
6. `infra/deploy_infra.py`:
   Prevent `--dry-run` or explicit `--global-file`/`--devices-file` targeting `<proj>` from
   writing `deploy_infra-*.log` into an unrelated `activate-project/99-output-infra/`.
"""

from __future__ import annotations

from contextlib import redirect_stderr, redirect_stdout
import importlib.util
import io
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import tempfile
import base64
import unittest
from unittest import mock
import zipfile


ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))


def _synthetic_ed25519_pubkey(seed_byte: int, comment: str) -> str:
    blob = b"\x00\x00\x00\x0bssh-ed25519\x00\x00\x00 " + bytes([seed_byte]) * 32
    return "ssh-ed25519 " + base64.b64encode(blob).decode("ascii") + f" {comment}"


TEST_ED25519_LAPTOP = _synthetic_ed25519_pubkey(0x11, "laptop@example.invalid")
TEST_ED25519_MGMT = _synthetic_ed25519_pubkey(0x22, "mgmt@example.invalid")


def _owned_temp_root() -> Path:
    env_dir = os.environ.get("HTTP_TEST_OWNED_ROOT")
    base = Path(env_dir) if env_dir else (Path(tempfile.gettempdir()) / f"http-owned-{os.getuid()}")
    base.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(base, 0o700)
    except OSError:
        pass
    return base


def _load_module(module_name: str, rel_path: str):
    target = ROOT / rel_path
    parent = str(target.parent)
    tools_dir = str(ROOT / "tools")
    for entry in (str(ROOT), tools_dir, parent):
        if entry not in sys.path:
            sys.path.insert(0, entry)
    spec = importlib.util.spec_from_file_location(module_name, target)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[module_name] = mod
    spec.loader.exec_module(mod)
    return mod


def _write_minimal_p2p_xlsx(path: Path, sheets: list[tuple[str, list[list[str]]]]) -> None:
    """Build a minimal valid OOXML `.xlsx` workbook using stdlib `zipfile` only."""
    from xml.sax.saxutils import escape

    content_types = [
        '<?xml version="1.0" encoding="UTF-8"?>',
        '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">',
        '  <Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>',
        '  <Default Extension="xml" ContentType="application/xml"/>',
        '  <Override PartName="/xl/workbook.xml" '
        'ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>',
    ]
    wb_sheets = []
    wb_rels = []
    sheet_xmls: dict[str, str] = {}

    def _col_letters(idx: int) -> str:
        out = ""
        n = idx + 1
        while n > 0:
            n, rem = divmod(n - 1, 26)
            out = chr(ord("A") + rem) + out
        return out

    for idx, (title, rows) in enumerate(sheets, 1):
        part = f"xl/worksheets/sheet{idx}.xml"
        content_types.append(
            f'  <Override PartName="/{part}" '
            'ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>'
        )
        wb_sheets.append(f'    <sheet name="{escape(title)}" sheetId="{idx}" r:id="rId{idx}"/>')
        wb_rels.append(
            f'  <Relationship Id="rId{idx}" '
            'Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" '
            f'Target="worksheets/sheet{idx}.xml"/>'
        )
        row_nodes = []
        for r_idx, row in enumerate(rows, 1):
            cells = []
            for c_idx, val in enumerate(row):
                ref = f"{_col_letters(c_idx)}{r_idx}"
                cells.append(f'<c r="{ref}" t="inlineStr"><is><t>{escape(str(val))}</t></is></c>')
            row_nodes.append(f'    <row r="{r_idx}">{"".join(cells)}</row>')
        sheet_xmls[part] = (
            '<?xml version="1.0" encoding="UTF-8"?>\n'
            '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">\n'
            '  <sheetData>\n'
            + "\n".join(row_nodes)
            + "\n  </sheetData>\n</worksheet>\n"
        )

    content_types.append("</Types>\n")
    workbook_xml = (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        '<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" '
        'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">\n'
        "  <sheets>\n"
        + "\n".join(wb_sheets)
        + "\n  </sheets>\n</workbook>\n"
    )
    workbook_rels = (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">\n'
        + "\n".join(wb_rels)
        + "\n</Relationships>\n"
    )
    root_rels = (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">\n'
        '  <Relationship Id="rId1" '
        'Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" '
        'Target="xl/workbook.xml"/>\n'
        "</Relationships>\n"
    )
    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("[Content_Types].xml", "\n".join(content_types))
        zf.writestr("_rels/.rels", root_rels)
        zf.writestr("xl/workbook.xml", workbook_xml)
        zf.writestr("xl/_rels/workbook.xml.rels", workbook_rels)
        for part, payload in sheet_xmls.items():
            zf.writestr(part, payload)


class InitialSetupP2PPlaceholderTests(unittest.TestCase):
    """Bug 1: `initial-setup.py` skips placeholder P2P endpoints (`empty`, `NA`, etc.) while catching real errors."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.initial = _load_module(
            "v3123_rpfixc_initial_setup",
            "infiniband/bringup/xdr-initial-setup/initial-setup.py",
        )
        cls.dist = _load_module("v3123_rpfixc_fleet_dist", "tools/fleet_distribution.py")

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(dir=_owned_temp_root(), prefix="rpfixc-p2p-")
        self.addCleanup(self._tmp.cleanup)
        self.base = Path(self._tmp.name).resolve()

    def test_xlsx_and_dot_skip_empty_and_na_placeholders_across_initial_setup_and_oob_groups(self) -> None:
        xlsx_path = self.base / "p2p.xlsx"
        _write_minimal_p2p_xlsx(
            xlsx_path,
            [
                (
                    "TAN-OOB",
                    [
                        ["Name", "Port", "Name", "Port"],
                        ["ib-leaf01", "eth0", "oob-leaf01", "1"],
                        ["ib-leaf02", "mgmt", "oob-leaf01", "2"],
                        # Multiple unconnected spare cages using "empty" / "EMPTY" / "NA" / "TBD" / "-" / "N/A"
                        ["g04-tan-cp-leaf01", "5/2/2", "empty", "empty"],
                        ["g05-tan-cp-leaf02", "5/2/2", "EMPTY", "EMPTY"],
                        ["empty", "1/1", "g06-tan-cp-leaf01", "5/2/2"],
                        ["g07-tan-cp-leaf01", "5/2/2", "NA", "NA"],
                        ["g08-tan-cp-leaf01", "5/2/2", "n/a", "-"],
                        ["g09-tan-cp-leaf01", "5/2/2", "None", "null"],
                        ["g10-tan-cp-leaf01", "5/2/2", "TBD", "empty"],
                    ],
                )
            ],
        )

        links = self.initial.parse_p2p(xlsx_path)
        self.initial.validate_p2p_links(links)
        self.assertEqual(
            [
                self.initial.Link("ib-leaf01", "eth0", "oob-leaf01", "1"),
                self.initial.Link("ib-leaf02", "mgmt", "oob-leaf01", "2"),
            ],
            links,
        )

        # Workflow check: fleet_distribution.oob_groups consuming initial-setup.parse_p2p
        groups, notes = self.dist.oob_groups(xlsx_path, ["ib-leaf01", "ib-leaf02"], module=self.initial)
        self.assertEqual({"ib-leaf01": "oob-leaf01", "ib-leaf02": "oob-leaf01"}, groups)
        self.assertEqual([], notes)

        # DOT format with "empty" / "NA" spare lines must also skip placeholders
        dot_path = self.base / "p2p.dot"
        dot_path.write_text(
            '"ib-leaf01":"eth0" -- "oob-leaf01":"swp1";\n'
            '"g04-tan-cp-leaf01":"swp5s2" -- "empty":"empty";\n'
            '"g05-tan-cp-leaf02":"swp5s2" -- "empty":"empty";\n'
            '"g06-tan-cp-leaf01":"swp5s2" -- "NA":"NA";\n',
            encoding="utf-8",
        )
        dot_links = self.initial.parse_p2p(dot_path)
        self.initial.validate_p2p_links(dot_links)
        self.assertEqual([self.initial.Link("ib-leaf01", "eth0", "oob-leaf01", "swp1")], dot_links)

    def test_validate_p2p_links_keeps_negative_checks_for_real_malformed_links(self) -> None:
        # Literal empty string passed directly to validate_p2p_links still raises empty device/port
        with self.assertRaisesRegex(self.initial.SetupError, "has an empty device or port"):
            self.initial.validate_p2p_links([self.initial.Link("", "eth0", "oob-leaf01", "1")])

        # Self-loop still raises
        with self.assertRaisesRegex(self.initial.SetupError, "connects an endpoint to itself"):
            self.initial.validate_p2p_links([self.initial.Link("ib-leaf01", "eth0", "ib-leaf01", "eth0")])

        # Duplicate link still raises
        with self.assertRaisesRegex(self.initial.SetupError, "duplicate P2P link"):
            self.initial.validate_p2p_links([
                self.initial.Link("ib-leaf01", "eth0", "oob-leaf01", "1"),
                self.initial.Link("oob-leaf01", "1", "ib-leaf01", "eth0"),
            ])

        # Real multi-peer endpoint conflict still raises
        with self.assertRaisesRegex(self.initial.SetupError, "has multiple peers"):
            self.initial.validate_p2p_links([
                self.initial.Link("ib-leaf01", "eth0", "oob-leaf01", "1"),
                self.initial.Link("ib-leaf02", "eth0", "oob-leaf01", "1"),
            ])


class UfmSetupUpgradeRealProjectFixesTests(unittest.TestCase):
    """Bug 2: `ufm-setup-upgrade.py` multi-IP HTTP list, project-root `.pub` keys, & top-level `--inputs-only`."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.ufm = _load_module(
            "v3123_rpfixc_ufm_setup",
            "infiniband/bringup/ufm-setup-upgrade/ufm-setup-upgrade.py",
        )

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(dir=_owned_temp_root(), prefix="rpfixc-ufm-")
        self.addCleanup(self._tmp.cleanup)
        self.base = Path(self._tmp.name).resolve()

    def _write_project(
        self,
        proj: Path,
        *,
        http_address: object,
        http_port: object = 80,
        ufm_ip: str = "10.43.55.50",
        ufm_mask: str = "255.255.255.0",
        ufm_gw: str = "10.43.55.254",
    ) -> None:
        proj.mkdir(parents=True, exist_ok=True)
        global_doc = {
            "schema_version": 2,
            "common": {
                "mgmt": {
                    "http": {
                        "status": "enabled",
                        "address": http_address,
                        "port": http_port,
                    }
                },
                "switch": {
                    "system": {
                        "dns": {"server": ["8.8.8.8"]},
                        "ntp": {"server": ["ntp.ubuntu.com"]},
                        "date-time": {"timezone": "Etc/UTC"},
                    }
                },
            },
            "servers": [
                {
                    "ufm": {
                        "version": "2.6.1-8",
                        "interfaces": {
                            "alias": {
                                "eth0": "eno8303",
                            },
                            "primary": {
                                "ipmi": {"address": f"{ufm_ip.rsplit('.', 1)[0]}.150/24"},
                                "ib0": "100.126.255.1/16",
                            },
                        },
                    }
                }
            ],
        }
        import yaml

        (proj / "01-global.yaml").write_text(yaml.safe_dump(global_doc, sort_keys=False), encoding="utf-8")
        csv_text = (
            "hostname,type,template,eth0_ip,netmask,eth0_gw,eth0_mac,sn,config_method\n"
            f"ib-ufm01,server_ufm,NA,{ufm_ip},{ufm_mask},{ufm_gw},02:00:00:00:55:50,NA,\n"
        )
        (proj / "ib.csv").write_text(csv_text, encoding="utf-8")
        (proj / "02-devices_config.csv").write_text(csv_text, encoding="utf-8")

    def test_multi_ip_http_address_selects_matching_ufm_subnet_or_first_and_validates_all_items(self) -> None:
        # 1) UFM in 10.43.55.0/24 matches second HTTP IP 10.43.55.220
        proj_match = self.base / "proj-match"
        self._write_project(
            proj_match,
            http_address=["10.43.41.220", "10.43.55.220"],
            http_port=8080,
            ufm_ip="10.43.55.50",
        )
        (proj_match / "laptop.pub").write_text(TEST_ED25519_LAPTOP + "\n", encoding="utf-8")
        plan_match = self.ufm.build_plan(proj_match)
        self.assertEqual([], plan_match.errors)
        self.assertEqual("http://10.43.55.220:8080", plan_match.image_server)

        # 2) UFM in routed subnet 10.43.99.0/24 falls back to addresses[0]
        proj_first = self.base / "proj-first"
        self._write_project(
            proj_first,
            http_address=["10.43.41.220", "10.43.55.220"],
            ufm_ip="10.43.99.50",
            ufm_gw="10.43.99.254",
        )
        (proj_first / "laptop.pub").write_text(TEST_ED25519_LAPTOP + "\n", encoding="utf-8")
        plan_first = self.ufm.build_plan(proj_first)
        self.assertEqual([], plan_first.errors)
        self.assertEqual("http://10.43.41.220:80", plan_first.image_server)

        # 3) Invalid item in list or empty list fails closed even if first item is valid
        for label, bad_addr in (
            ("empty_list", []),
            ("bad_second_ip", ["10.43.41.220", "not-an-ip"]),
            ("non_string_item", ["10.43.41.220", 12345]),
        ):
            with self.subTest(case=label):
                proj_bad = self.base / f"proj-{label}"
                self._write_project(proj_bad, http_address=bad_addr)
                (proj_bad / "laptop.pub").write_text(TEST_ED25519_LAPTOP + "\n", encoding="utf-8")
                plan_bad = self.ufm.build_plan(proj_bad)
                self.assertEqual("", plan_bad.image_server)
                self.assertTrue(
                    any("common.mgmt.http 的 address/port 无效" in err for err in plan_bad.errors),
                    plan_bad.errors,
                )

    def test_project_root_pub_keys_skip_zero_byte_placeholder_and_top_level_inputs_only_runs_check(self) -> None:
        proj = self.base / "day0-proj"
        self._write_project(proj, http_address=["10.43.41.220", "10.43.55.220"])
        (proj / ".management-pubkeys").write_text("mgmt-server.pub\n", encoding="utf-8")
        (proj / "mgmt-server.pub").write_bytes(b"")  # 0-byte pre-load placeholder
        (proj / "laptop.pub").write_text(TEST_ED25519_LAPTOP + "\n", encoding="utf-8")

        # Top-level --inputs-only without explicit `check` subcommand
        for argv in (
            ["--project-dir", str(proj), "--inputs-only"],
            ["--inputs-only", "--project-dir", str(proj)],
            ["--project-dir", str(proj), "check", "--inputs-only"],
        ):
            with self.subTest(argv=argv):
                out = io.StringIO()
                err = io.StringIO()
                with redirect_stdout(out), redirect_stderr(err):
                    rc = self.ufm.main(argv)
                self.assertEqual(0, rc, out.getvalue() + err.getvalue())
                self.assertIn("publickey: laptop.pub", out.getvalue())
                self.assertNotIn("没有 publickey/ 目录", out.getvalue() + err.getvalue())
                self.assertNotIn("空文件", out.getvalue() + err.getvalue())

        # Once 11-load populates mgmt-server.pub, both keys are discovered
        (proj / "mgmt-server.pub").write_text(TEST_ED25519_MGMT + "\n", encoding="utf-8")
        plan_both = self.ufm.build_plan(proj)
        self.assertEqual(["laptop.pub", "mgmt-server.pub"], plan_both.public_keys)
        self.assertEqual([TEST_ED25519_LAPTOP, TEST_ED25519_MGMT], plan_both.key_lines)

        # Conflicting / write-only flags at top level still fail with exit code 2
        for bad_argv in (
            ["--project-dir", str(proj), "--apply"],
            ["--project-dir", str(proj), "--inputs-only", "--credentials-fd", "9"],
            ["login"],
        ):
            with self.subTest(bad_argv=bad_argv), redirect_stderr(io.StringIO()):
                with self.assertRaises(SystemExit) as ctx:
                    self.ufm.parse_args(bad_argv)
                self.assertEqual(2, ctx.exception.code)


class XdrUpgradeErrorAndMacosPlanTests(unittest.TestCase):
    """Bug 3: `upgrade.py` preserves `ValueError` details, emits JSON errors with `--json`, & skips missing `ip`."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.upgrade = _load_module(
            "v3123_rpfixc_xdr_upgrade",
            "infiniband/bringup/xdr-upgrade/upgrade.py",
        )

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(dir=_owned_temp_root(), prefix="rpfixc-upg-")
        self.addCleanup(self._tmp.cleanup)
        self.base = Path(self._tmp.name).resolve()

    def _make_project(self, *, include_upgrade_block: bool) -> Path:
        proj = self.base / ("proj-valid" if include_upgrade_block else "proj-missing-upg")
        proj.mkdir(parents=True, exist_ok=True)
        tpl_header = (ROOT / "DAY0-Prepare/template/02-devices_config.csv").read_text(encoding="utf-8").splitlines()[0]
        width = len(tpl_header.split(","))
        row_cells = [
            "ib-sw01", "MT2401X001", "ib", "NA", "10.43.41.101", "255.255.255.0",
            "10.43.41.254", "02:00:00:00:41:01",
        ] + ["NA"] * (width - 8)
        csv_text = tpl_header + "\n" + ",".join(row_cells) + "\n"
        (proj / "02-devices_config.csv").write_text(csv_text, encoding="utf-8")
        (proj / "ib.csv").write_text(csv_text, encoding="utf-8")

        ib_block: dict[str, object] = {"version": "25-03-1010"}
        http_root = self.base / "http-root"
        (http_root / "image").mkdir(parents=True, exist_ok=True)
        if include_upgrade_block:
            for fname in ("nvos-amd64-25.02.8008.bin", "nvos-amd64-25.03.1010.bin"):
                (http_root / "image" / fname).write_bytes(b"FAKE-OS-IMG" * 20)
            ib_block["upgrade"] = {
                "package_dir": str(http_root),
                "packages": {
                    "os": {
                        "sub_dir": "image",
                        "files": [
                            {"file": "nvos-amd64-25.02.8008.bin"},
                            {"file": "nvos-amd64-25.03.1010.bin"},
                        ],
                    }
                },
            }

        import yaml

        global_doc = {
            "schema_version": 2,
            "common": {
                "mgmt": {
                    "http": {
                        "status": "enabled",
                        "address": ["10.43.41.220", "10.43.55.220"],
                        "http_root": str(http_root),
                    }
                }
            },
            "switches": [{"ib": ib_block}],
        }
        (proj / "01-global.yaml").write_text(yaml.safe_dump(global_doc, sort_keys=False), encoding="utf-8")
        return proj

    def test_invalid_upgrade_config_preserves_reason_emits_json_and_creates_no_log_dir(self) -> None:
        proj = self._make_project(include_upgrade_block=False)
        out = io.StringIO()
        stdout = io.StringIO()
        rc = self.upgrade.run(
            ["--project-dir", str(proj), "--plan", "--os", "--json"],
            out=out,
            stdout=stdout,
        )
        self.assertEqual(self.upgrade.EXIT_BAD_INPUT, rc)
        err_text = out.getvalue()
        self.assertIn(f"invalid upgrade configuration ({proj / '01-global.yaml'}):", err_text)
        # Must include the underlying ValueError reason (not just the file path)
        after_colon = err_text.split(f"({proj / '01-global.yaml'}):", 1)[1].strip()
        self.assertTrue(after_colon, f"expected underlying ValueError detail, got: {err_text!r}")

        payload = json.loads(stdout.getvalue())
        self.assertIs(False, payload["ok"])
        self.assertIn("invalid upgrade configuration", payload["error"])
        self.assertIn(after_colon.splitlines()[0], payload["error"])

        # Early failure must NOT create xdr-upgrade-logs/
        self.assertFalse((proj / "99-output-ib_nvl/bringup/xdr-upgrade-logs").exists())

    def test_macos_plan_without_ip_binary_skips_ip_subprocess_and_emits_no_filenotfound_warning(self) -> None:
        proj = self._make_project(include_upgrade_block=True)
        ssh_dir = self.base / "ssh"
        ssh_dir.mkdir(mode=0o700)
        # Create a dummy key file; we stop at key loading or mock ssh.load_private_key to inspect link stage output
        priv = ssh_dir / "id_ed25519"
        pub = ssh_dir / "id_ed25519.pub"
        priv.write_text("dummy-private\n", encoding="utf-8")
        priv.chmod(0o600)
        pub.write_text(TEST_ED25519_MGMT + "\n", encoding="utf-8")
        known_hosts = ssh_dir / "known_hosts"
        known_hosts.write_text("", encoding="utf-8")

        out = io.StringIO()
        stdout = io.StringIO()
        real_which = shutil.which

        def no_ip_which(cmd: str, *a, **kw):
            if cmd == "ip":
                return None
            return real_which(cmd, *a, **kw)

        with mock.patch.object(shutil, "which", side_effect=no_ip_which):
            rc = self.upgrade.run(
                [
                    "--project-dir", str(proj),
                    "--plan", "--os",
                    "--identity", str(priv),
                    "--management-public-key", str(pub),
                    "--known-hosts", str(known_hosts),
                ],
                out=out,
                stdout=stdout,
            )
        # Reaches key validation after link stage without ever calling `ip`
        self.assertEqual(self.upgrade.EXIT_BAD_INPUT, rc)
        text = out.getvalue()
        self.assertIn("[LINK]", text)
        self.assertNotIn("cannot list local addresses", text)
        self.assertNotIn("No such file or directory: 'ip'", text)


class HttpDoctorVenvAndReservationsTests(unittest.TestCase):
    """Bug 4: `tools/http-doctor.py` venv `HOME` parent fix & `dhcp_pools` reservation summary."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.doctor = _load_module("v3123_rpfixc_doctor", "tools/http-doctor.py")

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(dir=_owned_temp_root(), prefix="rpfixc-doc-")
        self.addCleanup(self._tmp.cleanup)
        self.base = Path(self._tmp.name).resolve()

    def test_venvs_under_dot_venvs_http_resolve_correct_home_and_report_ok(self) -> None:
        fake_home = self.base / "operator-home"
        venv_http = fake_home / ".venvs/http"
        ib_venv = venv_http / "ibsw-upgrade"
        (ib_venv / "bin").mkdir(parents=True)
        (ib_venv / "pyvenv.cfg").write_text("include-system-site-packages = false\nversion = 3.12.0\n", encoding="utf-8")
        (ib_venv / "bin/python").symlink_to(sys.executable)

        observed_homes: list[str] = []

        def fake_check_venv_target(table, t_name, rep, *, import_probe=False):
            observed_homes.append(os.environ.get("HOME", ""))
            # Simulate deps.venv_path("~/.venvs/http/<leaf>") expanding `~` via HOME
            target_dir = Path(os.path.expanduser(table["targets"][t_name]["path"]))
            if not (target_dir / "pyvenv.cfg").is_file():
                rep.add(t_name, "missing", f"venv {target_dir}", "not created", "install")

        fake_deps = mock.MagicMock()
        fake_deps.validate_table = lambda _t: None

        class _FakeReport:
            def __init__(self) -> None:
                self.targets: dict[str, list[dict[str, str]]] = {}

            def add(self, target: str, status: str, item: str, detail: str, fix: str = "") -> None:
                self.targets.setdefault(target, []).append({"status": status, "item": item, "detail": detail})

        fake_deps.Report = _FakeReport
        fake_deps.check_venv_target = fake_check_venv_target

        http_root = self.base / "http"
        (http_root / "infra").mkdir(parents=True)
        (http_root / "infra/dependencies.json").write_text(
            json.dumps({
                "schema_version": 1,
                "targets": {
                    "venv-ibsw-upgrade": {
                        "kind": "venv",
                        "path": "~/.venvs/http/ibsw-upgrade",
                    }
                },
            }),
            encoding="utf-8",
        )
        (http_root / "infra/deps.py").write_text("# stub loaded via mock\n", encoding="utf-8")

        with mock.patch("importlib.util.module_from_spec", return_value=fake_deps), \
                mock.patch("importlib.machinery.SourceFileLoader.exec_module", return_value=None):
            res = self.doctor._inspect_venvs_and_deps(http_root, venv_roots=[venv_http])

        self.assertEqual([str(fake_home)], observed_homes)
        self.assertEqual("OK", res["venvs"]["venv-ibsw-upgrade"]["status"], res)
        self.assertEqual("OK", res["status"], res)

    def test_dhcp_pools_summarizes_reservations_count_without_dumping_per_device_dicts(self) -> None:
        http_root = self.base / "http"
        proj = http_root / "DAY0-Prepare/2099-big-site"
        proj.mkdir(parents=True)
        (http_root / "DAY0-Prepare/activate-project").symlink_to("2099-big-site")
        (http_root / "infra").mkdir(parents=True)
        (http_root / "infra/dependencies.json").write_text(
            json.dumps({"schema_version": 1, "targets": {}}), encoding="utf-8"
        )
        (proj / "01-global.yaml").write_text(
            "schema_version: 2\ncommon:\n  mgmt:\n    http:\n      address: 198.51.100.200\n",
            encoding="utf-8",
        )
        (proj / "02-dhcp-subnet_config.csv").write_text(
            "shared_network,subnet,netmask,range_start,range_end,routers,ztp_service_ip,cumulus_profile,nvos_ztp\n"
            "oob-net,198.51.100.0,255.255.255.0,198.51.100.201,198.51.100.250,198.51.100.254,198.51.100.200,oob,yes\n",
            encoding="utf-8",
        )
        rows = ["hostname,type,template,eth0_ip,netmask,eth0_gw,eth0_mac,sn,config_method"]
        for i in range(1, 51):
            rows.append(
                f"ib-sw{i:03d},ib,NA,198.51.100.{i},255.255.255.0,198.51.100.254,"
                f"02:00:00:00:00:{i:02x},MT2401IB{i:04d},ztp"
            )
        (proj / "02-devices_config.csv").write_text("\n".join(rows) + "\n", encoding="utf-8")

        def fake_systemctl(_cmd, **_kw):
            return subprocess.CompletedProcess(["systemctl"], 0, "ActiveState=active\nSubState=running\n", "")

        rep = self.doctor.inspect_health(
            http_root,
            state_root=self.base / "state",
            finish_state_root=self.base / "finish",
            legacy_web_root=self.base / "legacy",
            command_runner=fake_systemctl,
            venv_roots=[self.base / ".venvs/http"],
            leases_path=self.base / "missing.leases",
        )
        pools = rep["dhcp_pools"]
        self.assertNotIn("reservations", pools)
        self.assertEqual(50, pools["reservations_count"])
        self.assertEqual(1, len(pools["subnets"]))


class OsImageDownloadNonRootCheckTests(unittest.TestCase):
    """Bug 5: `tools/os-image-download.py` allows read-only `--check` as non-root while guarding writes."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.tool = _load_module("v3123_rpfixc_os_img", "tools/os-image-download.py")

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(dir=_owned_temp_root(), prefix="rpfixc-img-")
        self.addCleanup(self._tmp.cleanup)
        self.base = Path(self._tmp.name).resolve()
        self.http = self.base / "http"
        self.http.mkdir()
        self.proj = self.base / "proj"
        self.proj.mkdir()
        (self.proj / "01-global.yaml").write_text(
            'switches:\n  - eth:\n      version: "5.18.1"\n',
            encoding="utf-8",
        )
        (self.proj / "02-devices_config.csv").write_text(
            "hostname,type,template,eth0_ip,netmask,eth0_gw,eth0_mac,eth1_ip,netmask,eth1_gw,eth1_mac\n"
            "leaf01,eth,leaf,198.51.100.11,24,198.51.100.254,02:00:00:00:00:11,,,,\n",
            encoding="utf-8",
        )

    def test_non_root_check_succeeds_without_root_while_download_and_import_require_root(self) -> None:
        # 1) Non-root `--check` when image is missing -> reports missing image (rc == 1, NOT rc == 2 root error)
        out_missing = io.StringIO()
        err_missing = io.StringIO()
        with mock.patch.object(self.tool, "HTTP_ROOT", self.http), \
                mock.patch.object(os, "geteuid", return_value=1000), \
                mock.patch("socket.socket", side_effect=AssertionError("check must remain offline")), \
                redirect_stdout(out_missing), redirect_stderr(err_missing):
            rc_missing = self.tool.main(["--check", "--project-dir", str(self.proj), "--component-type", "eth"])
        self.assertEqual(1, rc_missing, out_missing.getvalue() + err_missing.getvalue())
        self.assertNotIn("需要 root", err_missing.getvalue())
        self.assertIn("cumulus-linux-5.18.1-mlx-amd64.bin", out_missing.getvalue())

        # 2) Non-root `--check` when shared image exists -> rc == 0
        img_dir = self.http / "image"
        img_dir.mkdir()
        img_bin = img_dir / "cumulus-linux-5.18.1-mlx-amd64.bin"
        with img_bin.open("wb") as handle:
            handle.write(b"#!/bin/sh\n")
            handle.truncate(1024 * 1024)
        out_ok = io.StringIO()
        err_ok = io.StringIO()
        with mock.patch.object(self.tool, "HTTP_ROOT", self.http), \
                mock.patch.object(os, "geteuid", return_value=1000), \
                redirect_stdout(out_ok), redirect_stderr(err_ok):
            rc_ok = self.tool.main(["--check", "--project-dir", str(self.proj), "--component-type", "eth"])
        self.assertEqual(0, rc_ok, out_ok.getvalue() + err_ok.getvalue())

        # 2b) Non-root UFM `--check` when root-owned 0700 STATE_ROOT exists -> does not fail with unsafe state error
        (self.proj / "01-global.yaml").write_text(
            'switches:\n  - eth:\n      version: "5.18.1"\n'
            'servers:\n  - ufm:\n      version: "2.6.1-8"\n',
            encoding="utf-8",
        )
        ufm_tar = img_dir / "ufm-appliance-2.6.1-8-omu.x86_64.tar"
        ufm_tar.write_bytes(b"FAKE-UFM-TARBALL")
        fake_state = self.base / "root-state"
        fake_state.mkdir(mode=0o700)
        site_json = self.base / "site.json"
        site_json.write_text(json.dumps({"enabled": {"ufm": True}}), encoding="utf-8")
        root_stat = os.stat_result((stat.S_IFDIR | 0o700, 1, 1, 2, 0, 0, 0, 0, 0, 0))
        orig_lstat = Path.lstat

        def fake_lstat(p: Path):
            if p == fake_state:
                return root_stat
            return orig_lstat(p)

        out_ufm = io.StringIO()
        err_ufm = io.StringIO()
        with mock.patch.object(self.tool, "HTTP_ROOT", self.http), \
                mock.patch.object(self.tool, "STATE_ROOT", fake_state), \
                mock.patch.object(os, "geteuid", return_value=1000), \
                mock.patch.object(Path, "lstat", fake_lstat), \
                redirect_stdout(out_ufm), redirect_stderr(err_ufm):
            rc_ufm = self.tool.main(
                [
                    "--check", "--project-dir", str(self.proj),
                    "--component-type", "ufm", "--all-declared",
                    "--catalog", str(site_json),
                ]
            )
        self.assertEqual(1, rc_ufm, out_ufm.getvalue() + err_ufm.getvalue())
        self.assertIn("UFM 已存在，未验证", out_ufm.getvalue())
        self.assertNotIn("不安全", err_ufm.getvalue())

        # 3) Non-root download (no `--check`) and `--import` MUST still fail closed with rc == 2
        incoming = self.base / "cumulus-linux-5.18.1-mlx-amd64.bin"
        incoming.write_bytes(b"#!/bin/sh\nPAYLOAD\n")
        for write_argv in (
            ["--project-dir", str(self.proj), "--component-type", "eth"],
            ["--project-dir", str(self.proj), "--component-type", "eth", "--import", str(incoming)],
        ):
            with self.subTest(argv=write_argv):
                err_write = io.StringIO()
                with mock.patch.object(self.tool, "HTTP_ROOT", self.http), \
                        mock.patch.object(os, "geteuid", return_value=1000), \
                        redirect_stdout(io.StringIO()), redirect_stderr(err_write):
                    rc_write = self.tool.main(write_argv)
                self.assertEqual(2, rc_write)
                self.assertIn("需要 root", err_write.getvalue())


class DeployInfraLogIsolationTests(unittest.TestCase):
    """Bug 6: `infra/deploy_infra.py` never pollutes unrelated `activate-project/99-output-infra/`."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(dir=_owned_temp_root(), prefix="rpfixc-infra-")
        self.addCleanup(self._tmp.cleanup)
        self.base = Path(self._tmp.name).resolve()
        self.repo = self.base / "http"
        for rel in (
            "infra/deploy_infra.py",
            "infra/infra-setup.py",
            "infra/ubuntu24_host.py",
            "infra/infra-teardown.sh",
            "infra/infra-neutral.conf",
            "tools/cli_args.py",
            "tools/ntp_servers.py",
            "tools/infra_components.py",
            "tools/project_contract.py",
            "tools/project_pointer.py",
        ):
            dst = self.repo / rel
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(ROOT / rel, dst)

        self.proj_active = self.repo / "DAY0-Prepare/2099-active-proj"
        (self.proj_active / "99-output-infra").mkdir(parents=True)
        self._populate_project(self.proj_active, server_ip="192.0.2.11")

        self.proj_other = self.repo / "DAY0-Prepare/2099-other-proj"
        (self.proj_other / "99-output-infra").mkdir(parents=True)
        self._populate_project(self.proj_other, server_ip="192.0.2.22")

        (self.repo / "DAY0-Prepare/activate-project").symlink_to("2099-active-proj")
        (self.repo / "infra/logs").symlink_to("../DAY0-Prepare/activate-project/99-output-infra")
        (self.repo / "infra/01-global.yaml").symlink_to("../DAY0-Prepare/activate-project/01-global.yaml")
        (self.repo / "infra/02-devices_config.csv").symlink_to("../DAY0-Prepare/activate-project/02-devices_config.csv")

    @staticmethod
    def _populate_project(proj: Path, *, server_ip: str) -> None:
        (proj / "01-global.yaml").write_text(
            "schema_version: 2\n"
            "common:\n"
            "  mgmt:\n"
            "    http:\n"
            "      address: 192.0.2.1\n"
            "  switch:\n"
            "    system:\n"
            "      dns:\n"
            "        server: [8.8.8.8]\n"
            "      ntp:\n"
            "        server: [ntp.ubuntu.com]\n"
            "      date-time:\n"
            "        timezone: Etc/UTC\n",
            encoding="utf-8",
        )
        (proj / "02-devices_config.csv").write_text(
            f"hostname,type,eth0_ip\nmgmt-srv,server_mgmt,{server_ip}\n",
            encoding="utf-8",
        )

    def _run_deploy(self, *args: str) -> subprocess.CompletedProcess[str]:
        fake_bin = self.base / "fake-bin"
        fake_bin.mkdir(exist_ok=True)
        ifconfig_sh = fake_bin / "ifconfig"
        ifconfig_sh.write_text("#!/bin/sh\necho 'en0: flags=8863<UP>'\necho '  inet 192.0.2.1 netmask 0xffffff00'\n", encoding="utf-8")
        ifconfig_sh.chmod(0o755)
        ip_sh = fake_bin / "ip"
        ip_sh.write_text("#!/bin/sh\nexit 1\n", encoding="utf-8")
        ip_sh.chmod(0o755)
        env = {**os.environ, "PATH": f"{fake_bin}:{os.environ.get('PATH', '')}"}
        return subprocess.run(
            [sys.executable, "-B", str(self.repo / "infra/deploy_infra.py"), *args],
            cwd=self.repo / "infra",
            env=env,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )

    def test_dry_run_never_writes_logs_into_active_or_explicit_project(self) -> None:
        # 1) Explicit --global-file / --devices-file pointing to `proj_other` with --dry-run
        res_explicit = self._run_deploy(
            "--dry-run",
            "--http-server-ip", "192.0.2.1",
            "--global-file", str(self.proj_other / "01-global.yaml"),
            "--devices-file", str(self.proj_other / "02-devices_config.csv"),
        )
        self.assertEqual(0, res_explicit.returncode, res_explicit.stdout + res_explicit.stderr)
        self.assertIn("192.0.2.22", res_explicit.stdout)
        self.assertEqual([], list((self.proj_active / "99-output-infra").glob("deploy_infra-*.log")))
        self.assertEqual([], list((self.proj_other / "99-output-infra").glob("deploy_infra-*.log")))

        # 2) Even if `activate-project` is removed (unsetup), explicit project `--dry-run` still works cleanly!
        (self.repo / "DAY0-Prepare/activate-project").unlink()
        res_no_active = self._run_deploy(
            "--dry-run",
            "--http-server-ip", "192.0.2.1",
            "--global-file", str(self.proj_other / "01-global.yaml"),
            "--devices-file", str(self.proj_other / "02-devices_config.csv"),
        )
        self.assertEqual(0, res_no_active.returncode, res_no_active.stdout + res_no_active.stderr)
        self.assertEqual([], list((self.proj_other / "99-output-infra").glob("deploy_infra-*.log")))

        # 3) Restore `activate-project` and run default `--dry-run`: must NOT pollute active project logs either!
        (self.repo / "DAY0-Prepare/activate-project").symlink_to("2099-active-proj")
        res_default_dry = self._run_deploy("--dry-run", "--http-server-ip", "192.0.2.1")
        self.assertEqual(0, res_default_dry.returncode, res_default_dry.stdout + res_default_dry.stderr)
        self.assertEqual([], list((self.proj_active / "99-output-infra").glob("deploy_infra-*.log")))

    def test_non_dry_run_explicit_project_writes_log_to_target_project_not_unrelated_active_project(self) -> None:
        res_prep = self._run_deploy(
            "--prepare-only",
            "--http-server-ip", "192.0.2.1",
            "--global-file", str(self.proj_other / "01-global.yaml"),
            "--devices-file", str(self.proj_other / "02-devices_config.csv"),
        )
        self.assertEqual(0, res_prep.returncode, res_prep.stdout + res_prep.stderr)
        self.assertEqual([], list((self.proj_active / "99-output-infra").glob("deploy_infra-*.log")))
        self.assertEqual(1, len(list((self.proj_other / "99-output-infra").glob("deploy_infra-*.log"))))


class InitialSetupWorkerExitSigtermSafetyTests(unittest.TestCase):
    """`_worker_entry` must restore `signal.SIG_DFL` on `SIGTERM` before returning so a late
    `SIGTERM` delivered during `multiprocessing/popen_fork.py`'s `finally: os._exit(code)` never
    raises `SetupError` across `os._exit` or escapes `Process.start()` into the caller.
    """

    def test_worker_entry_restores_sigterm_default_before_returning(self) -> None:
        import multiprocessing
        import signal
        from types import SimpleNamespace
        from unittest import mock
        from test_cases.module_loader import load_script

        init_mod = load_script(
            "v3123_worker_sigterm_safety",
            ROOT / "infiniband/bringup/xdr-initial-setup/initial-setup.py",
        )
        parent_conn, child_conn = multiprocessing.Pipe()
        self.addCleanup(parent_conn.close)
        task = SimpleNamespace(
            target=SimpleNamespace(ib=SimpleNamespace(hostname="EXAMPLE-IB002")),
            ethernet_password="eth-secret-placeholder",
        )
        args = SimpleNamespace(verbose=False)
        # This entry normally runs in a child. Restore its module binding here
        # so the in-process test releases the Event's macOS semaphore handles.
        self.addCleanup(setattr, init_mod, "_WORKER_STOP", init_mod._WORKER_STOP)
        stop_event = multiprocessing.Event()
        prev_sigterm = signal.getsignal(signal.SIGTERM)
        prev_sigint = signal.getsignal(signal.SIGINT)
        prev_stdin = sys.stdin
        prev_getpass = init_mod.getpass.getpass
        try:
            with mock.patch.object(
                init_mod,
                "execute_ib_task",
                return_value={"hostname": "EXAMPLE-IB002", "outcome": "NOT_ATTEMPTED", "direct_rows": []},
            ):
                init_mod._worker_entry(
                    child_conn, task, args, None, "ib-secret-placeholder", None, [], None, False, stop_event, ()
                )
            self.assertEqual(signal.SIG_DFL, signal.getsignal(signal.SIGTERM))
            self.assertTrue(parent_conn.poll(1.0))
            kind, payload = parent_conn.recv()
            self.assertEqual("result", kind)
            self.assertEqual("EXAMPLE-IB002", payload["hostname"])
        finally:
            try:
                if sys.stdin is not prev_stdin:
                    sys.stdin.close()
            except OSError:
                pass
            sys.stdin = prev_stdin
            init_mod.getpass.getpass = prev_getpass
            signal.signal(signal.SIGTERM, prev_sigterm)
            signal.signal(signal.SIGINT, prev_sigint)


if __name__ == "__main__":
    unittest.main()
