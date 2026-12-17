"""Contract tests for the fail-closed public Git repository audit."""

from __future__ import annotations

import base64
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import stat
import struct
import subprocess
import sys
import tempfile
import unittest
from unittest import mock


ROOT = Path(__file__).resolve().parents[1]
AUDIT = ROOT / "test_cases/audit_public_tree.py"
TOPLEVEL_REQUIREMENTS = (
    ("Jinja2", "3.1.6"),
    ("PyYAML", "6.0.3"),
    ("pandas", "2.3.3"),
    ("openpyxl", "3.1.5"),
    ("XlsxWriter", "3.2.9"),
)
TOPLEVEL_LOCK = ROOT / "requirements-container-top-level.lock"
TOPLEVEL_WHEELS = (
    (
        "Jinja2",
        "3.1.6",
        (
            (
                "jinja2-3.1.6-py3-none-any.whl",
                "85ece4451f492d0c13c5dd7c13a64681a86afae63a5f347908daf103ce6d2f67",
            ),
        ),
    ),
    (
        "PyYAML",
        "6.0.3",
        (
            (
                "pyyaml-6.0.3-cp312-cp312-manylinux2014_aarch64."
                "manylinux_2_17_aarch64.manylinux_2_28_aarch64.whl",
                "9149cad251584d5fb4981be1ecde53a1ca46c891a79788c0df828d2f166bda28",
            ),
            (
                "pyyaml-6.0.3-cp312-cp312-manylinux2014_x86_64."
                "manylinux_2_17_x86_64.manylinux_2_28_x86_64.whl",
                "ba1cc08a7ccde2d2ec775841541641e4548226580ab850948cbfda66a1befcdc",
            ),
        ),
    ),
    (
        "pandas",
        "2.3.3",
        (
            (
                "pandas-2.3.3-cp312-cp312-manylinux_2_24_x86_64."
                "manylinux_2_28_x86_64.whl",
                "b3d11d2fda7eb164ef27ffc14b4fcab16a80e1ce67e9f57e19ec0afaf715ba89",
            ),
            (
                "pandas-2.3.3-cp312-cp312-manylinux_2_24_aarch64."
                "manylinux_2_28_aarch64.whl",
                "ecaf1e12bdc03c86ad4a7ea848d66c685cb6851d807a26aa245ca3d2017a1908",
            ),
        ),
    ),
    (
        "openpyxl",
        "3.1.5",
        (
            (
                "openpyxl-3.1.5-py2.py3-none-any.whl",
                "5282c12b107bffeef825f4617dc029afaf41d0ea60823bbb665ef3079dc79de2",
            ),
        ),
    ),
    (
        "XlsxWriter",
        "3.2.9",
        (
            (
                "xlsxwriter-3.2.9-py3-none-any.whl",
                "9a5db42bc5dff014806c58a20b9eae7322a134abb6fce3c92c181bfb275ec5b3",
            ),
        ),
    ),
)


def load_module(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot import {path}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


PUBLIC_AUDIT = load_module("public_audit_under_contract_test", AUDIT)


class PublicRepositoryAuditContractTest(unittest.TestCase):
    maxDiff = None

    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        subprocess.run(
            ["git", "init", "-q", str(self.root)],
            check=True,
            text=True,
            capture_output=True,
        )
        self.write(".gitignore", "ignored/\n__pycache__/\n")

    def write(self, relative: str, content: str | bytes = "safe\n") -> Path:
        target = self.root / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        if isinstance(content, bytes):
            target.write_bytes(content)
        else:
            target.write_text(content, encoding="utf-8")
        return target

    def git(self, *args: str) -> None:
        subprocess.run(
            ["git", "-C", str(self.root), *args],
            check=True,
            text=True,
            capture_output=True,
        )

    def audit(self) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, "-B", str(AUDIT), "--root", str(self.root)],
            text=True,
            capture_output=True,
            check=False,
        )

    def assert_rejected(self, result: subprocess.CompletedProcess[str], kind: str):
        self.assertNotEqual(0, result.returncode, result.stdout + result.stderr)
        self.assertIn(f"[{kind}]", result.stderr)

    @staticmethod
    def factory_source_lines() -> list[bytes]:
        return (ROOT / "tools/control-auth.py").read_bytes().splitlines(
            keepends=True
        )

    def install_exact_factory_block(self) -> list[bytes]:
        lines = self.factory_source_lines()
        expected_line_digests = {
            37: "a413f1a3384e97dec91a9e4922d249208698c44286f8f9261e9000d40765dfff",
            38: "503d66d2392e60e24306ed201cf57f9ce8117a0dbcdd05a361de712002199ee6",
        }
        for line_number, expected_digest in expected_line_digests.items():
            self.assertEqual(
                expected_digest,
                hashlib.sha256(lines[line_number - 1]).hexdigest(),
            )
        self.assertEqual(
            "e3be7cb0122e5b189744e1133a955a40be4a8c2254a37bffa942298f9a15032a",
            hashlib.sha256(b"".join(lines[35:39])).hexdigest(),
        )
        self.write(
            "tools/control-auth.py",
            b"# exact line padding\n" * 35 + b"".join(lines[35:39]),
        )
        return lines

    def assert_no_verifier_value_in_output(
        self, result: subprocess.CompletedProcess[str], lines: list[bytes]
    ) -> None:
        output = result.stdout + result.stderr
        for line_number in (37, 38):
            record = lines[line_number - 1].split(b'"', 2)[1]
            verifier = record.split(b":", 1)[1].split(b"\\n", 1)[0]
            self.assertNotIn(verifier.decode("ascii"), output)

    def test_exact_public_factory_verifiers_are_narrow_and_fail_closed(self):
        lines = self.install_exact_factory_block()
        result = self.audit()
        self.assertEqual(0, result.returncode, result.stdout + result.stderr)

        canonical = self.root / "tools/control-auth.py"
        exact = canonical.read_bytes()
        self.write("src/copied-helper.py", exact)
        result = self.audit()
        self.assert_rejected(result, "password-hash")
        self.assertIn("unknown reusable password hash", result.stderr)
        self.assert_no_verifier_value_in_output(result, lines)
        (self.root / "src/copied-helper.py").unlink()

        original_lines = exact.splitlines(keepends=True)
        mutations = []
        changed_hash_line = bytearray(original_lines[36])
        end = changed_hash_line.index(b"\\n\"")
        changed_hash_line[end - 1] = ord("A") if changed_hash_line[end - 1] != ord("A") else ord("B")
        mutations.append((36, bytes(changed_hash_line)))
        mutations.append((36, original_lines[36].replace(b"nvis:", b"root:")))
        mutations.append((36, original_lines[36].replace(b"$12$", b"$11$")))
        mutations.append((36, b'    b"nvis:removed\\n"\n'))
        mutations.append((35, b"FACTORY_RECORDS = tuple((\n"))
        for index, (line_index, replacement) in enumerate(mutations):
            with self.subTest(mutation=index):
                candidate = list(original_lines)
                candidate[line_index] = replacement
                canonical.write_bytes(b"".join(candidate))
                result = self.audit()
                self.assert_rejected(result, "password-hash")
                self.assertIn("known factory record line changed", result.stderr)
                self.assertIn("update the allowlist digest", result.stderr)
                self.assertIn("re-run the semantic factory tests", result.stderr)
                self.assert_no_verifier_value_in_output(result, lines)

        canonical.write_bytes(exact)
        alphabetic_body = "A" * 53
        third = (
            "    b\"other:$2y$12$" + alphabetic_body + "\\n\"\n"
        ).encode("ascii")
        canonical.write_bytes(exact + third)
        result = self.audit()
        self.assert_rejected(result, "password-hash")
        self.assert_no_verifier_value_in_output(result, lines)

        canonical.write_bytes(exact)
        unrelated = "$" + "2y$12$" + "Z" * 53
        self.write("src/unrelated-verifier.txt", unrelated + "\n")
        result = self.audit()
        self.assert_rejected(result, "password-hash")
        self.assertIn("unknown reusable password hash", result.stderr)
        self.assertNotIn(unrelated, result.stdout + result.stderr)

    def test_factory_authority_requires_exactly_two_line_digests(self):
        lines = self.factory_source_lines()
        authorities = PUBLIC_AUDIT.PUBLIC_FACTORY_VERIFIER_LINE_AUTHORITIES
        self.assertEqual(2, len(authorities))
        third = (39, hashlib.sha256(b"third\n").hexdigest())
        with mock.patch.object(
            PUBLIC_AUDIT,
            "PUBLIC_FACTORY_VERIFIER_LINE_AUTHORITIES",
            authorities + (third,),
        ):
            with self.assertRaisesRegex(
                PUBLIC_AUDIT.AuditError, "exactly two"
            ):
                PUBLIC_AUDIT.scan_content(
                    "tools/control-auth.py", b"".join(lines)
                )

    def test_first_commit_scans_untracked_candidates_but_not_ignored_files(self):
        self.write("src/tool.py", "print('safe')\n")
        self.write("ignored/operator.pub", self.valid_public_key())
        result = self.audit()
        self.assertEqual(0, result.returncode, result.stdout + result.stderr)
        self.assertIn("2 Git candidate", result.stdout)

        secret = "gh" + "p_" + "A" * 36
        self.write("src/credentials.txt", secret + "\n")
        result = self.audit()
        self.assert_rejected(result, "token")
        self.assertNotIn(secret, result.stdout + result.stderr)

    def test_staged_blob_is_scanned_even_when_worktree_copy_is_clean(self):
        secret = "gh" + "p_" + "S" * 36
        self.write("src/staged.txt", secret + "\n")
        self.git("add", "src/staged.txt")
        self.write("src/staged.txt", "safe worktree copy\n")

        result = self.audit()
        self.assert_rejected(result, "token")
        self.assertNotIn(secret, result.stdout + result.stderr)

    def test_tracked_field_project_is_rejected_even_when_ignore_is_bypassed(self):
        field_path = "DAY0-Prepare/2099-customer/02-devices_config.csv"
        private_ip = ".".join(("10", "0", "0", "1"))
        self.write(field_path, f"hostname,eth0_ip\nfield-leaf,{private_ip}\n")
        self.git("add", "-f", field_path)
        result = self.audit()
        self.assert_rejected(result, "field-path")
        self.assertIn("2099-customer", result.stderr)

    def test_force_added_internal_documentation_is_rejected(self):
        self.write("README.md", "field-only operating notes\n")
        self.git("add", "-f", "README.md")
        self.assert_rejected(self.audit(), "field-path")

        (self.root / "README.md").unlink()
        self.git("rm", "--cached", "README.md")
        internal = "ztp/optimize/issue-tracker/OPT-999/README.md"
        self.write(internal, "field incident evidence\n")
        self.git("add", "-f", internal)
        self.assert_rejected(self.audit(), "field-path")

    def test_private_ipv4_and_non_synthetic_mac_are_rejected_without_value_leak(self):
        private_ip = ".".join(("10", "43", "241", "9"))
        field_mac = ":".join(("04", "c5", "cd", "5c", "ad", "c0"))
        source = self.write(
            "src/config.py",
            "endpoint = " + repr(private_ip) + "\nmac = " + repr(field_mac) + "\n",
        )
        result = self.audit()
        self.assert_rejected(result, "non-synthetic-mac")
        self.assertNotIn(field_mac, result.stdout + result.stderr)

        source.unlink()
        compact_field_mac = "".join(("04", "c5", "cd", "5c", "ad", "c0"))
        compact_source = self.write(
            "src/compact_identity.py",
            "mac_plain = " + repr(compact_field_mac) + "\n",
        )
        result = self.audit()
        self.assert_rejected(result, "non-synthetic-mac")
        self.assertNotIn(compact_field_mac, result.stdout + result.stderr)
        compact_source.unlink()

        # Owner 2026-12-17 14:39: private IPv4 literals in templates/comments/source pass audit,
        # while credentials and keys remain rejected.
        private_template = "10." + "43.1.{host}"
        self.write(
            "src/examples.py",
            f"# vip: {private_ip}\n"
            f"template_net = f{private_template!r}\n"
            "hosts = ['192.0.2.10', '198.51.100.8', '203.0.113.7', '192.168.1.1', "
            "'127.0.0.1', '02:00:00:00:00:01', "
            "'00:00:00:00:00:00']\n",
        )
        self.assertEqual(0, self.audit().returncode)

        secret_key = "pass" + "word"
        secret_val = "SuperSecret" + "Value99!"
        secret_cfg = self.write("src/secret.yaml", f"{secret_key}: '{secret_val}'\n")
        self.assert_rejected(self.audit(), "cleartext-credential")
        secret_cfg.unlink()

    def test_vrr_protocol_mac_is_allowed_only_with_explicit_vrr_semantics(self):
        vrr_base = ":".join(("00", "00", "5e", "00", "00", "00"))
        vrr_vlan = ":".join(("00", "00", "5e", "00", "00", "64"))
        source = self.write(
            "src/vrr.yaml",
            f"base_mac: {vrr_base}\nvrr_mac: {vrr_vlan}\n",
        )
        result = self.audit()
        self.assertEqual(0, result.returncode, result.stdout + result.stderr)

        source.write_text(f"device_mac: {vrr_vlan}\n", encoding="utf-8")
        result = self.audit()
        self.assert_rejected(result, "non-synthetic-mac")
        self.assertNotIn(vrr_vlan, result.stdout + result.stderr)

    def test_sensitive_path_components_are_rejected_without_value_leak(self):
        private_ip = ".".join(("172", "20", "1", "5"))
        self.write(f"src/{private_ip}/tool.py")
        self.assertEqual(0, self.audit().returncode)
        (self.root / f"src/{private_ip}/tool.py").unlink()

        field_mac = ":".join(("04", "c5", "cd", "5c", "ad", "c0"))
        self.write(f"src/{field_mac}/tool.py")
        result = self.audit()
        self.assert_rejected(result, "sensitive-path")
        self.assertNotIn(field_mac, result.stdout + result.stderr)
        (self.root / f"src/{field_mac}/tool.py").unlink()
        credential = "path-" + "only-secret-value"
        sensitive_path = "src/pass" + "word=" + credential + "/tool.py"
        self.write(sensitive_path)
        result = self.audit()
        self.assert_rejected(result, "sensitive-path")
        self.assertNotIn(credential, result.stdout + result.stderr)

        (self.root / sensitive_path).unlink()
        self.write("config/.env.production", "MODE=example\n")
        self.assert_rejected(self.audit(), "sensitive-path")

    def test_python_names_after_credential_keywords_are_code_not_literals(self):
        """Owner 2026-10-23: a keyword argument that passes a variable named like a credential
        (the password or api key keyword given a Python name) carries no secret value."""
        call = ("connect(host, pass" + "word=pass" + "word, api" + "_key=self.api" + "_key, "
                "timeout=5)\n")
        self.write("src/client.py", "self.pass" + "word = pass" + "word\n" + call)
        result = self.audit()
        self.assertEqual(0, result.returncode, result.stdout + result.stderr)
        literal = "Correct" + "Horse" + "Battery9"
        for name, text in (
            ("src/embedded.py", 'CONFIG = """\n' + "pass" + "word=" + literal + '\n"""\n'),
            ("src/comment.py", "# pass" + "word=" + literal + "\n"),
            ("src/number.py", "connect(pass" + "word=12345678, timeout=5)\n"),
            ("src/settings.cfg", "pass" + "word=" + literal + "\n"),
            ("src/mixed.py", "connect(pass" + "word=pass" + "word, api" + "_key=" + literal + ", x=1)\n"),
        ):
            with self.subTest(file=name):
                path = self.write(name, text)
                result = self.audit()
                self.assert_rejected(result, "cleartext-credential")
                self.assertNotIn(literal, result.stdout + result.stderr)
                path.unlink()

    def test_cleartext_credential_and_rounds_password_hash_are_rejected(self):
        credential = "correct-" + "horse-battery-staple"
        assignment = "pass" + "word = " + repr(credential) + "\n"
        path = self.write("src/settings.py", assignment)
        result = self.audit()
        self.assert_rejected(result, "cleartext-credential")
        self.assertNotIn(credential, result.stdout + result.stderr)
        path.unlink()

        unquoted = "another-" + "unsafe-value"
        unquoted_assignment = "pass" + "word: " + unquoted + "\n"
        path = self.write("src/settings.yaml", unquoted_assignment)
        result = self.audit()
        self.assert_rejected(result, "cleartext-credential")
        self.assertNotIn(unquoted, result.stdout + result.stderr)
        path.unlink()

        password_hash = "$" + "6$rounds=5000$salt$" + "A" * 86
        self.write("src/hash.txt", password_hash + "\n")
        result = self.audit()
        self.assert_rejected(result, "password-hash")
        self.assertNotIn(password_hash, result.stdout + result.stderr)

    def test_images_and_unknown_binary_content_fail_closed(self):
        self.write("src/screenshot.png", b"\x89PNG\r\n\x1a\nsynthetic")
        self.assert_rejected(self.audit(), "binary-artifact")
        (self.root / "src/screenshot.png").unlink()

        self.write("src/payload.dat", b"safe-prefix\x00binary-tail")
        self.assert_rejected(self.audit(), "binary-content")

    def test_blob_larger_than_five_mib_is_rejected(self):
        target = self.write("src/large.dat", b"")
        with target.open("wb") as handle:
            handle.truncate(5 * 1024 * 1024 + 1)
        self.assert_rejected(self.audit(), "large-blob")

    def test_symlink_must_be_relative_internal_present_and_publishable(self):
        self.write("src/target.txt")
        os.symlink("target.txt", self.root / "src/good-link")
        self.assertEqual(0, self.audit().returncode)

        (self.root / "src/good-link").unlink()
        os.symlink("/etc/passwd", self.root / "src/absolute-link")
        self.assert_rejected(self.audit(), "absolute-symlink")

        (self.root / "src/absolute-link").unlink()
        os.symlink("../../outside", self.root / "src/escape-link")
        self.assert_rejected(self.audit(), "escaping-symlink")

        (self.root / "src/escape-link").unlink()
        os.symlink("missing.txt", self.root / "src/broken-link")
        self.assert_rejected(self.audit(), "broken-symlink")

        (self.root / "src/broken-link").unlink()
        ignored = self.write("ignored/local-only.txt")
        os.symlink(os.path.relpath(ignored, self.root / "src"), self.root / "src/private-link")
        self.assert_rejected(self.audit(), "unpublished-symlink")

    def test_private_key_password_hash_token_and_public_key_are_rejected(self):
        cases = {
            "private-key": (
                "src/private.txt",
                "-----BEGIN " + "PRIVATE KEY-----\nnot-a-real-key\n",
            ),
            "password-hash": (
                "src/password.txt",
                "$" + "6$abcdefghijklmnop$" + "A" * 86 + "\n",
            ),
            "token": (
                "src/token.txt",
                "github_" + "pat_" + "A" * 22 + "_" + "B" * 59 + "\n",
            ),
            "ssh-public-key": ("src/operator.txt", self.valid_public_key()),
        }
        for expected_kind, (relative, content) in cases.items():
            with self.subTest(kind=expected_kind):
                path = self.write(relative, content)
                result = self.audit()
                self.assert_rejected(result, expected_kind)
                self.assertNotIn(content.strip(), result.stdout + result.stderr)
                path.unlink()

    def test_nonempty_public_key_file_is_rejected_even_if_payload_is_malformed(self):
        self.write("examples/operator.pub", "placeholder-not-a-key\n")
        self.assert_rejected(self.audit(), "credential-file")

    def test_force_added_mixed_case_ssh_private_sentinel_is_never_public(self):
        sentinel = "DOCKER_MGMT_PUBLIC_SECRET_26fbed634a134d35"
        private = self.write(
            ".SSH/id_ed25519",
            "-----BEGIN " + "OPENSSH PRIVATE KEY-----\n"
            + sentinel
            + "\n-----END " + "OPENSSH PRIVATE KEY-----\n",
        )
        self.git("add", "-f", os.fspath(private.relative_to(self.root)))
        result = self.audit()
        self.assert_rejected(result, "private-key")
        self.assertNotIn(sentinel, result.stdout + result.stderr)

    def test_exact_synthetic_fixture_exception_cannot_move_or_change(self):
        marker = "    -----BEGIN " + "PRIVATE KEY-----\n"
        end_marker = "    -----END " + "PRIVATE KEY-----\n"
        expected = "test_cases/test_diagnostic_bundle.py"
        lines = ["# padding\n"] * 76 + [marker, "    {sentinel}\n", end_marker]
        self.write(expected, "".join(lines))
        self.assertEqual(0, self.audit().returncode)

        source = self.root / expected
        source.write_text(
            source.read_text(encoding="utf-8").replace("    {sentinel}\n", "    changed\n"),
            encoding="utf-8",
        )
        self.assert_rejected(self.audit(), "private-key")

        source.write_text("".join(lines), encoding="utf-8")
        source.write_text("# inserted\n" + source.read_text(encoding="utf-8"), encoding="utf-8")
        self.assert_rejected(self.audit(), "private-key")

        source.unlink()
        self.write("test_cases/copied_fixture.py", "".join(lines))
        self.assert_rejected(self.audit(), "private-key")

    def test_zero_byte_canonical_placeholders_are_exactly_scoped(self):
        allowed = "DAY0-Prepare/template/mgmt-server.pub"
        self.write(allowed, b"")
        self.assertEqual(0, self.audit().returncode)

        self.write(allowed, "ssh placeholder\n")
        self.assert_rejected(self.audit(), "credential-file")

        (self.root / allowed).unlink()
        self.write("examples/mgmt-server.pub", b"")
        self.assert_rejected(self.audit(), "credential-file")

    def test_output_directory_sentinel_content_is_exact(self):
        path = "DAY0-Prepare/template/99-output-eth/.gitkeep"
        marker = "# Retain this empty runtime-output skeleton in source checkouts.\n"
        self.write(path, marker)
        self.assertEqual(0, self.audit().returncode)

        self.write(path, marker + "field output\n")
        self.assert_rejected(self.audit(), "placeholder-content")

    def test_infra_output_sentinel_is_exact_without_opening_output_tree(self):
        path = "DAY0-Prepare/template/99-output-infra/.gitkeep"
        marker = "# Retain this empty runtime-output skeleton in source checkouts.\n"
        self.write(path, marker)
        self.assertEqual(0, self.audit().returncode)

        self.write(path, marker + "field output\n")
        self.assert_rejected(self.audit(), "placeholder-content")
        (self.root / path).unlink()
        self.write("DAY0-Prepare/template/99-output-infra/extra", marker)
        self.assert_rejected(self.audit(), "field-path")

    # WP7: this list is the publication contract, not the audit's allowlist.
    P1_LOG_SEEDS = ("01-inventory.log", "02-port-mapping.log", "03-splitter.log")
    P1_CUMULUS_RULES = P1_LOG_SEEDS + (
        "air-template-no-oob.json", "air-template.json", "lldpq-template.dot",
    )
    P1_XLSX = "DAY0-Prepare/template/p2p-rules/cvt-template.xlsx"
    # Digest of the independently reviewed synthetic public workbook (not a site workbook).
    P1_XLSX_SHA256 = "80e4d1260c24fd33dae6b4cefaf92ac0db5462a30202bc4126ca43aff1a3ba87"

    def p1_workbook(self):
        seed = ROOT / self.P1_XLSX
        self.assertEqual(seed, seed.resolve(strict=True))
        content = seed.read_bytes()
        self.assertEqual(self.P1_XLSX_SHA256, hashlib.sha256(content).hexdigest())
        return content

    def assert_audit_rejects_path(self, relative):
        result = self.audit()
        self.assertEqual(1, result.returncode, result.stdout + result.stderr)
        self.assertIn(f'"{relative}" [', result.stderr)

    def test_p1_seven_public_seeds_including_exact_workbook_are_publishable(self):
        # The lifecycle publisher re-indexes its copy with plain git add --all.
        # Scanning just those members Git happened to select could miss the workbook.
        self.write(".gitignore", (ROOT / ".gitignore").read_bytes())
        seed_root = "DAY0-Prepare/template/p2p-rules/"
        for name in self.P1_CUMULUS_RULES:
            relative = seed_root + name
            seed = ROOT / relative
            self.assertEqual(seed, seed.resolve(strict=True))
            self.write(relative, seed.read_bytes())
        self.write(self.P1_XLSX, self.p1_workbook())
        neighbour = seed_root + "unpublished-example.xlsx"
        self.write(neighbour, b"synthetic ignored neighbour")
        self.git("add", "--all")
        self.git("ls-files", "--error-unmatch", "--", *(seed_root + n for n in self.P1_CUMULUS_RULES), self.P1_XLSX)
        self.git("check-ignore", "--quiet", "--no-index", "--", neighbour)
        result = self.audit()
        self.assertEqual(0, result.returncode, result.stdout + result.stderr)

    def test_p1_seed_allowance_excludes_unknown_name_and_replaced_workbook(self):
        relative = "DAY0-Prepare/template/p2p-rules/extra-rule.log"
        self.write(relative, "synthetic extra rule\n")
        self.assert_audit_rejects_path(relative)
        (self.root / relative).unlink()
        exact = self.p1_workbook()
        # Neither the approved bytes nor the template directory alone grants admission.
        for name, data in (("extra-rule.json", b"{}\n"), ("different-template.xlsx", exact)):
            with self.subTest(unapproved_seed=name):
                other = "DAY0-Prepare/template/p2p-rules/" + name
                self.write(other, data)
                self.git("add", "--force", "--", other)
                self.assert_audit_rejects_path(other)
                self.git("rm", "--cached", "--quiet", "--", other)
                (self.root / other).unlink()
        path = self.write(self.P1_XLSX, exact)
        self.git("add", "--", self.P1_XLSX)
        # Correct indexed seed with a modified worktree, then the converse.
        # Flip one timestamp bit in the ZIP local header: keep length and file signature.
        self.assertEqual(b"PK\x03\x04", exact[:4])
        path.write_bytes(exact[:10] + bytes([exact[10] ^ 1]) + exact[11:])
        self.assert_audit_rejects_path(self.P1_XLSX)
        self.git("add", "--", self.P1_XLSX)
        self.assert_audit_rejects_path(self.P1_XLSX)  # both copies match, but not the approved digest
        path.write_bytes(exact)
        self.assert_audit_rejects_path(self.P1_XLSX)

        # A publishable target is not the named regular workbook on either side.
        self.write("DAY0-Prepare/template/README.txt", "synthetic\n")
        self.git("add", "--", "DAY0-Prepare/template/README.txt", self.P1_XLSX)
        path.unlink()
        path.symlink_to("../README.txt")
        self.assert_audit_rejects_path(self.P1_XLSX)
        self.git("add", "--", self.P1_XLSX)
        path.unlink()
        path.write_bytes(exact)
        self.assert_audit_rejects_path(self.P1_XLSX)

        # A public text seed is still content-scanned, in the worktree and index.
        self.git("add", "--", self.P1_XLSX)
        text_seed = "DAY0-Prepare/template/p2p-rules/01-inventory.log"
        clean = "synthetic rule\n"
        # WP7 Q-170: a public README cannot replace a regular text seed on either side.
        text_path = self.write(text_seed, clean)
        self.git("add", "--", text_seed)
        text_path.unlink()
        text_path.symlink_to("../README.txt")
        self.assert_audit_rejects_path(text_seed)
        self.git("add", "--", text_seed)
        text_path.unlink()
        self.write(text_seed, clean)
        self.assert_audit_rejects_path(text_seed)

        marker = "gh" + "p_" + "S" * 36
        text_seeds = tuple("DAY0-Prepare/template/p2p-rules/" + name for name in self.P1_CUMULUS_RULES)
        for indexed in (False, True):
            with self.subTest(token_in="index" if indexed else "worktree"):
                for seed in text_seeds:
                    self.write(seed, marker + "\n" if indexed else clean)
                self.git("add", "--", *text_seeds)
                for seed in text_seeds:
                    self.write(seed, clean if indexed else marker + "\n")
                result = self.audit()
                self.assertEqual(1, result.returncode)
                self.assertFalse(marker in result.stdout + result.stderr, "marker must be redacted")
                for seed in text_seeds:
                    self.assertIn(f'"{seed}":1 [token]', result.stderr)

    def test_p1_nine_indexed_bridges_publish_with_no_active_project(self):
        for system, names in (("cumulus", self.P1_CUMULUS_RULES), ("nvos", self.P1_LOG_SEEDS)):
            for name in names:
                relative = f"ztp/config/{system}/template/P2P/{name}"
                bridge = self.root / relative
                bridge.parent.mkdir(parents=True, exist_ok=True)
                bridge.symlink_to("../../../../../DAY0-Prepare/activate-project/p2p-rules/" + name)
                self.git("add", "--", relative)
        self.assertFalse(os.path.lexists(self.root / "DAY0-Prepare/activate-project"))
        result = self.audit()
        self.assertEqual(0, result.returncode, result.stdout + result.stderr)

    def test_p1_bridge_exception_requires_exact_index_and_worktree_link(self):
        # Test the wrong platform in isolation, before trying alternate targets.
        other = "ztp/config/nvos/template/P2P/air-template.json"
        adjacent = self.root / other
        adjacent.parent.mkdir(parents=True)
        adjacent.symlink_to("../../../../../DAY0-Prepare/activate-project/p2p-rules/air-template.json")
        self.git("add", "--", other)
        self.assert_audit_rejects_path(other)
        self.git("rm", "--cached", "--quiet", "--", other)
        adjacent.unlink()

        relative = "ztp/config/cumulus/template/P2P/01-inventory.log"
        bridge = self.root / relative
        bridge.parent.mkdir(parents=True)
        exact = "../../../../../DAY0-Prepare/activate-project/p2p-rules/01-inventory.log"
        bridge.symlink_to(exact)
        self.assert_audit_rejects_path(relative)  # untracked; no runtime exception
        self.git("add", "--", relative)
        # A safe, publishable target still does not satisfy this named runtime bridge.
        self.write("ztp/config/cumulus/template/P2P/alternate.txt", "synthetic\n")
        self.git("add", "--", "ztp/config/cumulus/template/P2P/alternate.txt")
        bridge.unlink()
        bridge.symlink_to("alternate.txt")
        self.assert_audit_rejects_path(relative)  # correct index, wrong worktree
        self.git("add", "--", relative)
        self.assert_audit_rejects_path(relative)  # same incorrect target on both sides
        bridge.unlink()
        bridge.symlink_to(exact)
        self.assert_audit_rejects_path(relative)  # incorrect index, correct worktree

        # Matching link text in a regular file is not a runtime bridge.
        self.git("add", "--", relative)
        bridge.unlink()
        bridge.write_text(exact, encoding="utf-8")
        self.assert_audit_rejects_path(relative)  # indexed symlink, regular worktree
        self.git("add", "--", relative)
        bridge.unlink()
        bridge.symlink_to(exact)
        self.assert_audit_rejects_path(relative)  # regular index, worktree symlink

        # WP7 Q-170: a missing leaf in an active project is not an absent pointer.
        self.git("add", "--", relative)  # Restore the exact bridge on both sides.
        pointer = "DAY0-Prepare/activate-project"
        self.write(".gitignore", f"/{pointer}\n/DAY0-Prepare/fixture-project/\n")
        project = self.root / "DAY0-Prepare/fixture-project"
        (project / "p2p-rules").mkdir(parents=True)
        (self.root / pointer).symlink_to(project.name)
        self.git("check-ignore", "--quiet", "--no-index", "--", pointer)
        self.assert_audit_rejects_path(relative)

    def test_only_tracked_exact_setup_bridge_may_lack_runtime_target(self):
        with mock.patch.object(sys, "path", [str(ROOT / "tools"), *sys.path]), \
                mock.patch.dict(sys.modules, clear=False):
            sys.modules.pop("project_pointer", None)
            try:
                contract = load_module(
                    "public_bridge_project_contract", ROOT / "tools/project_contract.py",
                )
            except ModuleNotFoundError as error:
                if error.name != "project_pointer":
                    raise
                self.fail("the actual project contract must load its declared same-source pointer dependency")
            self.assertEqual(
                (ROOT / "tools/project_pointer.py").resolve(),
                Path(contract._project_pointer.__file__).resolve(),
            )
        self.assertIn(
            ("infiniband/01-global.yaml", "01-global.yaml", "file"),
            contract.SETUP_WORKSPACE_INPUT_MAPPINGS,
        )
        bridge_relative = "infiniband/bringup/xdr-initial-setup/01-global.yaml"
        bridge = self.root / bridge_relative
        bridge.parent.mkdir(parents=True)
        bridge.symlink_to("../../01-global.yaml")
        self.git("add", bridge_relative)
        self.assertEqual(0, self.audit().returncode)

        self.git("rm", "--cached", bridge_relative)
        self.assert_rejected(self.audit(), "broken-symlink")
        self.git("add", bridge_relative)

        bridge.unlink()
        self.write(bridge_relative, "../../01-global.yaml\n")
        self.git("add", bridge_relative)
        self.assert_rejected(self.audit(), "invalid-runtime-bridge")

        bridge.unlink()
        for target, kind in (
            ("../01-global.yaml", "broken-symlink"),
            ("../../../../outside", "escaping-symlink"),
            ("/etc/passwd", "absolute-symlink"),
        ):
            with self.subTest(target=target):
                bridge.symlink_to(target)
                self.git("add", bridge_relative)
                self.assert_rejected(self.audit(), kind)
                bridge.unlink()

        bridge.symlink_to("../../01-global.yaml")
        self.git("add", bridge_relative)
        other_relative = "infiniband/bringup/xdr-upgrade/01-global.yaml"
        other = self.root / other_relative
        other.parent.mkdir(parents=True)
        other.symlink_to("../../01-global.yaml")
        self.git("add", other_relative)
        self.assert_rejected(self.audit(), "broken-symlink")

    def test_exact_tracked_publickey_bridge_may_lack_runtime_target(self):
        bridge_relative = "infiniband/bringup/xdr-initial-setup/publickey"
        bridge = self.root / bridge_relative
        bridge.parent.mkdir(parents=True)
        bridge.symlink_to("../../publickey")
        self.git("add", bridge_relative)
        result = self.audit()
        self.assertEqual(0, result.returncode, result.stdout + result.stderr)

        self.git("rm", "--cached", bridge_relative)
        self.assert_rejected(self.audit(), "broken-symlink")

    def test_publickey_bridge_rejects_wrong_target_and_index_mode(self):
        bridge_relative = "infiniband/bringup/xdr-initial-setup/publickey"
        bridge = self.root / bridge_relative
        bridge.parent.mkdir(parents=True)
        self.write("infiniband/other-publickey", "safe public fixture\n")
        bridge.symlink_to("../../other-publickey")
        self.git("add", "infiniband/other-publickey", bridge_relative)
        self.assert_rejected(self.audit(), "invalid-runtime-bridge")

        bridge.unlink()
        bridge.symlink_to("../../publickey")
        self.assert_rejected(self.audit(), "invalid-runtime-bridge")

        bridge.unlink()
        self.write(bridge_relative, "../../publickey\n")
        self.git("add", bridge_relative)
        self.assert_rejected(self.audit(), "invalid-runtime-bridge")

    def test_publickey_bridge_present_unsafe_target_is_not_exempt(self):
        bridge_relative = "infiniband/bringup/xdr-initial-setup/publickey"
        runtime_relative = "infiniband/publickey"
        bridge = self.root / bridge_relative
        bridge.parent.mkdir(parents=True)
        bridge.symlink_to("../../publickey")
        self.write(".gitignore", f"/{runtime_relative}\n")
        self.git("add", ".gitignore", bridge_relative)
        runtime = self.write(runtime_relative, "operator-owned key material\n")
        self.assert_rejected(self.audit(), "unpublished-symlink")

        runtime.unlink()
        with tempfile.TemporaryDirectory() as outside_directory:
            outside = Path(outside_directory) / "synthetic-key-directory"
            outside.mkdir()
            runtime.symlink_to(outside)
            self.assert_rejected(self.audit(), "escaping-symlink")

    def install_exact_ignored_setup_bridge(self) -> Path:
        runtime_relative = "infiniband/01-global.yaml"
        bridge_relative = "infiniband/bringup/xdr-initial-setup/01-global.yaml"
        self.write(".gitignore", f"/{runtime_relative}\n")
        bridge = self.root / bridge_relative
        bridge.parent.mkdir(parents=True)
        bridge.symlink_to("../../01-global.yaml")
        self.git("add", ".gitignore", bridge_relative)
        self.assertEqual(0, self.audit().returncode, "missing runtime target must remain allowed")
        return self.root / runtime_relative

    def test_exact_setup_bridge_rejects_ignored_runtime_symlink_outside_repo(self):
        runtime = self.install_exact_ignored_setup_bridge()
        with tempfile.TemporaryDirectory() as outside_directory:
            outside = Path(outside_directory) / "synthetic-private.yaml"
            outside.write_text("synthetic: harmless\n", encoding="utf-8")
            runtime.symlink_to(outside)
            self.assert_rejected(self.audit(), "escaping-symlink")

    def test_exact_setup_bridge_rejects_ignored_unpublished_runtime_file(self):
        runtime = self.install_exact_ignored_setup_bridge()
        runtime.write_text("synthetic: harmless\n", encoding="utf-8")
        self.assert_rejected(self.audit(), "unpublished-symlink")

    def test_exact_setup_bridge_rejects_ignored_dangling_runtime_symlink(self):
        runtime = self.install_exact_ignored_setup_bridge()
        runtime.symlink_to("../synthetic-missing-private.yaml")
        self.assert_rejected(self.audit(), "broken-symlink")

    @staticmethod
    def valid_public_key() -> str:
        algorithm = b"ssh-ed25519"
        blob = (
            struct.pack(">I", len(algorithm))
            + algorithm
            + struct.pack(">I", 32)
            + b"A" * 32
        )
        return "ssh-ed25519 " + base64.b64encode(blob).decode("ascii") + " synthetic\n"


class PublicRepositoryWorkflowContractTest(unittest.TestCase):
    def test_owner_held_live_only_paths_are_ignored_by_git_preflight(self):
        """Leave owner files in place while keeping Git's untracked scan clean."""
        ignore_payload = (ROOT / ".gitignore").read_text(encoding="utf-8")
        ignore_lines = ignore_payload.splitlines()
        held_paths = (
            "01-global-dev.yaml",
            "monitor/cabletracker-main/README.md",
            "monitor/cabletracker-main/tmp.json",
        )
        near_misses = (
            "01-global-dev.yaml.example",
            "monitor/cabletracker-mainland/README.md",
        )
        self.assertIn("/01-global-dev.yaml", ignore_lines)
        self.assertIn("/monitor/cabletracker-main/", ignore_lines)

        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            subprocess.run(
                ["git", "init", "-q", str(root)],
                check=True, capture_output=True, text=True,
            )
            (root / ".gitignore").write_text(ignore_payload, encoding="utf-8")
            for relative in held_paths + near_misses:
                target = root / relative
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_text("synthetic marker\n", encoding="utf-8")

            result = subprocess.run(
                ["git", "-C", str(root), "ls-files", "--others",
                 "--exclude-standard", "-z"],
                check=True, capture_output=True,
            )
            untracked = set(filter(None, result.stdout.split(b"\0")))
            for relative in held_paths:
                self.assertNotIn(relative.encode(), untracked)
            for relative in near_misses:
                self.assertIn(relative.encode(), untracked)

    def test_collection_cycle_records_inherit_monitor_status_git_ignore(self):
        relative = (
            "monitor/status/collection-cycles/air/ethernet/0001.json"
        )
        result = subprocess.run(
            [
                "git", "-C", str(ROOT), "check-ignore", "--no-index",
                "--quiet", "--", relative,
            ],
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=False,
        )
        self.assertEqual(0, result.returncode, result.stderr or relative)

    def test_service_account_credentials_are_git_ignored_at_every_depth(self):
        ignore_lines = (ROOT / ".gitignore").read_text(
            encoding="utf-8",
        ).splitlines()
        for pattern in ("cre.json", "*.service-account.json"):
            self.assertIn(pattern, ignore_lines)

        credentials = (
            "cre.json",
            "operator.service-account.json",
            "monitor/cre.json",
            "tools/team.service-account.json",
        )
        benign = (
            "monitor/deployment.json",
            "tools/service-account.json",
            "tools/team.service-account.json.example",
        )
        for relative in credentials:
            with self.subTest(credential=relative):
                result = subprocess.run(
                    [
                        "git", "-C", str(ROOT), "check-ignore", "--no-index",
                        "--quiet", "--", relative,
                    ],
                    text=True,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    check=False,
                )
                self.assertEqual(0, result.returncode, result.stderr or relative)
        for relative in benign:
            with self.subTest(benign_json=relative):
                result = subprocess.run(
                    [
                        "git", "-C", str(ROOT), "check-ignore", "--no-index",
                        "--quiet", "--", relative,
                    ],
                    text=True,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    check=False,
                )
                self.assertEqual(1, result.returncode, relative)

    def test_ci_is_read_only_and_orders_approval_check_before_full_suite(self):
        workflow = (ROOT / ".github/workflows/tests.yml").read_text(encoding="utf-8")
        check = "test_cases/run_related_tests.py --check"
        suite = "python3 -B -m unittest discover"
        self.assertIn("python-version: '3.12'", workflow)
        self.assertIn("contents: read", workflow)
        self.assertNotIn("run_related_tests.py --all", workflow)
        self.assertIn(check, workflow)
        self.assertIn(suite, workflow)
        self.assertLess(workflow.index(check), workflow.index(suite))
        self.assertIn("test_cases/audit_public_tree.py", workflow)
        install = "pip install"
        audit = "test_cases/audit_public_tree.py"
        self.assertIn("persist-credentials: false", workflow)
        self.assertLess(workflow.index(audit), workflow.index(install))
        self.assertLess(workflow.index(check), workflow.index(install))
        self.assertIn(
            "actions/checkout@11d5960a326750d5838078e36cf38b85af677262 # v4",
            workflow,
        )
        self.assertIn(
            "actions/setup-python@a26af69be951a213d495a4c3e4e4022e16d87065 # v5",
            workflow,
        )

    def test_development_requirements_are_minimal_and_bounded(self):
        lines = [
            line.strip()
            for line in (ROOT / "requirements-dev.txt").read_text(encoding="utf-8").splitlines()
            if line.strip() and not line.lstrip().startswith("#")
        ]
        self.assertEqual(
            [f"{name}=={version}" for name, version in TOPLEVEL_REQUIREMENTS],
            lines,
        )
        for line in lines:
            self.assertRegex(line, r"^[A-Za-z][A-Za-z0-9]*==\d+(?:\.\d+)*$")

    def test_container_toplevel_lock_is_canonical_hash_only_and_matches_dev(self):
        self.assertTrue(
            TOPLEVEL_LOCK.is_file(),
            "missing canonical TOPLEVEL-5 container dependency lock",
        )
        metadata = TOPLEVEL_LOCK.lstat()
        self.assertTrue(stat.S_ISREG(metadata.st_mode))
        self.assertEqual(1, metadata.st_nlink)
        self.assertLessEqual(metadata.st_size, 64 * 1024)
        raw = TOPLEVEL_LOCK.read_text(encoding="ascii")
        lines = raw.splitlines()
        self.assertTrue(lines)
        self.assertEqual(
            "# TOPLEVEL-5 only. Install with pip --no-deps. Transitive closure, "
            "base APT, and full image reproducibility are deferred.",
            lines[0],
        )
        self.assertTrue(raw.endswith("\n"))
        expected_lines = [lines[0]]
        for name, version, wheels in TOPLEVEL_WHEELS:
            for filename, digest in wheels:
                expected_lines.append(f"# wheel: {filename} sha256:{digest}")
            expected_lines.append(f"{name}=={version} \\")
            for index, (_filename, digest) in enumerate(wheels):
                suffix = " \\" if index < len(wheels) - 1 else ""
                expected_lines.append(f"    --hash=sha256:{digest}{suffix}")
        self.assertEqual(
            "\n".join(expected_lines) + "\n",
            raw,
            "lock must be the independent official PyPI CPython 3.12 Ubuntu "
            "amd64/arm64 wheel allowlist (no sdists or foreign platform tags)",
        )
        self.assertEqual(
            TOPLEVEL_REQUIREMENTS,
            tuple((name, version) for name, version, _wheels in TOPLEVEL_WHEELS),
        )
        lowered = raw.casefold()
        for forbidden in (
            "://", "file:", "git+", "hg+", "svn+", "bzr+", " @ ", ";",
            "--index-url", "--extra-index-url", "--find-links", "--editable", "-e ",
        ):
            with self.subTest(forbidden=forbidden):
                self.assertNotIn(forbidden, lowered)

        logical = []
        pending = []
        for raw_line in lines[1:]:
            stripped = raw_line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            continuation = stripped.endswith("\\")
            pending.append(stripped[:-1].rstrip() if continuation else stripped)
            if not continuation:
                logical.append(" ".join(pending))
                pending = []
        self.assertEqual([], pending, "unterminated requirement continuation")

        observed = []
        all_hashes = set()
        for record in logical:
            tokens = shlex.split(record)
            self.assertGreaterEqual(len(tokens), 2, record)
            name, version = tokens[0].split("==", 1)
            self.assertRegex(name, r"^[A-Za-z][A-Za-z0-9]*$")
            self.assertRegex(version, r"^\d+(?:\.\d+)*$")
            hashes = [token.removeprefix("--hash=sha256:") for token in tokens[1:]]
            self.assertTrue(hashes, f"no wheel hash for {name}")
            self.assertTrue(
                all(token.startswith("--hash=sha256:") for token in tokens[1:]),
                f"non-hash option in {name}",
            )
            self.assertEqual(sorted(hashes), hashes, f"non-canonical hash order for {name}")
            self.assertEqual(len(hashes), len(set(hashes)), f"duplicate wheel hash for {name}")
            for digest in hashes:
                self.assertRegex(digest, r"^[0-9a-f]{64}$")
                self.assertNotIn(digest, all_hashes, "duplicate hash across top-level records")
                all_hashes.add(digest)
            observed.append((name, version))

        self.assertEqual(list(TOPLEVEL_REQUIREMENTS), observed)
        self.assertEqual(len(observed), len({name.casefold() for name, _ in observed}))

    def test_production_dependency_version_literals_match_development_pins(self):
        pins = {}
        for line in (ROOT / "requirements-dev.txt").read_text(
            encoding="utf-8",
        ).splitlines():
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            name, version = line.split("==", 1)
            pins[name] = version

        manifest = json.loads(
            (ROOT / "test_cases/script_test_manifest.json").read_text(
                encoding="utf-8",
            )
        )
        text_suffixes = {
            ".py", ".cgi", ".sh", ".conf", ".yaml", ".yml", ".j2",
            ".txt", ".example",
        }
        candidates = set(manifest["scripts"]) | set(manifest["tracked_support"])
        pattern = re.compile(r"(?<![A-Za-z0-9_-])(Jinja2|PyYAML)==(\d+(?:\.\d+)*)")
        occurrences = []
        for relative in sorted(candidates):
            if relative == "requirements-dev.txt":
                continue
            path = ROOT / relative
            if path.name != "Dockerfile" and path.suffix not in text_suffixes:
                continue
            source = path.read_text(encoding="utf-8", errors="replace")
            occurrences.extend(
                (relative, match.group(1), match.group(2))
                for match in pattern.finditer(source)
            )

        self.assertTrue(
            any(name == "Jinja2" for _path, name, _version in occurrences),
            "dependency-literal scan must exercise at least one production pin",
        )
        for relative, name, version in occurrences:
            with self.subTest(path=relative, dependency=name):
                self.assertIn(name, pins)
                self.assertEqual(pins[name], version)

    def test_repository_candidate_tree_passes_the_public_audit(self):
        result = subprocess.run(
            [sys.executable, "-B", str(AUDIT), "--root", str(ROOT)],
            text=True,
            capture_output=True,
            check=False,
        )
        self.assertEqual(0, result.returncode, result.stdout + result.stderr)

    def test_public_n3_residual_is_bound_only_to_real_environment_runbook(self):
        authorities = (
            ROOT / "test_cases/REAL_ENVIRONMENT.md",
            ROOT / "docs/operations/README.md",
            ROOT / "infra/docker/README.md",
        )
        fragments = (
            "N=3 is not proof of an attacker",
            "same-identity breaker N=1→2→3",
            "automatic repair loops are forbidden",
            "sudo ./infra/infra-setup.py --recover-monitor-authority --apply",
            "sudo ./infra/docker/deploy.sh recover-monitor-authority",
            "never manually unlink/chmod/rewrite",
            "exactly one fixed warning",
            "re-wedging remains possible",
        )
        for authority in authorities:
            with self.subTest(authority=authority):
                metadata = authority.lstat()
                self.assertTrue(stat.S_ISREG(metadata.st_mode))
                self.assertEqual(0o644, stat.S_IMODE(metadata.st_mode))
                content = authority.read_text(encoding="utf-8")
                for fragment in fragments:
                    self.assertIn(fragment, content)

    def test_legacy_columns_negative_evidence_uses_neutral_labels(self):
        evidence = (ROOT / "test_cases/REAL_ENVIRONMENT.md").read_text(
            encoding="utf-8"
        )
        normalized = re.sub(r"\s+", " ", evidence)
        self.assertIn("旧项目 A 的 87 条错位链接", normalized)
        self.assertIn("旧项目 B 的 3008 条 `#ERROR!`", normalized)
        self.assertIn("不是“legacy 成功”证据", normalized)

    def test_real_owned_git_clone_and_detach_create_public_modes_not_parent_umask(self):
        git = shutil.which("git", path=os.confstr("CS_PATH") or os.defpath) or "git"
        environment = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
        environment.update(
            GIT_CONFIG=os.devnull,
            GIT_CONFIG_GLOBAL=os.devnull,
            GIT_CONFIG_NOSYSTEM="1",
            GIT_NO_REPLACE_OBJECTS="1",
        )

        def run_git(cwd: Path, *arguments: str) -> str:
            result = subprocess.run(
                [git, "--no-replace-objects", "-c", f"core.hooksPath={os.devnull}",
                 "-C", str(cwd), *arguments],
                env=environment, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                stderr=subprocess.PIPE, text=True, check=False, timeout=10,
                umask=0o022,
            )
            self.assertEqual(0, result.returncode, result.stdout + result.stderr)
            return result.stdout

        previous = os.umask(0o077)
        try:
            with tempfile.TemporaryDirectory(prefix="http-public-mode-fixture-") as directory:
                base = Path(directory)
                self.assertEqual(0o700, stat.S_IMODE(base.stat().st_mode))
                source = base / "source"
                source.mkdir(mode=0o700)
                regular = source / "plain.txt"
                executable = source / "program.sh"
                run_git(source, "init", "--quiet")
                anchor = ""
                for label in (b"first\n", b"second\n"):
                    regular.write_bytes(label)
                    regular.chmod(0o644)
                    executable.write_bytes(b"#!/bin/sh\n# " + label)
                    executable.chmod(0o755)
                    run_git(source, "add", "--", "plain.txt", "program.sh")
                    run_git(
                        source, "-c", "user.name=Public Mode Fixture",
                        "-c", "user.email=public-mode@example.invalid",
                        "commit", "--quiet", "-m", label.decode("ascii").strip(),
                    )
                    if label == b"first\n":
                        anchor = run_git(source, "rev-parse", "HEAD").strip()
                checkout = base / "repository"
                run_git(source, "clone", "--quiet", "--no-local", str(source), str(checkout))
                self.assertEqual(b"second\n", (checkout / "plain.txt").read_bytes())
                self.assertEqual(0o644, stat.S_IMODE((checkout / "plain.txt").stat().st_mode))
                self.assertEqual(0o755, stat.S_IMODE((checkout / "program.sh").stat().st_mode))
                self.assertEqual(0o755, stat.S_IMODE(checkout.stat().st_mode))
                run_git(checkout, "checkout", "--quiet", "--detach", anchor)
                self.assertEqual(b"first\n", (checkout / "plain.txt").read_bytes())
                self.assertEqual(b"#!/bin/sh\n# first\n", (checkout / "program.sh").read_bytes())
                self.assertEqual(0o644, stat.S_IMODE((checkout / "plain.txt").stat().st_mode))
                self.assertEqual(0o755, stat.S_IMODE((checkout / "program.sh").stat().st_mode))
                self.assertEqual(0o700, stat.S_IMODE(base.stat().st_mode))
                current = os.umask(0o077)
                os.umask(current)
                self.assertEqual(0o077, current)
        finally:
            os.umask(previous)
        restored = os.umask(previous)
        os.umask(restored)
        self.assertEqual(previous, restored)


if __name__ == "__main__":
    unittest.main()
