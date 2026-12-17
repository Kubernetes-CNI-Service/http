#!/usr/bin/env python3
"""Materialize the tracked, sanitized public project for packaging tests."""

from contextlib import contextmanager
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
from unittest import mock

import openpyxl


PUBLIC_INPUTS = {
    "01-global.yaml.example": "01-global.yaml",
    "02-devices_config.csv.example": "02-devices_config.csv",
    "02-dhcp-subnet_config.csv.example": "02-dhcp-subnet_config.csv",
}
PRIVATE_SITE_PROJECT = "2026-12-vb-gb300"
EXPECTED_PRIVATE_DOCUMENT_PATHS = (
    "README.md",
    "USER_MANUAL.md",
    "DAY0-Prepare/README.md",
    "infra/README.md",
    "monitor/README.md",
    "tools/README.md",
    "tools/ibdiagnet-analyze-tool/README.md",
    "tools/lldp-analyze-tool/README.md",
    "ztp/README.md",
    "ztp/config/cumulus/template/README.md",
    "ztp/config/cumulus/template/P2P/README.md",
    "ztp/config/nvos/template/P2P/README.md",
    "ztp/config/isc-dhcp-server/README.md",
    "ztp/optimize/issue-tracker/README.md",
    "ztp/optimize/issue-tracker/OPT-001-ethernet-scope-filter/README.md",
    "ztp/optimize/issue-tracker/OPT-002-dhcp-device-identity/README.md",
    "ztp/optimize/issue-tracker/OPT-003-vrf-bond-semantic-compare/README.md",
    "ztp/optimize/issue-tracker/OPT-004-multi-member-bond-roundtrip/README.md",
    "ztp/optimize/issue-tracker/OPT-005-report-sort-order/README.md",
    "ztp/optimize/issue-tracker/OPT-006-global-placeholder-backfill/README.md",
    "ztp/optimize/issue-tracker/OPT-007-mixed-bond-profile-alignment/README.md",
    "ztp/optimize/issue-tracker/OPT-008-oobofoob-dhcp-vs-static/README.md",
    "ztp/optimize/issue-tracker/OPT-009-script-rename-feedback/README.md",
)


@contextmanager
def public_committed_workspace(repository_root):
    """Check out the full committed public tree under a private temporary root."""
    from test_cases.audit_public_tree import field_path_finding, sensitive_path_finding

    # The packager walks its own root and needs the real activation/guard bytes.
    # Use an owned index, not checkout-index or a worktree registration in the
    # original repository. No history, ignored files or live projects are copied.
    clean_env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    clean_env.update(GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull,
                     GIT_OPTIONAL_LOCKS="0", GIT_NO_REPLACE_OBJECTS="1", GIT_ALLOW_PROTOCOL="file")
    git = shutil.which("git", path=os.defpath)
    if not git:
        raise AssertionError("system Git is required for the complete public snapshot")

    def run(cwd, *args, env=clean_env):
        return subprocess.run([git, "-c", "core.hooksPath=" + os.devnull, *args],
                              cwd=cwd, env=env, stdin=subprocess.DEVNULL,
                              stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, check=True).stdout

    tree = run(repository_root, "rev-parse", "--verify", "HEAD^{tree}").decode().strip()
    objects = run(repository_root, "rev-parse", "--git-path", "objects").decode().strip()
    object_env = dict(clean_env, GIT_ALTERNATE_OBJECT_DIRECTORIES=str((repository_root / objects).resolve(strict=True)))
    with tempfile.TemporaryDirectory(prefix="public-archive-") as directory:
        root = Path(directory).resolve()
        run(root, "init", "--quiet", "--template=")
        run(root, "read-tree", tree, env=object_env)
        rows = run(root, "ls-files", "--stage", "-z", env=object_env).split(b"\0")
        if not rows[:-1] or rows[-1]:
            raise AssertionError("incomplete public index")
        for row in rows[:-1]:
            header, filename = row.split(b"\t", 1)
            mode, _, stage = header.split()
            name = os.fsdecode(filename)
            if (mode not in {b"100644", b"100755", b"120000"} or stage != b"0"
                    or name in EXPECTED_PRIVATE_DOCUMENT_PATHS
                    or field_path_finding(name) or sensitive_path_finding(name)):
                raise AssertionError("tree is not a complete public archive source")
        run(root, "checkout-index", "--all", env=object_env)
        # checkout-index writes symlinks as links; never follow one outside the
        # owned checkout while packing or checking a source manifest.
        for row in rows[:-1]:
            if row.startswith(b"120000 "):
                link = root / os.fsdecode(row.split(b"\t", 1)[1])
                if root not in link.resolve(strict=False).parents:
                    raise AssertionError("public source link escapes archive workspace")
        yield root


@contextmanager
def public_archive_workspace(repository_root, package):
    with public_committed_workspace(repository_root) as root:
        with mock.patch.multiple(
            package, ROOT=root, DAY0=root / "DAY0-Prepare", TOOLS_DIR=root / "tools",
            MANIFEST=root / "ztp/.setup_manifest",
            DEPLOYMENT_PREWRITE_GUARD=root / "tools/deployment_prewrite_guard.py",
            DEPLOYMENT_SOURCE_MANIFEST_BUILDER=root / "infra/docker/activate.py",
        ):
            yield root


def _write_sanitized_p2p(path: Path) -> None:
    workbook = openpyxl.Workbook()
    sheet = workbook.active
    sheet.title = "TAN Links"
    sheet.append(["Source", "Source", "Dest", "Dest"])
    sheet.append(["name", "port", "name", "port"])
    sheet.append([
        "PUBLIC-TAN-LEAF01", "swp1", "PUBLIC-TAN-SPINE01", "swp1",
    ])
    workbook.save(path)
    workbook.close()


@contextmanager
def materialized_public_project(repository_root: Path, *, project_parent=None):
    """Copy only the public examples; callers may own a separate work directory."""
    root = repository_root.resolve()
    source = root / "examples/public-project"
    day0 = root / "DAY0-Prepare" if project_parent is None else Path(project_parent)
    with tempfile.TemporaryDirectory(
        prefix="public-project-fixture-", dir=day0,
    ) as temporary:
        project = Path(temporary)
        for source_name, destination_name in PUBLIC_INPUTS.items():
            origin = source / source_name
            if not origin.is_file() or origin.is_symlink():
                raise AssertionError(f"public fixture input is not a regular file: {origin}")
            shutil.copyfile(origin, project / destination_name)
        _write_sanitized_p2p(project / "public-p2p.xlsx")
        yield project
