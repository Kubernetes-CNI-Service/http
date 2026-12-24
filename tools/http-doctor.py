#!/usr/bin/env python3
"""Read-only global health inspector for the HTTP-ZTP management server (`v3.1.22` REQ13)."""

from __future__ import annotations

import argparse
from collections.abc import Callable, Sequence
from datetime import datetime
import errno
import fcntl
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import time

SCRIPT_DIR = Path(__file__).resolve().parent
REPO_ROOT = SCRIPT_DIR.parent
ZTP_TOOLS_DIR = REPO_ROOT / "ztp/tools"
for _p in (str(REPO_ROOT), str(SCRIPT_DIR), str(ZTP_TOOLS_DIR)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import cli_args  # noqa: E402
import deployment_lock  # noqa: E402
import dhcp_lease_audit  # noqa: E402
import hotfix as hotfix_mod  # noqa: E402
import operator_identity  # noqa: E402
from monitor.tools import domain_bundle_store  # noqa: E402
import project_contract  # noqa: E402
import project_loader  # noqa: E402
import storage_budget  # noqa: E402

DEFAULT_FINISH_STATE_ROOT = Path("/var/lib/http-ztp-finish")
DEFAULT_LEGACY_WEB_ROOT = Path("/var/www/html")
MONITOR_RECOVERY_CMD = "python3 -B monitor/generate-monitor-html.py --no-p2p-convert"

HELP_EPILOG = """
示例：
  # 一屏查看当前管理服务器全局健康状态（纯只读，无权限项显式标 UNKNOWN）
  python3 tools/http-doctor.py

  # 以结构化 JSON 输出（便于运维巡检或自动化解析）
  sudo python3 tools/http-doctor.py --json
"""


def parse_args(argv: Sequence[str] | None = None) -> argparse.Namespace:
    parser = cli_args.create_parser(
        description="纯只读管理服务器全局状态体检工具（活动根/项目漂移、常驻服务与队列、部署锁持锁进程、Python venv 健康度）。",
        epilog=HELP_EPILOG,
    )
    cli_args.add_project_arg(parser)
    cli_args.add_json_arg(parser)
    return parser.parse_args(argv)


def _sha256_file_readonly(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def _format_elapsed(seconds: float) -> str:
    sec = max(0, int(seconds))
    hrs, rem = divmod(sec, 3600)
    mins, s = divmod(rem, 60)
    return f"{hrs:02d}:{mins:02d}:{s:02d}" if hrs else f"{mins:02d}:{s:02d}"


def _probe_pid_details(pid: int) -> dict[str, object]:
    cmdline = ""
    elapsed = ""
    proc_dir = Path("/proc") / str(pid)
    if proc_dir.is_dir():
        try:
            raw_cmd = (proc_dir / "cmdline").read_bytes().rstrip(b"\0")
            cmdline = " ".join(tok.decode("utf-8", errors="replace") for tok in raw_cmd.split(b"\0") if tok)
        except OSError:
            pass
        try:
            elapsed = _format_elapsed(time.time() - proc_dir.stat().st_mtime)
        except OSError:
            pass
    if not cmdline or not elapsed:
        try:
            res = subprocess.run(
                ["ps", "-p", str(pid), "-o", "etime=,command="],
                capture_output=True, text=True, timeout=3, check=False,
            )
            if res.returncode == 0 and res.stdout.strip():
                parts = res.stdout.strip().split(None, 1)
                if parts:
                    elapsed = elapsed or parts[0]
                    if len(parts) > 1:
                        cmdline = cmdline or parts[1]
        except OSError:
            pass
    return {
        "pid": pid,
        "cmdline": cmdline or "UNKNOWN",
        "elapsed": elapsed or "UNKNOWN",
    }


def _find_lock_holders_readonly(lock_path: Path) -> tuple[list[dict[str, object]], str | None]:
    holders_by_pid: dict[int, dict[str, object]] = {}
    permission_blocked = False
    try:
        target_st = lock_path.stat()
    except OSError as exc:
        return [], str(exc)

    proc_root = Path("/proc")
    if proc_root.is_dir():
        for entry in proc_root.iterdir():
            if not entry.name.isdigit():
                continue
            pid = int(entry.name, 10)
            if pid == os.getpid():
                continue
            fd_dir = entry / "fd"
            try:
                for fd_entry in os.scandir(fd_dir):
                    try:
                        st = os.stat(fd_entry.path)
                    except OSError:
                        continue
                    if (st.st_dev, st.st_ino) == (target_st.st_dev, target_st.st_ino):
                        holders_by_pid[pid] = _probe_pid_details(pid)
                        break
            except PermissionError:
                permission_blocked = True
            except OSError:
                continue

    if not holders_by_pid and shutil.which("lsof"):
        try:
            res = subprocess.run(
                ["lsof", "-F", "pc", "--", str(lock_path)],
                capture_output=True, text=True, timeout=5, check=False,
            )
            cur_pid: int | None = None
            for line in res.stdout.splitlines():
                if line.startswith("p") and line[1:].isdigit():
                    cur_pid = int(line[1:], 10)
                    if cur_pid != os.getpid() and cur_pid not in holders_by_pid:
                        holders_by_pid[cur_pid] = _probe_pid_details(cur_pid)
                elif line.startswith("c") and cur_pid in holders_by_pid:
                    if holders_by_pid[cur_pid]["cmdline"] == "UNKNOWN":
                        holders_by_pid[cur_pid]["cmdline"] = line[1:]
        except OSError:
            pass

    note = "无权限读取其他用户的持锁进程详情（建议使用 sudo 运行）" if (not holders_by_pid and permission_blocked) else None
    return [holders_by_pid[p] for p in sorted(holders_by_pid)], note


def _inspect_deployment_lock(
    http_root: Path,
    *,
    lock_holder_probe: Callable[[Path], tuple[list[dict[str, object]], str | None]] | None = None,
) -> dict[str, object]:
    try:
        lock_path = deployment_lock.resolve_lock_path(http_root)
    except deployment_lock.DeploymentLockError as exc:
        return {"status": "ERROR", "lock_path": None, "locked": None, "holders": [], "detail": str(exc)}

    if not os.path.lexists(lock_path):
        return {"status": "OK", "lock_path": str(lock_path), "locked": False, "holders": [], "detail": "未占用（锁文件尚未创建）"}
    try:
        st = lock_path.lstat()
    except PermissionError as exc:
        return {"status": "UNKNOWN", "lock_path": str(lock_path), "locked": None, "holders": [], "detail": f"无权限查看锁文件：{exc}"}
    if not stat.S_ISREG(st.st_mode):
        return {"status": "ERROR", "lock_path": str(lock_path), "locked": None, "holders": [], "detail": "锁路径不是普通文件"}

    flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        fd = os.open(lock_path, flags)
    except PermissionError as exc:
        return {"status": "UNKNOWN", "lock_path": str(lock_path), "locked": None, "holders": [], "detail": f"无权限打开部署锁：{exc}"}
    except OSError as exc:
        return {"status": "ERROR", "lock_path": str(lock_path), "locked": None, "holders": [], "detail": str(exc)}

    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_SH | fcntl.LOCK_NB)
        except OSError as exc:
            if exc.errno in (errno.EWOULDBLOCK, errno.EAGAIN):
                probe_fn = _find_lock_holders_readonly if lock_holder_probe is None else lock_holder_probe
                holders, note = probe_fn(lock_path)
                return {
                    "status": "WARN",
                    "lock_path": str(lock_path),
                    "locked": True,
                    "holders": holders,
                    "holder_status": "OK" if holders else "UNKNOWN",
                    "detail": note or "部署锁正被排他占用",
                }
            return {"status": "UNKNOWN", "lock_path": str(lock_path), "locked": None, "holders": [], "detail": str(exc)}
        else:
            fcntl.flock(fd, fcntl.LOCK_UN)
            return {"status": "OK", "lock_path": str(lock_path), "locked": False, "holders": [], "detail": "空闲未占用"}
    finally:
        os.close(fd)


def _detect_added_pubkeys(
    project: Path,
    rel_doc: dict[str, object],
    *,
    http_root: Path | None = None,
    ztp_disabled: bool | None = None,
) -> tuple[list[str], str | None]:
    if ztp_disabled is None:
        _dhcp_off, ztp_disabled = _read_mgmt_feature_flags(project)

    pub_baseline: dict[str, str] = {}
    recorded_pubs = rel_doc.get("published_pubkeys")
    has_explicit_baseline = isinstance(recorded_pubs, dict)
    if has_explicit_baseline:
        for k, v in recorded_pubs.items():  # type: ignore[union-attr]
            if isinstance(k, str) and isinstance(v, str):
                pub_baseline[k] = v
    else:
        gen_report = project / "99-output-ztp/generation-report.json"
        if gen_report.is_file():
            try:
                g_doc = json.loads(gen_report.read_text(encoding="utf-8"))
                keys_rows = g_doc.get("keys") if isinstance(g_doc, dict) else None
                if isinstance(keys_rows, list):
                    has_explicit_baseline = True
                    for row in keys_rows:
                        if isinstance(row, dict) and isinstance(row.get("name"), str) and isinstance(row.get("sha256"), str):
                            pub_baseline[row["name"]] = row["sha256"]
            except Exception:
                pass
        if not pub_baseline and http_root is not None:
            pubkey_dirs = (
                ("ztp/config/publickey", "ethernet/publickey", "infiniband/publickey", "nvlink/publickey")
                if ztp_disabled
                else ("ztp/config/publickey",)
            )
            for rel_dir in pubkey_dirs:
                pk_dir = http_root / rel_dir
                if not pk_dir.is_dir():
                    continue
                for pub_link in sorted(pk_dir.glob("*.pub")):
                    if pub_link.name in pub_baseline:
                        continue
                    try:
                        if pub_link.is_file() and pub_link.stat().st_size > 0:
                            pub_baseline[pub_link.name] = _sha256_file_readonly(pub_link.resolve())
                    except OSError:
                        continue

    if not pub_baseline and not has_explicit_baseline and not ztp_disabled:
        return [], None

    added_or_updated: list[str] = []
    for cand_pub in sorted(project.glob("*.pub")):
        try:
            if not cand_pub.is_file() or cand_pub.stat().st_size == 0:
                continue
            cur_sha = _sha256_file_readonly(cand_pub.resolve())
        except OSError:
            continue
        if pub_baseline.get(cand_pub.name) != cur_sha:
            added_or_updated.append(cand_pub.name)

    if not added_or_updated:
        return [], None
    names_csv = ", ".join(added_or_updated)
    if ztp_disabled:
        hint = (
            f"检测到新增/变更 SSH 公钥 ({names_csv})：当前 ztp 已禁用，无需执行 11-load.py；"
            "可使用密码或 ssh-copy-id -i <key.pub> <user>@<device_ip> 刷入目标设备；"
            "若新增全新 .pub 文件名供 bringup 引用，可执行一次 DAY0-Prepare/01-a-setup.py"
        )
    else:
        hint = (
            f"检测到新增/变更 SSH 公钥 ({names_csv})：执行 11-load.py 将自动注入新开局设备；"
            "对已完成上线的存量交换机，可通过 ssh-copy-id -i <key.pub> <user>@<switch_ip> 或 manual-ztp 幂等补推公钥（无需重装系统）"
        )
    return added_or_updated, hint


def _resolve_baseline_global_domains(
    project: Path,
    rel_doc: dict[str, object],
) -> dict[str, str] | None:
    rel_id = rel_doc.get("release_id")
    expected_global_sha = (
        rel_doc.get("inputs", {}).get("global")
        if isinstance(rel_doc.get("inputs"), dict)
        else None
    )
    if isinstance(rel_id, str) and len(rel_id) == 20:
        frozen_global = project / "99-output-ztp/generations" / rel_id / "inputs/global"
        if frozen_global.is_file():
            try:
                raw_bytes = frozen_global.read_bytes()
                if not expected_global_sha or hashlib.sha256(raw_bytes).hexdigest() == expected_global_sha:
                    old_doc = project_contract.safe_load_global_yaml(
                        raw_bytes.decode("utf-8-sig", errors="strict")
                    )
                    if isinstance(old_doc, dict):
                        return project_contract.compute_global_yaml_domain_hashes(old_doc)
            except Exception:
                pass
    ztp_sha = rel_doc.get("ztp_delivery_sha256")
    indep_sha = rel_doc.get("independent_ops_sha256")
    if isinstance(ztp_sha, str) and ztp_sha and isinstance(indep_sha, str) and indep_sha:
        return {
            "ztp_delivery_sha256": ztp_sha,
            "independent_ops_sha256": indep_sha,
        }
    domains = rel_doc.get("global_domains")
    if isinstance(domains, dict):
        z_val = domains.get("ztp_delivery_sha256")
        i_val = domains.get("independent_ops_sha256")
        if isinstance(z_val, str) and z_val and isinstance(i_val, str) and i_val:
            return {
                "ztp_delivery_sha256": z_val,
                "independent_ops_sha256": i_val,
            }
    return None


def _inspect_load_drift(project: Path | None, *, http_root: Path | None = None) -> dict[str, object]:
    if project is None:
        return {"status": "WARN", "drifted_inputs": [], "receipt_status": "missing", "detail": "当前无激活项目"}
    rel_file = project / "99-output-ztp/current-release.json"
    rec_dir = project / "99-output-ztp/load-records"
    receipt_status = "absent"
    if os.path.lexists(rec_dir):
        try:
            succ = rec_dir / "current_success.json"
            if succ.is_file():
                rec_doc = json.loads(succ.read_text(encoding="utf-8"))
                receipt_status = "matched" if rec_doc.get("result") == "committed_serving" else str(rec_doc.get("result"))
            else:
                receipt_status = "no_current_success"
        except PermissionError:
            receipt_status = "UNKNOWN"
        except (OSError, UnicodeError, json.JSONDecodeError):
            receipt_status = "corrupt"

    if not os.path.lexists(rel_file):
        st = "UNKNOWN" if receipt_status == "UNKNOWN" else "WARN"
        return {"status": st, "drifted_inputs": [], "receipt_status": receipt_status, "detail": "尚未生成 current-release.json（欠 11-load.py）"}
    try:
        rel_doc = json.loads(rel_file.read_text(encoding="utf-8"))
    except PermissionError as exc:
        return {"status": "UNKNOWN", "drifted_inputs": [], "receipt_status": receipt_status, "detail": f"无权限读取发布清单：{exc}"}
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        return {"status": "ERROR", "drifted_inputs": [], "receipt_status": receipt_status, "detail": f"current-release.json 损坏：{exc}"}

    inputs = rel_doc.get("inputs") if isinstance(rel_doc, dict) else None
    if not isinstance(inputs, dict):
        return {"status": "ERROR", "drifted_inputs": [], "receipt_status": receipt_status, "detail": "current-release.json 缺少 inputs 字段"}

    source_map = {
        "global": "01-global.yaml",
        "devices": "02-devices_config.csv",
        "subnet": "02-dhcp-subnet_config.csv",
        "air_topology_policy": "03-air-topology-policy.json",
        "mini_air_devices": "04-air-mini-devices.txt",
    }
    p2p_src = ((rel_doc.get("input_sources") or {}).get("p2p") or {}) if isinstance(rel_doc.get("input_sources"), dict) else {}
    if isinstance(p2p_src, dict) and isinstance(p2p_src.get("path"), str):
        source_map["p2p"] = p2p_src["path"]

    dhcp_disabled, ztp_disabled = _read_mgmt_feature_flags(project)
    drifted: list[str] = []
    independent_ops_only = False
    both_pure_monitor = False
    baseline_insufficient = False
    baseline_insufficient_msg: str | None = None

    # Evaluate `global` first so `both_pure_monitor` is resolved regardless of JSON key ordering in `inputs`.
    if "global" in inputs:
        global_cand = project / source_map["global"]
        expected_global_sha = inputs.get("global")
        try:
            if not global_cand.exists():
                drifted.append("global")
            else:
                global_bytes = global_cand.resolve().read_bytes()
                actual_global_sha = hashlib.sha256(global_bytes).hexdigest()
                ok_g, both_pure_monitor, reason_g = project_contract.verify_committed_global_yaml_equivalence(
                    project, rel_doc, global_bytes,
                )
                if actual_global_sha == expected_global_sha:
                    if not ok_g:
                        drifted.append("global")
                else:
                    if ok_g:
                        independent_ops_only = True
                    else:
                        legacy_matched = False
                        if reason_g == "baseline_insufficient" and not (dhcp_disabled and ztp_disabled):
                            base_dom = _resolve_baseline_global_domains(project, rel_doc)
                            if base_dom is not None:
                                try:
                                    cur_doc = project_contract.safe_load_global_yaml(
                                        global_bytes.decode("utf-8-sig", errors="strict")
                                    )
                                    cur_dom = project_contract.compute_global_yaml_domain_hashes(cur_doc)
                                    if cur_dom["ztp_delivery_sha256"] == base_dom["ztp_delivery_sha256"]:
                                        legacy_matched = True
                                        independent_ops_only = True
                                except Exception:
                                    legacy_matched = False
                        if not legacy_matched:
                            if reason_g == "baseline_insufficient" and (dhcp_disabled and ztp_disabled):
                                baseline_insufficient = True
                                baseline_insufficient_msg = (
                                    f"baseline_insufficient: 缺少完整封存基准输入，请执行 "
                                    f"python3 -B DAY0-Prepare/11-load.py -p {project.name} --no-upgrade 建立纯监控基准"
                                )
                            drifted.append("global")
        except PermissionError:
            return {"status": "UNKNOWN", "drifted_inputs": drifted, "receipt_status": receipt_status, "detail": f"无权限读取项目输入 {source_map['global']}"}
        except OSError:
            drifted.append("global")

    for key, expected_sha in inputs.items():
        if key == "global":
            continue
        rel_name = source_map.get(key)
        if not rel_name:
            continue
        candidate = project / rel_name
        try:
            if not candidate.exists():
                if key == "p2p" and ztp_disabled and (project / "p2p.xlsx").exists():
                    independent_ops_only = True
                    continue
                if key == "subnet" and both_pure_monitor:
                    independent_ops_only = True
                    continue
                drifted.append(key)
            elif _sha256_file_readonly(candidate.resolve()) != expected_sha:
                if key == "p2p" and ztp_disabled:
                    independent_ops_only = True
                    continue
                if key == "subnet" and both_pure_monitor:
                    independent_ops_only = True
                    continue
                if key == "devices":
                    dev_bytes = candidate.resolve().read_bytes()
                    try:
                        project_contract.verify_pure_monitor_devices_csv_equivalence(
                            project, rel_doc, dev_bytes, both_pure_monitor=both_pure_monitor,
                        )
                    except ValueError as exc:
                        if "baseline_insufficient" in str(exc):
                            baseline_insufficient = True
                            baseline_insufficient_msg = str(exc)
                        drifted.append(key)
                    else:
                        independent_ops_only = True
                    continue
                drifted.append(key)
        except PermissionError:
            return {"status": "UNKNOWN", "drifted_inputs": drifted, "receipt_status": receipt_status, "detail": f"无权限读取项目输入 {rel_name}"}
        except OSError:
            drifted.append(key)

    added_pubkeys, pubkey_hint = _detect_added_pubkeys(
        project, rel_doc, http_root=http_root, ztp_disabled=ztp_disabled,
    )
    pubkey_fields = {
        "added_pubkeys": added_pubkeys,
        "pubkey_push_hint": pubkey_hint,
    }

    if drifted:
        if baseline_insufficient:
            detail_msg = (
                f"项目输入已变化 ({', '.join(drifted)})；{baseline_insufficient_msg}"
                if baseline_insufficient_msg
                else (
                    f"baseline_insufficient: 项目输入已变化 ({', '.join(drifted)}) 且缺少完整封存基准输入，"
                    f"请执行 python3 -B DAY0-Prepare/11-load.py -p {project.name} --no-upgrade 建立纯监控基准"
                )
            )
            return {
                "status": "WARN",
                "drift_state": "baseline_insufficient",
                "baseline_insufficient": True,
                "drifted_inputs": drifted,
                "receipt_status": receipt_status,
                "release_id": rel_doc.get("release_id"),
                "detail": detail_msg,
                **pubkey_fields,
            }
        return {
            "status": "WARN",
            "drift_state": "load_required",
            "drifted_inputs": drifted,
            "receipt_status": receipt_status,
            "release_id": rel_doc.get("release_id"),
            "detail": f"项目输入相对上次 11-load 已漂移 ({', '.join(drifted)})，需重新执行 11-load.py",
            **pubkey_fields,
        }
    if independent_ops_only:
        st_indep = "UNKNOWN" if receipt_status == "UNKNOWN" else "OK"
        return {
            "status": st_indep,
            "drift_state": "independent_ops_ready",
            "drifted_inputs": [],
            "receipt_status": receipt_status,
            "release_id": rel_doc.get("release_id"),
            "detail": "运行期动态配置已就绪（无需重跑 11-load）",
            **pubkey_fields,
        }
    if receipt_status == "UNKNOWN":
        return {
            "status": "UNKNOWN",
            "drift_state": "clean",
            "drifted_inputs": [],
            "receipt_status": "UNKNOWN",
            "release_id": rel_doc.get("release_id"),
            "detail": "公开 current-release.json 输入一致，但无权限读取 root 私有 load-records（请用 sudo 核验完整回执）",
            **pubkey_fields,
        }
    return {
        "status": "OK",
        "drift_state": "clean",
        "drifted_inputs": [],
        "receipt_status": receipt_status,
        "release_id": rel_doc.get("release_id"),
        "detail": "项目输入与上次成功 11-load 发布一致",
        **pubkey_fields,
    }


def _inspect_systemd_unit(unit: str, runner: Callable[..., subprocess.CompletedProcess]) -> dict[str, object]:
    try:
        res = runner(
            ["systemctl", "show", "--no-pager", "--property=LoadState,ActiveState,SubState,MainPID", unit],
            capture_output=True, text=True, timeout=5, check=False,
        )
    except FileNotFoundError:
        return {"status": "UNKNOWN", "active_state": "unknown", "detail": "当前环境无 systemctl，无法核验系统服务状态"}
    except PermissionError as exc:
        return {"status": "UNKNOWN", "active_state": "unknown", "detail": f"无权限调用 systemctl：{exc}"}
    except OSError as exc:
        return {"status": "UNKNOWN", "active_state": "unknown", "detail": str(exc)}

    if res.returncode != 0 or not res.stdout.strip():
        return {"status": "UNKNOWN", "active_state": "unknown", "detail": (res.stderr or "systemctl 查询无返回").strip()}
    kv = dict(line.split("=", 1) for line in res.stdout.strip().splitlines() if "=" in line)
    active = kv.get("ActiveState", "unknown")
    sub = kv.get("SubState", "")
    load_st = kv.get("LoadState", "")
    if load_st == "not-found":
        return {"status": "WARN", "active_state": "not-found", "detail": f"{unit} 未安装"}
    if active == "active":
        return {"status": "OK", "active_state": active, "sub_state": sub, "main_pid": kv.get("MainPID"), "detail": f"{active} ({sub})"}
    if active == "failed":
        return {"status": "ERROR", "active_state": active, "sub_state": sub, "detail": f"{unit} 处于 failed 状态"}
    return {"status": "WARN", "active_state": active, "sub_state": sub, "detail": f"{unit} 当前未运行 ({active}/{sub})"}


def _inspect_pid_worker(pid_file: Path, expected_token: str) -> dict[str, object]:
    if not os.path.lexists(pid_file):
        return {"status": "WARN", "running": False, "pid": None, "detail": "PID 文件不存在（未启动）"}
    try:
        pid_txt = pid_file.read_text(encoding="utf-8").strip()
        pid = int(pid_txt, 10)
    except PermissionError as exc:
        return {"status": "UNKNOWN", "running": None, "pid": None, "detail": f"无权限读取 {pid_file.name}：{exc}"}
    except (OSError, ValueError) as exc:
        return {"status": "ERROR", "running": False, "pid": None, "detail": f"PID 文件无效：{exc}"}
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return {"status": "WARN", "running": False, "pid": pid, "detail": f"陈旧 PID={pid}（进程已退出）"}
    except PermissionError:
        # EPERM proves the process exists under another UID!
        pass
    cmdline_file = Path("/proc") / str(pid) / "cmdline"
    if cmdline_file.exists():
        try:
            cmd = cmdline_file.read_bytes().replace(b"\0", b" ").decode("utf-8", errors="replace")
            if expected_token not in cmd:
                return {"status": "ERROR", "running": False, "pid": pid, "detail": f"PID={pid} 进程命令行不匹配 {expected_token}"}
        except PermissionError:
            return {"status": "UNKNOWN", "running": True, "pid": pid, "detail": f"PID={pid} 存活，但无权限核验 /proc/{pid}/cmdline"}
        except OSError:
            pass
    return {"status": "OK", "running": True, "pid": pid, "detail": f"运行中 (PID={pid})"}


def _inspect_venvs_and_deps(http_root: Path, *, venv_roots: Sequence[Path] | None = None) -> dict[str, object]:
    deps_json = http_root / "infra/dependencies.json"
    deps_py = http_root / "infra/deps.py"
    if not deps_json.is_file():
        return {"status": "ERROR", "table_status": "ERROR", "venvs": {}, "detail": "缺少 infra/dependencies.json"}
    try:
        table = json.loads(deps_json.read_text(encoding="utf-8"))
        if not isinstance(table, dict) or table.get("schema_version") != 1:
            return {"status": "ERROR", "table_status": "ERROR", "venvs": {}, "detail": "dependencies.json schema 无效"}
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        return {"status": "ERROR", "table_status": "ERROR", "venvs": {}, "detail": f"dependencies.json 解析失败：{exc}"}

    deps_mod = None
    if deps_py.is_file():
        try:
            spec = importlib.util.spec_from_file_location("_doctor_deps_mod", deps_py)
            if spec and spec.loader:
                deps_mod = importlib.util.module_from_spec(spec)
                spec.loader.exec_module(deps_mod)
                deps_mod.validate_table(table)
        except Exception as exc:
            return {"status": "ERROR", "table_status": "ERROR", "venvs": {}, "detail": f"dependencies.json 校验失败：{exc}"}

    venvs_out: dict[str, dict[str, object]] = {}
    targets = table.get("targets", {})
    search_homes = [Path(p) for p in venv_roots] if venv_roots else [Path.home() / ".venvs/http"]
    for t_name, t_row in sorted(targets.items()):
        if not isinstance(t_row, dict) or t_row.get("kind") != "venv":
            continue
        leaf = Path(str(t_row.get("path") or t_name)).name
        cand = search_homes[0] / leaf
        try:
            exists = os.path.lexists(cand)
        except PermissionError as exc:
            venvs_out[t_name] = {"status": "UNKNOWN", "path": str(cand), "detail": f"无权限访问 venv 目录：{exc}"}
            continue
        if not exists:
            venvs_out[t_name] = {"status": "WARN", "path": str(cand), "detail": "尚未创建受管 venv"}
            continue
        py_bin = cand / "bin/python"
        if not (cand / "pyvenv.cfg").is_file() or not py_bin.exists():
            venvs_out[t_name] = {"status": "ERROR", "path": str(cand), "detail": "半成品或损坏的 venv（缺 pyvenv.cfg 或 bin/python）"}
            continue
        if deps_mod is not None:
            rep = deps_mod.Report()
            try:
                venv_home = (
                    cand.parent.parent.parent
                    if len(cand.parts) >= 3 and cand.parts[-3:-1] == (".venvs", "http")
                    else cand.parent.parent
                )
                with unittest_like_home(venv_home):
                    deps_mod.check_venv_target(table, t_name, rep, import_probe=False)
                bad = [r for r in rep.targets.get(t_name, []) if r["status"] != "ok"]
                if bad:
                    venvs_out[t_name] = {"status": "WARN", "path": str(cand), "detail": f"{bad[0]['item']}: {bad[0]['detail']}"}
                    continue
            except PermissionError as exc:
                venvs_out[t_name] = {"status": "UNKNOWN", "path": str(cand), "detail": str(exc)}
                continue
            except Exception as exc:
                venvs_out[t_name] = {"status": "ERROR", "path": str(cand), "detail": str(exc)}
                continue
        venvs_out[t_name] = {"status": "OK", "path": str(cand), "detail": "venv 完整可用"}

    statuses = {v["status"] for v in venvs_out.values()}
    agg = "ERROR" if "ERROR" in statuses else ("UNKNOWN" if "UNKNOWN" in statuses else ("WARN" if "WARN" in statuses else "OK"))
    return {"status": agg, "table_status": "OK", "venvs": venvs_out, "detail": "dependencies.json 校验通过"}


class unittest_like_home:
    """Temporarily point HOME only in-memory for deps.venv_path resolution if needed."""

    def __init__(self, home_dir: Path) -> None:
        self._home = str(home_dir)
        self._prev: str | None = None

    def __enter__(self) -> None:
        self._prev = os.environ.get("HOME")
        os.environ["HOME"] = self._home

    def __exit__(self, *_exc: object) -> None:
        if self._prev is None:
            os.environ.pop("HOME", None)
        else:
            os.environ["HOME"] = self._prev


def _read_mgmt_feature_flags(project: Path | None) -> tuple[bool, bool]:
    """Return `(dhcp_disabled, ztp_disabled)` from `<project>/01-global.yaml` when available."""
    if project is None:
        return False, False
    global_file = project / "01-global.yaml"
    if not global_file.is_file():
        return False, False
    try:
        doc = project_contract.safe_load_global_yaml(global_file.read_text(encoding="utf-8"))
        if not isinstance(doc, dict):
            return False, False
        common = doc.get("common")
        mgmt = common.get("mgmt") if isinstance(common, dict) else None
        if not isinstance(mgmt, dict):
            return False, False
        dhcp_blk = mgmt.get("dhcp-server") if "dhcp-server" in mgmt else mgmt.get("dhcp")
        ztp_blk = mgmt.get("ztp")
        dhcp_disabled = (
            isinstance(dhcp_blk, dict)
            and str(dhcp_blk.get("status") or "").strip().casefold() == "disabled"
        )
        ztp_disabled = (
            isinstance(ztp_blk, dict)
            and str(ztp_blk.get("status") or "").strip().casefold() == "disabled"
        )
        return dhcp_disabled, ztp_disabled
    except Exception:
        return False, False


def _inspect_monitor_bundle_parity(http_root: Path) -> dict[str, object]:
    """R25-15: 100% read-only generation parity inspection across summary.json, monitor.html, journal & *.bin."""
    mon_dir = http_root / "monitor"
    summary_path = mon_dir / "data" / "summary.json"
    journal_path = mon_dir / ".publish-journal.json"

    try:
        has_summary = os.path.lexists(summary_path)
        has_journal = os.path.lexists(journal_path)
    except PermissionError as exc:
        return {
            "status": "UNKNOWN",
            "parity_state": "permission_denied",
            "bundle_generation_id": None,
            "missing_or_corrupt_bins": [],
            "recovery_command": None,
            "detail": f"无权限访问监控分块目录：{exc}",
        }

    # Compatible with legacy environments / unit tests where summary.json has not been generated yet.
    if not has_summary and not has_journal:
        return {
            "status": "OK",
            "parity_state": "uninitialized",
            "bundle_generation_id": None,
            "missing_or_corrupt_bins": [],
            "recovery_command": None,
            "detail": "尚未生成 monitor/data/summary.json（兼容旧环境）",
        }

    for probe_path in (journal_path, summary_path, mon_dir / "monitor.html", mon_dir / "status" / "active-identity.json"):
        try:
            if probe_path.is_file():
                with probe_path.open("rb") as fh:
                    fh.read(1)
        except PermissionError as exc:
            return {
                "status": "UNKNOWN",
                "parity_state": "permission_denied",
                "bundle_generation_id": None,
                "missing_or_corrupt_bins": [],
                "recovery_command": None,
                "detail": f"无权限读取 {probe_path.relative_to(http_root)}：{exc}（建议使用 sudo 运行）",
            }
        except OSError:
            pass

    parity = dict(domain_bundle_store.inspect_bundle_generation_parity(mon_dir))
    status = str(parity.get("status") or "OK")
    if status in {"WARN", "ERROR"}:
        parity["recovery_command"] = MONITOR_RECOVERY_CMD
        raw_detail = str(parity.get("detail") or "").strip()
        if MONITOR_RECOVERY_CMD not in raw_detail:
            parity["detail"] = (
                f"{raw_detail}；建议执行 `{MONITOR_RECOVERY_CMD}` 恢复一致性"
                if raw_detail
                else f"监控摘要与分块代次不一致；建议执行 `{MONITOR_RECOVERY_CMD}` 恢复一致性"
            )
    else:
        parity.setdefault("recovery_command", None)
    return parity


def inspect_health(
    http_root: Path | None = None,
    *,
    cli_project: str | None = None,
    state_root: Path | None = None,
    finish_state_root: Path | None = None,
    legacy_web_root: Path | None = None,
    command_runner: Callable[..., subprocess.CompletedProcess] | None = None,
    lock_holder_probe: Callable[[Path], tuple[list[dict[str, object]], str | None]] | None = None,
    venv_roots: Sequence[Path] | None = None,
    leases_path: Path | None = None,
) -> dict[str, object]:
    root = (operator_identity.resolve_http_root(__file__) if http_root is None else Path(http_root)).resolve(strict=False)
    runner = subprocess.run if command_runner is None else command_runner

    # 1. Deployment & Project
    proj_status = "OK"
    active_proj: Path | None = None
    proj_detail = ""
    try:
        active_proj = project_contract.active_project_dir(root)
        if cli_project:
            target_proj = project_loader.resolve_project_dir(cli_project, caller_file=__file__, http_root=root)
        else:
            target_proj = active_proj
        if target_proj is None:
            proj_status = "WARN"
            proj_detail = "当前未激活任何 DAY0 项目"
        else:
            proj_detail = f"当前项目：{target_proj.name}"
    except Exception as exc:
        target_proj = None
        proj_status = "ERROR"
        proj_detail = f"项目指针异常：{exc}"

    load_info = _inspect_load_drift(target_proj, http_root=root)

    # Legacy /var/www/html residual check
    leg_root = DEFAULT_LEGACY_WEB_ROOT if legacy_web_root is None else Path(legacy_web_root)
    leg_info: dict[str, object] = {"status": "OK", "residuals": [], "detail": "无旧 /var/www/html 迁移残留"}
    if root.resolve(strict=False) != leg_root.resolve(strict=False) and os.path.lexists(leg_root):
        try:
            residuals = [
                rel for rel in ("DAY0-Prepare", "ztp/ztp.json", "ztp/.setup_manifest", "monitor/monitor.html")
                if os.path.lexists(leg_root / rel)
            ]
            if residuals:
                leg_info = {"status": "WARN", "residuals": residuals, "detail": f"检测到旧 {leg_root} 迁移残留：{', '.join(residuals)}"}
        except PermissionError as exc:
            leg_info = {"status": "UNKNOWN", "residuals": [], "detail": f"无权限检查 {leg_root}：{exc}"}

    # Interrupted hotfix batches
    eff_state = hotfix_mod.resolve_private_state_root(root) if state_root is None else Path(state_root)
    hf_root = eff_state / "hotfix-backup"
    hf_info: dict[str, object] = {"status": "OK", "batches": [], "detail": "无未完成热修批次"}
    if os.path.lexists(hf_root):
        try:
            bad_batches: list[dict[str, str]] = []
            for entry in sorted(hf_root.iterdir()):
                if not entry.is_dir():
                    continue
                ev_file = entry / "event.json"
                if not ev_file.is_file():
                    bad_batches.append({"batch_id": entry.name, "state": "missing_event_json"})
                    continue
                ev_doc = json.loads(ev_file.read_text(encoding="utf-8"))
                st_val = str(ev_doc.get("state") or "unknown")
                if st_val not in {"completed", "rolled_back"}:
                    bad_batches.append({"batch_id": entry.name, "state": st_val})
            if bad_batches:
                hf_info = {
                    "status": "ERROR",
                    "batches": bad_batches,
                    "detail": "检测到未完成/中断的热修批次：" + ", ".join(f"{b['batch_id']}({b['state']})" for b in bad_batches),
                }
        except PermissionError as exc:
            hf_info = {"status": "UNKNOWN", "batches": [], "detail": f"无权限读取热修备份目录 {hf_root}：{exc}"}
        except (OSError, UnicodeError, json.JSONDecodeError) as exc:
            hf_info = {"status": "ERROR", "batches": [], "detail": f"热修台账损坏：{exc}"}

    # Legacy finish-pending.json warning
    fin_root = DEFAULT_FINISH_STATE_ROOT if finish_state_root is None else Path(finish_state_root)
    fin_file = fin_root / "finish-pending.json"
    fin_info: dict[str, object] = {"status": "OK", "path": str(fin_file), "detail": "无遗留 finish-pending 标记"}
    try:
        if os.path.lexists(fin_file):
            fin_info = {"status": "WARN", "path": str(fin_file), "detail": f"检测到历史遗留未结标记 {fin_file}，请人工核查清理"}
    except PermissionError as exc:
        fin_info = {"status": "UNKNOWN", "path": str(fin_file), "detail": f"无权限检查 {fin_file}：{exc}"}

    # 2. Services, Workers, Queues & Continuous Modes
    dhcp_disabled, ztp_disabled = _read_mgmt_feature_flags(target_proj)
    status_dir = root / "monitor/status"
    mon_pid = (target_proj / "99-output-ztp/ztp-monitor.pid") if (target_proj and (target_proj / "99-output-ztp/ztp-monitor.pid").exists()) else (root / "ztp/status/ztp-monitor.pid")
    workers = {
        "ztp_monitor": _inspect_pid_worker(mon_pid, "12-ztp-monitor.py"),
        "switch_collection_worker": _inspect_pid_worker(status_dir / "switch-collection.pid", "switch-collection-worker.py"),
        "manual_ztp_worker": _inspect_pid_worker(status_dir / "manual-ztp.pid", "manual-ztp-worker.py"),
    }
    if ztp_disabled:
        for w_key in ("ztp_monitor", "manual_ztp_worker"):
            w_row = workers.get(w_key)
            if isinstance(w_row, dict) and w_row.get("status") == "WARN" and not w_row.get("running"):
                workers[w_key] = {
                    **w_row,
                    "status": "OK",
                    "disabled_by_config": True,
                    "detail": f"{w_row['detail']} (disabled by 01-global.yaml)",
                }

    queues: dict[str, object] = {}
    for q_key, q_file in (
        ("switch_collection", status_dir / "switch-collection.status.json"),
        ("yaml_backup", status_dir / "yaml-backup.status.json"),
        ("manual_ztp", status_dir / "manual-ztp.request.json"),
    ):
        if not os.path.lexists(q_file):
            queues[q_key] = {"status": "OK", "last_success_at": None, "detail": "无历史状态文件"}
            continue
        try:
            q_doc = json.loads(q_file.read_text(encoding="utf-8"))
            if q_key == "manual_ztp":
                cnt = len(q_doc.get("requests") or []) if isinstance(q_doc, dict) else 0
                queues[q_key] = {"status": "OK", "queued_count": cnt, "detail": f"排队请求数={cnt}"}
            else:
                queues[q_key] = {
                    "status": "OK",
                    "state": q_doc.get("state"),
                    "last_success_at": q_doc.get("last_success_at"),
                    "detail": f"state={q_doc.get('state')}, last_success_at={q_doc.get('last_success_at') or '无'}",
                }
        except PermissionError as exc:
            queues[q_key] = {"status": "UNKNOWN", "detail": f"无权限读取 {q_file.name}：{exc}"}
        except Exception as exc:
            queues[q_key] = {"status": "WARN", "detail": f"{q_file.name} 解析异常：{exc}"}

    continuous_modes: dict[str, dict[str, object]] = {}
    for c_key, c_name, c_label in (
        ("collection", "continuous-collection.status.json", "持续交换机采集"),
        ("backup", "continuous-backup.status.json", "持续 YAML 配置备份"),
    ):
        c_path = status_dir / c_name
        if not os.path.lexists(c_path):
            continuous_modes[c_key] = {"status": "OK", "state": "absent", "detail": f"{c_label}未启用"}
            continue
        try:
            c_doc = json.loads(c_path.read_text(encoding="utf-8"))
            c_state = str(c_doc.get("state") or "")
            c_reason = str(c_doc.get("reason") or "")
            if c_state == "stopped":
                continuous_modes[c_key] = {
                    "status": "WARN",
                    "state": "stopped",
                    "reason": c_reason,
                    "detail": f"{c_label}处于 stopped 待恢复状态（原因：{c_reason or '服务重启/同步'}），如需周期执行请重新开启",
                }
            else:
                continuous_modes[c_key] = {"status": "OK", "state": c_state, "detail": f"{c_label}状态：{c_state}"}
        except PermissionError as exc:
            continuous_modes[c_key] = {"status": "UNKNOWN", "state": "unknown", "detail": f"无权限读取 {c_name}：{exc}"}
        except Exception as exc:
            continuous_modes[c_key] = {"status": "WARN", "state": "corrupt", "detail": f"{c_name} 损坏：{exc}"}

    apache_info = _inspect_systemd_unit("apache2.service", runner)
    dhcp_info = _inspect_systemd_unit("isc-dhcp-server.service", runner)
    if dhcp_disabled:
        host_observed_state = dhcp_info.get("active_state")
        dhcp_info = {
            **dhcp_info,
            "host_observed_state": host_observed_state,
            "status": "OK",
            "state": "DISABLED (expected)",
            "disabled_by_config": True,
            "detail": (
                f"DISABLED (expected) — disabled by 01-global.yaml; "
                f"host service={host_observed_state or 'unknown'}"
            ),
        }
    lock_info = _inspect_deployment_lock(root, lock_holder_probe=lock_holder_probe)
    deps_info = _inspect_venvs_and_deps(root, venv_roots=venv_roots)
    bundle_parity_info = _inspect_monitor_bundle_parity(root)

    if dhcp_disabled:
        dhcp_pool_status = "OK"
        dhcp_pools_info: dict[str, object] = {
            "status": "OK",
            "state": "DISABLED (expected)",
            "verification_state": "disabled_expected",
            "disabled_by_config": True,
            "blocking": False,
            "conflicts": [],
            "high_usage_subnets": [],
            "subnets": [],
            "reservations_count": 0,
        }
    else:
        eff_leases_path = dhcp_lease_audit.DEFAULT_LEASES_PATH if leases_path is None else Path(leases_path)
        is_authoritative_dhcp = bool(
            leases_path is not None
            or (sys.platform.startswith("linux") and dhcp_info.get("active_state") == "active")
        )
        dhcp_pools_info = dhcp_lease_audit.audit_project_dhcp_leases(
            project_dir=target_proj,
            leases_path=eff_leases_path,
            authoritative=is_authoritative_dhcp,
        )
        raw_reservations = dhcp_pools_info.pop("reservations", None)
        dhcp_pools_info["reservations_count"] = (
            len(raw_reservations) if isinstance(raw_reservations, list) else 0
        )
        dhcp_pool_status = (
            "WARN"
            if (dhcp_pools_info.get("blocking") or dhcp_pools_info.get("high_usage_subnets"))
            else "OK"
        )
        dhcp_pools_info["status"] = dhcp_pool_status

    storage_info = storage_budget.collect_project_storage_report(
        root, project_dir=target_proj,
    )
    raw_st_status = str(storage_info.get("status") or "ok").lower()
    storage_status = (
        "WARN" if raw_st_status == "warn"
        else ("UNKNOWN" if raw_st_status == "unknown" else "OK")
    )

    all_statuses = [
        proj_status,
        str(load_info["status"]),
        str(leg_info["status"]),
        str(hf_info["status"]),
        str(fin_info["status"]),
        str(bundle_parity_info["status"]),
        str(apache_info["status"]),
        str(dhcp_info["status"]),
        str(lock_info["status"]),
        str(deps_info["status"]),
        dhcp_pool_status,
        storage_status,
        *(str(w["status"]) for w in workers.values()),
        *(str(c["status"]) for c in continuous_modes.values()),
    ]
    overall = (
        "ERROR" if "ERROR" in all_statuses
        else "WARN" if "WARN" in all_statuses
        else "UNKNOWN" if "UNKNOWN" in all_statuses
        else "OK"
    )

    return {
        "schema_version": 1,
        "overall_status": overall,
        "deployment": {
            "http_root": str(root),
            "active_project": active_proj.name if active_proj else None,
            "project_status": proj_status,
            "project_detail": proj_detail,
            "load_receipt": load_info,
            "legacy_var_www_html": leg_info,
            "interrupted_hotfix": hf_info,
            "finish_pending": fin_info,
            "monitor_bundle_parity": bundle_parity_info,
        },
        "services": {
            "apache2": apache_info,
            "isc_dhcp_server": dhcp_info,
            "workers": workers,
            "queues": queues,
            "continuous_modes": continuous_modes,
        },
        "monitor_bundle_parity": bundle_parity_info,
        "deployment_lock": lock_info,
        "dependencies": deps_info,
        "dhcp_pools": dhcp_pools_info,
        "storage_budget": storage_info,
    }


def _render_human_report(report: dict[str, object]) -> str:
    dep = report["deployment"]  # type: ignore[index]
    svc = report["services"]  # type: ignore[index]
    lck = report["deployment_lock"]  # type: ignore[index]
    dps = report["dependencies"]  # type: ignore[index]
    pools = report.get("dhcp_pools") if isinstance(report.get("dhcp_pools"), dict) else {}
    stor = report.get("storage_budget") if isinstance(report.get("storage_budget"), dict) else {}
    load_rcpt = dep["load_receipt"]
    lines = [
        f"=== HTTP-ZTP Doctor 全局体检 [{report['overall_status']}] ===",
        f"1. 部署树与项目：[{dep['project_status']}] root={dep['http_root']} ({dep['project_detail']})",
        f"   - 11-load 漂移检查：[{load_rcpt['status']}] {load_rcpt['detail']}",
    ]
    if load_rcpt.get("pubkey_push_hint"):
        lines.append(f"   - 新增公钥补推提示：[INFO] {load_rcpt['pubkey_push_hint']}")
    lines.extend([
        f"   - 旧目录残留检查  ：[{dep['legacy_var_www_html']['status']}] {dep['legacy_var_www_html']['detail']}",
        f"   - 热修批次完整性  ：[{dep['interrupted_hotfix']['status']}] {dep['interrupted_hotfix']['detail']}",
        f"   - 遗留结项锁标记  ：[{dep['finish_pending']['status']}] {dep['finish_pending']['detail']}",
        f"   - 监控分块代次校验：[{dep['monitor_bundle_parity']['status']}] {dep['monitor_bundle_parity']['detail']}",
        f"2. 系统服务与后台 Worker：",
        f"   - apache2         ：[{svc['apache2']['status']}] {svc['apache2']['detail']}",
        f"   - isc-dhcp-server ：[{svc['isc_dhcp_server']['status']}] {svc['isc_dhcp_server']['detail']}",
    ])
    for w_name, w_row in svc["workers"].items():
        lines.append(f"   - {w_name:<24}：[{w_row['status']}] {w_row['detail']}")
    for q_name, q_row in svc["queues"].items():
        lines.append(f"   - queue/{q_name:<18}：[{q_row['status']}] {q_row['detail']}")
    for c_name, c_row in svc["continuous_modes"].items():
        lines.append(f"   - continuous/{c_name:<13}：[{c_row['status']}] {c_row['detail']}")
    lines.append(f"3. 系统部署锁：[{lck['status']}] {lck['lock_path']} — {lck['detail']}")
    for h in lck.get("holders", []):
        lines.append(f"   - 持锁进程 PID={h['pid']} | 运行时长={h['elapsed']} | 命令={h['cmdline']}")
    lines.append(f"4. Python 依赖与受管 venv：[{dps['status']}] {dps['detail']}")
    for v_name, v_row in dps.get("venvs", {}).items():
        lines.append(f"   - {v_name:<20}：[{v_row['status']}] {v_row['path']} ({v_row['detail']})")

    if pools:
        if pools.get("disabled_by_config"):
            lines.append(
                f"5. DHCP 地址池容量与租约核验：[{pools.get('status', 'OK')}] "
                f"{pools.get('state', 'DISABLED (expected)')} (state={pools.get('verification_state')})"
            )
        else:
            lines.append(
                f"5. DHCP 地址池容量与租约核验：[{pools.get('status', 'OK')}] "
                f"state={pools.get('verification_state')}"
            )
        for sub in pools.get("subnets", []):
            if isinstance(sub, dict):
                warn_tag = " [>=90% 告警]" if sub.get("high_usage_warning") else ""
                lines.append(
                    f"   - {sub['shared_network']} ({sub['subnet']}): "
                    f"总池={sub['pool_total']}, 池内保留={sub['reserved_in_pool']}, "
                    f"池内活跃={sub['active_in_pool']}, 池外保留={sub['reserved_outside_pool']}, "
                    f"预计剩余={sub['estimated_free']} ({sub['utilization_pct']}%){warn_tag}"
                )
        for c_item in pools.get("conflicts", []):
            if isinstance(c_item, dict):
                lines.append(f"   - [CONFLICT] {c_item.get('detail')}")

    if stor:
        lines.append(f"6. 分目录真实占盘与挂载点空间：[{str(stor.get('status') or 'ok').upper()}]")
        cats = stor.get("categories")
        if isinstance(cats, dict):
            for c_name, c_val in cats.items():
                if not isinstance(c_val, dict):
                    continue
                alloc = c_val.get("allocated_bytes")
                human_sz = storage_budget._format_human_bytes(alloc if isinstance(alloc, int) else None)
                dedup = int(c_val.get("dedup_hardlinks") or 0)
                extra = f" (硬链去重={dedup})" if dedup else ""
                lines.append(f"   - {c_name:<20}：{human_sz:<12} [{c_val.get('status')}]{extra}")
        for m in stor.get("mountpoints", []):
            if isinstance(m, dict):
                avail = m.get("avail_bytes")
                total = m.get("total_bytes")
                lines.append(
                    f"   - 挂载点 {m.get('path')}：可用 {storage_budget._format_human_bytes(avail if isinstance(avail, int) else None)} / "
                    f"总计 {storage_budget._format_human_bytes(total if isinstance(total, int) else None)} (已用 {m.get('used_percent')}%)"
                )
    return "\n".join(lines)


def main(argv: Sequence[str] | None = None, **kwargs: object) -> int:
    args = parse_args(argv)
    try:
        import exec_trace as _exec_trace
        _exec_trace.install_entrypoint_trace(
            __file__,
            [__file__, *(sys.argv[1:] if argv is None else argv)],
            http_root=REPO_ROOT,
        )
    except Exception:
        pass
    report = inspect_health(cli_project=args.project, **kwargs)  # type: ignore[arg-type]
    if args.json:
        print(json.dumps(report, ensure_ascii=False, indent=2, sort_keys=True))
    else:
        print(_render_human_report(report))
    return 1 if report["overall_status"] == "ERROR" else 0


if __name__ == "__main__":
    raise SystemExit(main())
