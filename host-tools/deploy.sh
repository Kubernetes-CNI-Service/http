#!/usr/bin/env bash
# Canonical host deployment CLI for the generic Ubuntu 24.04 linux/amd64 HTTP-ZTP container (v3.1.22 P2 / P4 / REQ23).
# Manages ONLY the `http-ztp` container; never mutates host native apache2/isc-dhcp-server or /etc/hosts.

set -euo pipefail

SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd -P)
REPO_ROOT=$(CDPATH= cd -- "$SCRIPT_DIR/.." && pwd -P)
CONTAINER_NAME="${HTTP_ZTP_CONTAINER_NAME:-http-ztp}"
IMAGE_TAG="${HTTP_ZTP_IMAGE:-http-ztp:ubuntu-24.04}"
CONTAINER_HTTP_ROOT="${HTTP_ZTP_CONTAINER_ROOT:-/srv/http-ztp}"
CONTAINER_PYTHON="/opt/http-ztp/venv/bin/python"
CALLER_CWD=$(pwd -P)

usage() {
  cat <<'EOF'
Usage: host-tools/deploy.sh <SUBCOMMAND> [OPTIONS]

Subcommands:
  up        Validate root SHA256SUMS & host project ownership, mount dual :ro artifact
            paths, and start the generic Ubuntu 24.04 linux/amd64 `http-ztp` container
  load      Execute 11-load.py (--host-role=management-server) inside `http-ztp`, verify
            container healthcheck, and atomically record the 20-line host load receipt
  status    Show container state, dual :ro mount bindings, Supervisor services, and the
            most recent host-side docker-load-receipt.json
  health    Run `docker/healthcheck.py` inside `http-ztp` (dynamic Apache boundary + auth)
  restart   Restart the managed `http-ztp` container and verify post-restart healthcheck
  archive   Acquire host state lock and create a 0600 project/runtime backup archive via
            `tar-for-download.py` (online hot backup by default, or --stop-services first)
  unload    Run `13-unload.py` inside the `http-ztp` container only (keeps container up)
  down      Stop and remove ONLY the managed `http-ztp` container (keeps host project data)
  logs      View container logs or a specific Supervisor service log

Options (REQ23 unified CLI):
  --project-dir DIR             Host DAY0 project directory path (required for `up`; optional
                                verification override on `load` and `archive`). Default: uses
                                active container mount on `load`/`archive`.
  --deployment-scope SCOPE      Target deployment scope: all | prod | air. Default: all.
                                Constraints: controls generation/deployment scope only.
  --ztp-monitor-scope SCOPE     ZTP monitor scope for `load`: auto | prod | air. Default: auto.
  --switch FAMILY               Optional switch family subset for `load`: all | eth | ib | nvl.
  --monitor-interval SECONDS    ZTP monitor polling interval (>= 5). Default: 30.
  --no-upgrade                  Configure ZTP/DHCP without requiring OS `.bin` or firmware files.
                                Default: disabled (validates all declared packages incl. `spx`).
  --start-services              Pass `--start-services` to `11-load.py` during `load`.
  --start-ztp-monitor           Pass `--start-ztp-monitor` to `11-load.py` during `load`.
  --import-configs SELECTOR     External config batch/directory selector for `load`.
  --import-network NET          Network family for `--import-configs`: eth | spx | ib | nvl.
  --stop-services               For `archive`: stop container control/worker services inside
                                `http-ztp` before invoking `tar-for-download.py`. Default: off.
  -o, --output FILE             Host output `.tar.gz` file path for `archive` (created 0600).
  --overwrite                   Allow `archive` to atomically replace an existing regular file.
  --expect-project NAME         For `unload`: require active project name to match NAME.
  --require-manifest            For `up`: require verified root `SHA256SUMS` with pinned `sha256:` image ID.
  --require-active              For `health`: require an active loaded project runtime.
  --serving-only                For `health`: skip heavy apache2ctl/dhcpd syntax subprocesses.
  --json                        For `status`: emit structured JSON output.
  --tail N                      For `logs`: show last N lines (non-negative integer).
  -f, --follow                  For `logs`: stream log output continuously.
  -y, --yes                     Auto-confirm interactive prompts for destructive/stop actions.
  -h, --help                    Show this help message and exit 0 with zero side effects.
EOF
}

die_usage() {
  printf 'deploy.sh: error: %s\n' "$*" >&2
  exit 2
}

die_runtime() {
  printf '[ERROR] %s\n' "$*" >&2
  exit 1
}

# 1. Zero-side-effect help check BEFORE any Docker, lock, or filesystem inspection
if [[ "$#" -eq 0 ]]; then
  usage >&2
  exit 2
fi

for arg in "$@"; do
  if [[ "$arg" == "--" ]]; then
    break
  fi
  if [[ "$arg" == "-h" || "$arg" == "--help" ]]; then
    usage
    exit 0
  fi
done

# 2. Strict REQ23 retired / forbidden flag scan (exit 2 with migration guidance, zero side effects)
for arg in "$@"; do
  if [[ "$arg" == "--" ]]; then
    break
  fi
  opt_name="${arg%%=*}"
  case "$opt_name" in
    -v|--verbose)
      die_usage "冗余详细日志开关 -v/--verbose 已在 v3.1.22 统一移除（收到 $opt_name）"
      ;;
    -p|--project)
      die_usage "host-tools/deploy.sh 请使用 --project-dir <DIR> 指定宿主项目目录（收到 $opt_name）"
      ;;
    --type)
      die_usage "混义参数 --type 已在 v3.1.22 退役拆分（收到 $opt_name）；请改用 --deployment-scope 或 --ztp-monitor-scope"
      ;;
    --scope)
      die_usage "参数 --scope 不适用于 deploy.sh（收到 $opt_name）；请改用 --deployment-scope all|prod|air"
      ;;
    --force)
      die_usage "歧义参数 --force 已在 v3.1.22 退役（收到 $opt_name）；归档覆盖请改用 --overwrite"
      ;;
    --full-workspace|--include-images|--include-apps|--include-firmware|--max-file-size-mib)
      die_usage "旧整仓打包参数 $opt_name 已随 REQ22-B 退役"
      ;;
    --ztp-monitor-interval)
      die_usage "参数 --ztp-monitor-interval 已统一更名为 --monitor-interval"
      ;;
  esac
done

SUBCOMMAND="$1"
shift
case "$SUBCOMMAND" in
  up|load|status|health|restart|archive|unload|down|logs) ;;
  -*)
    die_usage "missing subcommand before option $SUBCOMMAND (expected: up|load|status|health|restart|archive|unload|down|logs)"
    ;;
  *)
    die_usage "unknown subcommand '$SUBCOMMAND' (expected: up|load|status|health|restart|archive|unload|down|logs)"
    ;;
esac

# Parse options strictly (no abbreviations, no duplicate single-value flags)
OPT_PROJECT_DIR=""
OPT_DEPLOYMENT_SCOPE=""
OPT_ZTP_MONITOR_SCOPE=""
OPT_SWITCH=""
OPT_MONITOR_INTERVAL=""
OPT_NO_UPGRADE=0
OPT_START_SERVICES=0
OPT_START_ZTP_MONITOR=0
OPT_IMPORT_CONFIGS=""
OPT_IMPORT_NETWORK=""
OPT_STOP_SERVICES=0
OPT_OUTPUT=""
OPT_OVERWRITE=0
OPT_EXPECT_PROJECT=""
OPT_REQUIRE_MANIFEST=0
OPT_REQUIRE_ACTIVE=0
OPT_SERVING_ONLY=0
OPT_JSON=0
OPT_TAIL=""
OPT_FOLLOW=0
OPT_YES=0
LOG_SERVICE=""
SEEN_FLAGS=":"
ORIG_SUBCMD_ARGS=("$@")

mark_seen() {
  local key="$1"
  case "$SEEN_FLAGS" in
    *":$key:"*) die_usage "duplicate option: $key" ;;
  esac
  SEEN_FLAGS="${SEEN_FLAGS}${key}:"
}

require_val() {
  [[ "$#" -ge 2 && -n "$2" ]] || die_usage "option $1 requires a non-empty value"
}

while [[ "$#" -gt 0 ]]; do
  case "$1" in
    --project-dir)
      require_val "$@"
      mark_seen "--project-dir"
      OPT_PROJECT_DIR="$2"
      shift 2
      ;;
    --project-dir=*)
      mark_seen "--project-dir"
      OPT_PROJECT_DIR="${1#*=}"
      [[ -n "$OPT_PROJECT_DIR" ]] || die_usage "--project-dir cannot be empty"
      shift
      ;;
    --deployment-scope)
      require_val "$@"
      mark_seen "--deployment-scope"
      OPT_DEPLOYMENT_SCOPE="$2"
      shift 2
      ;;
    --deployment-scope=*)
      mark_seen "--deployment-scope"
      OPT_DEPLOYMENT_SCOPE="${1#*=}"
      shift
      ;;
    --ztp-monitor-scope)
      require_val "$@"
      mark_seen "--ztp-monitor-scope"
      OPT_ZTP_MONITOR_SCOPE="$2"
      shift 2
      ;;
    --ztp-monitor-scope=*)
      mark_seen "--ztp-monitor-scope"
      OPT_ZTP_MONITOR_SCOPE="${1#*=}"
      shift
      ;;
    --switch)
      require_val "$@"
      mark_seen "--switch"
      OPT_SWITCH="$2"
      shift 2
      ;;
    --switch=*)
      mark_seen "--switch"
      OPT_SWITCH="${1#*=}"
      shift
      ;;
    --monitor-interval)
      require_val "$@"
      mark_seen "--monitor-interval"
      OPT_MONITOR_INTERVAL="$2"
      shift 2
      ;;
    --monitor-interval=*)
      mark_seen "--monitor-interval"
      OPT_MONITOR_INTERVAL="${1#*=}"
      shift
      ;;
    --no-upgrade)
      OPT_NO_UPGRADE=1
      shift
      ;;
    --start-services)
      OPT_START_SERVICES=1
      shift
      ;;
    --start-ztp-monitor)
      OPT_START_ZTP_MONITOR=1
      shift
      ;;
    --import-configs)
      require_val "$@"
      mark_seen "--import-configs"
      OPT_IMPORT_CONFIGS="$2"
      shift 2
      ;;
    --import-configs=*)
      mark_seen "--import-configs"
      OPT_IMPORT_CONFIGS="${1#*=}"
      [[ -n "$OPT_IMPORT_CONFIGS" ]] || die_usage "--import-configs cannot be empty"
      shift
      ;;
    --import-network)
      require_val "$@"
      mark_seen "--import-network"
      OPT_IMPORT_NETWORK="$2"
      shift 2
      ;;
    --import-network=*)
      mark_seen "--import-network"
      OPT_IMPORT_NETWORK="${1#*=}"
      shift
      ;;
    --stop-services)
      OPT_STOP_SERVICES=1
      shift
      ;;
    -o|--output)
      require_val "$@"
      mark_seen "--output"
      OPT_OUTPUT="$2"
      shift 2
      ;;
    --output=*)
      mark_seen "--output"
      OPT_OUTPUT="${1#*=}"
      [[ -n "$OPT_OUTPUT" ]] || die_usage "--output cannot be empty"
      shift
      ;;
    --overwrite)
      OPT_OVERWRITE=1
      shift
      ;;
    --expect-project)
      require_val "$@"
      mark_seen "--expect-project"
      OPT_EXPECT_PROJECT="$2"
      shift 2
      ;;
    --expect-project=*)
      mark_seen "--expect-project"
      OPT_EXPECT_PROJECT="${1#*=}"
      [[ -n "$OPT_EXPECT_PROJECT" ]] || die_usage "--expect-project cannot be empty"
      shift
      ;;
    --require-manifest)
      OPT_REQUIRE_MANIFEST=1
      shift
      ;;
    --require-active)
      OPT_REQUIRE_ACTIVE=1
      shift
      ;;
    --serving-only)
      OPT_SERVING_ONLY=1
      shift
      ;;
    --json)
      OPT_JSON=1
      shift
      ;;
    --tail)
      require_val "$@"
      mark_seen "--tail"
      OPT_TAIL="$2"
      shift 2
      ;;
    --tail=*)
      mark_seen "--tail"
      OPT_TAIL="${1#*=}"
      shift
      ;;
    -f|--follow)
      OPT_FOLLOW=1
      shift
      ;;
    -y|--yes)
      OPT_YES=1
      shift
      ;;
    -*)
      die_usage "unrecognized option '$1' for subcommand '$SUBCOMMAND'"
      ;;
    *)
      if [[ "$SUBCOMMAND" == "logs" && -z "$LOG_SERVICE" ]]; then
        LOG_SERVICE="$1"
        shift
      else
        die_usage "unexpected positional argument '$1' for subcommand '$SUBCOMMAND'"
      fi
      ;;
  esac
done

# Validate enum / numeric option ranges
if [[ -n "$OPT_DEPLOYMENT_SCOPE" ]]; then
  case "$OPT_DEPLOYMENT_SCOPE" in
    all|prod|air) ;;
    *) die_usage "--deployment-scope must be one of: all, prod, air (got '$OPT_DEPLOYMENT_SCOPE')" ;;
  esac
fi
if [[ -n "$OPT_ZTP_MONITOR_SCOPE" ]]; then
  case "$OPT_ZTP_MONITOR_SCOPE" in
    auto|prod|air) ;;
    *) die_usage "--ztp-monitor-scope must be one of: auto, prod, air (got '$OPT_ZTP_MONITOR_SCOPE')" ;;
  esac
fi
if [[ -n "$OPT_SWITCH" ]]; then
  case "$OPT_SWITCH" in
    all|eth|ib|nvl) ;;
    *) die_usage "--switch must be one of: all, eth, ib, nvl (got '$OPT_SWITCH')" ;;
  esac
fi
if [[ -n "$OPT_IMPORT_NETWORK" ]]; then
  case "$OPT_IMPORT_NETWORK" in
    eth|spx|ib|nvl) ;;
    *) die_usage "--import-network must be one of: eth, spx, ib, nvl (got '$OPT_IMPORT_NETWORK')" ;;
  esac
fi
if [[ -n "$OPT_MONITOR_INTERVAL" ]]; then
  [[ "$OPT_MONITOR_INTERVAL" =~ ^[0-9]+$ ]] && (( 10#$OPT_MONITOR_INTERVAL >= 5 && 10#$OPT_MONITOR_INTERVAL <= 86400 )) \
    || die_usage "--monitor-interval must be an integer between 5 and 86400"
fi
if [[ -n "$OPT_TAIL" ]]; then
  [[ "$OPT_TAIL" =~ ^[0-9]+$ ]] || die_usage "--tail must be a non-negative integer"
fi

if [[ "$SUBCOMMAND" == "up" && -z "$OPT_PROJECT_DIR" ]]; then
  die_usage "subcommand 'up' requires --project-dir <host_project_dir>"
fi

command -v docker >/dev/null 2>&1 || die_runtime "docker CLI is not installed or not in PATH"
command -v python3 >/dev/null 2>&1 || die_runtime "python3 is not installed or not in PATH"

# Resolve invoking operator numeric UID/GID (`SUDO_UID` when run via sudo, else `id -u`)
if [[ -n "${SUDO_UID:-}" ]]; then
  [[ "$SUDO_UID" =~ ^[0-9]+$ ]] || die_runtime "invalid non-numeric SUDO_UID: $SUDO_UID"
  OPERATOR_UID="$SUDO_UID"
  if [[ -n "${SUDO_GID:-}" && "$SUDO_GID" =~ ^[0-9]+$ ]]; then
    OPERATOR_GID="$SUDO_GID"
  else
    OPERATOR_GID=$(id -g "$OPERATOR_UID" 2>/dev/null || printf '%s' "$OPERATOR_UID")
  fi
else
  OPERATOR_UID=$(id -u)
  OPERATOR_GID=$(id -g)
fi

resolve_host_state_dir() {
  if [[ -n "${HTTP_ZTP_HOST_STATE_DIR:-}" ]]; then
    printf '%s\n' "$HTTP_ZTP_HOST_STATE_DIR"
    return
  fi
  python3 - "$OPERATOR_UID" <<'PY'
import os, pwd, sys
uid = int(sys.argv[1])
try:
    home = pwd.getpwuid(uid).pw_dir
except KeyError:
    home = os.path.expanduser("~")
print(os.path.join(home, ".local", "state", "http-ztp"))
PY
}

HOST_STATE_DIR=$(resolve_host_state_dir)

ensure_host_state_dir() {
  python3 - "$HOST_STATE_DIR" "$OPERATOR_UID" "$OPERATOR_GID" <<'PY'
import os, pathlib, sys
p = pathlib.Path(sys.argv[1])
uid, gid = int(sys.argv[2]), int(sys.argv[3])
p.mkdir(parents=True, exist_ok=True)
os.chmod(p, 0o700)
if os.geteuid() == 0 and uid > 0:
    os.chown(p, uid, gid)
PY
}

resolve_host_lock_file() {
  python3 - "$HOST_STATE_DIR" "${HTTP_ZTP_HOST_STATE_DIR:-}" "${DOCKER_HOST:-}" "$CONTAINER_NAME" <<'PY'
import hashlib, os, pathlib, sys
state_dir, explicit_state_dir, raw_docker_host, cname = sys.argv[1:5]
if explicit_state_dir:
    lock_dir = pathlib.Path(state_dir)
elif os.geteuid() == 0:
    run_lock = pathlib.Path("/run/lock")
    base_parent = run_lock if run_lock.is_dir() else pathlib.Path("/tmp")
    lock_dir = base_parent / "http-ztp-deploy-locks"
else:
    lock_dir = pathlib.Path(state_dir)

dh = raw_docker_host.strip() or "unix:///var/run/docker.sock"
if dh.startswith("unix://"):
    sock_p = dh[len("unix://"):]
    if sock_p:
        try:
            dh = "unix://" + str(pathlib.Path(sock_p).resolve(strict=False))
        except OSError:
            pass
default_sock = "unix://" + str(pathlib.Path("/var/run/docker.sock").resolve(strict=False))
if dh == default_sock and cname == "http-ztp":
    fname = "deploy.lock"
else:
    digest = hashlib.sha256(f"{dh}\0{cname}".encode("utf-8")).hexdigest()[:16]
    fname = f"deploy-{digest}.lock"
print(str(lock_dir / fname))
PY
}

HOST_LOCK_FILE=$(resolve_host_lock_file)

verify_held_host_lock() {
  local fd_val="${HTTP_ZTP_HOST_LOCK_FD:-}"
  local ident_val="${HTTP_ZTP_HOST_LOCK_IDENT:-}"
  [[ -n "$fd_val" && "$fd_val" =~ ^[0-9]+$ && -n "$ident_val" ]] || return 1
  python3 -c '
import os, stat, sys
fd = int(sys.argv[1])
expected = sys.argv[2]
lock_path = sys.argv[3]
try:
    st_fd = os.fstat(fd)
    st_path = os.lstat(lock_path)
except OSError:
    sys.exit(1)
if not stat.S_ISREG(st_fd.st_mode) or f"{st_fd.st_dev}:{st_fd.st_ino}" != expected:
    sys.exit(1)
if (st_fd.st_dev, st_fd.st_ino) != (st_path.st_dev, st_path.st_ino):
    sys.exit(1)
' "$fd_val" "$ident_val" "$HOST_LOCK_FILE" 2>/dev/null
}

# Acquire exclusive host state lock (`fcntl.flock`) in a parent process that stays alive
# across the entire subcommand while preserving caller `stdin` (fd 0) untouched!
case "$SUBCOMMAND" in
  up|load|restart|archive|unload|down)
    if [[ "${HTTP_ZTP_HOST_LOCK_HELD:-0}" != "1" ]] || ! verify_held_host_lock; then
      ensure_host_state_dir
      exec python3 -c '
import errno, fcntl, os, pathlib, stat, subprocess, sys, time

lock_path = pathlib.Path(sys.argv[1])
uid, gid = int(sys.argv[2]), int(sys.argv[3])
cmd = sys.argv[4:]

lock_dir = lock_path.parent
if lock_dir.is_symlink():
    sys.stderr.write(f"[ERROR] refusing symlinked lock directory: {lock_dir}\n")
    sys.exit(1)
lock_dir.mkdir(parents=True, exist_ok=True)
os.chmod(lock_dir, 0o700)
if os.geteuid() == 0 and uid > 0 and str(lock_dir) == os.environ.get("HTTP_ZTP_HOST_STATE_DIR", ""):
    os.chown(lock_dir, uid, gid)

fd = os.open(str(lock_path), os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0), 0o600)
st = os.fstat(fd)
if not stat.S_ISREG(st.st_mode):
    os.close(fd)
    sys.stderr.write(f"[ERROR] refusing non-regular lock file: {lock_path}\n")
    sys.exit(1)
os.fchmod(fd, 0o600)
if os.geteuid() == 0 and uid > 0 and str(lock_dir) == os.environ.get("HTTP_ZTP_HOST_STATE_DIR", ""):
    os.fchown(fd, uid, gid)

raw_timeout = os.environ.get("HTTP_ZTP_LOCK_TIMEOUT", "").strip()
try:
    if raw_timeout == "":
        fcntl.flock(fd, fcntl.LOCK_EX)
    else:
        timeout_sec = float(raw_timeout)
        deadline = time.monotonic() + max(0.0, timeout_sec)
        while True:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except OSError as exc:
                if exc.errno not in (errno.EACCES, errno.EAGAIN, errno.EWOULDBLOCK):
                    raise
                if time.monotonic() >= deadline:
                    sys.stderr.write(f"[ERROR] host deploy lock is busy ({lock_path}): another deploy.sh operation is in progress\n")
                    sys.exit(1)
                time.sleep(0.05)
except OSError as exc:
    sys.stderr.write(f"[ERROR] failed to acquire host deploy lock {lock_path}: {exc}\n")
    sys.exit(1)

st_after = os.fstat(fd)
os.set_inheritable(fd, True)
env = os.environ.copy()
env["HTTP_ZTP_HOST_LOCK_HELD"] = "1"
env["HTTP_ZTP_HOST_LOCK_FD"] = str(fd)
env["HTTP_ZTP_HOST_LOCK_IDENT"] = f"{st_after.st_dev}:{st_after.st_ino}"
res = subprocess.run(["/usr/bin/env", "bash", *cmd], env=env, pass_fds=(fd,), check=False)
sys.exit(res.returncode)
' "$HOST_LOCK_FILE" "$OPERATOR_UID" "$OPERATOR_GID" "$0" "$SUBCOMMAND" ${ORIG_SUBCMD_ARGS[@]+"${ORIG_SUBCMD_ARGS[@]}"}
    fi
    ;;
esac

confirm_action() {
  local prompt_msg="$1"
  if [[ "$OPT_YES" -eq 1 ]]; then
    return 0
  fi
  if [[ ! -t 0 && "${HTTP_ZTP_ASSUME_INTERACTIVE_STDIN:-0}" != "1" ]]; then
    die_runtime "non-interactive session requires -y/--yes to confirm: $prompt_msg"
  fi
  printf '%s [y/N]: ' "$prompt_msg" >&2
  local reply=""
  IFS= read -r reply || true
  case "$reply" in
    [yY]|[yY][eE][sS]) return 0 ;;
    *) die_runtime "aborted by operator" ;;
  esac
}

verify_bundle_sha256sums_and_image() {
  local bundle_root="${HTTP_ZTP_BUNDLE_ROOT:-$REPO_ROOT}"
  local sha_file="$bundle_root/SHA256SUMS"
  local expected_image_id="${HTTP_ZTP_EXPECTED_IMAGE_ID:-}"
  local image_archive="${HTTP_ZTP_IMAGE_ARCHIVE:-}"
  local require_manifest=0
  if [[ "$OPT_REQUIRE_MANIFEST" -eq 1 || "${HTTP_ZTP_REQUIRE_MANIFEST:-0}" == "1" ]]; then
    require_manifest=1
  fi
  RESOLVED_IMAGE_ID=""

  if [[ -L "$sha_file" ]]; then
    die_runtime "refusing symlinked SHA256SUMS: $sha_file"
  fi
  if [[ "$require_manifest" -eq 1 && ! -f "$sha_file" ]]; then
    die_runtime "--require-manifest requires verified SHA256SUMS in $bundle_root"
  fi
  if [[ -f "$sha_file" ]]; then
    [[ -s "$sha_file" ]] || die_runtime "SHA256SUMS is empty: $sha_file"
    if command -v sha256sum >/dev/null 2>&1; then
      (cd "$bundle_root" && sha256sum -c SHA256SUMS >/dev/null) \
        || die_runtime "SHA256SUMS verification failed in $bundle_root"
    elif command -v shasum >/dev/null 2>&1; then
      (cd "$bundle_root" && shasum -a 256 -c SHA256SUMS >/dev/null) \
        || die_runtime "SHA256SUMS verification failed in $bundle_root"
    else
      die_runtime "neither sha256sum nor shasum is available to verify SHA256SUMS"
    fi

    # Extract optional `# image-id: sha256:<64hex>` header and image tar archive from SHA256SUMS
    local parsed
    parsed=$(python3 - "$bundle_root" "$sha_file" <<'PY'
import json, pathlib, re, sys, tarfile
bundle = pathlib.Path(sys.argv[1])
sha_file = pathlib.Path(sys.argv[2])
header_ids = []
archive_ids = []
archive_path = ""
invalid_header = False
for raw in sha_file.read_text(encoding="utf-8").splitlines():
    line = raw.strip()
    if re.match(r"^#\s*image-id\s*:", line, re.IGNORECASE):
        m_hdr = re.match(r"^#\s*image-id:\s*(sha256:[0-9a-fA-F]{64})\s*$", line, re.IGNORECASE)
        if m_hdr:
            header_ids.append(m_hdr.group(1).lower())
        else:
            invalid_header = True
        continue
    if not line or line.startswith("#"):
        continue
    parts = line.split(None, 1)
    if len(parts) == 2:
        fname = parts[1].lstrip("*").strip()
        cand = (bundle / fname).resolve()
        if cand.is_file() and (fname.endswith(".tar") or fname.endswith(".tar.gz")) and not fname.endswith("-download.tar.gz"):
            archive_path = str(cand)
            try:
                with tarfile.open(cand, "r:*") as tf:
                    mf = tf.extractfile("manifest.json")
                    if mf is not None:
                        doc = json.loads(mf.read().decode("utf-8"))
                        if isinstance(doc, list) and doc and isinstance(doc[0], dict):
                            cfg = str(doc[0].get("Config") or "")
                            m_hex = re.search(r"([0-9a-fA-F]{64})", cfg)
                            if m_hex:
                                archive_ids.append("sha256:" + m_hex.group(1).lower())
            except Exception:
                pass
unique_headers = sorted(set(header_ids))
unique_archives = sorted(set(archive_ids))
conflict_headers = len(unique_headers) > 1
conflict_archive = len(unique_archives) > 1 or bool(unique_headers and unique_archives and unique_archives[0] != unique_headers[0])
expected_id = ""
if not invalid_header and not conflict_headers and not conflict_archive:
    if unique_headers:
        expected_id = unique_headers[0]
    elif unique_archives:
        expected_id = unique_archives[0]
print(json.dumps({
    "expected_id": expected_id,
    "archive_path": archive_path,
    "conflict_headers": conflict_headers,
    "conflict_archive": conflict_archive,
    "invalid_header": invalid_header,
}))
PY
    )
    local hdr_invalid hdr_conflict arch_conflict manifest_expected_id=""
    hdr_invalid=$(python3 -c 'import json,sys; print("1" if json.loads(sys.argv[1]).get("invalid_header") else "0")' "$parsed")
    hdr_conflict=$(python3 -c 'import json,sys; print("1" if json.loads(sys.argv[1]).get("conflict_headers") else "0")' "$parsed")
    arch_conflict=$(python3 -c 'import json,sys; print("1" if json.loads(sys.argv[1]).get("conflict_archive") else "0")' "$parsed")
    if [[ "$hdr_invalid" == "1" ]]; then
      die_runtime "invalid # image-id declaration in $sha_file"
    fi
    if [[ "$hdr_conflict" == "1" ]]; then
      die_runtime "conflicting # image-id declarations in $sha_file"
    fi
    if [[ "$arch_conflict" == "1" ]]; then
      die_runtime "conflicting image archive Config sha256 vs # image-id in $sha_file"
    fi
    manifest_expected_id=$(python3 -c 'import json,sys; print(json.loads(sys.argv[1])["expected_id"])' "$parsed")
    if [[ "$require_manifest" -eq 1 && -z "$manifest_expected_id" ]]; then
      die_runtime "--require-manifest requires pinned image sha256 in $sha_file"
    fi
    if [[ -n "$expected_image_id" && -n "$manifest_expected_id" && "$expected_image_id" != "$manifest_expected_id" ]]; then
      die_runtime "conflicting expected image sha256: HTTP_ZTP_EXPECTED_IMAGE_ID=$expected_image_id vs SHA256SUMS=$manifest_expected_id"
    fi
    if [[ -z "$expected_image_id" ]]; then
      expected_image_id="$manifest_expected_id"
    fi
    if [[ -z "$image_archive" ]]; then
      image_archive=$(python3 -c 'import json,sys; print(json.loads(sys.argv[1])["archive_path"])' "$parsed")
    fi
  fi

  if [[ -n "$image_archive" && -f "$image_archive" ]]; then
    if ! docker image inspect "$IMAGE_TAG" >/dev/null 2>&1; then
      printf '[INFO] Loading Docker image archive %s\n' "$image_archive"
      docker load -i "$image_archive" >/dev/null
    fi
  fi

  local actual_id=""
  actual_id=$(docker image inspect --format '{{.Id}}' "$IMAGE_TAG" 2>/dev/null) \
    || die_runtime "Docker image '$IMAGE_TAG' is not loaded"
  [[ "$actual_id" =~ ^sha256:[0-9a-f]{64}$ ]] \
    || die_runtime "Docker image '$IMAGE_TAG' returned invalid sha256 ID: $actual_id"
  if [[ "$require_manifest" -eq 1 && -z "$expected_image_id" ]]; then
    die_runtime "--require-manifest requires pinned image sha256 in $sha_file"
  fi
  if [[ -n "$expected_image_id" && "$actual_id" != "$expected_image_id" ]]; then
    die_runtime "Docker image sha256 mismatch for '$IMAGE_TAG': actual=$actual_id expected=$expected_image_id"
  fi
  RESOLVED_IMAGE_ID="$actual_id"
}

validate_project_and_packages() {
  local raw_dir="$1" scope="$2" no_upgrade="$3"
  python3 - "$REPO_ROOT" "$raw_dir" "$OPERATOR_UID" "$OPERATOR_GID" "$scope" "$no_upgrade" <<'PY'
import os, pathlib, stat, sys
repo_root = pathlib.Path(sys.argv[1])
raw_dir = pathlib.Path(sys.argv[2]).expanduser()
op_uid, op_gid = int(sys.argv[3]), int(sys.argv[4])
scope = sys.argv[5] or "all"
no_upgrade = sys.argv[6] == "1"

if op_uid == 0:
    sys.stderr.write("[ERROR] refusing root operator UID 0; invoke deploy.sh via sudo from a non-root operator account whose UID owns the project directory\n")
    sys.exit(1)

if not raw_dir.is_absolute():
    raw_dir = pathlib.Path.cwd() / raw_dir
if raw_dir.is_symlink():
    sys.stderr.write(f"[ERROR] --project-dir must be a real directory, not a symlink: {raw_dir}\n")
    sys.exit(1)
if not raw_dir.is_dir():
    sys.stderr.write(f"[ERROR] project directory does not exist: {raw_dir}\n")
    sys.exit(1)

proj_dir = raw_dir.resolve(strict=True)
st = proj_dir.lstat()
if st.st_uid == 0:
    sys.stderr.write(f"[ERROR] refusing root-owned project directory (UID 0): {proj_dir}\n")
    sys.exit(1)
if st.st_uid != op_uid:
    sys.stderr.write(f"[ERROR] project directory owner UID mismatch: dir_uid={st.st_uid} != operator_uid={op_uid} ({proj_dir})\n")
    sys.exit(1)

for req in ("01-global.yaml", "02-devices_config.csv"):
    req_path = proj_dir / req
    if req_path.is_symlink() or not req_path.is_file():
        sys.stderr.write(f"[ERROR] missing required regular file {req} in {proj_dir}\n")
        sys.exit(1)

# Reject symlink or non-directory collisions on <project>/image and <project>/firmware before any write
for sub_name in ("image", "firmware"):
    sub_dir = proj_dir / sub_name
    if sub_dir.is_symlink():
        sys.stderr.write(f"[ERROR] {sub_dir} must not be a symlink\n")
        sys.exit(1)
    if sub_dir.exists() and not sub_dir.is_dir():
        sys.stderr.write(f"[ERROR] {sub_dir} exists and is not a directory\n")
        sys.exit(1)

if not no_upgrade:
    sys.path.insert(0, str(repo_root))
    from tools import devices_csv

    yaml_text = (proj_dir / "01-global.yaml").read_text(encoding="utf-8")
    try:
        import yaml  # type: ignore
        global_doc = yaml.safe_load(yaml_text) or {}
    except ImportError:
        # Minimal Docker hosts may only have stdlib python3 without host python3-yaml.
        # Parse top-level `switches:` list indentation-aware using pure stdlib.
        def _parse_minimal_yaml(text: str):
            raw_lines = []
            for raw in text.splitlines():
                stripped_comment = raw.split("#", 1)[0].rstrip()
                if stripped_comment.strip():
                    indent = len(stripped_comment) - len(stripped_comment.lstrip(" "))
                    raw_lines.append((indent, stripped_comment.strip()))

            def _parse_block(idx: int, min_indent: int):
                if idx >= len(raw_lines) or raw_lines[idx][0] < min_indent:
                    return None, idx
                base_indent = raw_lines[idx][0]
                if raw_lines[idx][1].startswith("- "):
                    arr = []
                    while idx < len(raw_lines) and raw_lines[idx][0] == base_indent and raw_lines[idx][1].startswith("- "):
                        rest = raw_lines[idx][1][2:].strip()
                        idx += 1
                        if not rest:
                            val, idx = _parse_block(idx, base_indent + 1)
                            arr.append(val)
                        elif ":" in rest:
                            k, _, v = rest.partition(":")
                            k, v = k.strip(), v.strip().strip("'\"")
                            item = {}
                            if v:
                                item[k] = v
                            else:
                                next_min = base_indent if (idx < len(raw_lines) and raw_lines[idx][0] == base_indent and raw_lines[idx][1].startswith("- ")) else base_indent + 1
                                sub_v, idx = _parse_block(idx, next_min)
                                item[k] = sub_v
                            while idx < len(raw_lines) and raw_lines[idx][0] > base_indent and not raw_lines[idx][1].startswith("- "):
                                sub_indent = raw_lines[idx][0]
                                sk, _, sv = raw_lines[idx][1].partition(":")
                                sk, sv = sk.strip(), sv.strip().strip("'\"")
                                idx += 1
                                if sv:
                                    item[sk] = sv
                                else:
                                    next_min2 = sub_indent if (idx < len(raw_lines) and raw_lines[idx][0] == sub_indent and raw_lines[idx][1].startswith("- ")) else sub_indent + 1
                                    sub_v2, idx = _parse_block(idx, next_min2)
                                    item[sk] = sub_v2
                            arr.append(item)
                        else:
                            arr.append(rest.strip("'\""))
                    return arr, idx
                mapping = {}
                while idx < len(raw_lines) and raw_lines[idx][0] == base_indent and not raw_lines[idx][1].startswith("- "):
                    k, sep, v = raw_lines[idx][1].partition(":")
                    idx += 1
                    if not sep:
                        continue
                    k, v = k.strip(), v.strip().strip("'\"")
                    if v:
                        mapping[k] = v
                    else:
                        next_min = base_indent if (idx < len(raw_lines) and raw_lines[idx][0] == base_indent and raw_lines[idx][1].startswith("- ")) else base_indent + 1
                        sub_val, idx = _parse_block(idx, next_min)
                        mapping[k] = sub_val
                return mapping, idx

            parsed, _ = _parse_block(0, 0)
            return parsed if isinstance(parsed, dict) else {}

        global_doc = _parse_minimal_yaml(yaml_text)

    try:
        csv_schema_ver = int((global_doc.get("schema_version") if isinstance(global_doc, dict) else None) or 1)
    except (TypeError, ValueError):
        csv_schema_ver = 1
    rows = devices_csv.read_columns(
        proj_dir / "02-devices_config.csv",
        columns=("hostname", "type"),
        schema_version=csv_schema_ver,
    )
    dev_types = {str(r["type"]).strip().lower() for r in rows if str(r.get("type") or "").strip()}
    if scope == "air":
        active_types = {"eth"} if (dev_types & {"air", "eth", "eth_spx", "spx"}) else set()
    elif scope == "prod":
        active_types = dev_types - {"air"}
    else:
        active_types = (dev_types - {"air"}) | ({"eth"} if "air" in dev_types else set())

    switches_list = global_doc.get("switches") if isinstance(global_doc, dict) else []
    sw_blocks = {}
    if isinstance(switches_list, list):
        for entry in switches_list:
            if isinstance(entry, dict):
                for fam in ("eth", "spx", "ib", "nvl"):
                    if isinstance(entry.get(fam), dict):
                        sw_blocks[fam] = entry[fam]

    required_files = []
    if active_types & {"eth", "eth_spx"} or ("spx" in active_types and "spx" not in sw_blocks):
        eth_ver = str((sw_blocks.get("eth") or {}).get("version") or "").strip()
        if not eth_ver:
            sys.stderr.write("[ERROR] 01-global.yaml missing switches[].eth.version\n")
            sys.exit(1)
        required_files.append(proj_dir / "image" / f"cumulus-linux-{eth_ver}-mlx-amd64.bin")

    if scope != "air" and ("spx" in sw_blocks or ("spx" in active_types and "spx" in sw_blocks)):
        spx_ver = str((sw_blocks.get("spx") or {}).get("version") or "").strip()
        if spx_ver:
            required_files.append(proj_dir / "image" / f"cumulus-linux-{spx_ver}-mlx-amd64.bin")

    for nvos_fam in ("ib", "nvl"):
        if nvos_fam in active_types:
            ver = str((sw_blocks.get(nvos_fam) or {}).get("version") or "").strip()
            if not ver:
                sys.stderr.write(f"[ERROR] 01-global.yaml missing switches[].{nvos_fam}.version\n")
                sys.exit(1)
            norm_ver = ver.replace("-", ".")
            required_files.append(proj_dir / "image" / f"nvosv{norm_ver}amd64.bin")

        upg = (sw_blocks.get(nvos_fam) or {}).get("upgrade")
        pkgs = upg.get("packages") if isinstance(upg, dict) else None
        if scope != "air" and isinstance(pkgs, dict):
            os_pkg = pkgs.get("os")
            if isinstance(os_pkg, dict):
                sub_d = str(os_pkg.get("sub_dir") or "image").strip().strip("/")
                for item in os_pkg.get("files") or []:
                    if isinstance(item, dict) and item.get("file"):
                        required_files.append(proj_dir / sub_d / str(item["file"]))
                    elif isinstance(item, dict) and isinstance(item.get("alternatives"), list):
                        for alt in item["alternatives"]:
                            if isinstance(alt, dict) and alt.get("file"):
                                required_files.append(proj_dir / sub_d / str(alt["file"]))
            bios_pkg = pkgs.get("bios")
            if isinstance(bios_pkg, dict) and bios_pkg.get("file"):
                sub_d = str(bios_pkg.get("sub_dir") or "firmware").strip().strip("/")
                required_files.append(proj_dir / sub_d / str(bios_pkg["file"]))
            cpld_pkg = pkgs.get("cpld")
            if isinstance(cpld_pkg, dict):
                sub_d = str(cpld_pkg.get("sub_dir") or "firmware").strip().strip("/")
                if cpld_pkg.get("file"):
                    required_files.append(proj_dir / sub_d / str(cpld_pkg["file"]))
                for slot in ("burn", "refresh"):
                    slot_cfg = cpld_pkg.get(slot)
                    if isinstance(slot_cfg, dict) and slot_cfg.get("file"):
                        required_files.append(proj_dir / sub_d / str(slot_cfg["file"]))

    missing = []
    for fpath in dict.fromkeys(required_files):
        if fpath.is_symlink() or not fpath.is_file() or fpath.stat().st_size == 0:
            missing.append(str(fpath))
    if missing:
        sys.stderr.write("[ERROR] missing or empty declared OS/firmware package(s) (pass --no-upgrade for config-only ZTP/DHCP):\n  " + "\n  ".join(missing) + "\n")
        sys.exit(1)

# Auto-create missing <project>/image and <project>/firmware owned by operator UID:GID after all preflight gates pass
for sub_name in ("image", "firmware"):
    sub_dir = proj_dir / sub_name
    if not sub_dir.exists():
        sub_dir.mkdir(parents=True, mode=0o755)
        if os.geteuid() == 0:
            os.chown(sub_dir, op_uid, op_gid)

print(str(proj_dir))
PY
}

require_managed_container() {
  local want_running="${1:-1}"
  docker inspect "$CONTAINER_NAME" >/dev/null 2>&1 \
    || die_runtime "container '$CONTAINER_NAME' does not exist; run 'host-tools/deploy.sh up --project-dir <DIR>' first"
  local managed
  managed=$(docker inspect --format '{{ index .Config.Labels "com.nvidia.http-ztp.managed" }}' "$CONTAINER_NAME" 2>/dev/null || true)
  [[ "$managed" == "true" ]] \
    || die_runtime "refusing to touch unmanaged container '$CONTAINER_NAME' (missing com.nvidia.http-ztp.managed=true label)"
  if [[ "$want_running" == "1" ]]; then
    local running
    running=$(docker inspect --format '{{.State.Running}}' "$CONTAINER_NAME" 2>/dev/null || true)
    [[ "$running" == "true" ]] \
      || die_runtime "managed container '$CONTAINER_NAME' is not running"
  fi
}

snapshot_managed_container_identity() {
  local want_running="${1:-1}"
  require_managed_container "$want_running"
  local raw_inspect
  raw_inspect=$(docker inspect "$CONTAINER_NAME") \
    || die_runtime "failed to inspect managed container '$CONTAINER_NAME'"
  python3 - "$raw_inspect" <<'PY'
import json, os, sys
arr = json.loads(sys.argv[1] or "[]")
if not arr or not isinstance(arr[0], dict):
    sys.exit(1)
info = arr[0]
labels = ((info.get("Config") or {}).get("Labels") or {})
if labels.get("com.nvidia.http-ztp.managed") != "true":
    sys.exit(1)
host_proj = str(labels.get("com.nvidia.http-ztp.host-project-dir") or "")
proj_stat = None
if host_proj and os.path.lexists(host_proj):
    st = os.lstat(host_proj)
    proj_stat = [st.st_dev, st.st_ino, st.st_uid]
snap = {
    "id": str(info.get("Id") or ""),
    "image": str(info.get("Image") or ""),
    "running": bool((info.get("State") or {}).get("Running")),
    "project": str(labels.get("com.nvidia.http-ztp.project") or ""),
    "host_project_dir": host_proj,
    "host_project_stat": proj_stat,
    "mounts": info.get("Mounts") or [],
}
print(json.dumps(snap, sort_keys=True, separators=(",", ":")))
PY
}

confirm_container_action() {
  local want_running="$1"
  local prompt_msg="$2"
  local pre_snap post_snap
  pre_snap=$(snapshot_managed_container_identity "$want_running") \
    || die_runtime "failed to snapshot container '$CONTAINER_NAME' before confirmation"
  confirm_action "$prompt_msg"
  post_snap=$(snapshot_managed_container_identity "$want_running") \
    || die_runtime "managed container '$CONTAINER_NAME' disappeared or became unmanaged during confirmation; aborting with zero side effects"
  if [[ "$pre_snap" != "$post_snap" ]]; then
    die_runtime "managed container '$CONTAINER_NAME' identity or mounted project changed during confirmation; aborting with zero side effects"
  fi
}

precheck_host_archive_target_and_project() {
  local mounted_proj="$1" host_out="$2" overwrite="$3"
  python3 - "$REPO_ROOT" "$mounted_proj" "$host_out" "$overwrite" "${HTTP_ZTP_TEST_HOST_FREE_BYTES:-}" <<'PY'
import os, pathlib, shutil, stat, sys
repo_root = pathlib.Path(sys.argv[1])
proj_raw = pathlib.Path(sys.argv[2])
out_path = pathlib.Path(sys.argv[3])
overwrite = sys.argv[4] == "1"
test_free_raw = sys.argv[5].strip()

if proj_raw.is_symlink() or not proj_raw.is_dir():
    sys.stderr.write(f"[ERROR] mounted host project directory is missing or not a real directory: {proj_raw}\n")
    sys.exit(1)
proj_resolved = proj_raw.resolve(strict=True)

# 1. Validate output path, ancestors, and overwrite policy BEFORE any service stop
try:
    out_path.resolve(strict=False).relative_to(proj_resolved)
except ValueError:
    pass
else:
    sys.stderr.write(f"[ERROR] archive output path must not reside inside project directory: {out_path}\n")
    sys.exit(1)

cur = out_path.parent
ancestors = []
while True:
    ancestors.append(cur)
    if cur == cur.parent:
        break
    cur = cur.parent
existing_anchor = None
for anc in ancestors:
    if os.path.lexists(anc):
        if anc.is_symlink():
            try:
                anc_real = anc.resolve(strict=True)
            except OSError:
                sys.stderr.write(f"[ERROR] archive output parent contains broken symlink: {anc}\n")
                sys.exit(1)
            if not anc_real.is_dir():
                sys.stderr.write(f"[ERROR] archive output parent symlink does not point to a directory: {anc}\n")
                sys.exit(1)
        elif not anc.is_dir():
            sys.stderr.write(f"[ERROR] archive output parent path exists and is not a directory: {anc}\n")
            sys.exit(1)
        if existing_anchor is None:
            existing_anchor = anc

if existing_anchor is None or not os.access(existing_anchor, os.W_OK | os.X_OK):
    sys.stderr.write(f"[ERROR] archive output parent directory is not writable: {existing_anchor or out_path.parent}\n")
    sys.exit(1)

if os.path.lexists(out_path):
    st_out = out_path.lstat()
    if stat.S_ISLNK(st_out.st_mode):
        sys.stderr.write(f"[ERROR] refusing symlink archive output path: {out_path}\n")
        sys.exit(1)
    if not overwrite:
        sys.stderr.write(f"[ERROR] archive output already exists (pass --overwrite to replace): {out_path}\n")
        sys.exit(1)
    if not stat.S_ISREG(st_out.st_mode):
        sys.stderr.write(f"[ERROR] --overwrite can only replace a regular file: {out_path}\n")
        sys.exit(1)

# 2. Validate project entries & external symlinks and check host free disk space (pure stdlib; host may lack PyYAML)
ALLOWED_EXT_LINK_NAMES = {
    "01-global.yaml",
    "02-devices_config.csv",
    "02-dhcp-subnet_config.csv",
    "04-device-aliases.csv",
    "04-host-interfaces.csv",
    "p2p.xlsx",
    "cvt-template.xlsx",
    "lldpq-template.dot",
}

def _is_external_link(link_p: pathlib.Path, root_p: pathlib.Path) -> bool:
    raw_t = os.readlink(link_p)
    if os.path.isabs(raw_t):
        return True
    try:
        dest = pathlib.Path(os.path.normpath(str(link_p.parent.resolve(strict=True) / raw_t)))
        dest.relative_to(root_p)
        return False
    except (OSError, ValueError):
        return True

est_proj_bytes = 0
link_bytes = 0
member_count = 0
for dirpath, dirnames, filenames in os.walk(proj_resolved, topdown=True, followlinks=False):
    cur_d = pathlib.Path(dirpath)
    kept_dirs = []
    for d in dirnames:
        dp = cur_d / d
        if dp.is_symlink():
            if _is_external_link(dp, proj_resolved):
                sys.stderr.write(f"[ERROR] external directory symlink is forbidden in project archive: {dp}\n")
                sys.exit(1)
        else:
            kept_dirs.append(d)
    dirnames[:] = kept_dirs
    for fn in filenames:
        fp = cur_d / fn
        member_count += 1
        st_f = fp.lstat()
        if stat.S_ISLNK(st_f.st_mode):
            if _is_external_link(fp, proj_resolved):
                rel_parts = fp.relative_to(proj_resolved).parts
                allowed = (
                    (len(rel_parts) == 1 and (rel_parts[0] in ALLOWED_EXT_LINK_NAMES or rel_parts[0].endswith(".xlsx")))
                    or (len(rel_parts) == 2 and rel_parts[0] in {"p2p", "p2p-rules", "publickey"})
                )
                if not allowed:
                    sys.stderr.write(f"[ERROR] disallowed external symlink in project: {fp}\n")
                    sys.exit(1)
                try:
                    real_t = fp.resolve(strict=True)
                    st_t = real_t.lstat()
                except OSError as exc:
                    sys.stderr.write(f"[ERROR] broken external project symlink {fp}: {exc}\n")
                    sys.exit(1)
                if not stat.S_ISREG(st_t.st_mode):
                    sys.stderr.write(f"[ERROR] external project symlink does not point to a regular file: {fp}\n")
                    sys.exit(1)
                link_bytes += st_t.st_size
        elif stat.S_ISREG(st_f.st_mode):
            est_proj_bytes += st_f.st_size

# Host needs space for both `stage_raw` (`docker cp`) and temporary rewritten `.tar.gz`
tar_overhead = 2 * 10240 + max(member_count, 16) * 2048 + 65536
single_est = int(est_proj_bytes + link_bytes) + tar_overhead
required_bytes = 2 * single_est + max(single_est // 5, 2 * 1024 * 1024)
if test_free_raw:
    free_bytes = int(test_free_raw)
else:
    free_bytes = int(shutil.disk_usage(existing_anchor).free)
if free_bytes < required_bytes:
    sys.stderr.write(
        f"[ERROR] insufficient host free disk space at {existing_anchor}: "
        f"need at least {required_bytes} bytes, available {free_bytes} bytes\n"
    )
    sys.exit(1)
PY
}

# P4 (R22-3): ~20-line host-side atomic 0600 `docker-load-receipt.json` writer (zero cross-container handshake)
write_host_load_receipt() {
  local resolved_proj="$1" image_sha="$2"
  shift 2
  ensure_host_state_dir
  python3 - "$HOST_STATE_DIR/docker-load-receipt.json" "$CALLER_CWD" "$resolved_proj" "$image_sha" "$CONTAINER_NAME" "$OPERATOR_UID" "$OPERATOR_GID" "$@" <<'PY'
from datetime import datetime, timezone
import json, os, pathlib, re, shlex, sys, tempfile
dest, cwd, proj, img, cname = pathlib.Path(sys.argv[1]), sys.argv[2], sys.argv[3], sys.argv[4], sys.argv[5]
uid, gid, raw_args = int(sys.argv[6]), int(sys.argv[7]), sys.argv[8:]
redacted, redact_next = [], False
for tok in raw_args:
    if redact_next:
        redacted.append("<REDACTED>"); redact_next = False; continue
    if re.match(r"(?i)^--?(?:pass(?:word|wd)?|secret|token|api[-_]?key|cred(?:ential)?s?)$", tok):
        redacted.append(tok); redact_next = True; continue
    tok = re.sub(r"(?i)^(--?(?:pass(?:word|wd)?|secret|token|api[-_]?key|cred(?:ential)?s?)=).*", r"\1<REDACTED>", tok)
    tok = re.sub(r"([a-zA-Z][a-zA-Z0-9+.-]*://[^:/@\s]+:)[^@\s]+(@)", r"\1<REDACTED>\2", tok)
    redacted.append(tok)
doc = {"schema_version": 1, "cwd": cwd, "argv_redacted": ["load", *redacted],
       "command_hint": "host-tools/deploy.sh " + " ".join(shlex.quote(x) for x in ["load", *redacted]),
       "project_dir": proj, "project_name": pathlib.Path(proj).name,
       "container_name": cname, "image_sha256": img,
       "timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")}
fd, tmp = tempfile.mkstemp(prefix=".docker-load-receipt.", dir=str(dest.parent))
with os.fdopen(fd, "w", encoding="utf-8") as fh:
    fh.write(json.dumps(doc, ensure_ascii=False, indent=2, sort_keys=True) + "\n"); fh.flush(); os.fsync(fh.fileno())
os.chmod(tmp, 0o600)
if os.geteuid() == 0 and uid > 0: os.chown(tmp, uid, gid)
os.replace(tmp, dest)
PY
}

case "$SUBCOMMAND" in
  up)
    eff_scope="${OPT_DEPLOYMENT_SCOPE:-all}"
    resolved_proj=$(validate_project_and_packages "$OPT_PROJECT_DIR" "$eff_scope" "$OPT_NO_UPGRADE")
    verify_bundle_sha256sums_and_image
    project_name=$(basename "$resolved_proj")

    if docker inspect "$CONTAINER_NAME" >/dev/null 2>&1; then
      require_managed_container 0
      docker rm -f "$CONTAINER_NAME" >/dev/null
    fi

    worker_scope="prod"
    [[ "$eff_scope" == "air" ]] && worker_scope="air"

    docker run -d \
      --name "$CONTAINER_NAME" \
      --network host \
      --restart unless-stopped \
      --cap-drop ALL \
      --cap-add CHOWN \
      --cap-add DAC_OVERRIDE \
      --cap-add FOWNER \
      --cap-add SETGID \
      --cap-add SETUID \
      --cap-add NET_BIND_SERVICE \
      --cap-add NET_RAW \
      --cap-add NET_ADMIN \
      --cap-add KILL \
      --label "com.nvidia.http-ztp.managed=true" \
      --label "com.nvidia.http-ztp.project=${project_name}" \
      --label "com.nvidia.http-ztp.host-project-dir=${resolved_proj}" \
      --label "com.nvidia.http-ztp.image-sha256=${RESOLVED_IMAGE_ID}" \
      -e "HTTP_ZTP_ROOT=${CONTAINER_HTTP_ROOT}" \
      -e "HTTP_ZTP_RUNTIME_BACKEND=supervisor" \
      -e "HTTP_ZTP_PROJECT_NAME=${project_name}" \
      -e "HTTP_ZTP_DEPLOYMENT_SCOPE=${eff_scope}" \
      -e "HTTP_ZTP_SCOPE=${worker_scope}" \
      -e "HTTP_ZTP_NO_UPGRADE=${OPT_NO_UPGRADE}" \
      -e "HTTP_ZTP_OPERATOR_UID=${OPERATOR_UID}" \
      -e "HTTP_ZTP_OPERATOR_GID=${OPERATOR_GID}" \
      -v "${resolved_proj}:${CONTAINER_HTTP_ROOT}/DAY0-Prepare/${project_name}:rw" \
      -v "${resolved_proj}/image:${CONTAINER_HTTP_ROOT}/image:ro" \
      -v "${resolved_proj}/image:${CONTAINER_HTTP_ROOT}/DAY0-Prepare/${project_name}/image:ro" \
      -v "${resolved_proj}/firmware:${CONTAINER_HTTP_ROOT}/firmware:ro" \
      -v "${resolved_proj}/firmware:${CONTAINER_HTTP_ROOT}/DAY0-Prepare/${project_name}/firmware:ro" \
      "$RESOLVED_IMAGE_ID" >/dev/null

    started_image_id=$(docker inspect --format '{{.Image}}' "$CONTAINER_NAME" 2>/dev/null || true)
    [[ "$started_image_id" == "$RESOLVED_IMAGE_ID" ]] \
      || die_runtime "post-start container image sha256 ($started_image_id) drifted from pinned image ID ($RESOLVED_IMAGE_ID)"

    docker exec "$CONTAINER_NAME" "${CONTAINER_HTTP_ROOT}/docker/healthcheck.py" >/dev/null
    printf '[OK] Container %s is up (project=%s, dual :ro image/firmware mounts active)\n' "$CONTAINER_NAME" "$project_name"
    ;;

  load)
    require_managed_container 1
    mounted_proj=$(docker inspect --format '{{ index .Config.Labels "com.nvidia.http-ztp.host-project-dir" }}' "$CONTAINER_NAME")
    project_name=$(docker inspect --format '{{ index .Config.Labels "com.nvidia.http-ztp.project" }}' "$CONTAINER_NAME")
    [[ -n "$mounted_proj" && -n "$project_name" ]] \
      || die_runtime "container '$CONTAINER_NAME' is missing managed project labels"

    if [[ -n "$OPT_PROJECT_DIR" ]]; then
      resolved_req=$(python3 -c 'import pathlib,sys; print(pathlib.Path(sys.argv[1]).expanduser().resolve())' "$OPT_PROJECT_DIR")
      [[ "$resolved_req" == "$mounted_proj" ]] \
        || die_runtime "--project-dir ($resolved_req) differs from mounted container project ($mounted_proj); run 'deploy.sh up --project-dir $OPT_PROJECT_DIR' first"
    fi

    eff_scope="${OPT_DEPLOYMENT_SCOPE:-all}"
    mon_scope="${OPT_ZTP_MONITOR_SCOPE:-auto}"
    if [[ "$OPT_START_ZTP_MONITOR" -eq 1 && "$eff_scope" == "all" && "$mon_scope" == "auto" ]]; then
      die_runtime "--start-ztp-monitor with --deployment-scope all requires explicit --ztp-monitor-scope prod|air"
    fi
    worker_scope="prod"
    if [[ "$mon_scope" == "air" || "$eff_scope" == "air" ]]; then
      worker_scope="air"
    fi
    mon_interval="${OPT_MONITOR_INTERVAL:-30}"

    rt_args=(
      -p "$project_name"
      --deployment-scope "$eff_scope"
      --ztp-monitor-scope "$mon_scope"
      --monitor-interval "$mon_interval"
    )
    [[ "$OPT_START_SERVICES" -eq 1 ]] && rt_args+=(--start-services)
    [[ "$OPT_START_ZTP_MONITOR" -eq 1 ]] && rt_args+=(--start-ztp-monitor)
    if [[ "$OPT_START_SERVICES" -eq 0 && "$OPT_START_ZTP_MONITOR" -eq 0 ]]; then
      rt_args+=(--configured-only)
    fi

    docker exec "$CONTAINER_NAME" \
      "${CONTAINER_HTTP_ROOT}/docker/entrypoint.py" prepare-load \
      "${rt_args[@]}"

    load_cmd=(
      "$CONTAINER_PYTHON" -u "${CONTAINER_HTTP_ROOT}/DAY0-Prepare/11-load.py"
      "$project_name"
      --skip-infra
      --host-role=management-server
      --deployment-scope "$eff_scope"
      --monitor-interval "$mon_interval"
    )
    [[ "$mon_scope" != "auto" ]] && load_cmd+=(--ztp-monitor-scope "$mon_scope")
    [[ -n "$OPT_SWITCH" && "$OPT_SWITCH" != "all" ]] && load_cmd+=(--switch "$OPT_SWITCH")
    [[ "$OPT_NO_UPGRADE" -eq 1 ]] && load_cmd+=(--no-upgrade)
    [[ "$OPT_START_SERVICES" -eq 1 ]] && load_cmd+=(--start-services)
    [[ "$OPT_START_ZTP_MONITOR" -eq 1 ]] && load_cmd+=(--start-ztp-monitor)
    [[ -n "$OPT_IMPORT_CONFIGS" ]] && load_cmd+=(--import-configs "$OPT_IMPORT_CONFIGS")
    [[ -n "$OPT_IMPORT_NETWORK" ]] && load_cmd+=(--import-network "$OPT_IMPORT_NETWORK")

    docker exec \
      -e "HTTP_ZTP_SCOPE=${worker_scope}" \
      -e "HTTP_ZTP_MONITOR_INTERVAL=${mon_interval}" \
      "$CONTAINER_NAME" "${load_cmd[@]}"

    docker exec "$CONTAINER_NAME" \
      "${CONTAINER_HTTP_ROOT}/docker/entrypoint.py" post-load \
      "${rt_args[@]}"

    if [[ "$OPT_START_SERVICES" -eq 1 || "$OPT_START_ZTP_MONITOR" -eq 1 ]]; then
      docker exec "$CONTAINER_NAME" \
        "${CONTAINER_HTTP_ROOT}/docker/healthcheck.py" --require-active >/dev/null
    else
      docker exec "$CONTAINER_NAME" \
        "${CONTAINER_HTTP_ROOT}/docker/healthcheck.py" >/dev/null
    fi

    image_sha=$(docker inspect --format '{{.Image}}' "$CONTAINER_NAME")
    write_host_load_receipt "$mounted_proj" "$image_sha" ${ORIG_SUBCMD_ARGS[@]+"${ORIG_SUBCMD_ARGS[@]}"}
    printf '[OK] Container load succeeded and host receipt written to %s/docker-load-receipt.json\n' "$HOST_STATE_DIR"
    ;;

  status)
    receipt_file="$HOST_STATE_DIR/docker-load-receipt.json"
    inspect_json="[]"
    sup_out=""
    if docker inspect "$CONTAINER_NAME" >/dev/null 2>&1; then
      inspect_json=$(docker inspect "$CONTAINER_NAME")
      if [[ "$(docker inspect --format '{{.State.Running}}' "$CONTAINER_NAME" 2>/dev/null || true)" == "true" ]]; then
        sup_out=$(docker exec "$CONTAINER_NAME" supervisorctl status 2>/dev/null || true)
      fi
    fi
    python3 - "$inspect_json" "$sup_out" "$receipt_file" "$OPT_JSON" "$CONTAINER_NAME" <<'PY'
import json, pathlib, sys
inspect_list = json.loads(sys.argv[1] or "[]")
sup_out, receipt_path, as_json, cname = sys.argv[2], pathlib.Path(sys.argv[3]), sys.argv[4] == "1", sys.argv[5]
receipt = json.loads(receipt_path.read_text(encoding="utf-8")) if receipt_path.is_file() else None
info = inspect_list[0] if inspect_list else None
payload = {
    "container_name": cname,
    "present": info is not None,
    "running": bool(info and (info.get("State") or {}).get("Running")),
    "image_sha256": info.get("Image") if info else None,
    "project_name": ((info.get("Config") or {}).get("Labels") or {}).get("com.nvidia.http-ztp.project") if info else None,
    "project_dir": ((info.get("Config") or {}).get("Labels") or {}).get("com.nvidia.http-ztp.host-project-dir") if info else None,
    "supervisor_status": [ln.strip() for ln in sup_out.splitlines() if ln.strip()],
    "load_receipt": receipt,
}
if as_json:
    print(json.dumps(payload, ensure_ascii=False, indent=2, sort_keys=True))
else:
    print(f"Container      : {cname} ({'running' if payload['running'] else ('stopped' if payload['present'] else 'absent')})")
    if payload["project_dir"]:
        print(f"Mounted Project: {payload['project_name']} ({payload['project_dir']})")
    if payload["image_sha256"]:
        print(f"Image SHA256   : {payload['image_sha256']}")
    if payload["supervisor_status"]:
        print("Services       :")
        for ln in payload["supervisor_status"]:
            print(f"  {ln}")
    if receipt:
        print("Last Host Load Receipt:")
        print(f"  Timestamp    : {receipt.get('timestamp')}")
        print(f"  Host CWD     : {receipt.get('cwd')}")
        print(f"  Project Dir  : {receipt.get('project_dir')}")
        print(f"  Image SHA256 : {receipt.get('image_sha256')}")
        print(f"  Command      : {receipt.get('command_hint')}")
    else:
        print("Last Host Load Receipt: none")
PY
    ;;

  health)
    require_managed_container 1
    hl_args=()
    [[ "$OPT_REQUIRE_ACTIVE" -eq 1 ]] && hl_args+=(--require-active)
    [[ "$OPT_SERVING_ONLY" -eq 1 ]] && hl_args+=(--serving-only)
    docker exec "$CONTAINER_NAME" "${CONTAINER_HTTP_ROOT}/docker/healthcheck.py" ${hl_args[@]+"${hl_args[@]}"}
    ;;

  restart)
    require_managed_container 0
    docker restart "$CONTAINER_NAME" >/dev/null
    docker exec "$CONTAINER_NAME" "${CONTAINER_HTTP_ROOT}/docker/healthcheck.py" >/dev/null
    printf '[OK] Restarted managed container %s and verified healthcheck\n' "$CONTAINER_NAME"
    ;;

  archive)
    require_managed_container 1
    mounted_proj=$(docker inspect --format '{{ index .Config.Labels "com.nvidia.http-ztp.host-project-dir" }}' "$CONTAINER_NAME")
    project_name=$(docker inspect --format '{{ index .Config.Labels "com.nvidia.http-ztp.project" }}' "$CONTAINER_NAME")
    [[ -n "$mounted_proj" && -n "$project_name" ]] \
      || die_runtime "container '$CONTAINER_NAME' is missing managed project labels"
    if [[ -n "$OPT_PROJECT_DIR" ]]; then
      resolved_req=$(python3 -c 'import pathlib,sys; print(pathlib.Path(sys.argv[1]).expanduser().resolve())' "$OPT_PROJECT_DIR")
      [[ "$resolved_req" == "$mounted_proj" ]] \
        || die_runtime "--project-dir ($resolved_req) does not match container project ($mounted_proj)"
    fi

    if [[ -n "$OPT_OUTPUT" ]]; then
      host_out=$(python3 -c 'import pathlib,sys; p=pathlib.Path(sys.argv[1]).expanduser(); print(p if p.is_absolute() else (pathlib.Path.cwd()/p))' "$OPT_OUTPUT")
    else
      host_out="/tmp/${project_name}-$(date -u +%Y%m%d-%H%M%S)-download.tar.gz"
    fi

    # Pre-validate ALL host output path/parent/overwrite/disk-space & container project/symlink gates BEFORE stopping services!
    precheck_host_archive_target_and_project "$mounted_proj" "$host_out" "$OPT_OVERWRITE"
    precheck_args=(precheck-archive -p "$project_name")
    [[ "$OPT_STOP_SERVICES" -eq 1 ]] && precheck_args+=(--stop-services)
    docker exec "$CONTAINER_NAME" "${CONTAINER_HTTP_ROOT}/docker/entrypoint.py" "${precheck_args[@]}"

    archive_mode="online-hot-backup"
    verified_stopped="0"
    if [[ "$OPT_STOP_SERVICES" -eq 1 ]]; then
      confirm_container_action 1 "Stop control/worker services inside container '$CONTAINER_NAME' before creating stationary archive?"
      mkdir -p "$(dirname "$host_out")"
      docker exec "$CONTAINER_NAME" "${CONTAINER_HTTP_ROOT}/docker/entrypoint.py" stop-control-services
      docker exec "$CONTAINER_NAME" "${CONTAINER_HTTP_ROOT}/docker/entrypoint.py" verify-stopped
      verified_stopped="1"
      archive_mode="stopped-services"
    else
      mkdir -p "$(dirname "$host_out")"
    fi

    stage_container="/tmp/.http-ztp-docker-archive-$$.tar.gz"
    stage_raw="${host_out}.raw.$$"
    cleanup_archive_stages() {
      docker exec "$CONTAINER_NAME" python3 -c "import pathlib; pathlib.Path('$stage_container').unlink(missing_ok=True)" >/dev/null 2>&1 || true
      python3 -c 'import pathlib, sys; pathlib.Path(sys.argv[1]).unlink(missing_ok=True)' "$stage_raw" >/dev/null 2>&1 || true
    }
    if ! docker exec "$CONTAINER_NAME" \
      "$CONTAINER_PYTHON" "${CONTAINER_HTTP_ROOT}/tools/tar-for-download.py" \
      -p "$project_name" -o "$stage_container" --overwrite --yes \
      || ! docker cp "${CONTAINER_NAME}:${stage_container}" "$stage_raw"; then
      cleanup_archive_stages
      if [[ "$verified_stopped" == "1" ]]; then
        die_runtime "archive creation/copy failed after stopping container services; restore services with: host-tools/deploy.sh load --start-services"
      fi
      die_runtime "archive creation/copy failed"
    fi
    docker exec "$CONTAINER_NAME" python3 -c "import pathlib; pathlib.Path('$stage_container').unlink(missing_ok=True)" >/dev/null 2>&1 || true

    # Stamp verified `archive_mode` & `services_stopped_before_archive` into archive-manifest.json using streaming member copy
    if ! python3 - "$stage_raw" "$host_out" "$verified_stopped" "$archive_mode" "$OPERATOR_UID" "$OPERATOR_GID" <<'PY'
import io, json, os, pathlib, tarfile, tempfile, sys
raw_path, final_path = pathlib.Path(sys.argv[1]), pathlib.Path(sys.argv[2])
stopped = sys.argv[3] == "1"
mode_label, uid, gid = sys.argv[4], int(sys.argv[5]), int(sys.argv[6])
fd, tmp_name = tempfile.mkstemp(prefix=f".{final_path.name}.", dir=str(final_path.parent))
tmp_path = pathlib.Path(tmp_name)
try:
    with os.fdopen(fd, "wb") as out_fh:
        with tarfile.open(raw_path, "r:gz") as src_tf, tarfile.open(fileobj=out_fh, mode="w:gz") as dst_tf:
            for member in src_tf.getmembers():
                norm = member.name.removeprefix("./")
                extracted = src_tf.extractfile(member) if member.isfile() else None
                if norm == "archive-manifest.json" and extracted is not None:
                    doc = json.loads(extracted.read().decode("utf-8"))
                    doc["services_stopped_before_archive"] = stopped
                    doc["archive_mode"] = mode_label
                    doc["container_runtime"] = "docker"
                    payload = (json.dumps(doc, ensure_ascii=False, indent=2, sort_keys=True) + "\n").encode("utf-8")
                    ti = tarfile.TarInfo("archive-manifest.json")
                    ti.type = tarfile.REGTYPE
                    ti.mode = 0o600
                    ti.mtime = member.mtime
                    ti.size = len(payload)
                    dst_tf.addfile(ti, io.BytesIO(payload))
                elif extracted is not None:
                    dst_tf.addfile(member, extracted)
                else:
                    dst_tf.addfile(member)
        out_fh.flush()
        os.fsync(out_fh.fileno())
    os.chmod(tmp_path, 0o600)
    if os.geteuid() == 0 and uid > 0:
        os.chown(tmp_path, uid, gid)
    os.replace(tmp_path, final_path)
finally:
    raw_path.unlink(missing_ok=True)
    if tmp_path.exists():
        tmp_path.unlink(missing_ok=True)
PY
    then
      cleanup_archive_stages
      if [[ "$verified_stopped" == "1" ]]; then
        die_runtime "archive manifest publish failed after stopping container services; restore services with: host-tools/deploy.sh load --start-services"
      fi
      die_runtime "archive manifest publish failed"
    fi
    printf '[OK] Docker archive created (%s, mode=0600): %s\n' "$archive_mode" "$host_out"
    ;;

  unload)
    require_managed_container 1
    project_name=$(docker inspect --format '{{ index .Config.Labels "com.nvidia.http-ztp.project" }}' "$CONTAINER_NAME")
    if [[ -n "$OPT_EXPECT_PROJECT" && "$OPT_EXPECT_PROJECT" != "$project_name" ]]; then
      die_runtime "--expect-project '$OPT_EXPECT_PROJECT' does not match active container project '$project_name'; zero services stopped"
    fi
    confirm_container_action 1 "Unload active ZTP/DHCP runtime inside container '$CONTAINER_NAME' (project=$project_name)?"
    docker exec "$CONTAINER_NAME" "${CONTAINER_HTTP_ROOT}/docker/entrypoint.py" stop-control-services
    docker exec "$CONTAINER_NAME" "$CONTAINER_PYTHON" -u "${CONTAINER_HTTP_ROOT}/DAY0-Prepare/13-unload.py" "$project_name" --yes
    printf '[OK] Unloaded active runtime inside container %s (host services and project files untouched)\n' "$CONTAINER_NAME"
    ;;

  down)
    if ! docker inspect "$CONTAINER_NAME" >/dev/null 2>&1; then
      printf '[INFO] Container %s is already absent\n' "$CONTAINER_NAME"
      exit 0
    fi
    require_managed_container 0
    confirm_container_action 0 "Stop and remove managed container '$CONTAINER_NAME' (host project files are preserved)?"
    docker rm -f "$CONTAINER_NAME" >/dev/null
    printf '[OK] Removed managed container %s (host native services and project files untouched)\n' "$CONTAINER_NAME"
    ;;

  logs)
    require_managed_container 0
    if [[ -n "$LOG_SERVICE" ]]; then
      tail_args=(tail)
      [[ "$OPT_FOLLOW" -eq 1 ]] && tail_args+=(-f)
      tail_args+=("$LOG_SERVICE")
      docker exec "$CONTAINER_NAME" supervisorctl "${tail_args[@]}"
    else
      log_args=()
      [[ -n "$OPT_TAIL" ]] && log_args+=(--tail "$OPT_TAIL")
      [[ "$OPT_FOLLOW" -eq 1 ]] && log_args+=(--follow)
      docker logs ${log_args[@]+"${log_args[@]}"} "$CONTAINER_NAME"
    fi
    ;;
esac
