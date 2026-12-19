# Fixed IB NVOS component sections, composed by ibsw_upgrade_component.py.
# Not a standalone upgrade entry; no SSH/identity/activation permission here.
set -euo pipefail
: "${IBSW_RUN_ID:?bound plan required}"
: "${IBSW_METHOD:?bound transport required}"
if [[ "${IBSW_COMPONENT:-}" != "bios_auto" ]]; then
    : "${IBSW_PACKAGE_FILE:?bound package required}"
    : "${IBSW_LOCAL_PACKAGE:?bound local package required}"
fi
: "${IBSW_SWITCH_DIR:?bound switch directory required}"
: "${IBSW_BINDING_JSON:?bound node/run/step required}"

temporary=""
install_requested=false
ibsw_scp_context=""
ibsw_scp_context_read=false
IBSW_OS_DOWNLOAD_TIMEOUT=600
IBSW_FIRMWARE_DOWNLOAD_TIMEOUT=300
finish_step() {
    rc=$?
    unset ibsw_scp_context
    if [[ -n "$temporary" ]]; then
        rm -f -- "$temporary"
    fi
    # Neither a return code nor this marker proves the switch booted correctly.
    printf '%s\n' "IBSW_EXECUTION_RC=$rc IBSW_ACTIVATION_STATE=UNKNOWN"
    if $install_requested; then
        printf '%s\n' "IBSW_EXPECTED_EFFECT=$IBSW_EXPECTED_EFFECT"
    fi
    exit "$rc"
}
trap finish_step EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

printf '%s\n' "$IBSW_BINDING_JSON"
[[ -d "$IBSW_SWITCH_DIR" && ! -L "$IBSW_SWITCH_DIR" ]] || exit 65
read_scp_context() {
    $ibsw_scp_context_read && return
    local deadline=$((SECONDS+10)) remaining extra="" rc=0
    remaining=$((deadline-SECONDS))
    (( remaining > 0 )) || exit 65
    IFS= read -r -n 65537 -t "$remaining" ibsw_scp_context || exit 64
    [[ -n "$ibsw_scp_context" && ${#ibsw_scp_context} -le 65535 ]] || exit 64
    export -n ibsw_scp_context
    remaining=$((deadline-SECONDS))
    (( remaining > 0 )) || exit 65
    IFS= read -r -n 1 -t "$remaining" extra || rc=$?
    [[ "$rc" == 1 ]] || exit 65
    exec 0</dev/null
    ibsw_scp_context_read=true
}
prepare_package() {
    local IBSW_LOCAL_PACKAGE="$1" IBSW_PACKAGE_URL="$2" scp_source="${3:-}"
    printf '%s\n' 'IBSW_STAGE=PACKAGE_DOWNLOAD'
    [[ ! -L "$IBSW_LOCAL_PACKAGE" ]] || exit 65
    case "$IBSW_METHOD" in
    http)
        : "${IBSW_PACKAGE_URL:?project HTTP URL required}"
        temporary=$(mktemp "$IBSW_SWITCH_DIR/.ibsw-$IBSW_RUN_ID-XXXXXX")
        # Do not follow a redirect to an unapproved origin/protocol. Full-body
        # HTTP 200/nonempty is not a checksum or source-authenticity guarantee.
        local timeout=$IBSW_FIRMWARE_DOWNLOAD_TIMEOUT
        [[ "$IBSW_COMPONENT" != os ]] || timeout=$IBSW_OS_DOWNLOAD_TIMEOUT
        local attempt result rc started finished http_code bytes seconds speed line
        for attempt in 1 2 3 4; do
            started=$(date -u +%s)
            printf '%s\n' "IBSW_DOWNLOAD_ATTEMPT=$attempt"
            # Manual bounded retries preserve EVERY attempt's measurements;
            # never retry nv install, redirects, HTTP 404 or unknown failures.
            rc=0
            result=$(curl -q -fS --proto "=http" --connect-timeout 10 --max-time "$timeout" \
                -w '%{http_code}|%{size_download}|%{time_total}|%{speed_download}' \
                -o "$temporary" "$IBSW_PACKAGE_URL") || rc=$?
            finished=$(date -u +%s)
            IFS='|' read -r http_code bytes seconds speed <<< "$result"
            [[ "$http_code" =~ ^[0-9]{3}$ && "$bytes" =~ ^[0-9]+$ &&
                "$seconds" =~ ^[0-9]+([.][0-9]+)?$ && "$speed" =~ ^[0-9]+([.][0-9]+)?$ ]] || exit 66
            line="IBSW_DOWNLOAD_RESULT=$attempt|$started|$finished|$rc|$http_code|$bytes|$seconds|$speed"
            printf '%s\n' "$line"
            if [[ "$rc" == 0 && "$http_code" == 200 && -s "$temporary" ]]; then break; fi
            if [[ "$attempt" == 4 ]]; then
                [[ "$rc" != 0 ]] && exit "$rc" || exit 66
            fi
            case "$rc:$http_code" in
                5:*|6:*|7:*|18:*|28:*|52:*|56:*|22:408|22:429|22:500|22:502|22:503|22:504) sleep 5 ;;
                *) [[ "$rc" != 0 ]] && exit "$rc" || exit 66 ;;
            esac
        done
        [[ "$http_code" == "200" && -s "$temporary" ]] || exit 66
        if [[ "$IBSW_COMPONENT" == os ]]; then
            # OS reboot can erase /home/admin. Do not start installation until
            # the manager has durably committed these exact numeric records.
            printf '%s\n' 'IBSW_STAGE=WAIT_DOWNLOAD_RECORD'
            local ack_path="${BASH_SOURCE[0]%/*}/download-ack"
            local expected="IBSW_DOWNLOAD_ACK_V1|$IBSW_RUN_ID|$line" ack="" waited=0
            while :; do
                if [[ -f "$ack_path" && ! -L "$ack_path" ]]; then
                    IFS= read -r ack < "$ack_path" || exit 66
                    [[ "$ack" == "$expected" ]] || exit 66
                    break
                fi
                (( waited < 300 )) || exit 75
                sleep 1
                waited=$((waited+1))
            done
        fi
        mv -- "$temporary" "$IBSW_LOCAL_PACKAGE"
        temporary=""
        ;;
    scp)
        # SCP OS waits for its exact content-bound manager V2 ACK below.
        : "${scp_source:?bound source path required}"
        : "${IBSW_SCP_HELPER_B64:?fixed stdin-only helper required}"
        read_scp_context
        temporary=$(mktemp "$IBSW_SWITCH_DIR/.ibsw-$IBSW_RUN_ID-XXXXXX")
        local result rc=0 rest candidate content="" measurement=""
        result=$(builtin printf '%s\n' "$ibsw_scp_context" | /usr/bin/python3 -c \
            'import base64,sys;exec(base64.b64decode(sys.argv.pop(1)))' \
            "$IBSW_SCP_HELPER_B64" fetch "$scp_source" "$temporary" 2>/dev/null) || rc=$?
        if [[ "$rc" != 0 ]]; then
            printf '%s\n' 'IBSW_SCP_ERROR=TRANSFER_FAILED'
            exit "$rc"
        fi
        [[ -n "$result" && ${#result} -le 4096 ]] || exit 66
        rest="$result"
        while [[ -n "$rest" ]]; do
            if [[ "$rest" == *$'\n'* ]]; then
                candidate="${rest%%$'\n'*}"
                rest="${rest#*$'\n'}"
            else
                candidate="$rest"
                rest=""
            fi
            if [[ "$candidate" =~ ^IBSW_SCP_CONTENT_VERIFIED=1\|[0-9a-f]{64}\|[A-Za-z0-9_-]+\|[1-9][0-9]*\|[0-9a-f]{64}$ ]]; then
                [[ -z "$content" ]] || exit 66
                content="$candidate"
            elif [[ "$candidate" =~ ^IBSW_SCP_DOWNLOAD_RESULT=1\|[0-9]+\|[0-9]+\|0\|0\|[1-9][0-9]*\|[0-9]+([.][0-9]+)?\|[0-9]+([.][0-9]+)?$ ]]; then
                [[ -z "$measurement" ]] || exit 66
                measurement="$candidate"
            else
                exit 66 # No arbitrary helper stdout/stderr reflection.
            fi
        done
        [[ -n "$content" && -n "$measurement" && -s "$temporary" ]] || exit 66
        printf '%s\n' "$content" "$measurement"
        if [[ "$IBSW_COMPONENT" == os ]]; then
            # Public content DATA alone cannot release installation. The real
            # manager must finish its original reliable record before V2 ACK.
            printf '%s\n' 'IBSW_STAGE=WAIT_DOWNLOAD_RECORD'
            local content_digest
            content_digest=$(/usr/bin/python3 -c 'import hashlib,sys;print(hashlib.sha256(sys.argv[1].encode("ascii")).hexdigest())' "$content") || exit 66
            local ack_path="${BASH_SOURCE[0]%/*}/download-ack"
            local expected="IBSW_SCP_DOWNLOAD_ACK_V2|$IBSW_RUN_ID|$content_digest|$measurement" ack="" waited=0
            while :; do
                if [[ -f "$ack_path" && ! -L "$ack_path" ]]; then
                    IFS= read -r ack < "$ack_path" || exit 66
                    [[ "$ack" == "$expected" ]] || exit 66
                    break
                fi
                (( waited < 300 )) || exit 75
                sleep 1
                waited=$((waited+1))
            done
        fi
        mv -- "$temporary" "$IBSW_LOCAL_PACKAGE"
        temporary=""
        ;;
    local) ;;
    *) exit 64 ;;
    esac
    [[ -f "$IBSW_LOCAL_PACKAGE" && -s "$IBSW_LOCAL_PACKAGE" && ! -L "$IBSW_LOCAL_PACKAGE" ]] || exit 66
    printf '%s\n' 'IBSW_STAGE=PACKAGE_READY'
}

# IBSW_BODY_OS
prepare_package "$IBSW_LOCAL_PACKAGE" "$IBSW_PACKAGE_URL" "${IBSW_SCP_PACKAGE_PATH:-}"
# NVOS IB published FILE fetch, then default-reboot install. The latter can
# disconnect SSH before any final marker returns; do not resend it on timeout.
printf '%s\n' 'IBSW_STAGE=IMAGE_FETCH'
nv action fetch system image "file://${IBSW_LOCAL_PACKAGE}"
install_requested=true
printf '%s\n' 'IBSW_STAGE=INSTALL_REQUESTED'
nv action install system image files "$IBSW_PACKAGE_FILE" force

# IBSW_BODY_BIOS
prepare_package "$IBSW_LOCAL_PACKAGE" "$IBSW_PACKAGE_URL" "${IBSW_SCP_PACKAGE_PATH:-}"
printf '%s\n' 'IBSW_STAGE=BIOS_FETCH'
nv action fetch platform firmware BIOS "file://${IBSW_LOCAL_PACKAGE}"
install_requested=true
printf '%s\n' 'IBSW_STAGE=INSTALL_REQUESTED'
nv action install platform firmware BIOS files "$IBSW_PACKAGE_FILE" force skip-version-check

# IBSW_BODY_CPLD
: "${IBSW_REFRESH_FILE:?bound REFRESH package required}"
: "${IBSW_REFRESH_LOCAL:?bound REFRESH path required}"
# Validate/prepare both files before any firmware write is attempted.
prepare_package "$IBSW_LOCAL_PACKAGE" "$IBSW_PACKAGE_URL" "${IBSW_SCP_PACKAGE_PATH:-}"
prepare_package "$IBSW_REFRESH_LOCAL" "$IBSW_REFRESH_URL" "${IBSW_SCP_REFRESH_PATH:-}"
nv action fetch platform firmware CPLD1 "file://${IBSW_LOCAL_PACKAGE}"
printf '%s\n' 'IBSW_COMPONENT_STAGE=BURN_REQUESTED'
printf '%s\n' 'IBSW_STAGE=CPLD_BURN'
nv action install platform firmware CPLD1 files "$IBSW_PACKAGE_FILE" force skip-reboot skip-version-check
nv action fetch platform firmware CPLD1 "file://${IBSW_REFRESH_LOCAL}"
install_requested=true
printf '%s\n' 'IBSW_COMPONENT_STAGE=REFRESH_REQUESTED'
printf '%s\n' 'IBSW_STAGE=CPLD_REFRESH'
nv action install platform firmware CPLD1 files "$IBSW_REFRESH_FILE" force skip-version-check

# IBSW_BODY_BIOS_AUTO
printf '%s\n' 'IBSW_STAGE=BIOS_AUTO_PRECHECK'
ibsw_step_dir="${BASH_SOURCE[0]%/*}"
ibsw_permit_file="$ibsw_step_dir/uninstall-nonrunning-image.permit"
if [ "${IBSW_UNINSTALL_NONRUNNING_IMAGE:-false}" = "true" ] || { [ -f "$ibsw_permit_file" ] && [ ! -L "$ibsw_permit_file" ]; }; then
    printf '%s\n' 'IBSW_STAGE=BIOS_AUTO_UNINSTALL_IMAGE'
    ibsw_py="/usr/bin/python3"
    [[ -x "$ibsw_py" ]] || ibsw_py="python3"
    "$ibsw_py" - "$ibsw_permit_file" <<'IBSW_VERIFY_UNINSTALL_PY'
import os, re, subprocess, sys, time

EMPTY_TOKENS = {"none", "empty", "n/a", "-", "(empty)", "null", "unoccupied"}
BAD_WORDS = {
    "unknown", "error", "corrupt", "invalid", "?",
    "failed", "fail", "unavailable", "pending", "installing", "in-progress",
    "partial", "missing", "broken", "aborted", "incomplete", "bad", "warning", "degraded",
    "current", "running", "active", "next", "next-boot", "standby", "backup", "inactive", "default",
}
RUN_FLAGS = {"current", "running", "active", "next", "next-boot", "default"}
STANDBY_FLAGS = {"standby", "backup", "inactive"}
EMPTY_FLAGS = {"none", "empty", "n/a", "-", "unoccupied"}
KNOWN_FLAGS = RUN_FLAGS | STANDBY_FLAGS | EMPTY_FLAGS
STD_SLOTS = {"1", "2"}

def valid_ver(text):
    if not text:
        return False
    low = text.strip().lower()
    if low in (EMPTY_TOKENS | BAD_WORDS):
        return False
    if any(b in low for b in ("fail", "error", "corrupt", "invalid", "unavailable", "unknown", "pending", "install")):
        return False
    return bool(re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._+-]*", text.strip()) and re.search(r"[0-9]+\.[0-9]+", text.strip()))

def parse_image(stdout):
    if not stdout or len(stdout) > 4 * 1024 * 1024:
        return None, "empty or over-limit system image output"
    try:
        text = stdout.decode("ascii").replace("\r\n", "\n")
    except UnicodeDecodeError:
        return None, "non-ascii system image output"
    if re.search(r"[^\x20-\x7e\n]", text):
        return None, "binary or control bytes in system image output"
    lines = [ln.strip() for ln in text.split("\n") if ln.strip()]
    if not lines:
        return None, "empty system image output"
    slots, slot_flags, empty_slots, seen = {}, {}, set(), set()
    cur_cands, next_cands = [], []
    has_status_col = False
    for stripped in lines:
        low = stripped.lower()
        if any(t in low for t in ("in-progress", "in progress", "installing", "pending install", "pending-install")):
            return None, "system image install in progress"
        if any(t in low for t in ("rollback", "protected", "preserve")):
            return None, "system image rollback protection active"
        if re.fullmatch(r"[=-]{2,}(?:\s+[=-]{2,})*", stripped) or re.fullmatch(r"operational(?:\s+applied)?", stripped, re.I):
            continue
        hm = re.fullmatch(r"(?:partition|slot|id)\s+(?:version|image)(?:\s+(status|state|flags|boot))?", stripped, re.I)
        if hm:
            if hm.group(1):
                has_status_col = True
            continue
        cm = re.fullmatch(r"(?:current|running)(?:\s+(?:boot|partition|slot|image))?\s*(?::\s*|\s+)(?:(?:partition|slot)\s*[-#]?)?(\S+)", stripped, re.I)
        if cm:
            cur_cands.append(cm.group(1))
            continue
        nm = re.fullmatch(r"next(?:\s+(?:boot|partition|slot|image))?\s*(?::\s*|\s+)(?:(?:partition|slot)\s*[-#]?)?(\S+)", stripped, re.I)
        if nm:
            next_cands.append(nm.group(1))
            continue
        sm = re.fullmatch(r"(?:slot|partition|image)(?:\s+([A-Za-z0-9._-]+)|[-#]?([0-9]+))(?:\s*(?::\s*|\s+)(.*))?", stripped, re.I)
        tm = None if sm else re.fullmatch(r"([0-9]+)\s+(\S.*)", stripped)
        if not sm and not tm:
            return None, f"ambiguous system image line: {stripped}"
        sid = (sm.group(1) or sm.group(2)) if sm else tm.group(1)
        raw_rest = (sm.group(3) or "") if sm else tm.group(2)
        is_tbl = tm is not None
        if sid not in STD_SLOTS:
            return None, f"unexpected system image partition {sid}"
        if sid in seen:
            return None, f"duplicate system image partition {sid}"
        seen.add(sid)
        body = raw_rest.strip()
        if not body or body.lower() in {"not installed", "no image"}:
            empty_slots.add(sid)
            slot_flags[sid] = ()
            continue
        parts = re.split(r"\s{2,}|\s+", body, maxsplit=1)
        ver, fraw = parts[0], (parts[1].strip() if len(parts) > 1 else "")
        lflags = []
        if fraw:
            if fraw.lower() in {"not installed", "no image"}:
                lflags = ["empty"]
            else:
                ftoks = [t.strip("(),") for t in re.split(r"[,\s]+", fraw) if t.strip("(),")]
                if not ftoks or any(t.lower() not in KNOWN_FLAGS for t in ftoks):
                    return None, f"ambiguous flags on partition {sid}: {stripped}"
                lflags = [t.lower() for t in ftoks]
        if ver.lower() in EMPTY_TOKENS:
            if any(t in (RUN_FLAGS | {"standby", "backup"}) for t in lflags):
                return None, f"contradictory empty partition {sid} status"
            empty_slots.add(sid)
            slot_flags[sid] = tuple(lflags)
            continue
        if not valid_ver(ver):
            return None, f"invalid image version on partition {sid}: {ver}"
        if any(t in EMPTY_FLAGS for t in lflags):
            return None, f"conflicting installed image and empty status on partition {sid}"
        if any(t in {"current", "running", "active", "next", "next-boot"} for t in lflags) and any(t in STANDBY_FLAGS for t in lflags):
            return None, f"conflicting active and standby status on partition {sid}"
        if (is_tbl or has_status_col) and not lflags:
            return None, f"missing status on partition {sid}"
        if any(t in {"current", "running", "active"} for t in lflags):
            cur_cands.append(sid)
        if any(t in {"next", "next-boot"} for t in lflags):
            next_cands.append(sid)
        slots[sid] = ver
        slot_flags[sid] = tuple(lflags)

    def res_ref(ref):
        m = re.fullmatch(r"(?:(?:partition|slot)[- ]?)?([0-9]+)", ref, re.I)
        if m:
            return m.group(1) if m.group(1) in STD_SLOTS else None
        hits = [k for k, v in slots.items() if v == ref]
        return hits[0] if len(hits) == 1 else None

    rcur = [res_ref(x) for x in cur_cands]
    rnxt = [res_ref(x) for x in next_cands]
    if not rcur or any(x is None for x in rcur) or len(set(rcur)) != 1:
        return None, "current boot partition unresolved or conflicting"
    if not rnxt or any(x is None for x in rnxt) or len(set(rnxt)) != 1:
        return None, "next boot partition unresolved or conflicting"
    cur, nxt = rcur[0], rnxt[0]
    if cur != nxt or cur not in slots or set(slots) & empty_slots:
        return None, "current/next boot partition mismatch or missing image"
    return {"slots": slots, "slot_flags": slot_flags, "empty_slots": empty_slots, "current": cur, "next": nxt}, None

permit_path = sys.argv[1]
approved_header = False
exp_cur = exp_ver = exp_target = exp_target_ver = ""
if os.path.isfile(permit_path) and not os.path.islink(permit_path):
    with open(permit_path, "r", encoding="utf-8", errors="replace") as fh:
        for idx, raw_ln in enumerate(fh):
            ln = raw_ln.strip()
            if idx == 0 and ln == "UNINSTALL_APPROVED":
                approved_header = True
            elif ln.startswith("current_slot="):
                exp_cur = ln.split("=", 1)[1].strip()
            elif ln.startswith("current_version="):
                exp_ver = ln.split("=", 1)[1].strip()
            elif ln.startswith("target_slot="):
                exp_target = ln.split("=", 1)[1].strip()
            elif ln.startswith("target_version="):
                exp_target_ver = ln.split("=", 1)[1].strip()

if (
    not approved_header
    or exp_cur not in STD_SLOTS
    or exp_target not in STD_SLOTS
    or exp_cur == exp_target
    or not valid_ver(exp_ver)
    or not valid_ver(exp_target_ver)
):
    sys.stderr.write("ERROR: incomplete or invalid image uninstall permit; refusing uninstall\n")
    sys.exit(1)

def emit_raw(buf):
    if buf:
        sys.stdout.buffer.write(buf if buf.endswith(b"\n") else buf + b"\n")
        sys.stdout.buffer.flush()

pre = subprocess.run(["nv", "show", "system", "image"], stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=60)
if pre.returncode != 0 or pre.stderr.strip():
    emit_raw(pre.stdout)
    sys.stderr.write(f"ERROR: pre-uninstall nv show system image failed (rc={pre.returncode})\n")
    sys.exit(1)
pre_state, pre_err = parse_image(pre.stdout)
if pre_state is None:
    emit_raw(pre.stdout)
    sys.stderr.write(f"ERROR: pre-uninstall system image unsafe: {pre_err}\n")
    sys.exit(1)
if (
    pre_state["current"] != exp_cur
    or pre_state["next"] != exp_cur
    or pre_state["slots"].get(exp_cur) != exp_ver
):
    emit_raw(pre.stdout)
    sys.stderr.write(
        f"ERROR: pre-uninstall running slot/version drifted from permit "
        f"(expected {exp_cur}={exp_ver}, got current={pre_state['current']} next={pre_state['next']} slots={pre_state['slots']})\n"
    )
    sys.exit(1)

if exp_target in pre_state["empty_slots"] and exp_target not in pre_state["slots"] and len(pre_state["slots"]) == 1:
    emit_raw(pre.stdout)
    sys.exit(0)

if pre_state["slots"].get(exp_target) != exp_target_ver:
    emit_raw(pre.stdout)
    sys.stderr.write(
        f"ERROR: pre-uninstall standby partition {exp_target} version drifted from permit "
        f"(expected {exp_target_ver}, got {pre_state['slots'].get(exp_target)!r})\n"
    )
    sys.exit(1)
tflags = pre_state["slot_flags"].get(exp_target, ())
if not any(f in STANDBY_FLAGS for f in tflags):
    emit_raw(pre.stdout)
    sys.stderr.write(f"ERROR: pre-uninstall partition {exp_target} lacks explicit standby status\n")
    sys.exit(1)

uninst = subprocess.run(["nv", "action", "uninstall", "system", "image", "force"], timeout=120)
if uninst.returncode != 0:
    sys.stderr.write(f"ERROR: nv action uninstall system image force failed (rc={uninst.returncode})\n")
    sys.exit(1)

attempts = max(1, min(12, int(os.environ.get("IBSW_IMAGE_VERIFY_ATTEMPTS", "6"))))
interval = max(0.0, min(10.0, float(os.environ.get("IBSW_IMAGE_VERIFY_SLEEP_SECONDS", "1"))))
last_out = b""
last_reason = "unknown post-uninstall verification failure"
for attempt in range(1, attempts + 1):
    post = subprocess.run(["nv", "show", "system", "image"], stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=60)
    last_out = post.stdout or b""
    if post.returncode != 0 or post.stderr.strip():
        last_reason = f"nv show system image failed (rc={post.returncode})"
    else:
        state, err = parse_image(post.stdout)
        if state is None:
            last_reason = err
            if err and ("unexpected system image partition" in err or "duplicate" in err or "rollback" in err or "mismatch" in err):
                break
        elif state["current"] != exp_cur or state["next"] != exp_cur or state["slots"].get(exp_cur) != exp_ver:
            last_reason = (
                f"running boot image changed after uninstall (expected slot {exp_cur}={exp_ver}, "
                f"got current={state['current']} next={state['next']} slots={state['slots']})"
            )
            break
        elif len(state["slots"]) == 1 and exp_target not in state["slots"]:
            if last_out:
                sys.stdout.buffer.write(last_out)
                if not last_out.endswith(b"\n"):
                    sys.stdout.buffer.write(b"\n")
                sys.stdout.buffer.flush()
            sys.exit(0)
        else:
            last_reason = f"non-running partition {exp_target} still occupied after uninstall: {state['slots']}"
    if attempt < attempts:
        time.sleep(interval)

if last_out:
    sys.stdout.buffer.write(last_out)
    if not last_out.endswith(b"\n"):
        sys.stdout.buffer.write(b"\n")
    sys.stdout.buffer.flush()
sys.stderr.write(f"ERROR: BIOS auto-update post-uninstall verification failed ({attempts} checks): {last_reason}\n")
sys.exit(1)
IBSW_VERIFY_UNINSTALL_PY
fi
printf '%s\n' 'IBSW_STAGE=BIOS_AUTO_ENABLE'
nv set platform firmware BIOS auto-update enabled
nv config apply -y
nv config save
install_requested=true
printf '%s\n' 'IBSW_STAGE=INSTALL_REQUESTED'
nv action reboot system
