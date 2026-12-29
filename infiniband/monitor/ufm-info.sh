#!/bin/bash
# UFM appliance info collector. cron.sh copies it to the UFM and runs it there as root,
# exactly like sw-info.sh on a switch (infiniband/monitor/UFM-MONITOR.md).
# Read-only, except that it loads the MST driver (`mst start`) when its /dev/mst devices are missing, so
# the HCA temperatures can be read (owner 2026-10-23). Output: ./monitor/<hostname>.info, in the same
# sectioned layout as sw-info.sh.
#   ufm-info.sh        this node's Switch Status snapshot (run on every UFM)
#   ufm-info.sh --ha   the HA state, run only on the primary through the VIP (owner 2026-10-21):
#                      ./monitor/<hostname>.ha; it runs beside the node snapshot, with its own lock

MODE=node
case "${1:-}" in
    "") ;;
    --ha) MODE=ha ;;
    *) echo "usage: ufm-info.sh [--ha]" >&2; exit 2 ;;
esac

BASEDIR=./monitor
HOSTNAME=$(hostname)
if [[ ! "$HOSTNAME" =~ ^[A-Za-z0-9][A-Za-z0-9._-]{0,252}$ ]]; then
    echo "unsafe local hostname; refusing info collection" >&2
    exit 1
fi
if [[ "$MODE" == ha ]]; then
    INFO_FILE="${BASEDIR}/${HOSTNAME}.ha"
    LOCK_DIR="${TMPDIR:-/tmp}/ufm-info-ha.lock"
else
    INFO_FILE="${BASEDIR}/${HOSTNAME}.info"
    LOCK_DIR="${TMPDIR:-/tmp}/ufm-info.lock"
fi
IB_SYSFS="${UFM_INFO_IB_SYSFS:-/sys/class/infiniband}"

# A lock is stale only when its process is gone, or when it has had no pid for over a minute: right
# after mkdir the holder has not written its pid yet (owner 2026-10-22).
lock_age() {
    local modified
    modified=$(stat -c %Y "$1" 2>/dev/null || stat -f %m "$1" 2>/dev/null) || modified=0
    echo $(( $(date +%s) - modified ))
}
if ! mkdir "$LOCK_DIR" 2>/dev/null; then
    running_pid=$(cat "$LOCK_DIR/pid" 2>/dev/null)
    if { [[ "$running_pid" =~ ^[0-9]+$ ]] && kill -0 "$running_pid" 2>/dev/null; } \
        || { [[ -z "$running_pid" ]] && (( $(lock_age "$LOCK_DIR") < 60 )); }; then
        echo "${HOSTNAME}: another ufm-info.sh collection is still running (PID ${running_pid:-starting})" >&2
        exit 1
    fi
    rm -f "$LOCK_DIR/pid"
    rmdir "$LOCK_DIR" 2>/dev/null || true
    mkdir "$LOCK_DIR" 2>/dev/null || {
        echo "${HOSTNAME}: could not acquire info collection lock" >&2
        exit 1
    }
fi
printf '%s\n' "$$" > "$LOCK_DIR/pid"

# The working copy lives next to the final file, so the closing mv is a rename on one
# filesystem; cron.sh only fetches *.info, never this hidden directory.
mkdir -p "$BASEDIR" || exit 1
TMP_DIR=$(mktemp -d "${BASEDIR}/.ufm-info.XXXXXX") || {
    rm -f "$LOCK_DIR/pid"
    rmdir "$LOCK_DIR" 2>/dev/null || true
    exit 1
}
OUT="${TMP_DIR}/${INFO_FILE##*/}"

cleanup() {
    rm -rf "${TMP_DIR}/ufm-obs"
    rm -f "$OUT" "${TMP_DIR}/ufm-obs.tgz" "$LOCK_DIR/pid"
    rmdir "$TMP_DIR" "$LOCK_DIR" 2>/dev/null || true
    rmdir "$BASEDIR" 2>/dev/null || true   # only removed when empty: nothing was published
}
trap cleanup EXIT
trap 'exit 130' INT    # end here: an interrupted snapshot is never published
trap 'exit 143' TERM

# ── HCA temperature: one mget_temp per real mlx5 device ──────────────────────
# smi* are the management views of the same HCAs (same GUIDs); reading them
# again would only duplicate the temperature.
HCA_TEMP_CMDS=()
for device in "$IB_SYSFS"/mlx5_*; do
    [[ -e "$device" ]] || continue
    name=${device##*/}
    [[ "$name" =~ ^mlx5_[0-9]+$ ]] || continue
    HCA_TEMP_CMDS+=("mget_temp -d ${name}")
done
# mget_temp needs the MST devices (owner 2026-10-23): on the standby UFM `mst status -v` listed no
# /dev/mst device until `mst start` ran on that boot, and every mget_temp failed with "mopen: No such
# file or directory". When they are missing, `mst start` runs once, recorded in the snapshot, right
# before the temperatures.
MST_CMDS=()
if (( ${#HCA_TEMP_CMDS[@]} )) && command -v mst >/dev/null 2>&1 \
        && ! LC_ALL=C mst status -v 2>/dev/null | grep -q '/dev/mst/'; then
    MST_CMDS=("mst start")
fi

# ── Command list: the Switch Status columns (verified on a UFM, 2026-10-21) ──
CMD_LIST=(
    "hostname"
    "dmidecode -s system-serial-number"
    "dmidecode -s system-manufacturer"
    "dmidecode -s system-product-name"
    "dmidecode -s bios-version"
    "cat /etc/ufm-release"
    "cat /etc/os-release"
    "uname -r"
    "lsblk -d -o NAME,MODEL,SERIAL,REV,SIZE,TYPE"
    "ibstat"
    "${MST_CMDS[@]}"
    "${HCA_TEMP_CMDS[@]}"
    "ipmitool sdr type Temperature"
    "ipmitool sdr type 'Power Supply'"
    "ipmitool sdr type Fan"
    # Keep the BMC's own LAN MAC only. The full LAN report also contains the SNMP community.
    "ipmitool lan print 1 | grep -E '^[[:space:]]*MAC Address[[:space:]]*:'"
    "top -bn2 -d 1"
    "df -PT"
    "free -b"
    "timedatectl"
    "ip -br link"
    "ip -br addr"
    "systemctl is-active ufm-enterprise"
    "systemctl list-units 'ufm*' --no-pager"
    "uptime -p"
)
SERVER_TYPE=UFM
if [[ "$MODE" == ha ]]; then
    # The primary sees both nodes: roles, resources, DRBD on both sides. ip -br link carries the
    # management MAC that cron.sh uses to tell which UFM answered the VIP.
    CMD_LIST=(
        "hostname"
        "ip -br link"
        "ufm_ha_cluster status"
        "ufm_enterprise_sanity.sh"
    )
    SERVER_TYPE=UFM-HA
fi

# A hung BMC or cluster query must not hold the whole snapshot.
LIMIT=()
if command -v timeout >/dev/null 2>&1; then
    LIMIT=(timeout 60)
fi

# ── Write header ──────────────────────────────────────────────────────────────
SHORT_HOSTNAME=$(hostname -s 2>/dev/null || printf '%s' "${HOSTNAME%%.*}")
[[ -n "$SHORT_HOSTNAME" ]] || SHORT_HOSTNAME="${HOSTNAME%%.*}"
SYS_SERIAL=""
if [[ -r "${UFM_INFO_DMI_SERIAL:-/sys/class/dmi/id/product_serial}" ]]; then
    SYS_SERIAL=$(head -n 1 "${UFM_INFO_DMI_SERIAL:-/sys/class/dmi/id/product_serial}" 2>/dev/null | tr -d '\r')
fi
if [[ -z "$SYS_SERIAL" ]] && command -v dmidecode >/dev/null 2>&1; then
    SYS_SERIAL=$(LC_ALL=C "${LIMIT[@]}" dmidecode -s system-serial-number 2>/dev/null | head -n 1 | tr -d '\r')
fi
> "$OUT"
cat <<HEAD >> "$OUT"
====================================================
Device:       ${HOSTNAME}
Short Host:   ${SHORT_HOSTNAME}
Serial:       ${SYS_SERIAL}
Server Type:  ${SERVER_TYPE}
Collect Time: $(date '+%Y-%m-%d %H:%M:%S')
====================================================
HEAD

# ── Run commands ──────────────────────────────────────────────────────────────
for cmd in "${CMD_LIST[@]}"; do
    cat <<SEP >> "$OUT"

####################################################
# Execute Command: ${cmd}
####################################################
SEP
    # Commands are maintained by this script (not supplied by user input).
    LC_ALL=C "${LIMIT[@]}" bash -c "${cmd}" >> "$OUT" 2>&1
done

cat <<FOOT >> "$OUT"

====================================================
# Collect complete
====================================================
FOOT

# ── UFM Observability (OBS-1): Active master only, skip cleanly on Standby ────
is_active_ufm_master() {
    [[ "$MODE" == node ]] || return 1
    case "${UFM_OBS_ROLE:-auto}" in
        active|master) return 0 ;;
        standby|inactive|skip|disabled) return 1 ;;
    esac
    local short_host="${HOSTNAME%%.*}"
    if command -v ufm_ha_cluster >/dev/null 2>&1; then
        local ha_out
        ha_out=$(LC_ALL=C "${LIMIT[@]}" ufm_ha_cluster status 2>/dev/null || true)
        if printf '%s\n' "$ha_out" | grep -Eiq "^[[:space:]]*(Slaves|Standby|Stopped):.*\[[^]]*(${HOSTNAME}|${short_host})([[:space:]]|\])"; then
            return 1
        fi
        if printf '%s\n' "$ha_out" | grep -Eiq "^[[:space:]]*Masters:.*\[[^]]*(${HOSTNAME}|${short_host})([[:space:]]|\])"; then
            return 0
        fi
    fi
    if command -v systemctl >/dev/null 2>&1; then
        local svc_state
        svc_state=$(LC_ALL=C systemctl is-active ufm-enterprise 2>/dev/null | head -n 1 | tr -d '\r ')
        [[ "$svc_state" == "active" ]] && return 0
    fi
    return 1
}

fetch_ufm_http_endpoint() {
    local obs_dir="$1" name="$2" url="$3" max_sec="$4" use_auth="$5"
    local body_file="${obs_dir}/${name}.body"
    local hdr_file="${obs_dir}/${name}.headers"
    local err_file="${obs_dir}/${name}.stderr"
    local meta_file="${obs_dir}/${name}.meta"
    local http_code="000" rc=0
    if command -v curl >/dev/null 2>&1; then
        local curl_opts=(-sS --noproxy '*' --max-time "$max_sec" -D "$hdr_file" -o "$body_file" -w '%{http_code}')
        if [[ "$use_auth" == "1" ]]; then
            curl_opts+=(-H "X-Remote-User: ${UFM_REST_USER:-admin}")
        fi
        http_code=$(curl "${curl_opts[@]}" "$url" 2>"$err_file") || rc=$?
    else
        rc=127
        printf 'curl not found\n' >"$err_file"
    fi
    [[ "$http_code" =~ ^[0-9]{3}$ ]] || http_code="000"
    {
        printf 'http_code=%s\n' "$http_code"
        printf 'curl_rc=%s\n' "$rc"
        printf 'url=%s\n' "$url"
        printf 'collected_at=%s\n' "$(date -u '+%Y-%m-%dT%H:%M:%SZ')"
    } >"$meta_file"
}

collect_ufm_obs() {
    local obs_tmp="${TMP_DIR}/ufm-obs"
    local rest_base="${UFM_REST_BASE_URL:-http://127.0.0.1:8000}"
    local telem_pri="${UFM_TELEMETRY_PRIMARY_URL:-http://127.0.0.1:9001/csv/metrics}"
    local telem_sec="${UFM_TELEMETRY_SECONDARY_URL:-http://127.0.0.1:9002/csv/metrics}"
    local log_root="${UFM_LOG_DIR:-/opt/ufm/files/log}"
    mkdir -p "${obs_tmp}/logs" || return 0

    fetch_ufm_http_endpoint "$obs_tmp" ufm_version "${rest_base}/ufmRest/app/ufm_version" 15 1
    fetch_ufm_http_endpoint "$obs_tmp" alarms "${rest_base}/ufmRest/app/alarms" 15 1
    fetch_ufm_http_endpoint "$obs_tmp" events "${rest_base}/ufmRest/app/events" 15 1
    fetch_ufm_http_endpoint "$obs_tmp" unhealthy_ports "${rest_base}/ufmRest/app/unhealthy_ports" 15 1
    fetch_ufm_http_endpoint "$obs_tmp" unhealthy_devices "${rest_base}/ufmRest/app/unhealthy_devices" 15 1
    fetch_ufm_http_endpoint "$obs_tmp" pkeys "${rest_base}/ufmRest/resources/pkeys?guids_data=true&port_info=true" 15 1

    fetch_ufm_http_endpoint "$obs_tmp" telemetry_primary "$telem_pri" 20 0
    fetch_ufm_http_endpoint "$obs_tmp" telemetry_secondary "$telem_sec" 20 0

    local log_name src_log
    for log_name in ufm.log opensm.log event.log ufmhealth.log; do
        src_log="${log_root}/${log_name}"
        if [[ -f "$src_log" && -r "$src_log" ]]; then
            tail -c 262144 "$src_log" >"${obs_tmp}/logs/${log_name}" 2>/dev/null || rm -f "${obs_tmp}/logs/${log_name}"
        fi
    done

    rm -rf "${BASEDIR}/ufm-obs" "${BASEDIR}"/*.ufm-obs.tgz
    if mv "$obs_tmp" "${BASEDIR}/ufm-obs" 2>/dev/null; then
        COPYFILE_DISABLE=1 tar -czf "${TMP_DIR}/ufm-obs.tgz" -C "$BASEDIR" ufm-obs 2>/dev/null \
            && mv "${TMP_DIR}/ufm-obs.tgz" "${BASEDIR}/${HOSTNAME}.ufm-obs.tgz" 2>/dev/null \
            || rm -f "${TMP_DIR}/ufm-obs.tgz"
    fi
}

if is_active_ufm_master; then
    collect_ufm_obs || true
fi

# Readers see the previous complete snapshot or the new complete snapshot;
# an interrupted command loop never leaves a partial *.info file behind.
mv "$OUT" "$INFO_FILE"
