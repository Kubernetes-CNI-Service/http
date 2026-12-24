#!/bin/bash
# Unified switch info collector — auto-detects ETH (SN*) vs IB (Q*) via nv show platform.
# Output: ./monitor/<hostname>.info

export PATH="${PATH:+$PATH:}/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"

CATEGORY="all"
CATEGORY_EXPLICIT=0
JSON_FAST=0
while [[ $# -gt 0 ]]; do
    case "$1" in
        -h|--help)
            echo "Usage: bash sw-info.sh [--category all|device] [--json-fast]"
            exit 0
            ;;
        --category)
            if [[ $# -lt 2 || -z "${2:-}" ]]; then
                echo "sw-info.sh: --category requires a value (all or device)" >&2
                exit 2
            fi
            case "$2" in
                all|device) CATEGORY="$2"; CATEGORY_EXPLICIT=1 ;;
                *)
                    echo "sw-info.sh: unsupported --category '${2}' (expected all or device)" >&2
                    exit 2
                    ;;
            esac
            shift 2
            ;;
        --category=*)
            val="${1#*=}"
            case "$val" in
                all|device) CATEGORY="$val"; CATEGORY_EXPLICIT=1 ;;
                *)
                    echo "sw-info.sh: unsupported --category '${val}' (expected all or device)" >&2
                    exit 2
                    ;;
            esac
            shift
            ;;
        --json-fast)
            JSON_FAST=1
            shift
            ;;
        *)
            echo "sw-info.sh: unknown argument '${1}'" >&2
            exit 2
            ;;
    esac
done

BASEDIR=./monitor
HOSTNAME=$(hostname)
if [[ ! "$HOSTNAME" =~ ^[A-Za-z0-9][A-Za-z0-9._-]{0,252}$ ]]; then
    echo "unsafe local hostname; refusing info collection" >&2
    exit 1
fi
INFO_FILE="${BASEDIR}/${HOSTNAME}.info"
LOCK_DIR="${TMPDIR:-/tmp}/sw-info.lock"

if ! mkdir "$LOCK_DIR" 2>/dev/null; then
    running_pid=$(cat "$LOCK_DIR/pid" 2>/dev/null)
    if [[ "$running_pid" =~ ^[0-9]+$ ]] && kill -0 "$running_pid" 2>/dev/null; then
        echo "${HOSTNAME}: another sw-info.sh collection is still running (PID ${running_pid})" >&2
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

# The working copy lives next to the final file, so the closing mv is a rename on one filesystem:
# a info file that exists is complete (cron.sh fetches it as soon as it appears). cron.sh only
# fetches *.info, never this hidden directory.
mkdir -p "$BASEDIR" || exit 1
TMP_DIR=$(mktemp -d "${BASEDIR}/.sw-info.XXXXXX") || {
    rm -f "$LOCK_DIR/pid"
    rmdir "$LOCK_DIR" 2>/dev/null || true
    exit 1
}
OUT="${TMP_DIR}/${HOSTNAME}.info"

cleanup() {
    rm -f "$OUT" "$LOCK_DIR/pid"
    rmdir "$TMP_DIR" "$LOCK_DIR" 2>/dev/null || true
    rmdir "$BASEDIR" 2>/dev/null || true   # only removed when empty: nothing was published
}
trap cleanup EXIT INT TERM

# ── Detect switch type ────────────────────────────────────────────────────────
SYSTEM_TYPE=$(nv show platform 2>/dev/null \
    | awk '/system-type/ { print $NF; exit }')

case "${SYSTEM_TYPE}" in
    SN*)  SW_TYPE="ETH" ;;
    MSN*) SW_TYPE="ETH" ;;
    VX)   SW_TYPE="ETH" ;;
    Q*)   SW_TYPE="IB"  ;;
    MNV*|N*) SW_TYPE="NVLINK" ;;
    *)
        echo "${HOSTNAME}: unknown switch type '${SYSTEM_TYPE:-empty}', refusing to publish an info snapshot" >&2
        exit 1
        ;;
esac

# ── Command lists ─────────────────────────────────────────────────────────────
# Commands run on all switch types
COMMON_CMDS=(
    "nv show platform"
    "nv show platform inventory"
    "nv show platform firmware"
    "nv show platform environment temperature"
    "nv show platform transceiver detail"
    "nv show system image"
    "nv show system version"
    "nv show system health"
    "nv show interface"
    "nv config show"
    "ip -br link show eth0"
    "timedatectl"
    "df -PT"
    "free -b"
    "top -bn2 -d 1"
    "uptime -p"
)

# ETH-only commands (Cumulus Linux / SN*)
ETH_CMDS=(
    "clagctl"
    "nv show evpn multihoming esi"
    "nv show vrf default router bgp neighbor"
    "ip -d link show"
    "ip -j -d link show"
    "bridge fdb show"
    "bridge -j fdb show"
    "ip neigh show"
    "ip -j neigh show"
    "ip vrf list"
    "lldpcli -f json show neighbors details"
    "nv show lldp -o json 2>/dev/null || true"
    "nv show bridge domain br_default mac-table -o json 2>/dev/null || true"
)

# IB-only commands (NVOS / Q*)
IB_CMDS=(
    "nv show ib device"
    "ip -br link show eth1 2>/dev/null || true"
    "ip -o link show eth1 2>/dev/null || true"
    "ip addr show eth1 2>/dev/null || true"
)

# NV-only commands (NVOS / MNV*)
NV_CMDS=(
    "nv show ib device"
    "nv show platform environment leakage"
    "nv show cluster apps running"
    "ip -br link show eth1 2>/dev/null || true"
    "ip -o link show eth1 2>/dev/null || true"
    "ip addr show eth1 2>/dev/null || true"
)

# Structured NVUE JSON supplemental device sections (never alters `# Execute Command: nv config show`)
JSON_COMMON_CMDS=(
    "nv show platform -o json 2>/dev/null || true"
    "nv show platform inventory -o json 2>/dev/null || true"
    "nv show platform firmware -o json 2>/dev/null || true"
    "nv show platform environment temperature -o json 2>/dev/null || true"
    "nv show system image -o json 2>/dev/null || true"
    "nv show system version -o json 2>/dev/null || true"
    "nv show system health -o json 2>/dev/null || true"
    "nv show interface -o json 2>/dev/null || true"
)

JSON_ETH_CMDS=(
    "nv show evpn multihoming esi -o json 2>/dev/null || true"
    "nv show vrf default router bgp neighbor -o json 2>/dev/null || true"
)

JSON_IB_CMDS=(
    "nv show ib device -o json 2>/dev/null || true"
)

JSON_NV_CMDS=(
    "nv show ib device -o json 2>/dev/null || true"
    "nv show platform environment leakage -o json 2>/dev/null || true"
    "nv show cluster apps running -o json 2>/dev/null || true"
)

# ── Build final command list ──────────────────────────────────────────────────
CMD_LIST=("${COMMON_CMDS[@]}")
if [[ "$SW_TYPE" == "ETH" ]]; then
    CMD_LIST+=("${ETH_CMDS[@]}")
elif [[ "$SW_TYPE" == "IB" ]]; then
    CMD_LIST+=("${IB_CMDS[@]}")
elif [[ "$SW_TYPE" == "NVLINK" ]]; then
    CMD_LIST+=("${NV_CMDS[@]}")
fi

if [[ "$JSON_FAST" -eq 1 || "$CATEGORY_EXPLICIT" -eq 1 ]]; then
    CMD_LIST+=("${JSON_COMMON_CMDS[@]}")
    if [[ "$SW_TYPE" == "ETH" ]]; then
        CMD_LIST+=("${JSON_ETH_CMDS[@]}")
    elif [[ "$SW_TYPE" == "IB" ]]; then
        CMD_LIST+=("${JSON_IB_CMDS[@]}")
    elif [[ "$SW_TYPE" == "NVLINK" ]]; then
        CMD_LIST+=("${JSON_NV_CMDS[@]}")
    fi
fi

# ── Write header ──────────────────────────────────────────────────────────────
mkdir -p "$BASEDIR"
> "$OUT"
cat <<HEAD >> "$OUT"
====================================================
Device:       ${HOSTNAME}
Switch Type:  ${SW_TYPE} (${SYSTEM_TYPE:-unknown})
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
    # Execute them through a shell so arguments remain intact, while applying
    # the stable C locale outside the command string. Embedding ``LC_ALL=C``
    # in cmd and expanding ${cmd} makes bash treat it as an executable name.
    LC_ALL=C bash -c "${cmd}" >> "$OUT" 2>&1
done

if [[ "$SW_TYPE" == "ETH" ]]; then
    while IFS= read -r vrf_name; do
        [[ "$vrf_name" =~ ^[A-Za-z0-9._-]+$ ]] || continue
        cat <<SEP >> "$OUT"

####################################################
# Execute Command: ip -j neigh show vrf ${vrf_name}
####################################################
SEP
        LC_ALL=C ip -j neigh show vrf "${vrf_name}" >> "$OUT" 2>&1
    done < <(
        {
            LC_ALL=C ip -o link show type vrf 2>/dev/null \
                | awk -F': ' 'NF>=2 { sub(/@.*/, "", $2); print $2 }'
            LC_ALL=C ip vrf list 2>/dev/null \
                | awk 'NR>2 && $1 !~ /^-/ && NF>=1 { print $1 }'
        } | awk 'NF && !seen[$0]++'
    )

    BONDING_DIR="${PROC_NET_BONDING_DIR:-/proc/net/bonding}"
    if [[ -d "$BONDING_DIR" ]]; then
        for bond_file in "${BONDING_DIR}"/*; do
            [[ -f "$bond_file" && -r "$bond_file" ]] || continue
            bond_name="${bond_file##*/}"
            [[ "$bond_name" =~ ^[A-Za-z0-9._-]+$ ]] || continue
            cat <<SEP >> "$OUT"

####################################################
# Execute Command: cat /proc/net/bonding/${bond_name}
####################################################
SEP
            LC_ALL=C cat -- "$bond_file" >> "$OUT" 2>&1
        done
    fi
fi

cat <<FOOT >> "$OUT"

====================================================
# Collect complete
====================================================
FOOT

# Readers see the previous complete snapshot or the new complete snapshot;
# an interrupted command loop never leaves a partial *.info file behind.
mv "$OUT" "$INFO_FILE"
