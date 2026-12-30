#!/bin/bash
# UFM fabric collector: ibdiagnet (default) or iblinkinfo. cron.sh copies it to the UFM that holds the
# VIP and runs it there as root, alongside sw-link.sh on the switches (infiniband/monitor/UFM-MONITOR.md
# 4.3). The commands follow the owner's manual procedure (ufm-manual.log, 2026-10-22):
#   ibdiagnet  inside the "ufm" container with the fixed arguments, packed inside the container to
#              /opt/ufm/files (the master mounts the host directory of the same name there), then moved
#              on the host to /root/monitor/ibdiagnet/ (no docker cp)
#   iblinkinfo inside the container, stdout only, to /root/monitor/iblinkinfo/
# cron.sh switches to iblinkinfo only after ibdiagnet failed three times in a row (owner 2026-10-22).
# R-037 (L4, v3.1.6): a UFM installed from the ufm-enterprise package has no ufm container; both tools
# then run on the host and ibdiagnet's /var/tmp/ibdiagnet2 is packed there. In either mode the fixed
# /opt/ufm/opensm path comes first, otherwise the name from PATH (owner 2026-11-20); root either way.
#
# Usage: bash monitor/ufm-ibdiagnet.sh [<run-id>] [--iblinkinfo | --timeout=900..3600]
#   cron.sh passes the run-id it generated; run by hand without one, the script makes its own of
#   the same form and prints it (owner 2026-10-21: every script runs on its own).
# Output (relative to the working directory, /root on the UFM):
#   monitor/ibdiagnet/ibdiagnet2_<run-id>.{tgz,log,node,done}
#   monitor/iblinkinfo/iblinkinfo_<run-id>.{log,stderr,node,done}

usage() {
    echo "usage: ufm-ibdiagnet.sh [<YYYYMMDD-HHMM-prod|air-16hex run-id>] [--iblinkinfo | --timeout=900..3600]" >&2
    exit 2
}
RUN_DURATION=""
RUN_ID=""
RUN_ID_GIVEN=0
KIND=ibdiagnet
RUN_TIMEOUT=900
for arg in "$@"; do
    if [[ "$arg" == "--iblinkinfo" ]]; then
        KIND=iblinkinfo
    elif [[ "$arg" == --timeout=* ]]; then
        RUN_TIMEOUT=${arg#--timeout=}
        [[ "$RUN_TIMEOUT" =~ ^[1-9][0-9]{2,3}$ ]] && (( RUN_TIMEOUT >= 900 && RUN_TIMEOUT <= 3600 )) || usage
    elif (( RUN_ID_GIVEN )); then
        usage
    else
        RUN_ID=$arg
        RUN_ID_GIVEN=1
    fi
done
[[ "$KIND" == ibdiagnet || "$RUN_TIMEOUT" == 900 ]] || usage
if (( ! RUN_ID_GIVEN )); then
    RUN_ID="$(date -u +%Y%m%d-%H%M)-prod-$(od -An -N8 -tx1 /dev/urandom | tr -d ' \n')"
    echo "run-id: ${RUN_ID}"
fi
[[ "$RUN_ID" =~ ^[0-9]{8}-[0-9]{4}-(prod|air)-[0-9a-f]{16}$ ]] || usage

CONTAINER=ufm
# Q-057 (I-065, v3.1.6): the periodic collection drops ibdiagnet's routing flag; the rest as the owner gave it.
IBDIAGNET_ARGV=(/opt/ufm/opensm/bin/ibdiagnet --sc --extended_speeds all -P all=1 --pm_per_lane
                --get_cable_info --cable_info_disconnected --get_phy_info --sharp
                --phy_cable_disconnected --rail_validation)
IBLINKINFO=/opt/ufm/opensm/sbin/iblinkinfo
IBLINKINFO_MAX_BYTES=$((64 * 1024 * 1024))  # owner 2026-10-22: iblinkinfo output has a size limit
# Inside the container (it has /usr/bin/timeout, owner 2026-10-22), so the timeout ends the tool
# itself and not only the docker client; on the host the same wrapper (R-037).
TIMEOUT_WRAPPER='if command -v timeout >/dev/null 2>&1; then exec timeout -k 30 '"${RUN_TIMEOUT}"' "$@"; else exec "$@"; fi'
CONTAINER_OUT=/var/tmp/ibdiagnet2          # ibdiagnet's own output directory inside the container
SHARED_FILES=/opt/ufm/files                # inside the container: the master mounts the host directory
HOST_FILES="${UFM_HOST_FILES:-/opt/ufm/files}"   # the same directory on the host (tests point it elsewhere)
HOST_OPENSM="${UFM_OPENSM:-/opt/ufm/opensm}"     # R-037 host mode: the host's own opensm (tests: elsewhere)
HOST_OUT="${UFM_HOST_OUT:-/var/tmp/ibdiagnet2}"  # R-037 host mode: ibdiagnet's output directory on the host
KEEP=3                                      # runs kept on the UFM per kind (owner 2026-10-21)
if [[ "$KIND" == ibdiagnet ]]; then
    OUTDIR=./monitor/ibdiagnet
    PREFIX="ibdiagnet2_${RUN_ID}"
else
    OUTDIR=./monitor/iblinkinfo
    PREFIX="iblinkinfo_${RUN_ID}"
fi
LOCK_DIR="${TMPDIR:-/tmp}/ufm-ibdiagnet.lock"   # one fabric scan at a time, whichever kind

mkdir -p "$OUTDIR" || exit 1

# ── Finish: the .done marker is what cron.sh waits for ──────────────────────────
finish() {
    local result="$1" artifact="$2" reason="$3" sum="" size=""
    if [[ -n "$artifact" ]]; then
        sum=$(sha256sum "$OUTDIR/$artifact" | awk '{print $1}')
        size=$(wc -c < "$OUTDIR/$artifact" | tr -d ' ')
    fi
    {
        printf 'result=%s\nkind=%s\nrun_id=%s\nartifact=%s\nsha256=%s\nsize=%s\n' \
            "$result" "$KIND" "$RUN_ID" "$artifact" "$sum" "$size"
        printf 'rc=%s\nhostname=%s\nreason=%s\n' "${RUN_RC:-}" "$(hostname)" "$reason"
        if [[ -n "$RUN_DURATION" ]]; then
            printf 'timeout_sec=%s\nduration_sec=%s\n' "$RUN_TIMEOUT" "$RUN_DURATION"
        fi
    } > "$OUTDIR/${PREFIX}.done.part" && mv "$OUTDIR/${PREFIX}.done.part" "$OUTDIR/${PREFIX}.done"
}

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
        [[ -f "$OUTDIR/${PREFIX}.done" ]] || finish skipped "" "scan_busy"
        echo "another ufm-ibdiagnet.sh collection is still running (PID ${running_pid:-starting})" >&2
        exit 1
    fi
    rm -f "$LOCK_DIR/pid"
    rmdir "$LOCK_DIR" 2>/dev/null || true
    mkdir "$LOCK_DIR" 2>/dev/null || { echo "could not acquire the ibdiagnet lock" >&2; exit 1; }
fi
printf '%s\n' "$$" > "$LOCK_DIR/pid"
trap 'rm -f "$LOCK_DIR/pid"; rmdir "$LOCK_DIR" 2>/dev/null || true' EXIT
# Owner 2026-10-22: an interrupted run ends here; it never goes on to write a .done marker.
trap 'exit 130' INT
trap 'exit 143' TERM

# ── Keep the latest runs only (a run is every file with its run-id) ─────────────
ls -1t "$OUTDIR"/*_*.done 2>/dev/null | tail -n +"$KEEP" | while IFS= read -r done_file; do
    old=${done_file##*/}
    old=${old#*_}
    old=${old%.done}
    [[ "$old" =~ ^[0-9]{8}-[0-9]{4}-(prod|air)-[0-9a-f]{16}$ ]] || continue
    rm -f "$OUTDIR"/*_"$old".*
done

timeout_reason() {
    (( RUN_RC == 124 || RUN_RC == 137 )) && printf '%s timed out after %ss; ' "$KIND" "$RUN_TIMEOUT"
}

# The node that really ran it: the VIP moves between the two UFMs.
{
    printf 'short_hostname=%s\n' "$(hostname -s 2>/dev/null || hostname 2>/dev/null)"
    _node_sn=""
    if [[ -r "${UFM_INFO_DMI_SERIAL:-/sys/class/dmi/id/product_serial}" ]]; then
        _node_sn=$(head -n 1 "${UFM_INFO_DMI_SERIAL:-/sys/class/dmi/id/product_serial}" 2>/dev/null | tr -d '\r')
    fi
    if [[ -z "$_node_sn" ]] && command -v dmidecode >/dev/null 2>&1; then
        _node_sn=$(dmidecode -s system-serial-number 2>/dev/null | head -n 1 | tr -d '\r')
    fi
    printf 'serial=%s\n' "$_node_sn"
    hostname
    ip -br link
} > "$OUTDIR/${PREFIX}.node" 2>&1

# ── R-037: the ufm container or the host (after the lock and the run-id checks) ────────────
# A listed ufm container counts whether it runs or not: a stopped one fails in the container, it is
# never run on the host instead; a docker that cannot answer is no answer.
if ! command -v docker >/dev/null 2>&1; then
    MODE=host
else
    listed=$(docker ps -a --filter 'name=^/ufm$' --format '{{.Names}}')
    ps_rc=$?
    if (( ps_rc != 0 )); then
        finish failed "" "cannot tell whether UFM runs in the ufm container: docker ps failed (exit ${ps_rc})"
        exit 1
    fi
    if [[ "$listed" == "$CONTAINER" ]]; then MODE=container; else MODE=host; fi
fi
# Owner 2026-11-20, both modes: the fixed full path when it is executable, otherwise the name from PATH;
# with neither nothing runs. What is found is run once; its real failure never tries the other one.
if [[ "$KIND" == ibdiagnet ]]; then tool_dir=bin; else tool_dir=sbin; fi
if [[ "$MODE" == container ]]; then
    fixed="/opt/ufm/opensm/${tool_dir}/${KIND}"
    where="in the ufm container"
    # the fixed path is part of the lookup script and the bare name comes last, so a lookup never looks
    # like a tool run in the docker calls
    tool=$(docker exec "$CONTAINER" sh -c "[ -x ${fixed} ] && printf '%s\n' ${fixed} || command -v \"\$1\"" \
        sh "$KIND") || tool=""
else
    fixed="${HOST_OPENSM}/${tool_dir}/${KIND}"
    where="on the host"
    if [[ -x "$fixed" ]]; then tool=$fixed; else tool=$(command -v "$KIND") || tool=""; fi
fi
if [[ -z "$tool" ]]; then
    finish failed "" "${KIND} not found ${where}: neither ${fixed} nor in PATH"
    exit 1
fi
if [[ "$KIND" == ibdiagnet ]]; then IBDIAGNET_ARGV[0]=$tool; else IBLINKINFO=$tool; fi
# The same timeout wrapper in the container or on the host.
run_tool() {
    if [[ "$MODE" == container ]]; then
        docker exec "$CONTAINER" sh -c "$TIMEOUT_WRAPPER" sh "$@"
    else
        sh -c "$TIMEOUT_WRAPPER" sh "$@"
    fi
}

started=$(date +%s)
if [[ "$KIND" == iblinkinfo ]]; then
    # ── iblinkinfo: stdout only (warnings go to .stderr), capped ──────────────────
    artifact="${PREFIX}.log"
    run_tool "$IBLINKINFO" 2> "$OUTDIR/${PREFIX}.stderr" \
        | head -c $((IBLINKINFO_MAX_BYTES + 1)) > "$OUTDIR/${artifact}.part"
    RUN_RC=${PIPESTATUS[0]}
    size=$(wc -c < "$OUTDIR/${artifact}.part" | tr -d ' ')
    if (( size > IBLINKINFO_MAX_BYTES )); then
        rm -f "$OUTDIR/${artifact}.part"
        finish failed "" "iblinkinfo output exceeds ${IBLINKINFO_MAX_BYTES} bytes"
        exit 1
    fi
    if (( RUN_RC == 0 )) && grep -q '^Switch' "$OUTDIR/${artifact}.part"; then
        mv "$OUTDIR/${artifact}.part" "$OUTDIR/${artifact}"
        finish ok "$artifact" ""
        exit 0
    fi
    rm -f "$OUTDIR/${artifact}.part"
    finish failed "" "$(timeout_reason)iblinkinfo produced no switch lines (exit ${RUN_RC})"
    exit 1
fi

# ── ibdiagnet in the container or on the host ──────────────────────────────────
run_tool "${IBDIAGNET_ARGV[@]}" > "$OUTDIR/${PREFIX}.log" 2>&1
RUN_RC=$?
RUN_DURATION=$(( $(date +%s) - started ))
# Owner 2026-10-22: success needs ibdiagnet2.net_dump, written by this run (a run that stops half way
# can leave the rest of the directory behind).
if [[ "$MODE" == container ]]; then
    produced=$(docker exec "$CONTAINER" stat -c %Y "${CONTAINER_OUT}/ibdiagnet2.net_dump" 2>/dev/null)
else
    produced=$(date -r "${HOST_OUT}/ibdiagnet2.net_dump" +%s 2>/dev/null)
fi
if [[ ! "$produced" =~ ^[0-9]+$ ]] || (( produced < started )); then
    finish failed "" "$(timeout_reason)ibdiagnet produced no new ibdiagnet2.net_dump (exit ${RUN_RC})"
    exit 1
fi
artifact="${PREFIX}.tgz"
if [[ "$MODE" == container ]]; then
    # Packed inside the container to the shared /opt/ufm/files, then moved on the host: the move crosses
    # file systems, so it lands as .part and is renamed once complete.
    docker exec "$CONTAINER" sh -c "tar -zcf ${SHARED_FILES}/${artifact}.part -C ${CONTAINER_OUT%/*} ibdiagnet2 \
        && mv ${SHARED_FILES}/${artifact}.part ${SHARED_FILES}/${artifact}" \
        && mv "${HOST_FILES}/${artifact}" "$OUTDIR/${artifact}.part"
else
    # R-037: on the host ibdiagnet's own directory is packed straight into the output directory.
    tar -zcf "$OUTDIR/${artifact}.part" -C "${HOST_OUT%/*}" "${HOST_OUT##*/}"
fi
packed=$?
if (( packed == 0 )) && tar -tzf "$OUTDIR/${artifact}.part" | grep -q '/ibdiagnet2\.net_dump$' \
    && mv "$OUTDIR/${artifact}.part" "$OUTDIR/${artifact}"; then
    # I-065 (Q-056): timed out (124/137) but this run's net_dump is archived: still ok with the vendor
    # rc, and the reason says the output is partial; every other ok keeps an empty reason.
    notice=$(timeout_reason)
    finish ok "$artifact" "${notice:+${notice}partial output}"
    exit 0
fi
rm -f "$OUTDIR/${artifact}.part" "${HOST_FILES}/${artifact}" "${HOST_FILES}/${artifact}.part"
finish failed "" "packing or moving the ibdiagnet output failed"
exit 1
