#!/bin/bash
# Unified switch link collector — auto-detects SPX (SN56**/SN*) vs IB (Q*) vs NVLink (MNV*/N*).
# Ordinary ETH/OOB switches (non-SPX / VX) run sw-info.sh in Device only; Link fast-lane targets SPX/IB/NVLink.
# Output: ./monitor/<hostname>.link

export PATH="${PATH:+$PATH:}/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"

CATEGORY="link"
JSON_FAST=0
while [[ $# -gt 0 ]]; do
    case "$1" in
        -h|--help)
            echo "Usage: bash sw-link.sh [--category all|link] [--json-fast]"
            exit 0
            ;;
        --category)
            if [[ $# -lt 2 || -z "${2:-}" ]]; then
                echo "sw-link.sh: --category requires a value (all or link)" >&2
                exit 2
            fi
            case "$2" in
                all|link) CATEGORY="$2" ;;
                *)
                    echo "sw-link.sh: unsupported --category '${2}' (expected all or link)" >&2
                    exit 2
                    ;;
            esac
            shift 2
            ;;
        --category=*)
            val="${1#*=}"
            case "$val" in
                all|link) CATEGORY="$val" ;;
                *)
                    echo "sw-link.sh: unsupported --category '${val}' (expected all or link)" >&2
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
            echo "sw-link.sh: unknown argument '${1}'" >&2
            exit 2
            ;;
    esac
done

BASEDIR=./monitor
HOSTNAME=$(hostname)
if [[ ! "$HOSTNAME" =~ ^[A-Za-z0-9][A-Za-z0-9._-]{0,252}$ ]]; then
    echo "unsafe local hostname; refusing link collection" >&2
    exit 1
fi
FILE=$BASEDIR/${HOSTNAME}.link
LOCK_DIR="${TMPDIR:-/tmp}/sw-link.lock"

if ! mkdir "$LOCK_DIR" 2>/dev/null; then
    running_pid=$(cat "$LOCK_DIR/pid" 2>/dev/null)
    if [[ "$running_pid" =~ ^[0-9]+$ ]] && kill -0 "$running_pid" 2>/dev/null; then
        echo "${HOSTNAME}: another sw-link.sh collection is still running (PID ${running_pid})" >&2
        exit 1
    fi
    rm -f "$LOCK_DIR/pid"
    rmdir "$LOCK_DIR" 2>/dev/null || true
    mkdir "$LOCK_DIR" 2>/dev/null || {
        echo "${HOSTNAME}: could not acquire collection lock" >&2
        exit 1
    }
fi
printf '%s\n' "$$" > "$LOCK_DIR/pid"

# The working copy lives next to the final file, so the closing mv is a rename on one filesystem:
# a link file that exists is complete (cron.sh fetches it as soon as it appears). cron.sh only
# fetches *.link, never this hidden directory.
mkdir -p "$BASEDIR" || exit 1
TMP_DIR=$(mktemp -d "${BASEDIR}/.sw-link.XXXXXX") || {
    rmdir "$LOCK_DIR" 2>/dev/null
    exit 1
}
a=$TMP_DIR/phy.log
b=$TMP_DIR/int.log
c=$TMP_DIR/qos.log
d=$TMP_DIR/state.log
if_json=$TMP_DIR/if_detail.json
xcvr_json=$TMP_DIR/xcvr_detail.json
OUT=$TMP_DIR/${HOSTNAME}.link

cleanup() {
    rm -f "$a" "$b" "$c" "$d" "$if_json" "$xcvr_json" "$OUT"
    rm -f "$LOCK_DIR/pid"
    rmdir "$TMP_DIR" "$LOCK_DIR" 2>/dev/null || true
    rmdir "$BASEDIR" 2>/dev/null || true   # only removed when empty: nothing was published
}
trap cleanup EXIT INT TERM

# ── Detect switch type ────────────────────────────────────────────────────────
SYSTEM_TYPE=$(nv show platform 2>/dev/null \
    | awk '/system-type/ { print $NF; exit }')

case "${SYSTEM_TYPE}" in
    MSN*|SN*) SW_TYPE="SPX" ;;
    MQM*|Q*)  SW_TYPE="IB"  ;;
    MNV*|N*)  SW_TYPE="NVLINK" ;;
    VX)
        echo "${HOSTNAME}: ordinary ETH/VX switch '${SYSTEM_TYPE}' is Device-only, refusing link snapshot" >&2
        exit 1
        ;;
    *)
        echo "${HOSTNAME}: unknown switch type '${SYSTEM_TYPE:-empty}', refusing to publish a link snapshot" >&2
        exit 1
        ;;
esac

mkdir -p "$BASEDIR"

# ── SPX link collection (MSN*/SN* switches) ──────────────────────────────────
if [[ "$SW_TYPE" == "SPX" ]]; then

    echo "Hostname,Interface,Effective-BER,Effective-Error,Carrier-Transitions,Date,Time,ECN-Marked,PFC-Receive,PFC-Send,Oper-Status,Peer,Peer-Interface" > "$OUT"

    # nv show interface columns are:
    # Interface, Admin Status, Oper Status, Speed, MTU, Type, Remote Host,
    # Remote Port, Summary.  Slice fixed-width columns from the header/separator
    # so an empty Remote Host on a down port never shifts Summary left.
    nv show interface \
        | awk '
            function trim(s) {
                sub(/^[ \t\r]+/, "", s)
                sub(/[ \t\r]+$/, "", s)
                return s
            }
            function slice_col(s, idx,    st, en) {
                if (idx <= 0 || idx > ncols) return ""
                st = col_start[idx]
                if (st > length(s)) return ""
                if (idx < ncols) {
                    en = col_start[idx + 1] - 1
                    return trim(substr(s, st, en - st + 1))
                }
                return trim(substr(s, st))
            }
            function bind_headers(    k, name) {
                c_iface = 0; c_oper = 0; c_rhost = 0; c_rport = 0
                for (k = 1; k <= ncols; k++) {
                    name = tolower(slice_col(hdr_line, k))
                    gsub(/[ \t]+/, " ", name)
                    if (name == "interface") c_iface = k
                    else if (name == "oper status") c_oper = k
                    else if (name == "remote host") c_rhost = k
                    else if (name == "remote port") c_rport = k
                }
                return (c_iface > 0 && c_oper > 0 && c_rhost > 0 && c_rport > 0)
            }
            /^[ \t\r]*$/ { next }
            index($0, "Interface") && index($0, "Oper Status") && index($0, "Remote Host") && index($0, "Remote Port") {
                hdr_line = $0
                mode = "fallback"
                ncols = 0
                if ($0 ~ /  /) {
                    pos = 1
                    rest = $0
                    while (match(rest, /[^ \t\r]+( [^ \t\r]+)*/)) {
                        ncols++
                        col_start[ncols] = pos + RSTART - 1
                        step = RSTART + RLENGTH - 1
                        pos += step
                        rest = substr(rest, step + 1)
                    }
                    if (bind_headers()) mode = "fixed"
                }
                next
            }
            hdr_line != "" && /^[ \t]*-[ \t\r-]*$/ {
                pos = 1
                ncols = 0
                rest = $0
                while (match(rest, /-+/)) {
                    ncols++
                    col_start[ncols] = pos + RSTART - 1
                    step = RSTART + RLENGTH - 1
                    pos += step
                    rest = substr(rest, step + 1)
                }
                if (bind_headers()) mode = "fixed"
                next
            }
            mode == "fixed" {
                printf "%s\t%s\t%s\t%s\n",
                    slice_col($0, c_iface),
                    slice_col($0, c_oper),
                    slice_col($0, c_rhost),
                    slice_col($0, c_rport)
                next
            }
            {
                line = $0
                sub(/IPv[46].*$/, "", line)
                n = split(line, f, /[ \t\r]+/)
                if (n >= 3 && f[1] != "") {
                    printf "%s\t%s\t%s\t%s\n",
                        f[1], f[3], (n >= 7 ? f[7] : ""), (n >= 8 ? f[8] : "")
                }
            }
        ' \
        | grep "^swp.*s[0-7]" > "$d"

    for i in $(awk -F '\t' '{print $1}' "$d"); do
        nv show interface "$i" link phy health > "$a"
        nv show interface "$i"                 > "$b"
        nv show interface "$i" counter         > "$c"

        ber=$(awk '$1=="effective-ber" {print $2; exit}' "$a")
        error=$(awk '$1=="effective-errors" || $1=="effective-error" {print $2; exit}' "$a")
        carrier=$(awk '$1=="carrier-transitions" {print $2; exit}' "$b")
        change_date=; change_time=
        read -r change_date change_time < <(
            awk '$1=="oper-status-last-change" {print $2, $3; exit}' "$b"
        )
        ecn=$(awk '/ECN Marked Packets/ {print $NF; exit}' "$c")
        pfc_receive=; pfc_send=
        read -r pfc_receive pfc_send < <(
            awk '/Pause Frames/ {print $3, $4; exit}' "$c"
        )
        oper=; peer=; peer_interface=
        {
            IFS= read -r oper
            IFS= read -r peer
            IFS= read -r peer_interface
        } < <(
            awk -F '\t' -v iface="$i" '$1==iface {print $2; print $3; print $4; exit}' "$d"
        )

        printf '%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s\n' \
            "$HOSTNAME" "$i" "$ber" "$error" "$carrier" \
            "$change_date" "$change_time" "$ecn" "$pfc_receive" "$pfc_send" \
            "$oper" "$peer" "$peer_interface" >> "$OUT"
    done

# ── IB link collection (MQM*/Q* switches) ────────────────────────────────────
elif [[ "$SW_TYPE" == "IB" ]]; then

    echo "Hostname,Interface,Effective-BER,Effective-Error,Carrier-Down-Count,QP1-Drops-Receive,QP1-Drops-Transmit,State" > "$OUT"

    nv show interface \
        | grep -E "^sw[0-9]+p[1-4]" \
        | awk '$1 ~ /^sw[0-9]+p[1-4]$/ {print $1,$2}' > "$d"

    for i in $(awk '{print $1}' "$d"); do
        nv show interface "$i" link phy health > "$a"
        nv show interface "$i" counter         > "$c"

        ber=$(awk '$1=="effective-ber" {print $2; exit}' "$a")
        error=$(awk '$1=="effective-errors" || $1=="effective-error" {print $2; exit}' "$a")
        carrier=$(awk '$1=="carrier-down-count" {print $2; exit}' "$c")
        qp1_receive=; qp1_transmit=
        read -r qp1_receive qp1_transmit < <(
            awk '$1=="qp1-drops" {print $2, $3; exit}' "$c"
        )
        state=$(awk -v iface="$i" '$1==iface {print $2; exit}' "$d")

        printf '%s,%s,%s,%s,%s,%s,%s,%s\n' \
            "$HOSTNAME" "$i" "$ber" "$error" "$carrier" \
            "$qp1_receive" "$qp1_transmit" "$state" >> "$OUT"
    done

# ── NV link collection (MNV*/N* switches) ────────────────────────────────────
elif [[ "$SW_TYPE" == "NVLINK" ]]; then

    echo "Hostname,Interface,Effective-BER,Effective-Error,Link-Downed,QP1-Drops,State" > "$OUT"

    nvl_fast_done=0
    if [[ "$JSON_FAST" -eq 1 ]] && command -v python3 >/dev/null 2>&1; then
        if nv show interface --view detail -o json > "$if_json" 2>/dev/null; then
            nv show platform transceiver detail -o json > "$xcvr_json" 2>/dev/null || true
            python3 - "$HOSTNAME" "$if_json" "$xcvr_json" >> "$OUT" <<'PY'
import json
import re
import sys

hostname, if_path, xcvr_path = sys.argv[1], sys.argv[2], sys.argv[3]


class DuplicateJsonKeyError(ValueError):
    pass


def reject_duplicate_keys(pairs):
    obj = {}
    for k, v in pairs:
        if k in obj:
            raise DuplicateJsonKeyError(str(k))
        obj[k] = v
    return obj


try:
    with open(if_path, "r", encoding="utf-8", errors="replace") as fh:
        if_txt = fh.read().strip()
except Exception:
    sys.exit(2)

if not if_txt or not if_txt.startswith(("{", "[")):
    sys.exit(2)

try:
    if_raw = json.loads(if_txt, object_pairs_hook=reject_duplicate_keys)
except DuplicateJsonKeyError as exc:
    print(
        f"{hostname}: duplicate json-fast telemetry key {exc!r} in nv show interface --view detail -o json",
        file=sys.stderr,
    )
    sys.exit(4)
except Exception as exc:
    print(f"{hostname}: malformed json-fast interface payload: {exc}", file=sys.stderr)
    sys.exit(3)

if not isinstance(if_raw, (dict, list)) or not if_raw:
    print(f"{hostname}: empty json-fast interface payload", file=sys.stderr)
    sys.exit(3)

xcvr_map = {}
try:
    with open(xcvr_path, "r", encoding="utf-8", errors="replace") as fh:
        txt = fh.read().strip()
    if txt and txt.startswith(("{", "[")):
        loaded_x = json.loads(txt, object_pairs_hook=reject_duplicate_keys)
        if isinstance(loaded_x, dict):
            xcvr_map = {str(k).strip().lower(): v for k, v in loaded_x.items() if isinstance(v, dict)}
except DuplicateJsonKeyError as exc:
    print(
        f"{hostname}: duplicate json-fast telemetry key {exc!r} in nv show platform transceiver detail -o json",
        file=sys.stderr,
    )
    sys.exit(4)
except Exception:
    xcvr_map = {}

ACP_RE = re.compile(r"^acp[0-9]+$")
SKIP_IF_RE = re.compile(r"^(eth|lo|mgmt|fnm|vlan|br|bond)")
SKIP_SUBTREES = {
    "applied", "pending", "startup", "description",
    "lane", "lanes", "pfc-stats", "queue", "traffic-class", "histogram", "lldp",
}


def norm(k):
    return re.sub(r"[\s_]+", "-", str(k).strip().lower())


def scalar_str(v):
    if v is None or isinstance(v, (bool, dict, list)):
        return ""
    return re.sub(r"[\r\n,]+", " ", str(v).strip())


def choice_or_scalar(v):
    if isinstance(v, dict) and len(v) == 1:
        k, inner = next(iter(v.items()))
        if inner == {}:
            return str(k).strip()
    return scalar_str(v)


def is_nvl_port(name, obj):
    if not isinstance(name, str) or not name:
        return False
    if ACP_RE.fullmatch(name):
        return True
    if SKIP_IF_RE.match(name) or not isinstance(obj, dict):
        return False
    tp = choice_or_scalar(obj.get("type") or obj.get("interface-type")).lower()
    return tp == "nvl"


ports = []
seen = set()


def collect_ports(node):
    if isinstance(node, dict):
        for lbl in ("interface-id", "interface", "ifname", "name", "Interface", "id"):
            cand = node.get(lbl)
            if isinstance(cand, str) and is_nvl_port(cand, node):
                if cand not in seen:
                    seen.add(cand)
                    ports.append((cand, node))
                return
        for k, child in node.items():
            if isinstance(child, dict) and is_nvl_port(k, child):
                if k not in seen:
                    seen.add(k)
                    ports.append((k, child))
            elif isinstance(child, (dict, list)) and norm(k) not in {"lldp", "applied", "pending", "startup"}:
                collect_ports(child)
    elif isinstance(node, list):
        for item in node:
            collect_ports(item)


collect_ports(if_raw)
if not ports:
    print(f"{hostname}: NVLink platform has no parseable nvl interfaces", file=sys.stderr)
    sys.exit(3)


def walk_leaves(node, path=()):
    if isinstance(node, dict):
        for k, v in node.items():
            nk = norm(k)
            if nk in SKIP_SUBTREES:
                continue
            if nk == "operational" and not isinstance(v, (dict, list)):
                s = scalar_str(v)
                if path and s != "":
                    yield path, s
            else:
                yield from walk_leaves(v, path + (nk,))
    elif isinstance(node, list):
        for idx, v in enumerate(node):
            yield from walk_leaves(v, path + (str(idx),))
    else:
        s = scalar_str(node)
        if path and s != "":
            yield path, s


rows = []
for ifname, pobj in ports:
    link_obj = pobj.get("link") if isinstance(pobj.get("link"), dict) else {}
    state = (
        choice_or_scalar(link_obj.get("state"))
        or choice_or_scalar(link_obj.get("oper-status"))
        or choice_or_scalar(pobj.get("state"))
        or choice_or_scalar(pobj.get("oper-status"))
    )
    ber = ""
    err = ""
    link_downed = ""
    qp1_drops = ""
    for path, val in walk_leaves(pobj):
        last = path[-1]
        if last in ("oper-status", "operational-status", "oper-state"):
            if not state:
                state = val
            elif state != val:
                print(f"{hostname}: conflicting json-fast state on {ifname}: {state!r} vs {val!r}", file=sys.stderr)
                sys.exit(4)
        elif last in ("effective-ber", "eff-ber"):
            if not ber:
                ber = val
            elif ber != val:
                print(f"{hostname}: conflicting json-fast effective-ber on {ifname}: {ber!r} vs {val!r}", file=sys.stderr)
                sys.exit(4)
        elif last in ("effective-errors", "effective-error", "eff-errs"):
            if not err:
                err = val
            elif err != val:
                print(f"{hostname}: conflicting json-fast effective-errors on {ifname}: {err!r} vs {val!r}", file=sys.stderr)
                sys.exit(4)
        elif last == "link-downed":
            if not link_downed:
                link_downed = val
            elif link_downed != val:
                print(f"{hostname}: conflicting json-fast link-downed on {ifname}: {link_downed!r} vs {val!r}", file=sys.stderr)
                sys.exit(4)
        elif last == "qp1-drops":
            if not qp1_drops:
                qp1_drops = val
            elif qp1_drops != val:
                print(f"{hostname}: conflicting json-fast qp1-drops on {ifname}: {qp1_drops!r} vs {val!r}", file=sys.stderr)
                sys.exit(4)

    xmod = xcvr_map.get(ifname.lower())
    if isinstance(xmod, dict) and (not ber or not err):
        for path, val in walk_leaves(xmod):
            last = path[-1]
            if not ber and last in ("effective-ber", "eff-ber"):
                ber = val
            elif not err and last in ("effective-errors", "effective-error", "eff-errs"):
                err = val

    missing_fields = [
        fname
        for fname, fval in (
            ("state", state),
            ("effective-ber", ber),
            ("effective-errors", err),
            ("link-downed", link_downed),
            ("qp1-drops", qp1_drops),
        )
        if fval == ""
    ]
    if missing_fields:
        print(
            f"{hostname}: incomplete json-fast telemetry on {ifname} (missing: {', '.join(missing_fields)})",
            file=sys.stderr,
        )
        sys.exit(3)

    rows.append(f"{hostname},{ifname},{ber},{err},{link_downed},{qp1_drops},{state}")

for row in rows:
    print(row)
PY
            py_rc=$?
            if [[ "$py_rc" -eq 0 ]]; then
                nvl_fast_done=1
            elif [[ "$py_rc" -eq 3 || "$py_rc" -eq 4 ]]; then
                exit 1
            else
                echo "Hostname,Interface,Effective-BER,Effective-Error,Link-Downed,QP1-Drops,State" > "$OUT"
            fi
        fi
    fi

    if [[ "$nvl_fast_done" -eq 0 ]]; then
        nv show interface \
            | awk '
                function trim(s) {
                    sub(/^[ \t\r]+/, "", s)
                    sub(/[ \t\r]+$/, "", s)
                    return s
                }
                function slice_col(s, idx,    st, en) {
                    if (idx <= 0 || idx > ncols) return ""
                    st = col_start[idx]
                    if (st > length(s)) return ""
                    if (idx < ncols) {
                        en = col_start[idx + 1] - 1
                        return trim(substr(s, st, en - st + 1))
                    }
                    return trim(substr(s, st))
                }
                /^[ \t\r]*$/ { next }
                $1 == "Interface" {
                    hdr_line = $0
                    mode = "ws"
                    next
                }
                hdr_line != "" && /^[ \t]*-[ \t\r-]*$/ {
                    pos = 1
                    ncols = 0
                    rest = $0
                    while (match(rest, /-+/)) {
                        ncols++
                        col_start[ncols] = pos + RSTART - 1
                        step = RSTART + RLENGTH - 1
                        pos += step
                        rest = substr(rest, step + 1)
                    }
                    c_iface = 1; c_state = 2; c_type = 0
                    for (k = 1; k <= ncols; k++) {
                        name = tolower(slice_col(hdr_line, k))
                        gsub(/[ \t]+/, " ", name)
                        if (name == "interface") c_iface = k
                        else if (name == "state" || name == "oper status") c_state = k
                        else if (name == "type") c_type = k
                    }
                    if (c_type > 0) mode = "fixed"
                    next
                }
                mode == "fixed" {
                    iface = slice_col($0, c_iface)
                    state = slice_col($0, c_state)
                    tp = tolower(slice_col($0, c_type))
                    if (iface ~ /^acp[0-9]+$/ || tp == "nvl") {
                        print iface, state
                    }
                    next
                }
                $1 ~ /^acp[0-9]+$/ || ($1 !~ /^(eth|lo|mgmt|fnm|vlan|br|bond)/ && tolower($5) == "nvl") {
                    print $1, $2
                }
            ' > "$d"

        if [[ ! -s "$d" ]]; then
            echo "${HOSTNAME}: NVLink platform has no parseable nvl interfaces" >&2
            exit 1
        fi

        for i in $(awk '{print $1}' "$d"); do
            nv show interface "$i" link phy-detail > "$a"
            nv show interface "$i" link counters   > "$c"

            ber=$(awk '$1=="effective-ber" {print $2; exit}' "$a")
            error=$(awk '$1=="effective-errors" || $1=="effective-error" {print $2; exit}' "$a")
            link_downed=$(awk '$1=="link-downed" {print $2; exit}' "$c")
            qp1_drops=$(awk '$1=="qp1-drops" {print $2; exit}' "$c")
            state=$(awk -v iface="$i" '$1==iface {print $2; exit}' "$d")

            printf '%s,%s,%s,%s,%s,%s,%s\n' \
                "$HOSTNAME" "$i" "$ber" "$error" "$link_downed" \
                "$qp1_drops" "$state" >> "$OUT"
        done
    fi

fi

# Readers see either the previous complete snapshot or this complete snapshot,
# never a file that is still being assembled.
mv "$OUT" "$FILE"
