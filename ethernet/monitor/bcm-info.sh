#!/bin/bash
# Sent to the Ubuntu host as bcm-info.sh or minerva-info.sh.
set -eu
case "${0##*/}:$*" in
    bcm-info.sh:|bcm-info.sh:--pair) kind=BCM ;;
    minerva-info.sh:) kind=Minerva ;;
    *:--help) echo 'Usage: bcm-info.sh [--pair] | minerva-info.sh'; exit 0 ;;
    *) exit 2 ;;
esac

export LC_ALL=C
host=$(hostname)
[[ "$host" =~ ^[A-Za-z0-9][A-Za-z0-9._-]{0,252}$ ]] || exit 1
umask 077
mkdir -p ./monitor
exec 9>"./monitor/.${kind}-info.lock"
flock -n 9 || { echo "$kind collection already running" >&2; exit 1; }
tmp=$(mktemp "./monitor/.${kind}-info.XXXXXX")
trap 'rm -f "$tmp"' EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

commands=(
    hostname
    "dmidecode -s system-serial-number"
    "dmidecode -s system-manufacturer"
    "dmidecode -s system-product-name"
    "dmidecode -s bios-version"
    "cat /etc/os-release" "lsb_release -a" "uname -r"
    "lsblk -d -o NAME,MODEL,SERIAL,REV,SIZE,TYPE"
    "top -bn2 -d 1" "df -PT" "free -b" "uptime -p" timedatectl
    "ls -d /sys/class/net/*/device" "ip -br link" "ip -br addr"
)
if [[ $kind == BCM ]]; then
    commands+=("cat /etc/cm-install-release" "cmsh -c 'device;list'")
    if [[ ${1:-} == --pair ]]; then commands+=("cmha status"); fi
fi
if command -v ipmitool >/dev/null; then
    commands+=("ipmitool sdr type Temperature" "ipmitool sdr type 'Power Supply'"
               "ipmitool sdr type Fan"
               "ipmitool lan print 1 | grep -E '^[[:space:]]*MAC Address[[:space:]]*:'")
fi
if compgen -G '/sys/class/infiniband/mlx5_*' >/dev/null; then
    if command -v ibstat >/dev/null; then commands+=(ibstat); fi
    if command -v mget_temp >/dev/null; then
        for dev in /sys/class/infiniband/mlx5_*; do
            [[ ${dev##*/} =~ ^mlx5_[0-9]+$ ]] && commands+=("mget_temp -d ${dev##*/}")
        done
    fi
fi

{
    printf 'Device: %s\nServer Type: %s\nCollect Time: %s\n' "$host" "$kind" "$(date '+%Y-%m-%d %H:%M:%S')"
    for cmd in "${commands[@]}"; do
        printf '\n####################################################\n# Execute Command: %s\n####################################################\n' "$cmd"
        timeout -k 5 60 bash -c "$cmd" 2>/dev/null || printf '\n# Command failed: %s\n' "$?"
    done
    printf '\n====================================================\n# Collect complete\n====================================================\n'
} > "$tmp"
mv -f "$tmp" "./monitor/$host.info"
