#!/bin/bash
export PATH="${PATH:+$PATH:}/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
_d="${BASH_SOURCE[0]%/*}"
[[ "$_d" != "${BASH_SOURCE[0]}" ]] || _d="."
exec python3 -B "${_d}/../../monitor/collector-cron.py" --entry-path "${BASH_SOURCE[0]}" "$@"
