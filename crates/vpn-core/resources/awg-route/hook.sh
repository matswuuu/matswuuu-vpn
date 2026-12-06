#!/usr/bin/env bash
# Installs the drop-in by which the sing-box or xray unit that plays B of an amneziawg connector
# runs the connector's route script each time it starts (and so creates its tun again). Writes
# nothing, and doesn't reload systemd, when the drop-in is already there as it is.
#
# $1: drop-in path, $2: its contents.
set -eo pipefail
path=$1
if [ -f "$path" ] && printf '%s' "$2" | cmp -s - "$path"; then
  exit 0
fi
mkdir -p -- "${path%/*}"
printf '%s' "$2" >"$path.tmp"
chmod 644 "$path.tmp"
mv -f -- "$path.tmp" "$path"
systemctl daemon-reload
