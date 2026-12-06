#!/usr/bin/env bash
# Installs the AmneziaWG side of an amneziawg connector and brings its policy routing up: the
# route script, the drop-in that runs it when the AmneziaWG interface starts, then the script
# itself. Applying the same connector again changes nothing; a changed one first takes the old
# routing down, so a new table or priority leaves no stale rule behind.
#
# $1: connector id, $2: route script path, $3: its contents, $4: drop-in path on
# awg-quick@<interface>, $5: its contents.
set -eo pipefail
id=$1
script=$2
dropin=$4

# Write $2 to $1 with mode $3, through a temp file next to it.
put() {
  mkdir -p -- "${1%/*}"
  printf '%s' "$2" >"$1.tmp"
  chmod "$3" "$1.tmp"
  mv -f -- "$1.tmp" "$1"
}

if [ -f "$script" ] && ! printf '%s' "$3" | cmp -s - "$script"; then
  sh "$script" down || true
fi
put "$script" "$3" 755
# The connector moved to another AmneziaWG interface: that one's hook goes.
for f in /etc/systemd/system/awg-quick@*.service.d/matswuuu-vpn-awg-route-"$id".conf; do
  if [ -e "$f" ] && [ "$f" != "$dropin" ]; then
    rm -f -- "$f"
    rmdir --ignore-fail-on-non-empty -- "${f%/*}" 2>/dev/null || true
  fi
done
put "$dropin" "$5" 644
systemctl daemon-reload
"$script" up --wait
