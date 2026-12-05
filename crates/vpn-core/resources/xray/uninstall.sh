#!/usr/bin/env bash
# Removes one xray instance: stops and disables its unit, deletes its config and the unit's
# drop-ins for amneziawg connectors. When no other
# xray unit on the machine is running or enabled, also removes xray itself, as the official
# installer's `remove --purge` does: the binary, the units, /usr/local/etc/xray, the geo data
# and the logs. Prints what it did, one line per step.
#
# $1: the instance's systemd unit (`xray` or `xray@<name>`), $2: its config file.
set -eo pipefail
service=$1
config=$2

# Units matching the glob $1 that are running or enabled, except $2.
units_in_use() {
  {
    systemctl list-units --plain --no-legend --state=active,activating,reloading -- "$1" 2>/dev/null |
      awk '{ print $1 }'
    for f in /etc/systemd/system/*.wants/$1; do
      [ -e "$f" ] || [ -L "$f" ] && basename "$f"
    done
  } | sed 's/\.service$//' | sort -u | grep -v -x -F -- "$2" || true
}

systemctl disable --now -- "$service" >/dev/null 2>&1 || true
systemctl reset-failed -- "$service" >/dev/null 2>&1 || true
echo "stopped and disabled $service"
rm -f -- "$config" "${config%.json}.tmp.json"
echo "deleted $config"
# Hooks of amneziawg connectors into this unit's tun (see awg-route/uninstall.sh).
awg_route_remove_hooks "$service"

others=$(units_in_use 'xray*.service' "$service" | paste -sd ' ' -)
if [ -n "$others" ]; then
  echo "kept xray: still used by $others"
  exit 0
fi

rm -f /usr/local/bin/xray
rm -rf /usr/local/etc/xray /usr/local/share/xray /var/log/xray
rm -rf /etc/systemd/system/xray.service /etc/systemd/system/xray@.service \
  /etc/systemd/system/xray.service.d /etc/systemd/system/xray@.service.d
systemctl daemon-reload >/dev/null 2>&1 || true
echo "removed xray: nothing else on this machine used it"
