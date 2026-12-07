#!/usr/bin/env bash
# Removes sing-box: stops and disables the `sing-box` unit, deletes the config and the unit's
# drop-ins for amneziawg connectors. When no
# `sing-box@` unit is running or enabled either, also removes sing-box (the binary and units
# install.sh put in, or a sing-box package from before) with /etc/sing-box and
# /var/lib/sing-box. Prints what it did, one line per step.
#
# $1: the config file.
set -eo pipefail
config=$1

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

systemctl disable --now sing-box >/dev/null 2>&1 || true
systemctl reset-failed sing-box >/dev/null 2>&1 || true
echo "stopped and disabled sing-box"
rm -f -- "$config" "$config.tmp"
echo "deleted $config"
# Hooks of amneziawg connectors into this unit's tun (see awg-route/uninstall.sh).
awg_route_remove_hooks sing-box

others=$(units_in_use 'sing-box@*.service' sing-box | paste -sd ' ' -)
if [ -n "$others" ]; then
  echo "kept sing-box: still used by $others"
  exit 0
fi

export DEBIAN_FRONTEND=noninteractive
if command -v dpkg-query >/dev/null 2>&1 && dpkg-query -W -f='${Status}' sing-box 2>/dev/null | grep -q 'install ok'; then
  apt-get purge -y -qq sing-box >/dev/null
elif command -v rpm >/dev/null 2>&1 && rpm -q sing-box >/dev/null 2>&1; then
  if command -v dnf >/dev/null 2>&1; then dnf remove -y -q sing-box; else yum remove -y -q sing-box; fi
elif command -v apk >/dev/null 2>&1 && apk info -e sing-box >/dev/null 2>&1; then
  apk del -q sing-box
elif command -v pacman >/dev/null 2>&1 && pacman -Q sing-box >/dev/null 2>&1; then
  pacman -Rns --noconfirm sing-box >/dev/null
else
  # Not from a package: sing-box-extended from install.sh, or a binary put in by hand.
  rm -f /usr/local/bin/sing-box /usr/bin/sing-box
fi
# install.sh's units.
rm -f /etc/systemd/system/sing-box.service /etc/systemd/system/sing-box@.service
rm -rf /etc/sing-box /var/lib/sing-box
systemctl daemon-reload >/dev/null 2>&1 || true
echo "removed sing-box: nothing else on this machine used it"
