#!/usr/bin/env bash
# Removes one AmneziaWG interface: stops and disables `awg-quick@<interface>` (its PostDown
# rules undo the NAT), deletes its config and removes the amneziawg connectors starting there
# (their policy routing, route scripts and drop-ins). When no other AmneziaWG interface is configured,
# up or enabled, also removes AmneziaWG itself: the kernel module, the packages and the package
# repository the installer added (or the tools it built from source), and /etc/amnezia.
# Prints what it did, one line per step.
#
# $1: the interface, $2: its config file.
set -eo pipefail
interface=$1
config=$2
service="awg-quick@$interface"
dir=$(dirname -- "$config")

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
# Brought up by hand (`awg-quick up`) rather than by the unit.
if ip link show dev "$interface" >/dev/null 2>&1 && [ -f "$config" ]; then
  awg-quick down "$config" >/dev/null 2>&1 || ip link delete dev "$interface" 2>/dev/null || true
fi
echo "stopped and disabled $service"
rm -f -- "$config" "$config.tmp"
echo "deleted $config"
# amneziawg connectors from this interface into sing-box or xray (see awg-route/uninstall.sh).
awg_route_remove_connectors "$service"

others=$(
  {
    units_in_use 'awg-quick@*.service' "$service"
    for f in "$dir"/*.conf; do [ -f "$f" ] && basename "$f" .conf; done
    command -v awg >/dev/null 2>&1 && awg show interfaces 2>/dev/null | tr ' ' '\n'
  } | sed 's/^awg-quick@//' | grep -v -x -e '' -e "$interface" | sort -u | paste -sd ' ' -
) || true
if [ -n "$others" ]; then
  echo "kept AmneziaWG: other interfaces still use it ($others)"
  exit 0
fi

modprobe -r amneziawg 2>/dev/null || true
export DEBIAN_FRONTEND=noninteractive
if command -v dpkg-query >/dev/null 2>&1; then
  pkgs=$(dpkg-query -W -f='${Package} ${Status}\n' 'amneziawg*' 2>/dev/null | awk '/install ok/ { print $1 }' | paste -sd ' ' -)
  [ -z "$pkgs" ] || apt-get purge -y -qq $pkgs >/dev/null
  if command -v add-apt-repository >/dev/null 2>&1 && ls /etc/apt/sources.list.d/ 2>/dev/null | grep -q amnezia; then
    add-apt-repository -y --remove ppa:amnezia/ppa >/dev/null 2>&1 || true
  fi
  rm -f /etc/apt/sources.list.d/amnezia.list /etc/apt/sources.list.d/amnezia-ubuntu-ppa-*.list \
    /etc/apt/sources.list.d/amnezia-ubuntu-ppa-*.sources /etc/apt/keyrings/amnezia.gpg
elif command -v rpm >/dev/null 2>&1; then
  pkgs=$(rpm -qa 'amneziawg*' 2>/dev/null | paste -sd ' ' -)
  if [ -n "$pkgs" ]; then
    if command -v dnf >/dev/null 2>&1; then dnf remove -y -q $pkgs; else yum remove -y -q $pkgs; fi
  fi
  command -v dnf >/dev/null 2>&1 && dnf copr disable -y amneziavpn/amneziawg >/dev/null 2>&1 || true
fi
# Tools built from the upstream release (`make install`) belong to no package.
for f in /usr/bin/awg /usr/bin/awg-quick /usr/local/bin/awg /usr/local/bin/awg-quick; do
  [ -e "$f" ] && rm -f "$f"
done
rm -f /usr/lib/systemd/system/awg-quick@.service /usr/lib/systemd/system/awg-quick.target \
  /usr/share/man/man8/awg.8 /usr/share/man/man8/awg-quick.8 \
  /usr/share/bash-completion/completions/awg /usr/share/bash-completion/completions/awg-quick
rm -rf /etc/amnezia
# The boot check of the kernel module (see amneziawg/module-guard.sh).
systemctl disable matswuuu-vpn-awg-module.service >/dev/null 2>&1 || true
rm -f /etc/systemd/system/matswuuu-vpn-awg-module.service \
  /etc/systemd/system/awg-quick@.service.d/matswuuu-vpn-awg-module.conf \
  /usr/local/lib/matswuuu-vpn/awg-ensure-module.sh
rmdir /etc/systemd/system/awg-quick@.service.d 2>/dev/null || true
systemctl daemon-reload >/dev/null 2>&1 || true
echo "removed AmneziaWG: no other interface used it"
