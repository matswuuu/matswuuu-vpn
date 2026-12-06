#!/usr/bin/env bash
# Functions the uninstall scripts of AmneziaWG, sing-box and xray share (this file is put in
# front of each) to remove what amneziawg connectors added outside the configs: route scripts
# in /usr/local/lib/matswuuu-vpn and drop-ins named matswuuu-vpn-awg-route-<id>.conf (see
# awg_route.rs). They print one line per connector. The directories can be overridden for
# tests.
awg_route_systemd=${MATSWUUU_VPN_SYSTEMD_DIR:-/etc/systemd/system}
awg_route_lib=${MATSWUUU_VPN_LIB_DIR:-/usr/local/lib/matswuuu-vpn}

# The ids of the connectors with a drop-in on unit $1.
awg_route_ids() {
  local f
  for f in "$awg_route_systemd/$1.service.d"/matswuuu-vpn-awg-route-*.conf; do
    [ -e "$f" ] || continue
    f=${f##*/matswuuu-vpn-awg-route-}
    echo "${f%.conf}"
  done
}

# B's side, unit $1 (sing-box, xray or xray@<name>) going away: remove its drop-ins. The
# connectors' routing stays with AmneziaWG, so fail-closed clients stay offline instead of
# leaving the server directly until the connector is applied again or AmneziaWG goes.
awg_route_remove_hooks() {
  local id changed=
  for id in $(awg_route_ids "$1"); do
    rm -f -- "$awg_route_systemd/$1.service.d/matswuuu-vpn-awg-route-$id.conf"
    echo "removed the $1 hook of AmneziaWG connector $id; its policy routing stays with AmneziaWG"
    changed=1
  done
  rmdir -- "$awg_route_systemd/$1.service.d" 2>/dev/null || true
  if [ -n "$changed" ]; then systemctl daemon-reload >/dev/null 2>&1 || true; fi
}

# AmneziaWG unit $1 (awg-quick@<interface>) going away: take the routing of the connectors
# starting there down and remove their route scripts and all their drop-ins.
awg_route_remove_connectors() {
  local id script f changed=
  for id in $(awg_route_ids "$1"); do
    script="$awg_route_lib/awg-route-$id.sh"
    if [ -f "$script" ]; then sh "$script" down >/dev/null 2>&1 || true; fi
    rm -f -- "$script"
    for f in "$awg_route_systemd"/*.service.d/matswuuu-vpn-awg-route-"$id".conf; do
      [ -e "$f" ] || continue
      rm -f -- "$f"
      rmdir -- "${f%/*}" 2>/dev/null || true
    done
    echo "removed AmneziaWG connector $id: its policy routing, $script and its systemd drop-ins"
    changed=1
  done
  rmdir -- "$awg_route_lib" 2>/dev/null || true
  if [ -n "$changed" ]; then systemctl daemon-reload >/dev/null 2>&1 || true; fi
}
