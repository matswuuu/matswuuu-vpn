#!/usr/bin/env bash
# Removes naiveproxy: stops and disables the `naiveproxy` unit, deletes the Caddyfile and what
# install.sh put in (the caddy-naive binary, the unit, /etc/naiveproxy and /var/lib/naiveproxy).
# Prints what it did, one line per step. Safe to run again.
#
# $1: the config file.
set -eo pipefail
config=$1

systemctl disable --now naiveproxy >/dev/null 2>&1 || true
systemctl reset-failed naiveproxy >/dev/null 2>&1 || true
echo "stopped and disabled naiveproxy"
rm -f -- "$config" "$config.tmp"
echo "deleted $config"
rm -f /etc/systemd/system/naiveproxy.service /usr/local/bin/caddy-naive
rm -rf /etc/naiveproxy /var/lib/naiveproxy
systemctl daemon-reload >/dev/null 2>&1 || true
echo "removed naiveproxy"
