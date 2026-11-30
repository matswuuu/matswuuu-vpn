#!/usr/bin/env bash
# Sets up the split-tunnel relay chain:
#
#   client -(xray)-> A: xray -(socks5)-> A: sing-box -+-> direct (Russian sites)
#                                                     +-(socks5)-> A: xray@relay -(xray)-> B: xray -> dest
#
# The client link is VLESS + REALITY + XHTTP. The A -> B link is VLESS over mKCP (UDP), because
# paths out of Russia often freeze TCP connections after a few KB. See "Example: split
# tunneling through a relay chain" in README.md.
set -euo pipefail
# shellcheck source=scripts/lib.sh
. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

usage() {
  cat <<EOF
Usage: $(basename "$0") [options] SERVER_A SERVER_B

SERVER_A, SERVER_B: SSH destinations (user@host or an ssh config alias).

Options:
  --sudo             run remote commands with sudo -n (non-root SSH users)
  --skip-install     only (re)apply the connectors, e.g. after reinstalling a config
  -n, --dry-run      print the commands instead of running them
  -h, --help         show this help

Environment:
  MATSWUUU_VPN        matswuuu-vpn binary (default: matswuuu-vpn from PATH)
EOF
}

# Every error here is a usage error: unlike lib.sh's die, points to --help and exits 2.
die() {
  echo "error: $*" >&2
  echo "run with --help for usage" >&2
  exit 2
}

sudo=() skip_install=false dry_run=false servers=()
while (($#)); do
  case "$1" in
    --sudo) sudo=(--sudo); shift ;;
    --skip-install) skip_install=true; shift ;;
    -n | --dry-run) dry_run=true; shift ;;
    -h | --help) usage; exit 0 ;;
    -*) die "unknown option $1" ;;
    *) servers+=("$1"); shift ;;
  esac
done
((${#servers[@]} == 2)) || die "expected SERVER_A and SERVER_B"
a=${servers[0]} b=${servers[1]}
[[ $a != "$b" ]] || die "SERVER_A and SERVER_B must be different servers"

vm=${MATSWUUU_VPN:-matswuuu-vpn}
configs="$root/configs"
remote_sudo=()
((${#sudo[@]})) && remote_sudo=(--remote-sudo)

run() {
  printf '+'
  printf ' %q' "$@"
  printf '\n'
  "$dry_run" || "$@"
}

on() { # on SERVER matswuuu-vpn-args...
  local server=$1
  shift
  run "$vm" --ssh "$server" "${sudo[@]}" "$@"
}

if ! "$skip_install"; then
  # B only takes traffic from A through the vless-kcp connector (UDP port 8444), so it needs no
  # public inbound of its own; port 443 stays free for whatever else runs there.
  echo "== server B: xray (no public inbound)"
  on "$b" xray install --settings "$configs/xray/relay.json"

  echo "== server A: inbound xray, outbound xray (instance relay), sing-box"
  on "$a" xray install --settings "$configs/xray/vless-reality-xhttp.json"
  on "$a" xray --instance relay install --settings "$configs/xray/relay.json"
  on "$a" sing-box install --settings "$configs/sing-box/split-ru.json"
fi

echo "== bind inbound xray -> sing-box (socks5, 127.0.0.1:10801)"
run "$vm" connector install --type socks5 --settings "$configs/connectors/socks5-local.json" \
  --server-a "$a" --server-b "$a" --protocol-b sing-box "${remote_sudo[@]}"

echo "== bind sing-box -> outbound xray (socks5, 127.0.0.1:10802)"
run "$vm" connector install --type socks5 --settings "$configs/connectors/socks5-relay.json" \
  --server-a "$a" --protocol-a sing-box --server-b "$a" --instance-b relay "${remote_sudo[@]}"

echo "== bind outbound xray on A -> xray on B (VLESS over mKCP, UDP port 8444 on B)"
run "$vm" connector install --type vless-kcp --settings "$configs/connectors/vless-kcp-chain.json" \
  --server-a "$a" --instance-a relay --server-b "$b" "${remote_sudo[@]}"

echo "done. Open TCP port 443 on A and UDP port 8444 on B."
echo "Add clients with: $vm --ssh $a ${sudo[*]:+${sudo[*]} }xray add-user NAME"
