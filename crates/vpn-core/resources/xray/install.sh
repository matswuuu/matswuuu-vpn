#!/usr/bin/env bash
# Installs curl if a fresh server lacks it, then runs the official XTLS installer for the pinned
# Xray version (vpn-server's `cores::SERVER_CORES` says the same).
set -eo pipefail
VERSION=v26.12.31
if ! command -v curl >/dev/null 2>&1; then
  if command -v apt-get >/dev/null 2>&1; then
    apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq curl ca-certificates
  elif command -v dnf >/dev/null 2>&1; then
    dnf install -y -q curl
  elif command -v yum >/dev/null 2>&1; then
    yum install -y -q curl
  else
    echo "curl is required to install xray" >&2
    exit 1
  fi
fi
# The installer calls `tput setaf` under `set -e`, which fails without a terminal type
# (non-tty ssh leaves TERM unset, and `dumb` has no colors).
curl -fsSL https://github.com/XTLS/Xray-install/raw/main/install-release.sh | TERM=xterm bash -s -- install --version "$VERSION"
