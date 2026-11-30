#!/usr/bin/env bash
# Installs curl if a fresh server lacks it, then runs the official sing-box installer, which
# installs the deb/rpm/apk/pacman package (with its systemd unit).
set -eo pipefail
if ! command -v curl >/dev/null 2>&1; then
  if command -v apt-get >/dev/null 2>&1; then
    apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq curl ca-certificates
  elif command -v dnf >/dev/null 2>&1; then
    dnf install -y -q curl
  elif command -v yum >/dev/null 2>&1; then
    yum install -y -q curl
  else
    echo "curl is required to install sing-box" >&2
    exit 1
  fi
fi
curl -fsSL https://sing-box.app/install.sh | sh
