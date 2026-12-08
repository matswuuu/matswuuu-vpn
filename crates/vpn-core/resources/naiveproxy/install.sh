#!/usr/bin/env bash
# Installs the NaiveProxy server: Caddy with klzgrad's forwardproxy plugin
# (https://github.com/klzgrad/forwardproxy), at a pinned version from its GitHub release,
# checked against the pinned SHA-256 sum, as /usr/local/bin/caddy-naive (not `caddy`, which a
# server may run for its own sites), with the `naiveproxy` systemd unit. /etc/naiveproxy and
# /var/lib/naiveproxy (Caddy's certificates) are kept.
set -eo pipefail
VERSION=v2.11.7-naive2
ASSET=caddy-forwardproxy-naive.tar.xz

# The release only has a linux/amd64 build.
case "$(uname -m)" in
  x86_64 | amd64) sha=c273dc07dd79c5919f97639cbdcb559d40ce90475dbd8aac80641b0a8c8065ff ;;
  *)
    echo "the NaiveProxy server is only available for x86_64: the prebuilt Caddy is linux/amd64" >&2
    exit 1
    ;;
esac

if ! command -v curl >/dev/null 2>&1; then
  if command -v apt-get >/dev/null 2>&1; then
    apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq curl ca-certificates
  elif command -v dnf >/dev/null 2>&1; then
    dnf install -y -q curl
  elif command -v yum >/dev/null 2>&1; then
    yum install -y -q curl
  else
    echo "curl is required to install NaiveProxy" >&2
    exit 1
  fi
fi

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
curl -fsSL --retry 3 --proto '=https' -o "$tmp/$ASSET" \
  "https://github.com/klzgrad/forwardproxy/releases/download/$VERSION/$ASSET"
got=$(sha256sum "$tmp/$ASSET" | cut -d' ' -f1)
if [ "$got" != "$sha" ]; then
  echo "$ASSET: SHA-256 is $got, expected $sha" >&2
  exit 1
fi
tar -xJf "$tmp/$ASSET" -C "$tmp" caddy-forwardproxy-naive/caddy

install -m 755 "$tmp/caddy-forwardproxy-naive/caddy" /usr/local/bin/caddy-naive.new
mv -f /usr/local/bin/caddy-naive.new /usr/local/bin/caddy-naive
mkdir -p /etc/naiveproxy /var/lib/naiveproxy

# Caddy reads its certificates and config state from XDG_DATA_HOME and XDG_CONFIG_HOME.
cat >/etc/systemd/system/naiveproxy.service <<'EOF'
[Unit]
Description=NaiveProxy server (Caddy with forwardproxy)
Documentation=https://github.com/klzgrad/naiveproxy
After=network.target nss-lookup.target network-online.target

[Service]
Environment=XDG_DATA_HOME=/var/lib/naiveproxy
Environment=XDG_CONFIG_HOME=/var/lib/naiveproxy
ExecStart=/usr/local/bin/caddy-naive run --config /etc/naiveproxy/Caddyfile --adapter caddyfile
Restart=on-failure
RestartSec=10s
LimitNOFILE=infinity
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE

[Install]
WantedBy=multi-user.target
EOF
systemctl daemon-reload
