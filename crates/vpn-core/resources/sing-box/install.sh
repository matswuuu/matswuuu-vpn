#!/usr/bin/env bash
# Installs sing-box-extended (https://github.com/shtorm-7/sing-box-extended), a sing-box fork,
# from its GitHub release at a pinned version, checked against pinned SHA-256 sums: the binary
# as /usr/bin/sing-box and the `sing-box` and `sing-box@` systemd units the official packages
# ship. A sing-box package already there (the official installer's or the distro's) is removed
# first; /etc/sing-box is kept, and units that ran or were enabled run and are enabled again.
set -eo pipefail
VERSION=1.14.10-extended-2.7.6

case "$(uname -m)" in
  x86_64 | amd64) arch=amd64 sha=e3cb2e82a801ba95e293fab8437af7ee549bbed67cea91e89e8310ae6079e3b3 ;;
  aarch64 | arm64) arch=arm64 sha=f87f39da5377e2311726f78dd66cc3825028c4e4c66f116e311d65731b636d29 ;;
  armv7* | armv8l) arch=armv7 sha=2781f9140da31f83957424d9ecbaf380c58e0c4067b8e4ef8d29ac9174740954 ;;
  i?86) arch=386 sha=e4cf52928de657c5096668467be98cbc4089083c37fc7382f9a6948a96792149 ;;
  *)
    echo "sing-box-extended has no build for $(uname -m)" >&2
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
    echo "curl is required to install sing-box" >&2
    exit 1
  fi
fi

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
name="sing-box-$VERSION-linux-$arch"
curl -fsSL --retry 3 --proto '=https' -o "$tmp/$name.tar.gz" \
  "https://github.com/shtorm-7/sing-box-extended/releases/download/v$VERSION/$name.tar.gz"
got=$(sha256sum "$tmp/$name.tar.gz" | cut -d' ' -f1)
if [ "$got" != "$sha" ]; then
  echo "$name.tar.gz: SHA-256 is $got, expected $sha" >&2
  exit 1
fi
tar -xzf "$tmp/$name.tar.gz" -C "$tmp" "$name/sing-box"

# sing-box units that run now, to start again once the binary is replaced.
active=$(systemctl list-units --plain --no-legend --state=active,activating,reloading -- \
  'sing-box.service' 'sing-box@*.service' 2>/dev/null | awk '{ print $1 }')

# A packaged sing-box (official or distro): removing it may stop its units and move changed
# configs aside (rpm's .rpmsave), so /etc/sing-box is put back as it was afterwards.
packaged=
if command -v dpkg-query >/dev/null 2>&1 && dpkg-query -W -f='${Status}' sing-box 2>/dev/null | grep -q 'install ok'; then
  packaged=dpkg
elif command -v rpm >/dev/null 2>&1 && rpm -q sing-box >/dev/null 2>&1; then
  packaged=rpm
elif command -v apk >/dev/null 2>&1 && apk info -e sing-box >/dev/null 2>&1; then
  packaged=apk
elif command -v pacman >/dev/null 2>&1 && pacman -Q sing-box >/dev/null 2>&1; then
  packaged=pacman
fi
if [ -n "$packaged" ]; then
  [ -d /etc/sing-box ] && cp -a /etc/sing-box "$tmp/etc-sing-box"
  case "$packaged" in
    dpkg) DEBIAN_FRONTEND=noninteractive apt-get remove -y -qq sing-box >/dev/null ;;
    rpm) if command -v dnf >/dev/null 2>&1; then dnf remove -y -q sing-box; else yum remove -y -q sing-box; fi ;;
    apk) apk del -q sing-box ;;
    pacman) pacman -R --noconfirm sing-box >/dev/null ;;
  esac
  if [ -d "$tmp/etc-sing-box" ]; then
    mkdir -p /etc/sing-box
    cp -a "$tmp/etc-sing-box/." /etc/sing-box/
    rm -f /etc/sing-box/*.rpmsave
  fi
fi

install -m 755 "$tmp/$name/sing-box" /usr/bin/sing-box.new
mv -f /usr/bin/sing-box.new /usr/bin/sing-box
mkdir -p /etc/sing-box
# The `sing-box@` unit runs as this user, as in the official packages.
if ! id sing-box >/dev/null 2>&1; then
  nologin=$(command -v nologin || echo /bin/false)
  useradd --system --no-create-home --home-dir /var/lib/sing-box --shell "$nologin" sing-box 2>/dev/null ||
    adduser -S -D -H -h /var/lib/sing-box -s "$nologin" sing-box
fi

# The official packages' units (release/config/ in sing-box).
cat >/etc/systemd/system/sing-box.service <<'EOF'
[Unit]
Description=sing-box service
Documentation=https://sing-box.sagernet.org
After=network.target nss-lookup.target network-online.target

[Service]
StateDirectory=sing-box
ExecStart=/usr/bin/sing-box -D /var/lib/sing-box -C /etc/sing-box run
ExecReload=/bin/kill -HUP $MAINPID
Restart=on-failure
RestartSec=10s
LimitNOFILE=infinity

[Install]
WantedBy=multi-user.target
EOF
cat >/etc/systemd/system/sing-box@.service <<'EOF'
[Unit]
Description=sing-box service
Documentation=https://sing-box.sagernet.org
After=network.target nss-lookup.target network-online.target

[Service]
User=sing-box
StateDirectory=sing-box-%i
CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_RAW CAP_NET_BIND_SERVICE CAP_SYS_PTRACE CAP_DAC_READ_SEARCH
AmbientCapabilities=CAP_NET_ADMIN CAP_NET_RAW CAP_NET_BIND_SERVICE CAP_SYS_PTRACE CAP_DAC_READ_SEARCH
ExecStart=/usr/bin/sing-box -D /var/lib/sing-box-%i -c /etc/sing-box/%i.json run
ExecReload=/bin/kill -HUP $MAINPID
Restart=on-failure
RestartSec=10s
LimitNOFILE=infinity

[Install]
WantedBy=multi-user.target
EOF

# Units enabled while the package was there: their links pointed into the package and dangle now.
for link in /etc/systemd/system/*.wants/sing-box.service /etc/systemd/system/*.wants/sing-box@*.service; do
  if [ -L "$link" ] && [ ! -e "$link" ]; then
    unit=$(basename "$link" | sed 's/@.*\.service$/@.service/')
    ln -sfn "/etc/systemd/system/$unit" "$link"
  fi
done
systemctl daemon-reload
for unit in $active; do
  systemctl restart "$unit" || true
done
