#!/usr/bin/env bash
# Installs the boot check of the amneziawg kernel module: ensure-module.sh (given on stdin) as
# /usr/local/lib/matswuuu-vpn/awg-ensure-module.sh, run by the matswuuu-vpn-awg-module unit
# before every awg-quick@ interface comes up, so a reboot into a kernel the module wasn't built
# for builds it first instead of leaving the interfaces down. Changes nothing when it is in
# place already; prints a line when it installed or updated it.
set -eo pipefail
changed=

# Write stdin to $1 with mode $2, unless it holds that already.
put() {
  local tmp
  tmp=$(mktemp)
  cat >"$tmp"
  if cmp -s "$tmp" "$1"; then
    rm -f "$tmp"
    return
  fi
  mkdir -p "$(dirname "$1")"
  install -m "$2" "$tmp" "$1"
  rm -f "$tmp"
  changed=1
}

put /usr/local/lib/matswuuu-vpn/awg-ensure-module.sh 755
put /etc/systemd/system/matswuuu-vpn-awg-module.service 644 <<'EOF'
# Managed by matswuuu-vpn.
[Unit]
Description=Build and load the amneziawg kernel module for the running kernel
Wants=network-online.target
After=network-online.target systemd-modules-load.service
Before=awg-quick.target

[Service]
Type=oneshot
RemainAfterExit=yes
TimeoutStartSec=20min
ExecStart=/usr/local/lib/matswuuu-vpn/awg-ensure-module.sh --boot

[Install]
WantedBy=multi-user.target
EOF
put /etc/systemd/system/awg-quick@.service.d/matswuuu-vpn-awg-module.conf 644 <<'EOF'
# Managed by matswuuu-vpn: the amneziawg module is built and loaded before the interface comes up.
[Unit]
Wants=matswuuu-vpn-awg-module.service
After=matswuuu-vpn-awg-module.service
EOF

if [ -n "$changed" ]; then
  systemctl daemon-reload
  echo "installed the boot check of the amneziawg module"
fi
systemctl is-enabled --quiet matswuuu-vpn-awg-module.service 2>/dev/null ||
  systemctl enable --quiet matswuuu-vpn-awg-module.service
