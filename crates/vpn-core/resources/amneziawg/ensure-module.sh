#!/usr/bin/env bash
# Managed by matswuuu-vpn. Keeps the amneziawg kernel module available on this machine:
#
# - the kernel headers metapackages that follow kernel upgrades (linux-headers-cloud-amd64 for
#   linux-image-cloud-amd64, ...), so DKMS builds the module for every new kernel when it is
#   installed, and the running kernel's own headers if its module is missing;
# - a DKMS build for every installed kernel that has headers but no module (a kernel installed
#   without its headers would otherwise come up without AmneziaWG after the next reboot);
# - the module loaded.
#
# Without --boot it then starts the enabled awg-quick@ interfaces that are down. With --boot (the
# matswuuu-vpn-awg-module unit, ordered before awg-quick@) it leaves that to systemd.
#
# Prints one line per thing it did. Fails when the running kernel still has no amneziawg module,
# or an enabled interface doesn't start.
set -uo pipefail
export DEBIAN_FRONTEND=noninteractive
boot=
[ "${1:-}" = --boot ] && boot=1
running=$(uname -r)
status=0

has_module() {
  [ -n "$(find "/lib/modules/$1" -name 'amneziawg.ko*' -print -quit 2>/dev/null)" ]
}
# A kernel that is installed, not just a /lib/modules directory a removed one left behind.
is_installed_kernel() {
  [ -e "/boot/vmlinuz-$1" ] || [ -e "/lib/modules/$1/vmlinuz" ]
}

# ---- kernel headers --------------------------------------------------------------------------
if command -v apt-get >/dev/null 2>&1 && command -v dpkg-query >/dev/null 2>&1; then
  is_deb_installed() {
    dpkg-query -W -f='${db:Status-Abbrev}' "$1" 2>/dev/null | grep -q '^ii'
  }
  # linux-image-<flavour> metapackages (not versioned ones such as linux-image-6.12.1-...).
  flavours=$(dpkg-query -W -f='${db:Status-Abbrev} ${Package}\n' 'linux-image-*' 2>/dev/null |
    awk '$1 == "ii" { print $2 }' | sed -n 's/^linux-image-\([a-z][a-z0-9.+-]*\)$/\1/p' |
    grep -v -E '^(unsigned|extra|uc)-' || true)
  if [ -z "$flavours" ]; then
    # 6.12.121+deb13-cloud-amd64 -> cloud-amd64, 6.8.0-45-generic -> generic
    flavours=$(printf '%s\n' "$running" | sed -E 's/^[0-9][^-]*-([0-9]+-)?//')
  fi
  wanted=
  for flavour in $flavours; do
    wanted="$wanted linux-headers-$flavour"
  done
  if ! has_module "$running" && [ ! -e "/lib/modules/$running/build" ]; then
    wanted="$wanted linux-headers-$running"
  fi
  missing=
  for pkg in $wanted; do
    is_deb_installed "$pkg" || missing="$missing $pkg"
  done
  if [ -n "$missing" ]; then
    apt-get -o DPkg::Lock::Timeout=300 update -qq >/dev/null 2>&1 || true
    for pkg in $missing; do
      if ! apt-cache show "$pkg" >/dev/null 2>&1; then
        echo "$pkg is not in the package repositories" >&2
      elif apt-get -o DPkg::Lock::Timeout=300 install -y -qq "$pkg" >/dev/null; then
        echo "installed $pkg"
      else
        echo "installing $pkg failed" >&2
      fi
    done
  fi
elif command -v dnf >/dev/null 2>&1; then
  for pkg in kernel-devel "kernel-devel-$running"; do
    rpm -q "$pkg" >/dev/null 2>&1 && continue
    if [ "$pkg" != kernel-devel ] && has_module "$running"; then
      continue
    fi
    if dnf install -y -q "$pkg" >/dev/null 2>&1; then
      echo "installed $pkg"
    else
      echo "installing $pkg failed" >&2
    fi
  done
fi

# ---- DKMS builds -----------------------------------------------------------------------------
if command -v dkms >/dev/null 2>&1; then
  for dir in /lib/modules/*/; do
    kernel=$(basename "$dir")
    is_installed_kernel "$kernel" || continue
    has_module "$kernel" && continue
    if [ ! -e "$dir/build" ]; then
      [ "$kernel" = "$running" ] && echo "no kernel headers for $kernel: the amneziawg module can't be built for it" >&2
      continue
    fi
    if dkms autoinstall -k "$kernel" >/dev/null 2>&1 && has_module "$kernel"; then
      echo "built the amneziawg module for kernel $kernel"
    else
      echo "building the amneziawg module for kernel $kernel failed: dkms status amneziawg" >&2
    fi
  done
fi

# ---- the module ------------------------------------------------------------------------------
if ! grep -q '^amneziawg ' /proc/modules 2>/dev/null; then
  if modprobe amneziawg 2>/dev/null; then
    echo "loaded the amneziawg module"
  elif ! command -v amneziawg-go >/dev/null 2>&1; then
    echo "the amneziawg module is not available for the running kernel $running" >&2
    status=1
  fi
fi

# ---- interfaces ------------------------------------------------------------------------------
if [ -z "$boot" ]; then
  units=$(for f in /etc/systemd/system/*.wants/awg-quick@*.service; do
    { [ -e "$f" ] || [ -L "$f" ]; } && basename "$f"
  done | sort -u)
  for unit in $units; do
    systemctl is-active --quiet -- "$unit" && continue
    if systemctl restart -- "$unit" 2>/dev/null; then
      echo "started $unit, which was down"
    else
      echo "$unit is down and does not start: systemctl status $unit" >&2
      status=1
    fi
  done
fi
exit $status
