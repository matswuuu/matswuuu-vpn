#!/usr/bin/env bash
# Installs AmneziaWG (the DKMS kernel module plus the awg / awg-quick tools and the
# awg-quick@ systemd unit) from Amnezia's packages, and iptables for the NAT rules.
# Follows https://github.com/amnezia-vpn/amneziawg-linux-kernel-module#installation.
set -eo pipefail
export DEBIAN_FRONTEND=noninteractive
# Signing key of ppa:amnezia/ppa.
PPA_KEY=75C9DD72C799870E310542E24166F2C257290828

# The DKMS build needs the kernel's source package, so APT needs source repositories.
enable_deb_src() {
  for f in /etc/apt/sources.list.d/*.sources; do
    [ -f "$f" ] && sed -i 's/^Types: deb$/Types: deb deb-src/' "$f"
  done
  if [ -f /etc/apt/sources.list ] && ! grep -q '^deb-src ' /etc/apt/sources.list; then
    sed -n 's/^deb /deb-src /p' /etc/apt/sources.list > /tmp/amneziawg-deb-src.list
    cat /tmp/amneziawg-deb-src.list >> /etc/apt/sources.list
    rm -f /tmp/amneziawg-deb-src.list
  fi
}

# The kernel headers DKMS needs: the running kernel's, to build the module now, and the
# metapackage of each installed linux-image-<flavour> metapackage (linux-headers-cloud-amd64 for
# linux-image-cloud-amd64, ...). Those follow kernel upgrades, so DKMS builds the module for each
# new kernel as it is installed; with only the running kernel's headers, the next reboot into an
# upgraded kernel leaves AmneziaWG without its module. Needs `apt-get update` first.
kernel_headers() {
  local pkgs flavour
  pkgs="linux-headers-$(uname -r)"
  for flavour in $(dpkg-query -W -f='${db:Status-Abbrev} ${Package}\n' 'linux-image-*' 2>/dev/null |
    awk '$1 == "ii" { print $2 }' | sed -n 's/^linux-image-\([a-z][a-z0-9.+-]*\)$/\1/p' |
    grep -v -E '^(unsigned|extra|uc)-'); do
    if apt-cache show "linux-headers-$flavour" >/dev/null 2>&1; then
      pkgs="$pkgs linux-headers-$flavour"
    fi
  done
  echo "$pkgs"
}

# amneziawg-tools release built when APT can't install the package.
TOOLS_VERSION=v3.1.20260812

# Builds awg, awg-quick and the awg-quick@ unit from the upstream release.
install_tools_from_source() {
  echo "amneziawg-tools can't be installed from the package repository; building $TOOLS_VERSION from source" >&2
  apt-get install -y -qq --no-install-recommends build-essential pkg-config curl ca-certificates
  local dir
  dir=$(mktemp -d)
  curl -fsSL "https://github.com/amnezia-vpn/amneziawg-tools/archive/refs/tags/$TOOLS_VERSION.tar.gz" \
    | tar -xz -C "$dir" --strip-components=1
  make -C "$dir/src" -j"$(nproc)"
  make -C "$dir/src" install WITH_WGQUICK=yes WITH_SYSTEMDUNITS=yes WITH_BASHCOMPLETION=yes
  rm -rf "$dir"
  systemctl daemon-reload 2>/dev/null || true
}

# Installs the module and the tools separately. The amneziawg metapackage pulls in
# amneziawg-tools, which isn't always published for the host's architecture. For example,
# the PPA's amd64v3 index for Ubuntu 26.04 only lists the arch-independent packages.
install_apt_packages() {
  apt-get install -y -qq amneziawg-dkms iptables
  if ! apt-get install -y -qq amneziawg-tools; then
    install_tools_from_source
  fi
}

install_ubuntu() {
  apt-get update -qq
  # shellcheck disable=SC2046 # one word per package
  apt-get install -y -qq software-properties-common python3-launchpadlib gnupg2 $(kernel_headers)
  add-apt-repository -y ppa:amnezia/ppa
  enable_deb_src
  apt-get update -qq
  install_apt_packages
}

install_debian() {
  apt-get update -qq
  # shellcheck disable=SC2046 # one word per package
  apt-get install -y -qq curl ca-certificates gnupg2 $(kernel_headers)
  install -d -m 0755 /etc/apt/keyrings
  curl -fsSL "https://keyserver.ubuntu.com/pks/lookup?op=get&search=0x$PPA_KEY" \
    | gpg --dearmor --yes -o /etc/apt/keyrings/amnezia.gpg
  if ! gpg --show-keys --with-colons /etc/apt/keyrings/amnezia.gpg | grep -q "^fpr:::::::::$PPA_KEY:"; then
    echo "downloaded Amnezia PPA key does not have fingerprint $PPA_KEY" >&2
    rm -f /etc/apt/keyrings/amnezia.gpg
    exit 1
  fi
  local repo="https://ppa.launchpadcontent.net/amnezia/ppa/ubuntu focal main"
  printf 'deb [signed-by=/etc/apt/keyrings/amnezia.gpg] %s\ndeb-src [signed-by=/etc/apt/keyrings/amnezia.gpg] %s\n' \
    "$repo" "$repo" > /etc/apt/sources.list.d/amnezia.list
  enable_deb_src
  apt-get update -qq
  install_apt_packages
}

install_fedora() {
  dnf install -y -q dnf-plugins-core
  dnf install -y -q "kernel-devel-$(uname -r)" || echo "kernel-devel-$(uname -r) not found; DKMS may fail" >&2
  # Follows kernel upgrades, so DKMS builds the module for each new kernel.
  dnf install -y -q kernel-devel || true
  dnf copr enable -y amneziavpn/amneziawg
  dnf install -y -q amneziawg-dkms amneziawg-tools iptables
}

if ! command -v awg >/dev/null 2>&1 || ! command -v awg-quick >/dev/null 2>&1; then
  . /etc/os-release
  case " $ID ${ID_LIKE:-} " in
    *" ubuntu "*) install_ubuntu ;;
    *" debian "*) install_debian ;;
    *" fedora "* | *" rhel "* | *" centos "*) install_fedora ;;
    *)
      echo "don't know how to install AmneziaWG on $ID; install amneziawg-tools and the amneziawg module by hand" >&2
      exit 1
      ;;
  esac
fi

if ! modprobe amneziawg; then
  echo "the amneziawg kernel module is not available for kernel $(uname -r); it may need a reboot into the latest kernel, or the kernel headers / source" >&2
  exit 1
fi
