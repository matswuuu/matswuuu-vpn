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

install_ubuntu() {
  apt-get update -qq
  apt-get install -y -qq software-properties-common python3-launchpadlib gnupg2 "linux-headers-$(uname -r)"
  add-apt-repository -y ppa:amnezia/ppa
  enable_deb_src
  apt-get update -qq
  apt-get install -y -qq amneziawg iptables
}

install_debian() {
  apt-get update -qq
  apt-get install -y -qq curl ca-certificates gnupg2 "linux-headers-$(uname -r)"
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
  apt-get install -y -qq amneziawg iptables
}

install_fedora() {
  dnf install -y -q dnf-plugins-core
  dnf install -y -q "kernel-devel-$(uname -r)" || echo "kernel-devel-$(uname -r) not found; DKMS may fail" >&2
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
