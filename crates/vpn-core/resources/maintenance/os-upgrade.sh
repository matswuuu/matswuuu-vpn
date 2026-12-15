#!/usr/bin/env bash
# Upgrades the operating system's packages: security fixes, new kernels with their headers (DKMS
# modules such as amneziawg are built for them as they come), Amnezia's packages. Installs new
# packages upgrades need (`apt-get upgrade --with-new-pkgs`) but removes none, keeps changed
# config files, and restarts no services beyond what the packages themselves do. Never reboots;
# says when the system wants one. Prints what it did, one line per step.
set -eo pipefail
export DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=l

# Run "$@", trying again for a while if another package manager holds its lock.
retry() {
  local tries=9
  while [ "$tries" -gt 0 ]; do
    "$@" && return 0
    tries=$((tries - 1))
    sleep 30
  done
  "$@"
}

if command -v apt-get >/dev/null 2>&1; then
  lock=(-o DPkg::Lock::Timeout=600)
  retry apt-get "${lock[@]}" update -qq >/dev/null
  count=$(apt-get "${lock[@]}" -s upgrade --with-new-pkgs 2>/dev/null | grep -c '^Inst ' || true)
  if [ "${count:-0}" -gt 0 ]; then
    retry apt-get "${lock[@]}" -y -qq \
      -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold \
      upgrade --with-new-pkgs >/dev/null
    echo "upgraded $count packages"
  fi
elif command -v dnf >/dev/null 2>&1 || command -v yum >/dev/null 2>&1; then
  pm=$(command -v dnf || command -v yum)
  count=$("$pm" -q check-update 2>/dev/null | grep -c -E '^[^[:space:]]+\.[^[:space:]]+[[:space:]]' || true)
  if [ "${count:-0}" -gt 0 ]; then
    retry "$pm" -y -q upgrade >/dev/null
    echo "upgraded $count packages"
  fi
else
  echo "OS packages are not upgraded: no apt-get, dnf or yum"
  exit 0
fi

if [ -f /var/run/reboot-required ]; then
  echo "a reboot is needed to finish upgrading (/var/run/reboot-required)"
elif command -v needs-restarting >/dev/null 2>&1 && ! needs-restarting -r >/dev/null 2>&1; then
  echo "a reboot is needed to finish upgrading (needs-restarting -r)"
fi
