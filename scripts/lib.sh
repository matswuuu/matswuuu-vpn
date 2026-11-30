# shellcheck shell=bash
# Helpers shared by the scripts in this directory. Sourced (not run), after `set -euo pipefail`:
#
#   . "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

# The repository root.
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

# die MESSAGE...: prints "error: MESSAGE" and exits 1.
die() { echo "error: $*" >&2; exit 1; }

# need_value "$@": in an option loop, fails unless the option in $1 is followed by a value.
need_value() { (($# >= 2)) || die "$1 needs a value"; }

# android_sdk: the Android SDK directory (ANDROID_HOME, default ~/Android/Sdk).
android_sdk() { echo "${ANDROID_HOME:-$HOME/Android/Sdk}"; }

# newest_apk PROFILE [FIND_TEST...]: the most recently modified *-PROFILE.apk of the Android
# build (empty if none), among those matching the extra find tests (e.g. -newer FILE).
newest_apk() {
  local profile="$1"
  shift
  find "$root/crates/vpn-app/gen/android/app/build/outputs/apk" -name "*-$profile.apk" "$@" \
    -printf '%T@ %p\n' 2>/dev/null | sort -n | tail -1 | cut -d' ' -f2-
}
