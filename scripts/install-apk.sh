#!/usr/bin/env bash
# Builds the APK with scripts/build-apk.sh, installs it on the first connected adb device and
# starts it.
set -euo pipefail
# shellcheck source=scripts/lib.sh
. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

package=dev.matswuuu.vpn

usage() {
  cat <<EOF
Usage: $(basename "$0") [options] [APK]

APK: path to an APK to install instead of building one (default: build with
     scripts/build-apk.sh, then install the newest APK it built)

Options:
  --debug        build and install the debug build
  --no-build     don't run scripts/build-apk.sh, install the newest existing APK
  --no-launch    don't start the app after installing
  -h, --help     show this help

Environment:
  ANDROID_HOME   Android SDK, used to find adb if it's not in PATH (default: ~/Android/Sdk)
  ANDROID_SERIAL device to use instead of the first one
EOF
}

profile=release
launch=1
build=1
apk=
while (($#)); do
  case "$1" in
    --debug) profile=debug ;;
    --no-build) build=0 ;;
    --no-launch) launch=0 ;;
    -h | --help) usage; exit 0 ;;
    -*) usage >&2; die "unknown option: $1" ;;
    *) [[ -z "$apk" ]] || die "only one APK can be given"; apk="$1" ;;
  esac
  shift
done

if [[ -z "$apk" ]]; then
  if ((build)); then
    build_args=()
    [[ "$profile" == debug ]] && build_args+=(--debug)
    "$root/scripts/build-apk.sh" "${build_args[@]}"
    echo
  fi
  apk="$(newest_apk "$profile")"
fi
[[ -n "$apk" && -f "$apk" ]] || die "APK not found (build it with scripts/build-apk.sh$([[ $profile == debug ]] && echo " --debug"))"

if command -v adb >/dev/null; then
  adb=adb
else
  adb="$(android_sdk)/platform-tools/adb"
  [[ -x "$adb" ]] || die "adb not found in PATH or the Android SDK"
fi

serial="${ANDROID_SERIAL:-}"
if [[ -z "$serial" ]]; then
  # `adb devices` prints a header, then "<serial>\t<state>"; skip unauthorized/offline ones.
  serial="$("$adb" devices | awk 'NR > 1 && $2 == "device" { print $1; exit }')"
  [[ -n "$serial" ]] || die "no adb device connected (check USB debugging and 'adb devices')"
fi
model="$("$adb" -s "$serial" shell getprop ro.product.model 2>/dev/null | tr -d '\r' || true)"
echo "Device: $serial${model:+ ($model)}"
echo "APK:    $apk"

if ! out="$("$adb" -s "$serial" install -r "$apk" 2>&1)"; then
  echo "$out" >&2
  if grep -q INSTALL_FAILED_UPDATE_INCOMPATIBLE <<<"$out"; then
    echo "The installed app is signed with a different key. Uninstall it first (this deletes" >&2
    echo "its saved servers): $adb -s $serial uninstall $package" >&2
  fi
  exit 1
fi
echo "$out"

if ((launch)); then
  "$adb" -s "$serial" shell am start -n "$package/.MainActivity" >/dev/null
  echo "Started $package"
fi
