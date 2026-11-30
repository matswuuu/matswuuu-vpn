#!/usr/bin/env bash
# Builds the Android APK of crates/vpn-app with cargo-apk2 and signs it.
#
# Release builds are signed with a keystore taken from CARGO_APK_RELEASE_KEYSTORE and
# CARGO_APK_RELEASE_KEYSTORE_PASSWORD, or by default from ~/.android/matswuuu-vpn-release.jks
# and the password file ~/.android/matswuuu-vpn-release.pass. Keep that keystore: updates
# signed with a different key won't install over an existing app.
#
# cargo-apk2 runs the SDK's `apksigner` script directly, which fails on systems without
# /bin/bash (NixOS). When that is the only thing that failed, this script signs the APK itself.
set -euo pipefail

usage() {
  cat <<EOF
Usage: $(basename "$0") [options]

Options:
  --debug            dev profile, signed with the debug keystore (default: release)
  --target TRIPLE    Rust target (default: aarch64-linux-android)
  --all-targets      every target in [package.metadata.android] build_targets, in one APK
  -h, --help         show this help

Environment:
  ANDROID_HOME       Android SDK (default: ~/Android/Sdk)
  ANDROID_NDK_ROOT   NDK r25+ (default: newest r25+ under \$ANDROID_HOME/ndk)
  CARGO_APK_RELEASE_KEYSTORE, CARGO_APK_RELEASE_KEYSTORE_PASSWORD
                     release keystore (default: ~/.android/matswuuu-vpn-release.{jks,pass})
EOF
}

die() { echo "error: $*" >&2; exit 1; }

profile=release
targets=(--target aarch64-linux-android)
while (($#)); do
  case "$1" in
    --debug) profile=dev ;;
    --target) (($# >= 2)) || die "--target needs a value"; targets=(--target "$2"); shift ;;
    --all-targets) targets=() ;;
    -h | --help) usage; exit 0 ;;
    *) usage >&2; die "unknown argument: $1" ;;
  esac
  shift
done

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

export ANDROID_HOME="${ANDROID_HOME:-$HOME/Android/Sdk}"
[[ -d "$ANDROID_HOME" ]] || die "Android SDK not found at $ANDROID_HOME (set ANDROID_HOME)"

if [[ -z "${ANDROID_NDK_ROOT:-}" ]]; then
  for dir in $(ls -1 "$ANDROID_HOME/ndk" 2>/dev/null | sort -rV); do
    if ((${dir%%.*} >= 25)); then
      ANDROID_NDK_ROOT="$ANDROID_HOME/ndk/$dir"
      break
    fi
  done
  [[ -n "${ANDROID_NDK_ROOT:-}" ]] || die "no NDK r25+ in $ANDROID_HOME/ndk (set ANDROID_NDK_ROOT)"
fi
export ANDROID_NDK_ROOT

# The same build-tools version cargo-apk2 picks: the newest one.
build_tools="$ANDROID_HOME/build-tools/$(ls -1 "$ANDROID_HOME/build-tools" | sort -V | tail -1)"
[[ -f "$build_tools/apksigner" ]] || die "apksigner not found in $build_tools"

command -v cargo-apk2 >/dev/null || die "cargo-apk2 not installed (cargo install cargo-apk2)"

profile_args=()
if [[ "$profile" == release ]]; then
  profile_args=(--release)
  if [[ -z "${CARGO_APK_RELEASE_KEYSTORE:-}" ]]; then
    export CARGO_APK_RELEASE_KEYSTORE="$HOME/.android/matswuuu-vpn-release.jks"
  fi
  [[ -f "$CARGO_APK_RELEASE_KEYSTORE" ]] || die "release keystore not found: $CARGO_APK_RELEASE_KEYSTORE
create one with:
  keytool -genkeypair -keystore $CARGO_APK_RELEASE_KEYSTORE -storetype PKCS12 \\
    -alias matswuuu-vpn -keyalg RSA -keysize 4096 -validity 10000 -dname 'CN=matswuuu-vpn'"
  if [[ -z "${CARGO_APK_RELEASE_KEYSTORE_PASSWORD:-}" ]]; then
    pass_file="${CARGO_APK_RELEASE_KEYSTORE%.*}.pass"
    [[ -f "$pass_file" ]] || die "set CARGO_APK_RELEASE_KEYSTORE_PASSWORD or create $pass_file"
    CARGO_APK_RELEASE_KEYSTORE_PASSWORD="$(<"$pass_file")"
    export CARGO_APK_RELEASE_KEYSTORE_PASSWORD
  fi
  key_pass="$CARGO_APK_RELEASE_KEYSTORE_PASSWORD"
else
  key_pass=android # cargo-apk2's debug keystore password
fi

echo "SDK: $ANDROID_HOME"
echo "NDK: $ANDROID_NDK_ROOT"

log="$(mktemp)"
trap 'rm -f "$log"' EXIT

cd "$root/crates/vpn-app"
status=0
cargo apk2 build --lib "${targets[@]}" "${profile_args[@]}" 2>&1 | tee "$log" || status=$?

# "Signing `<apk>` with keystore `<keystore>`" is printed right before apksigner runs.
signing_line="$(grep -E '^Signing `.*` with keystore `.*`$' "$log" | tail -1 || true)"
[[ -n "$signing_line" ]] || { ((status)) && exit "$status"; die "no APK was produced"; }
apk="$(sed -E 's/^Signing `(.*)` with keystore `(.*)`$/\1/' <<<"$signing_line")"
keystore="$(sed -E 's/^Signing `(.*)` with keystore `(.*)`$/\2/' <<<"$signing_line")"

if ((status)); then
  echo "cargo-apk2 failed at the signing step; signing with bash $build_tools/apksigner"
  KEY_PASS="$key_pass" bash "$build_tools/apksigner" sign \
    --ks "$keystore" --ks-pass env:KEY_PASS "$apk" 2> >(grep -vE '^(WARNING:|$)' >&2)
fi

bash "$build_tools/apksigner" verify "$apk" 2> >(grep -vE '^(WARNING:|$)' >&2) \
  || die "signature verification failed: $apk"
echo
echo "APK: $apk"
