#!/usr/bin/env bash
# Builds the Android APK of crates/vpn-app (Tauri) and signs release builds.
#
# Release builds are signed with a keystore taken from ANDROID_KEYSTORE and
# ANDROID_KEYSTORE_PASSWORD (CARGO_APK_RELEASE_KEYSTORE / CARGO_APK_RELEASE_KEYSTORE_PASSWORD
# still work), or by default from ~/.android/matswuuu-vpn-release.jks and the password file
# ~/.android/matswuuu-vpn-release.pass. Keep that keystore: updates signed with a different
# key won't install over an existing app.
set -euo pipefail
# shellcheck source=scripts/lib.sh
. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

usage() {
  cat <<EOF
Usage: $(basename "$0") [options]

Options:
  --debug            debug build, signed with the debug keystore (default: release)
  --target TARGET    aarch64, armv7, i686 or x86_64 (default: aarch64)
  --all-targets      every Android target, in one APK
  -h, --help         show this help

Environment:
  ANDROID_HOME       Android SDK (default: ~/Android/Sdk)
  NDK_HOME           NDK (default: newest under \$ANDROID_HOME/ndk)
  ANDROID_KEYSTORE, ANDROID_KEYSTORE_PASSWORD, ANDROID_KEY_ALIAS
                     release keystore (default: ~/.android/matswuuu-vpn-release.{jks,pass},
                     alias matswuuu-vpn)
EOF
}

profile=release
targets=(--target aarch64)
while (($#)); do
  case "$1" in
    --debug) profile=debug ;;
    --target) need_value "$@"; targets=(--target "$2"); shift ;;
    --all-targets) targets=(--target aarch64 armv7 i686 x86_64) ;;
    -h | --help) usage; exit 0 ;;
    *) usage >&2; die "unknown argument: $1" ;;
  esac
  shift
done

app="$root/crates/vpn-app"

ANDROID_HOME="$(android_sdk)"
export ANDROID_HOME
[[ -d "$ANDROID_HOME" ]] || die "Android SDK not found at $ANDROID_HOME (set ANDROID_HOME)"
if [[ -z "${NDK_HOME:-}" ]]; then
  newest="$(ls -1 "$ANDROID_HOME/ndk" 2>/dev/null | sort -V | tail -1)"
  [[ -n "$newest" ]] || die "no NDK in $ANDROID_HOME/ndk (set NDK_HOME)"
  NDK_HOME="$ANDROID_HOME/ndk/$newest"
fi
export NDK_HOME

# node_modules is always needed: the frontend build and the Gradle Rust task
# (gen/android/buildSrc/.../BuildTask.kt runs `npm run -- tauri`) use it.
[[ -d "$app/node_modules" ]] || (cd "$app" && npm ci)
# That npm CLI is a native module built for generic Linux and needs liblzma.so.5, which NixOS
# doesn't have where node's dlopen looks (nix-ld only covers executables, not node's dlopen).
# Expose just that library, from nix-ld's libraries or nixpkgs' xz, through LD_LIBRARY_PATH,
# which Gradle passes on to `npm run -- tauri`.
npm_tauri_works() { (cd "$app" && npx --no-install tauri --version >/dev/null 2>&1); }
if ! npm_tauri_works; then
  lzma=
  IFS=: read -ra nix_ld_dirs <<<"${NIX_LD_LIBRARY_PATH:-}"
  for dir in "${nix_ld_dirs[@]}"; do
    [[ -e "$dir/liblzma.so.5" ]] && { lzma="$dir/liblzma.so.5"; break; }
  done
  if [[ -z "$lzma" ]] && command -v nix >/dev/null; then
    xz="$(nix --extra-experimental-features 'nix-command flakes' build --no-link \
      --print-out-paths nixpkgs#xz.out 2>/dev/null || true)"
    [[ -n "$xz" && -e "$xz/lib/liblzma.so.5" ]] && lzma="$xz/lib/liblzma.so.5"
  fi
  if [[ -n "$lzma" ]]; then
    libs="$root/target/tauri-cli-libs"
    mkdir -p "$libs"
    ln -sfn "$lzma" "$libs/liblzma.so.5"
    export LD_LIBRARY_PATH="$libs${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
  fi
  npm_tauri_works || die "the Tauri CLI from npm doesn't run (Gradle needs it), see:
  (cd $app && npx --no-install tauri --version)"
fi
# The Tauri CLI: `cargo tauri` (e.g. from `nix develop`), else the one from npm.
if cargo tauri --version >/dev/null 2>&1; then
  tauri=(cargo tauri)
else
  tauri=(npx --no-install tauri)
fi

keystore_props="$app/gen/android/keystore.properties"
args=(--apk)
if [[ "$profile" == release ]]; then
  keystore="${ANDROID_KEYSTORE:-${CARGO_APK_RELEASE_KEYSTORE:-$HOME/.android/matswuuu-vpn.jks}}"
  [[ -f "$keystore" ]] || die "release keystore not found: $keystore
create one with:
  keytool -genkeypair -keystore $keystore -storetype PKCS12 \\
    -alias matswuuu-vpn -keyalg RSA -keysize 4096 -validity 10000 -dname 'CN=matswuuu-vpn'"
  password="${ANDROID_KEYSTORE_PASSWORD:-${CARGO_APK_RELEASE_KEYSTORE_PASSWORD:-}}"
  if [[ -z "$password" ]]; then
    pass_file="${keystore%.*}.pass"
    [[ -f "$pass_file" ]] || die "set ANDROID_KEYSTORE_PASSWORD or create $pass_file"
    password="$(<"$pass_file")"
  fi
  # Read by gen/android/app/build.gradle.kts; removed again afterwards.
  trap 'rm -f "$keystore_props"' EXIT
  umask 077
  printf 'storeFile=%s\npassword=%s\nkeyAlias=%s\n' \
    "$keystore" "$password" "${ANDROID_KEY_ALIAS:-matswuuu-vpn}" >"$keystore_props"
else
  args+=(--debug)
fi

echo "SDK: $ANDROID_HOME"
echo "NDK: $NDK_HOME"
# The xray and sing-box cores "Connect" runs, packaged into the APK as native libraries.
"$root/scripts/fetch-cores.sh" --android
cd "$app"
"${tauri[@]}" android build "${args[@]}" "${targets[@]}"

apk="$(newest_apk "$profile" -newer "$app/tauri.conf.json")"
[[ -n "$apk" ]] || die "no APK was produced"
echo
echo "APK: $apk"
