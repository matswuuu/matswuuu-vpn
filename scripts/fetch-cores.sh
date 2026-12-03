#!/usr/bin/env bash
# Fetches the cores the app connects with ("Connect"): xray and sing-box, at pinned versions,
# checked against pinned SHA-256 sums, from their official GitHub releases.
#
#   desktop    crates/vpn-app/binaries/matswuuu-vpn-{xray,sing-box}-<target>[.exe]
#              (Tauri sidecars, installed next to the app's binary)
#   --android  crates/tauri-plugin-vpn-tunnel/android/src/main/jniLibs/<abi>/lib{xray,singbox}.so
#              (executables packaged as native libraries, the only place Android runs them from)
#   --ios      crates/tauri-plugin-vpn-tunnel/ios/Frameworks/LibXray.xcframework
#              (xray as a library, for the Packet Tunnel extension)
#
# Downloads are cached in ${XDG_CACHE_HOME:-~/.cache}/matswuuu-vpn/cores.
set -euo pipefail
# shellcheck source=scripts/lib.sh
. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

XRAY_VERSION=26.11.9
SINGBOX_VERSION=1.14.6
LIBXRAY_VERSION=26.11.9

# SHA-256 of every release asset used (GitHub's asset digests). A function, not an
# associative array: macOS ships bash 3.2.
pinned_sha256() {
  case "$1" in
    Xray-linux-64.zip) echo b651f7e1d9966ee2c1b1ee1bf8b52c72771824d3065dce96bbc8bcc19ed95f82 ;;
    Xray-linux-arm64-v8a.zip) echo 64ed6858982a7f5eb85d88b811089063bd4f17561f4c8f44e0f1dc8e6f6430be ;;
    Xray-macos-64.zip) echo 488963e676e06f5e48547f9dd38116aaca8de4234959b4272ae8f284e658dfd0 ;;
    Xray-macos-arm64-v8a.zip) echo 233f0c66681cd0726f81a6b2b6ed6a5710869e312047b522e46ed53035bebd26 ;;
    Xray-windows-64.zip) echo 1262522266337b824f07beb8e1375786b437683b3890105469088f8e17e0a69d ;;
    Xray-windows-arm64-v8a.zip) echo 9fdd48ff890e54ffdc37f92df9037c940fe4d4f914755b70cc644b97e9678a83 ;;
    Xray-android-arm64-v8a.zip) echo edcefc25b9b3195b11e18624c8269a969d6aabc39c6298a9a5ab29de15d46f3b ;;
    Xray-android-amd64.zip) echo 48c266cdb9660dade968814e2f91d84e6aff534b7c3762ca3e385fb8aa475bd8 ;;
    sing-box-1.14.6-linux-amd64.tar.gz) echo 273e16c1c7881bee94d71e2e38f5bbb5e14971995fd8dd4e145394bf6d23311b ;;
    sing-box-1.14.6-linux-arm64.tar.gz) echo 7c38264607307de3d2d715f231833b329d84720da4cfd820400ff7ec7ca0d5ea ;;
    sing-box-1.14.6-darwin-amd64.tar.gz) echo 7613bc6d825c402a56fcce8ea00ac3abd31aacfaf85980c071a990e26f6d9c79 ;;
    sing-box-1.14.6-darwin-arm64.tar.gz) echo 86846438c4e4f1ae15dacf3567fe8cedbc33381162d0a474d921755683aa8174 ;;
    sing-box-1.14.6-windows-amd64.zip) echo c298c9c295d320ac838aa284a36121cd6f1450feb6768b56fa4ed59f0d24517b ;;
    sing-box-1.14.6-windows-arm64.zip) echo 1c74feb669e3f1e8d75589739ab4a7f33d8035f48b16ad980ac91078d871a840 ;;
    sing-box-1.14.6-android-arm64.tar.gz) echo 9546a19b387173321b86a165099bed3f8d0f77302c1339e4dfd01e3fed9387f6 ;;
    sing-box-1.14.6-android-amd64.tar.gz) echo 249f9804583c82e26775e020b561363b7fdcb42c2cca11534a80b05743bebb86 ;;
    libxray-apple-cgo.zip) echo 7c58346709f1856782a48d8f9926fb815c8ad1bbaf9e5d9dec4ee0cd1f41ed6f ;;
  esac
}

usage() {
  cat <<EOF
Usage: $(basename "$0") [options]

Without options: the desktop cores for this machine (rustc's host target).

Options:
  --target TARGET   desktop cores for a Rust target: x86_64/aarch64-unknown-linux-gnu,
                    x86_64/aarch64-apple-darwin, universal-apple-darwin (needs lipo),
                    x86_64/aarch64-pc-windows-msvc (repeatable)
  --android         the Android cores (arm64-v8a, x86_64)
  --ios             LibXray.xcframework for the iOS Packet Tunnel extension
  -h, --help        show this help
EOF
}

targets=()
android=0
ios=0
while (($#)); do
  case "$1" in
    --target) need_value "$@"; targets+=("$2"); shift ;;
    --android) android=1 ;;
    --ios) ios=1 ;;
    -h | --help) usage; exit 0 ;;
    *) usage >&2; die "unknown argument: $1" ;;
  esac
  shift
done
if ((${#targets[@]} == 0 && !android && !ios)); then
  host="$(rustc -vV 2>/dev/null | sed -n 's/^host: //p')"
  [[ -n "$host" ]] || die "can't tell this machine's target (no rustc); pass --target"
  targets=("$host")
fi

cache="${XDG_CACHE_HOME:-$HOME/.cache}/matswuuu-vpn/cores"
mkdir -p "$cache"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

sha256() {
  if command -v sha256sum >/dev/null; then sha256sum "$1" | cut -d' ' -f1; else shasum -a 256 "$1" | cut -d' ' -f1; fi
}

# fetch ASSET URL: the asset, downloaded (or cached) and checked; prints its path.
fetch() {
  local name="$1" url="$2" want
  want="$(pinned_sha256 "$1")"
  [[ -n "$want" ]] || die "no checksum pinned for $name"
  local file="$cache/$name"
  if [[ ! -f "$file" ]] || [[ "$(sha256 "$file")" != "$want" ]]; then
    echo "downloading $url" >&2
    curl -fL --retry 3 --proto '=https' -o "$file.part" "$url" || die "download failed: $url"
    mv "$file.part" "$file"
  fi
  local got
  got="$(sha256 "$file")"
  if [[ "$got" != "$want" ]]; then
    rm -f "$file"
    die "$name: SHA-256 is $got, expected $want"
  fi
  echo "$file"
}

# unzip isn't everywhere (Git Bash on Windows); Python is.
# unzip_member ZIP MEMBER: one file out of ZIP, to stdout.
unzip_member() {
  if command -v unzip >/dev/null; then
    unzip -p "$1" "$2"
  else
    "$(command -v python3 || command -v python)" -c \
      'import sys, zipfile; sys.stdout.buffer.write(zipfile.ZipFile(sys.argv[1]).read(sys.argv[2]))' "$1" "$2"
  fi
}
# unzip_all ZIP DIR: everything in ZIP, into DIR.
unzip_all() {
  if command -v unzip >/dev/null; then
    unzip -q "$1" -d "$2"
  else
    "$(command -v python3 || command -v python)" -c \
      'import sys, zipfile; zipfile.ZipFile(sys.argv[1]).extractall(sys.argv[2])' "$1" "$2"
  fi
}

xray_asset() { fetch "$1" "https://github.com/XTLS/Xray-core/releases/download/v$XRAY_VERSION/$1"; }
singbox_asset() {
  fetch "sing-box-$SINGBOX_VERSION-$1" \
    "https://github.com/SagerNet/sing-box/releases/download/v$SINGBOX_VERSION/sing-box-$SINGBOX_VERSION-$1"
}

# install_from ARCHIVE MEMBER DEST: one file out of a .zip or .tar.gz, executable.
install_from() {
  local archive="$1" member="$2" dest="$3"
  mkdir -p "$(dirname "$dest")"
  case "$archive" in
    *.zip) unzip_member "$archive" "$member" >"$dest.part" ;;
    *.tar.gz) tar -xzOf "$archive" "$member" >"$dest.part" ;;
  esac
  [[ -s "$dest.part" ]] || die "$member not found in $archive"
  chmod 755 "$dest.part"
  mv "$dest.part" "$dest"
  echo "  $dest" >&2
}

# xray_core XRAY_ASSET DEST / singbox_core PLATFORM DEST
xray_core() { install_from "$(xray_asset "$1")" "xray${3:-}" "$2"; }
singbox_core() {
  local ext=tar.gz exe=""
  [[ "$1" == windows-* ]] && ext=zip exe=.exe
  install_from "$(singbox_asset "$1.$ext")" "sing-box-$SINGBOX_VERSION-$1/sing-box$exe" "$2"
}

desktop() {
  local target="$1" bin="$root/crates/vpn-app/binaries" xray singbox exe=""
  case "$target" in
    x86_64-unknown-linux-*) xray=Xray-linux-64.zip singbox=linux-amd64 ;;
    aarch64-unknown-linux-*) xray=Xray-linux-arm64-v8a.zip singbox=linux-arm64 ;;
    x86_64-apple-darwin) xray=Xray-macos-64.zip singbox=darwin-amd64 ;;
    aarch64-apple-darwin) xray=Xray-macos-arm64-v8a.zip singbox=darwin-arm64 ;;
    x86_64-pc-windows-*) xray=Xray-windows-64.zip singbox=windows-amd64 exe=.exe ;;
    aarch64-pc-windows-*) xray=Xray-windows-arm64-v8a.zip singbox=windows-arm64 exe=.exe ;;
    universal-apple-darwin)
      command -v lipo >/dev/null || die "universal-apple-darwin needs lipo (macOS)"
      desktop x86_64-apple-darwin
      desktop aarch64-apple-darwin
      for core in xray sing-box; do
        lipo -create -output "$bin/matswuuu-vpn-$core-universal-apple-darwin" \
          "$bin/matswuuu-vpn-$core-x86_64-apple-darwin" "$bin/matswuuu-vpn-$core-aarch64-apple-darwin"
        echo "  $bin/matswuuu-vpn-$core-universal-apple-darwin" >&2
      done
      return ;;
    *) die "no cores for target $target" ;;
  esac
  echo "desktop cores for $target:" >&2
  xray_core "$xray" "$bin/matswuuu-vpn-xray-$target$exe" "$exe"
  singbox_core "$singbox" "$bin/matswuuu-vpn-sing-box-$target$exe"
}

# (bash < 4.4 calls an empty "${targets[@]}" unbound under set -u)
for target in ${targets[@]+"${targets[@]}"}; do
  desktop "$target"
done

if ((android)); then
  jni="$root/crates/tauri-plugin-vpn-tunnel/android/src/main/jniLibs"
  echo "Android cores:" >&2
  xray_core Xray-android-arm64-v8a.zip "$jni/arm64-v8a/libxray.so"
  singbox_core android-arm64 "$jni/arm64-v8a/libsingbox.so"
  xray_core Xray-android-amd64.zip "$jni/x86_64/libxray.so"
  singbox_core android-amd64 "$jni/x86_64/libsingbox.so"
fi

if ((ios)); then
  frameworks="$root/crates/tauri-plugin-vpn-tunnel/ios/Frameworks"
  zip="$(fetch libxray-apple-cgo.zip "https://github.com/XTLS/libXray/releases/download/v$LIBXRAY_VERSION/libxray-apple-cgo.zip")"
  unzip_all "$zip" "$tmp/libxray"
  found="$(find "$tmp/libxray" -type d -name 'LibXray.xcframework' | head -1)"
  [[ -n "$found" ]] || die "no LibXray.xcframework in libxray-apple-cgo.zip"
  mkdir -p "$frameworks"
  rm -rf "$frameworks/LibXray.xcframework"
  cp -R "$found" "$frameworks/"
  echo "iOS: $frameworks/LibXray.xcframework" >&2
fi
