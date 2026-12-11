#!/usr/bin/env bash
# Fetches the cores the app connects with ("Connect"): xray and sing-box, at pinned versions,
# checked against pinned SHA-256 sums, from their GitHub releases (sing-box from
# sing-box-extended, https://github.com/shtorm-7/sing-box-extended, a fork with more protocols
# and transports).
#
#   desktop    crates/vpn-app/binaries/matswuuu-vpn-{xray,sing-box,amneziawg}-<target>[.exe]
#              (Tauri sidecars, installed next to the app's binary); amneziawg is built here
#              from crates/tauri-plugin-vpn-tunnel/amneziawg with Go 1.25+ (no cgo, so for any
#              target). Without Go it is left out (AmneziaWG users then can't connect, and a
#              release build of the app refuses to build), unless REQUIRE_AMNEZIAWG=1.
#   --android  crates/tauri-plugin-vpn-tunnel/android/src/main/jniLibs/<abi>/lib{xray,singbox}.so
#              (executables packaged as native libraries, the only place Android runs them from),
#              and libamneziawg.so, built here from crates/tauri-plugin-vpn-tunnel/amneziawg
#              (amneziawg-go, pinned by its go.sum) with Go 1.25+ and the NDK's clang. Without
#              Go it is left out (AmneziaWG users then can't connect), unless REQUIRE_AMNEZIAWG=1.
#   --ios      crates/tauri-plugin-vpn-tunnel/ios/Frameworks/LibXray.xcframework
#              (xray as a library, for the Packet Tunnel extension)
#
# Downloads are cached in ${XDG_CACHE_HOME:-~/.cache}/matswuuu-vpn/cores.
set -euo pipefail
# shellcheck source=scripts/lib.sh
. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

XRAY_VERSION=26.11.9
SINGBOX_VERSION=1.14.6-extended-2.7.4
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
    sing-box-1.14.6-extended-2.7.4-linux-amd64.tar.gz) echo 8cb4e523029a53caf877a01d5965bb71a2818d3927bb0d59cfb4f6b827963857 ;;
    sing-box-1.14.6-extended-2.7.4-linux-arm64.tar.gz) echo ceda488f6c668554b44ad0beeef22425d88436e9dba0bea634fc995153fdcbae ;;
    sing-box-1.14.6-extended-2.7.4-darwin-amd64.tar.gz) echo 2d924ba71c65a93568707cadd747157a5e1e4474dcdf7e5257dafcfad06d85df ;;
    sing-box-1.14.6-extended-2.7.4-darwin-arm64.tar.gz) echo 7a76026369818a580828567dec55ba6131c39e3dec203abe7630d8a1b9e562f8 ;;
    sing-box-1.14.6-extended-2.7.4-windows-amd64.zip) echo 1b9d0420913d4606fdf941e1402f5fcf3d677cff5b7beca5be514788ba6eb8ca ;;
    sing-box-1.14.6-extended-2.7.4-windows-arm64.zip) echo ba61755e087f6d4f82aac26f7535fbf028a5935996aa0e0732310b03dc32005a ;;
    sing-box-1.14.6-extended-2.7.4-android-arm64.tar.gz) echo 6d7b11000bc3ce64d79c5400c82b04547cb1ea7d1702dd27ca3d078a0c9a7162 ;;
    sing-box-1.14.6-extended-2.7.4-android-amd64.tar.gz) echo c079f9166f7afdb0ad27f8144fe4252b5d8288483249757560ead40e4e8e30a2 ;;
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
  --android         the Android cores (arm64-v8a, x86_64); AmneziaWG is built with Go and
                    the NDK (NDK_HOME, default: newest under \$ANDROID_HOME/ndk)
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
    "https://github.com/shtorm-7/sing-box-extended/releases/download/v$SINGBOX_VERSION/sing-box-$SINGBOX_VERSION-$1"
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

# amneziawg_desktop GOOS/GOARCH DEST: the desktop AmneziaWG program (a userspace tunnel
# served as SOCKS5), a static binary; left out without Go.
amneziawg_desktop() {
  local platform="$1" dest="$2" src="$root/crates/tauri-plugin-vpn-tunnel/amneziawg"
  if ! command -v go >/dev/null; then
    [[ -z "${REQUIRE_AMNEZIAWG:-}" ]] || die "building AmneziaWG needs Go 1.25+"
    echo "warning: no Go 1.25+: $dest left out, AmneziaWG users won't connect" >&2
    rm -f "$dest"
    return
  fi
  mkdir -p "$(dirname "$dest")"
  (cd "$src" && CGO_ENABLED=0 GOOS="${platform%/*}" GOARCH="${platform#*/}" \
    go build -trimpath -buildvcs=false -ldflags='-s -w -buildid=' -o "$dest.part" .) \
    || die "building AmneziaWG for $platform failed"
  mv "$dest.part" "$dest"
  echo "  $dest" >&2
}

desktop() {
  local target="$1" bin="$root/crates/vpn-app/binaries" xray singbox go exe=""
  case "$target" in
    x86_64-unknown-linux-*) xray=Xray-linux-64.zip singbox=linux-amd64 go=linux/amd64 ;;
    aarch64-unknown-linux-*) xray=Xray-linux-arm64-v8a.zip singbox=linux-arm64 go=linux/arm64 ;;
    x86_64-apple-darwin) xray=Xray-macos-64.zip singbox=darwin-amd64 go=darwin/amd64 ;;
    aarch64-apple-darwin) xray=Xray-macos-arm64-v8a.zip singbox=darwin-arm64 go=darwin/arm64 ;;
    x86_64-pc-windows-*) xray=Xray-windows-64.zip singbox=windows-amd64 go=windows/amd64 exe=.exe ;;
    aarch64-pc-windows-*) xray=Xray-windows-arm64-v8a.zip singbox=windows-arm64 go=windows/arm64 exe=.exe ;;
    universal-apple-darwin)
      command -v lipo >/dev/null || die "universal-apple-darwin needs lipo (macOS)"
      desktop x86_64-apple-darwin
      desktop aarch64-apple-darwin
      for core in xray sing-box amneziawg; do
        local out="$bin/matswuuu-vpn-$core-universal-apple-darwin"
        local x86="$bin/matswuuu-vpn-$core-x86_64-apple-darwin" arm="$bin/matswuuu-vpn-$core-aarch64-apple-darwin"
        if [[ ! -f "$x86" || ! -f "$arm" ]]; then
          rm -f "$out" # amneziawg without Go
          continue
        fi
        lipo -create -output "$out" "$x86" "$arm"
        echo "  $out" >&2
      done
      return ;;
    *) die "no cores for target $target" ;;
  esac
  echo "desktop cores for $target:" >&2
  xray_core "$xray" "$bin/matswuuu-vpn-xray-$target$exe" "$exe"
  singbox_core "$singbox" "$bin/matswuuu-vpn-sing-box-$target$exe"
  amneziawg_desktop "$go" "$bin/matswuuu-vpn-amneziawg-$target$exe"
}

# (bash < 4.4 calls an empty "${targets[@]}" unbound under set -u)
for target in ${targets[@]+"${targets[@]}"}; do
  desktop "$target"
done

# amneziawg_android JNI: libamneziawg.so for each ABI, a PIE executable linked against
# Android's libc by the NDK's clang (Go can't link android/amd64 by itself).
amneziawg_android() {
  local jni="$1" src="$root/crates/tauri-plugin-vpn-tunnel/amneziawg"
  if ! command -v go >/dev/null; then
    [[ -z "${REQUIRE_AMNEZIAWG:-}" ]] || die "building AmneziaWG for Android needs Go 1.25+"
    echo "warning: no Go 1.25+: libamneziawg.so left out, AmneziaWG users won't connect" >&2
    rm -f "$jni"/*/libamneziawg.so
    return
  fi
  local ndk="${NDK_HOME:-${ANDROID_NDK_HOME:-}}"
  if [[ -z "$ndk" ]]; then
    local newest
    newest="$(ls -1 "$(android_sdk)/ndk" 2>/dev/null | sort -V | tail -1)"
    [[ -n "$newest" ]] || die "building AmneziaWG for Android needs the NDK (set NDK_HOME)"
    ndk="$(android_sdk)/ndk/$newest"
  fi
  local host
  case "$(uname -s)" in
    Linux) host=linux-x86_64 ;;
    Darwin) host=darwin-x86_64 ;; # also on Apple silicon
    *) die "building AmneziaWG for Android is only set up on Linux and macOS" ;;
  esac
  local bin="$ndk/toolchains/llvm/prebuilt/$host/bin" abi goarch clang
  # The app's minSdk: 26.
  for abi in arm64-v8a:arm64:aarch64 x86_64:amd64:x86_64; do
    IFS=: read -r abi goarch clang <<<"$abi"
    clang="$bin/$clang-linux-android26-clang"
    [[ -x "$clang" ]] || die "no $clang (NDK at $ndk)"
    mkdir -p "$jni/$abi"
    (cd "$src" && CGO_ENABLED=1 GOOS=android GOARCH="$goarch" CC="$clang" \
      go build -trimpath -buildvcs=false -ldflags='-s -w -buildid=' -o "$jni/$abi/libamneziawg.so" .) \
      || die "building AmneziaWG for $abi failed"
    echo "  $jni/$abi/libamneziawg.so" >&2
  done
}

if ((android)); then
  jni="$root/crates/tauri-plugin-vpn-tunnel/android/src/main/jniLibs"
  echo "Android cores:" >&2
  xray_core Xray-android-arm64-v8a.zip "$jni/arm64-v8a/libxray.so"
  singbox_core android-arm64 "$jni/arm64-v8a/libsingbox.so"
  xray_core Xray-android-amd64.zip "$jni/x86_64/libxray.so"
  singbox_core android-amd64 "$jni/x86_64/libsingbox.so"
  amneziawg_android "$jni"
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
