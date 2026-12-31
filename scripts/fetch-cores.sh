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

XRAY_VERSION=26.12.31
SINGBOX_VERSION=1.14.10-extended-2.7.6
LIBXRAY_VERSION=26.12.22

# SHA-256 of every release asset used (GitHub's asset digests). A function, not an
# associative array: macOS ships bash 3.2.
pinned_sha256() {
  case "$1" in
    Xray-linux-64.zip) echo 0bbcb82064445b3bac014f36769a5edb0450572648663980b37348c4ecd2b6dd ;;
    Xray-linux-arm64-v8a.zip) echo 4ec39fc76592cc756f213157852600e2b973721367f84cae63015ddffa8b3b03 ;;
    Xray-macos-64.zip) echo b0867179d26375fbb77849e4e55bcd82a153646eb240d462b78cf5d78ba5ad1d ;;
    Xray-macos-arm64-v8a.zip) echo 02636a54a2ebc5c2783eff93607c038940eb60105a53ecf94e7fc3501d63a069 ;;
    Xray-windows-64.zip) echo 541f954e95784443e84a0fe5fd09d636d139e155273b095cd810adc008bcd4b3 ;;
    Xray-windows-arm64-v8a.zip) echo 79d7a4c270e22d763a8107d1e69b8d1ead834158650285d83c852f936ae5897d ;;
    Xray-android-arm64-v8a.zip) echo cbe31e398a48ea0640705323e47df2a13c56d39f9f1c7447730718bca3675daa ;;
    Xray-android-amd64.zip) echo 810b19dfb77c1950b6c120c4a9a66e8eb7681ee171b641a8425ae51be6e52523 ;;
    sing-box-1.14.10-extended-2.7.6-linux-amd64.tar.gz) echo e3cb2e82a801ba95e293fab8437af7ee549bbed67cea91e89e8310ae6079e3b3 ;;
    sing-box-1.14.10-extended-2.7.6-linux-arm64.tar.gz) echo f87f39da5377e2311726f78dd66cc3825028c4e4c66f116e311d65731b636d29 ;;
    sing-box-1.14.10-extended-2.7.6-darwin-amd64.tar.gz) echo c016304cdbb7acd7f139afe542e83718c1cfaba248d42faed1fe752049982a38 ;;
    sing-box-1.14.10-extended-2.7.6-darwin-arm64.tar.gz) echo 45794afa22407738f9657a032ccdccca7016451fe89f8cd87de73a87e5862728 ;;
    sing-box-1.14.10-extended-2.7.6-windows-amd64.zip) echo 09177788088dae87eee6bd20b6d4a663c14d3c8ff72f9bc18f28536c6b08bb5e ;;
    sing-box-1.14.10-extended-2.7.6-windows-arm64.zip) echo 4b000d4f08756747c7143a1a4845954987a395b9d0f666d2cc13c805a7ac69e6 ;;
    sing-box-1.14.10-extended-2.7.6-android-arm64.tar.gz) echo 96b9b07382b662a095c6d3f500233c87b454a69ed0e5751923170bdf52182825 ;;
    sing-box-1.14.10-extended-2.7.6-android-amd64.tar.gz) echo b7fe3f94eb280f6fefa34ffa6ec1e089ddd270ecec97acda1f176b1996ecec3b ;;
    libxray-apple-cgo.zip) echo ad08b4efd2f47db48256fb65e0efa2d5b70ebfe6072cfc0f5273320d760c5de2 ;;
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
