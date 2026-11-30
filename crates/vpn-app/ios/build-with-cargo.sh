#!/usr/bin/env bash
# Called by Xcode (see project.yml): builds the Rust binary `$1` for every architecture Xcode
# asks for and puts the combined executable where Xcode expects the app's executable.
set -euo pipefail

bin="$1"
shift
# Xcode runs scripts with a minimal PATH.
export PATH="$HOME/.cargo/bin:/usr/local/bin:/opt/homebrew/bin:/usr/bin:/bin:/usr/sbin:/sbin:$PATH"

if [[ "${CONFIGURATION:-Debug}" == "Debug" ]]; then
    profile=debug
    release_flag=()
else
    profile=release
    release_flag=(--release)
    # Keep debug info so Xcode can produce a dSYM for the archive.
    export CARGO_PROFILE_RELEASE_DEBUG="${CARGO_PROFILE_RELEASE_DEBUG:-1}"
fi
export CARGO_TARGET_DIR="$DERIVED_FILE_DIR/cargo"

simulator=0
[[ "${LLVM_TARGET_TRIPLE_SUFFIX:-}" == "-simulator" ]] && simulator=1

outputs=()
for arch in $ARCHS; do
    case "$arch" in
        arm64) if [[ $simulator == 1 ]]; then target=aarch64-apple-ios-sim; else target=aarch64-apple-ios; fi ;;
        x86_64) target=x86_64-apple-ios ;;
        *) echo "unsupported architecture $arch" >&2; exit 1 ;;
    esac
    # (macOS bash 3.2 treats an empty array as unset under `set -u`, hence the `+` form.)
    cargo build ${release_flag[@]+"${release_flag[@]}"} -p vpn-app --target "$target" --bin "$bin" "$@"
    outputs+=("$CARGO_TARGET_DIR/$target/$profile/$bin")
done

lipo -create -output "$TARGET_BUILD_DIR/$EXECUTABLE_PATH" "${outputs[@]}"

if [[ -n "${DWARF_DSYM_FOLDER_PATH:-}" && -n "${DWARF_DSYM_FILE_NAME:-}" ]]; then
    mkdir -p "$DWARF_DSYM_FOLDER_PATH"
    dsymutil "$TARGET_BUILD_DIR/$EXECUTABLE_PATH" -o "$DWARF_DSYM_FOLDER_PATH/$DWARF_DSYM_FILE_NAME"
fi

# The executable was replaced after Xcode's signing step: sign it again for devices.
if [[ $simulator == 0 && "${CODE_SIGNING_ALLOWED:-YES}" != "NO" && -n "${EXPANDED_CODE_SIGN_IDENTITY:-}" ]]; then
    entitlements="${TARGET_TEMP_DIR}/${PRODUCT_NAME}.app.xcent"
    args=(--force --sign "$EXPANDED_CODE_SIGN_IDENTITY")
    [[ -s "$entitlements" ]] && args+=(--entitlements "$entitlements")
    codesign "${args[@]}" "$TARGET_BUILD_DIR/$EXECUTABLE_PATH"
fi
