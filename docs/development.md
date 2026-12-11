# Development and tests

## Development

You need Rust, Node.js 20.19+ (or 22.12+), and on Linux the WebKitGTK 4.1, GTK 3,
librsvg and libsoup 3 development packages (Debian/Ubuntu:
`libwebkit2gtk-4.1-dev libgtk-3-dev librsvg2-dev libsoup-3.0-dev libxdo-dev`).
`nix develop` provides all of it, including `cargo tauri`; on NixOS use that
CLI, as the one from npm doesn't run there.

```sh
cd crates/vpn-app
npm ci
npm run tauri dev       # or `cargo tauri dev`: the app with hot reload of the UI
npm run tauri build     # release build and installers, in target/release/bundle
npm run build           # just type-check and build the frontend (into dist/)
```

The frontend lives in `ui/`: `app.tsx` (window, navigation, shared dialogs),
`pages/`, `dialogs/`, `api.ts` (the backend's commands and their types) and
`m3/` (the Material 3 tokens and components; the colors are the M3 baseline
scheme, in light and dark, following the system or *Settings*). Plain `cargo build -p
vpn-app` builds a debug binary that loads the UI from the dev server
(`npm run dev`); release builds through the Tauri CLI embed it. The app icons
in `icons/` are generated from `app-icon.svg` with `npm run tauri icon
app-icon.svg`.

Release builds on Windows have no console window. The installer needs
WebView2, which Windows 10 and 11 include.

## Android

Install the Android SDK, an NDK, Java 17 and the Rust targets
(`rustup target add aarch64-linux-android armv7-linux-androideabi
i686-linux-android x86_64-linux-android`), and set `ANDROID_HOME` and
`NDK_HOME`. The Gradle project is in `crates/vpn-app/gen/android`:

```sh
cd crates/vpn-app
npm run tauri android dev                 # on a connected device or emulator
npm run tauri android build -- --apk      # release APK
```

Or use the scripts, which find the SDK (default `~/Android/Sdk`) and the newest
NDK themselves:

```sh
scripts/build-apk.sh      # release APK for aarch64; --debug, --target, --all-targets
scripts/install-apk.sh    # build, install on the first adb device and start it; --debug, --no-build, --no-launch
```

`build-apk.sh` signs release builds with `ANDROID_KEYSTORE` and
`ANDROID_KEYSTORE_PASSWORD` (alias `ANDROID_KEY_ALIAS`, default `matswuuu-vpn`),
by default `~/.android/matswuuu-vpn-release.jks` with its password in
`~/.android/matswuuu-vpn-release.pass`. It hands them to Gradle in a temporary
`gen/android/keystore.properties`. Keep that keystore: Android refuses updates
signed with a different key. Without `keystore.properties`, Gradle leaves
release APKs unsigned.

The app needs Android 8.0 (API 26) or newer.

## iOS

This needs macOS, Xcode, [XcodeGen](https://github.com/yonaskolb/XcodeGen) and the targets
from `rustup target add aarch64-apple-ios aarch64-apple-ios-sim`:

```sh
cd crates/vpn-app
npm run tauri ios init        # creates the Xcode project in gen/apple
../../scripts/ios-tunnel.sh   # adds the Packet Tunnel extension (for Connect) and LibXray
npm run tauri ios dev         # simulator or device; set your team in Xcode first
npm run tauri ios build
```

Connect needs the Network Extensions capability on both App IDs, the app's
(`dev.matswuuu.vpn`) and the extension's (`dev.matswuuu.vpn.PacketTunnel`), so a paid Apple
developer account; `DEVELOPMENT_TEAM=... scripts/ios-tunnel.sh` sets the team. The iOS part
(`crates/tauri-plugin-vpn-tunnel/ios`, the extension and the script) was written without a
Mac to build it on: expect to fix things the first time.

## Tests

`cargo test -p vpn-app` covers the saved logins, the views built from a
vpn-server snapshot, the forms, the errors that ask the user to trust a key,
the QR codes, the bundled examples and the configs Connect builds. It also runs the
vpn-server client against a real `vpn-server` on localhost: certificate pinning, keys and
permissions. `cargo test -p vpn-app -- --ignored`, with `xray` and `sing-box` in `PATH`,
checks every config Connect builds with both cores, and runs the desktop helper as far as it
gets without root (xray starts, then sing-box can't open the TUN and that is reported).
`cargo test -p vpn-server` tests the API end to end with faked nodes, split routing included.
`cargo test -p vpn-core -- --ignored`, with `sing-box` in `PATH`, also runs `sing-box check`
on the split routing generated for `split-ru-multi.json` (exits of every kind, with and
without resolving), and on that entry with an `amneziawg` connector's tun.
`cargo test -p vpn-core --features russh -- --ignored`, with OpenSSH's `sshd`
and `ssh-keygen` in `PATH`, also starts a throwaway `sshd` as the current user.
It then tests the in-process SSH client against it: host-key checks, command
quoting, exit codes, large stdin, and the remote file operations.


## Project layout

| Crate              | Role                                                                         |
|--------------------|------------------------------------------------------------------------------|
| `crates/vpn-core`  | backends (`VpnBackend` trait, Xray, sing-box, AmneziaWG), local and SSH command runners, and the in-process SSH client (`russh` feature) |
| `crates/vpn-api`   | `VpnManager` facade plus serializable request and response types for clients |
| `crates/vpn-cli`   | the `matswuuu-vpn` binary                                                     |
| `crates/vpn-server`| the `vpn-server` daemon; without default features, just its API types       |
| `crates/vpn-app`   | the GUI for Android, iOS, Windows, macOS and Linux: Tauri, with a React frontend in `ui/` |
| `crates/tauri-plugin-vpn-tunnel` | the system VPN for Connect on Android (VpnService, Kotlin) and iOS (Network Extension, Swift) |

Run the tests with `cargo test --workspace`.
