# Building, releases and Nix

## Build

```sh
cargo build --release -p vpn-cli          # binary: target/release/matswuuu-vpn
# or install it into ~/.cargo/bin
cargo install --path crates/vpn-cli
cargo build --release -p vpn-server       # binary: target/release/vpn-server
```

### Releases (GitHub Actions)

`.github/workflows/release.yml` builds vpn-server (static musl, x86_64 and aarch64)
and the GUI app (Linux x86_64/aarch64 `.deb` and `.AppImage`, Windows x86_64 installer and
`.zip`, macOS universal, Android APK, unsigned iOS `.ipa`), then publishes them with
`SHA256SUMS.txt` as a GitHub release:

```sh
git tag v0.1.0 && git push origin v0.1.0   # or Actions → Release → Run workflow with an existing tag
```

Tags with a `-` (`v1.0.0-rc.1`) become pre-releases. Set the repository secrets
`ANDROID_KEYSTORE_BASE64` (`base64 -w0 ~/.android/matswuuu-vpn-release.jks`) and
`ANDROID_KEYSTORE_PASSWORD` to sign the APK with your release key; otherwise it is
signed with a throwaway key. `ci.yml` builds and tests every push and pull request, and
type-checks and builds the app's frontend.

#### The app updating itself

The app looks for a new stable release 15 seconds after it starts and then every 6 hours.
With **Settings → Updates → Update automatically** on (the default), it downloads what it
finds, checks the file against the release's `SHA256SUMS.txt`, and installs it as far as the
platform lets it:

| Installed as | What happens |
|---|---|
| Linux AppImage | The new AppImage replaces the old one (`$APPIMAGE`); the new version runs from the next start, or *Restart* now |
| Linux `.deb` | Downloaded; *Install* runs `apt-get install` through pkexec (asks for a password) and restarts |
| macOS `.app` | The new bundle replaces the old one; runs from the next start, or *Restart* now. Not from a translocated copy: move it to Applications first |
| Windows installer | Downloaded; *Install*, or the next start, runs the setup passively (`/P /R /UPDATE`), which restarts the app |
| Windows `.zip` | The new programs replace the old ones (renamed to `.old` while they run); next start, or *Restart* now |
| Android APK | Downloaded; *Install* hands it to the system installer, which asks to confirm (and, the first time, to allow installing apps). Only works when both APKs are signed with the same key |
| Nix, builds from source, iOS, development builds | Only says that a new version is out |

Turned off, the app only checks and shows what is out; *Check now* and *Update* on the same
page still work. A connection is closed before the app restarts into the new version.

### Nix (Linux)

```sh
nix run .                      # CLI (matswuuu-vpn)
nix run .#gui                  # desktop app (matswuuu-vpn-app)
nix profile install .          # both, plus a .desktop entry
nix build .#matswuuu-vpn        # CLI only; .#matswuuu-vpn-app for the GUI, .#vpn-server for the server
nix develop                    # shell with cargo, rust-analyzer, cargo-tauri, Node.js, Go and WebKitGTK
```

On NixOS, add the flake as an input and use `inputs.matswuuu-vpn.packages.${system}.default`
or `overlays.default`. The CLI is wrapped with `openssh` on `PATH`; the app has its own
SSH client.
