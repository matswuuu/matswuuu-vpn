# matswuuu-vpn

[![Latest release](https://img.shields.io/github/v/release/matswuuu/matswuuu-vpn?sort=semver)](https://github.com/matswuuu/matswuuu-vpn/releases/latest)
[![Pre-release](https://img.shields.io/github/v/release/matswuuu/matswuuu-vpn?include_prereleases&sort=semver&label=pre-release)](https://github.com/matswuuu/matswuuu-vpn/releases)
[![CI](https://github.com/matswuuu/matswuuu-vpn/actions/workflows/ci.yml/badge.svg)](https://github.com/matswuuu/matswuuu-vpn/actions/workflows/ci.yml)
[![Release](https://github.com/matswuuu/matswuuu-vpn/actions/workflows/release.yml/badge.svg)](https://github.com/matswuuu/matswuuu-vpn/actions/workflows/release.yml)
[![Downloads](https://img.shields.io/github/downloads/matswuuu/matswuuu-vpn/total)](https://github.com/matswuuu/matswuuu-vpn/releases)
[![License](https://img.shields.io/github/license/matswuuu/matswuuu-vpn)](LICENSE)

Install VPN servers and manage their users: a CLI, a multi-user `vpn-server`, and a GUI app.

## Supported protocols

| Core | Protocols | Transports | Security |
|---|---|---|---|
| Xray | VLESS, VMess, Trojan | TCP, WebSocket, gRPC, HTTPUpgrade, XHTTP, mKCP | REALITY, TLS, none |
| sing-box (sing-box-extended) | VLESS, VMess, Trojan, Shadowsocks-2022, Hysteria2, TUIC, NaiveProxy | TCP, WebSocket, gRPC, HTTPUpgrade, XHTTP | REALITY, TLS, none |
| AmneziaWG | WireGuard with DPI obfuscation | UDP | — |

Recommended: VLESS + REALITY + XHTTP ([why](docs/recommended-setup.md)).

## Supported platforms

| Component | Platforms |
|---|---|
| Managed servers (nodes) | Linux with systemd, locally or over SSH |
| `vpn-server` | Linux x86_64, aarch64 (static musl) |
| App | Linux x86_64, aarch64 (`.deb`, `.AppImage`, Nix), Windows x86_64 (installer, `.zip`), macOS (universal), Android 8.0+ (APK), iOS (unsigned `.ipa`) |
| CLI (`matswuuu-vpn`) | Linux (build from source or Nix) |

## Documentation

See [docs/](docs/README.md).
