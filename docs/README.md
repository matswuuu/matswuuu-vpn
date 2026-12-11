# Documentation

Reference docs, one file per feature area. Read the one for the area you are changing,
and update it in the same change when behavior changes.

| Doc | Covers |
|---|---|
| [cli.md](cli.md) | `matswuuu-vpn` CLI: quick start, local vs SSH mode, xray commands (`install`, `--dns`, `add-user`, `remove-user`, `uninstall`, `show-config`, `lint`, `self-steal`) |
| [recommended-setup.md](recommended-setup.md) | VLESS + REALITY + XHTTP, XHTTP tuning (`XHttpTuning`), fingerprints, legacy vs recommended templates |
| [server-settings.md](server-settings.md) | Settings file placeholders and the xray example configs table (checked by a test in `vpn-core/src/backend/lint.rs`) |
| [sing-box.md](sing-box.md) | sing-box backend, its example configs table (checked by the same test), split tunneling |
| [amneziawg.md](amneziawg.md) | AmneziaWG backend |
| [connectors.md](connectors.md) | `connector install`: chaining servers, relay chains |
| [vpn-server.md](vpn-server.md) | `vpn-server` daemon: setup, API, migration, updates, cloud providers, DNS names, traffic limits |
| [app.md](app.md) | GUI app: servers, network map, Connect (tunnels per platform, bundled cores), state file |
| [building.md](building.md) | Building, GitHub release workflow, app self-update, Nix |
| [development.md](development.md) | App development, Android, iOS, tests, project layout |
| [troubleshooting.md](troubleshooting.md) | Common errors |
