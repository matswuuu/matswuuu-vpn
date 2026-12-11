# Server settings file

The settings file is a real xray server config. Wherever a string value should
be random, write one of these placeholders as the whole string:

| Placeholder                       | Replaced with                                   | Typical use                     |
|-----------------------------------|-------------------------------------------------|---------------------------------|
| `{{RANDOM_REALITY_PRIVATE_KEY}}`  | x25519 private key (base64url, like `xray x25519`) | `realitySettings.privateKey` |
| `{{RANDOM_SHORT_ID}}`             | 16 hex chars                                    | `realitySettings.shortIds[]`    |
| `{{RANDOM_UUID}}`                 | UUIDv4                                          | vless/vmess client `id`         |
| `{{RANDOM_PASSWORD}}`             | 32 hex chars                                    | trojan client `password`        |
| `{{RANDOM_PATH}}`                 | `/` and 16 hex chars                            | ws/httpupgrade/xhttp `path`     |
| `{{RANDOM_HEX}}`                  | 16 hex chars                                    | grpc `serviceName`              |
| `{{RANDOM_BASE64_16}}`            | 16 random bytes, base64                         | `2022-blake3-aes-128-gcm` key   |
| `{{RANDOM_BASE64_32}}`            | 32 random bytes, base64                         | `2022-blake3-aes-256-gcm` / `chacha20-poly1305` key |

Each occurrence gets its own value. Any other `{{...}}` string is rejected, so a
typo cannot reach the server.

xray can also pick the site a REALITY inbound borrows its handshake from. This is kept
for backwards compatibility; it is not the recommended setup (it still picks a foreign
site, see [Recommended setup](recommended-setup.md#recommended-setup-vless--reality--xhttp)):

| Placeholder                       | Replaced with                                   | Where                           |
|-----------------------------------|-------------------------------------------------|---------------------------------|
| `{{AUTO_REALITY_TARGET}}`         | `<site>:443`                                    | `realitySettings.target`        |
| `{{AUTO_REALITY_SERVER_NAME}}`    | `<site>`                                        | `realitySettings.serverNames[]` |

Use them together; an empty or missing `serverNames` is filled in too. On install the
server runs `curl` against a built-in list of well-known sites, three times each. It
keeps the sites that answered with TLS 1.3 (over X25519 where curl can require it) and
HTTP/2 in at least two of the three tries. Of those, it picks the one with the fastest
TLS handshake. If no site passes, the install fails and the live config is left as it
is. On reinstall, an inbound with the same tag keeps its earlier site without new
probes, so client links stay valid. In the app, this is the **Pick the REALITY site
automatically** switch under the server config.

The automatic pick still borrows a foreign site. Prefer your own domain with
`self-steal` (see [`xray self-steal`](cli.md#xray-self-steal-installrendercheck-own-domain-reality)),
which fills these two:

| Placeholder                          | Replaced with                     | Where                                                    |
|--------------------------------------|-----------------------------------|----------------------------------------------------------|
| `{{SELF_STEAL_REALITY_TARGET}}`      | `127.0.0.1:<local port>`          | xray `realitySettings.target`; sing-box `tls.reality.handshake.server` (and `server_port`) |
| `{{SELF_STEAL_REALITY_SERVER_NAME}}` | the own domain                    | xray `realitySettings.serverNames[]`; sing-box `tls.server_name` |

Use them together. A plain `install` refuses a config that still holds them: the
domain and site come from `self-steal install`.

On reinstall, a placeholder takes the value at the same place in the old
inbound with the same tag. Clients are matched by `email` instead of by their
position in the list. Values written out literally are always used as written.

```json
{
  "log": { "loglevel": "warning" },
  "inbounds": [
    {
      "tag": "vless-xhttp",
      "port": 443,
      "protocol": "vless",
      "settings": { "clients": [], "decryption": "none" },
      "streamSettings": {
        "network": "xhttp",
        "xhttpSettings": { "path": "{{RANDOM_PATH}}", "mode": "auto" },
        "security": "reality",
        "realitySettings": {
          "target": "www.example.com:443",
          "serverNames": ["www.example.com"],
          "privateKey": "{{RANDOM_REALITY_PRIVATE_KEY}}",
          "shortIds": ["{{RANDOM_SHORT_ID}}"]
        }
      },
      "sniffing": { "enabled": true, "destOverride": ["http", "tls", "quic"] }
    }
  ],
  "outbounds": [{ "tag": "direct", "protocol": "freedom" }]
}
```

Before anything runs on the server, `install` checks that the file is a JSON
object with a non-empty `inbounds` array, that inbound tags are unique and that
every placeholder is known. On the server, xray checks the rest with
`xray run -test`. A config that fails this check never replaces the live one.

`add-user` and `remove-user` work with `vless`, `vmess` and `trojan` inbounds
over `raw`/`tcp`, `ws`, `httpupgrade`, `grpc` or `xhttp`, secured with
`reality`, `tls` or `none`. Users are identified by their `email`. Other
inbounds and outbounds are kept as they are.

## Example configs

`configs/xray/` has ready-to-use configs, the recommended ones first. Each one works on a
fresh server without certificates or a domain, except the self-steal one. *Status* is
what [`xray lint`](cli.md#xray-lint-and-install---modern-only) makes of it (the test suite keeps
this table and the files in step):

| File                        | Status | Inbounds                                              |
|-----------------------------|--------|-------------------------------------------------------|
| `vless-reality-xhttp-self-steal.json` | **recommended** | VLESS + REALITY over XHTTP on 443, borrowing the handshake of the server's own site (needs a domain; install with `xray self-steal install`) |
| `vless-reality-xhttp.json`  | **recommended** | VLESS + REALITY over XHTTP, port 443, borrowing `dl.google.com`'s handshake (no domain needed) |
| `vless-reality-grpc.json`   | **alternative** | VLESS + REALITY over gRPC, port 443                |
| `vmess-ws.json`             | **alternative** | VMess over WebSocket without TLS, port 8080        |
| `relay.json`                | **alternative** | no client inbounds: a base for a relay or exit server that connectors fill in, with a test socks on `127.0.0.1:10810` |
| `vless-reality-vision.json` | **legacy** | VLESS + REALITY over raw TCP with `xtls-rprx-vision`, port 443 |
| `trojan-reality.json`       | **legacy** | Trojan + REALITY over raw TCP, port 443                 |
| `multi-inbound.json`        | **legacy** | vision on 443, XHTTP on 8443, Trojan on 2053 and VMess-WS on 8080, with an `admin` user preset on the first and third; `add-user` defaults to the XHTTP one |

Change `target`/`serverNames` to a TLS 1.3 site that is reachable from your
server and not too popular (xray warns about well-known ones).

The test suite installs every example and adds a user to each inbound. To also
check them with a real xray binary, put `xray` in `PATH` and run
`cargo test -p vpn-core -- --ignored`. `cargo test -p vpn-api -- --ignored`
does the same for every example connector on every side.
