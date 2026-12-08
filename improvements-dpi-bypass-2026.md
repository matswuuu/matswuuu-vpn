# New DPI-bypass improvements (2026)

This document compares `vpn-manager` with recent Russian-DPI writeups and proposes
improvements that are **not already covered** by
`implementation-prompts-1-2-3-5-9-15-16.md`. The existing improvement file is out of
scope here and its findings are not repeated.

The prompts below are implementation-ready, but every field name that belongs to
Xray or sing-box must be checked against the pinned cores before it is written into
code or a template:

- **xray** `26.11.9`
- **sing-box-extended** `1.14.6-extended-2.7.4` (sing-box `1.14.6`)
- **amneziawg-go** `v3.1`

Where a blog and the core documentation disagree, the core documentation/source wins.

## Sources reviewed

Primary documentation and measurement:

- Xray FinalMask: <https://xtls.github.io/en/config/transports/finalmask.html>
- Xray XHTTP: <https://xtls.github.io/en/config/transports/xhttp.html>
- Xray VLESS in/outbound (`encryption` / `decryption`): <https://xtls.github.io/en/config/inbounds/vless.html>, <https://xtls.github.io/en/config/outbounds/vless.html>
- sing-box Hysteria2 outbound (`server_ports`, `hop_interval`, `hop_interval_max`): <https://sing-box.sagernet.org/configuration/outbound/hysteria2>
- AnyTLS reference and URI scheme: <https://github.com/anytls/anytls-go>
- Encrypted ClientHello in censorship circumvention (FOCI 2025): <https://petsymposium.org/foci/2025/foci-2025-0016.pdf>
- AdGuard on ECH blocking in Russia: <https://adguard.com/en/blog/encrypted-client-hello-misconceptions-future.html>
- TSPU/VPN blocking overviews (2026): <https://iplogs.com/blog/russia-tspu-how-it-blocks-vpns>, <https://www.recordedfuture.com/research/russia-restrictive-info-environment>

Russian-language writeups:

- Habr, «Методичка по построению VPN, осень 2026»: <https://habr.com/ru/articles/1103460/> (context only; its selected findings are the ones in the existing file)
- Habr, «Как ТСПУ ловит VLESS в 2026 и почему XHTTP — следующий шаг»: <https://habr.com/ru/articles/1009542/>
- Habr, «Заморозка по fingerprint: как ТСПУ в июне 2026 ломает соединения по поведению, а не по протоколу»: <https://habr.com/ru/articles/1047442/>
- Habr, «Белые списки на домашнем интернете — уже скоро и как подготовиться?»: <https://habr.com/ru/articles/1013122/>
- Habr, «„Кривые руки" или новый уровень DPI? Разбор выходных блокировок XRay и VLESS»: <https://habr.com/ru/articles/969618/>

Many search results about Russian DPI are SEO/affiliate content. This document treats
their claims as leads, not as facts; only claims that can be checked against the
cores' documentation or source are turned into requirements.

## What the 2026 writeups describe

- TSPU is moving from static protocol signatures toward **behavioral analysis**:
  packet sizes, timing, connection counts and per-SNI traffic profiles. The June
  2026 wave reportedly hit VLESS, gRPC, MTProto and WireGuard connections, with
  different ISPs and regions affected differently.
- **Raw TCP tunnels** are the most exposed. HTTP-shaped transports (XHTTP, gRPC),
  UDP/QUIC transports (Hysteria2, TUIC) and padding/reuse protocols (AnyTLS) are the
  usual answers.
- **Whitelisting** is being tested: on some mobile and home networks only approved
  destinations work. In that mode the outer SNI/CDN address matters more than the
  proxy protocol.
- **ECH is not a free win in Russia**: TSPU drops ClientHello messages that carry an
  ECH extension, especially when the outer name is Cloudflare's.
- **Fragmentation/obfuscation is a layer, not a cure.** Russian practitioners
  describe FinalMask-style fragmentation as a temporary aid that must sit on top of a
  plausible transport, not replace it.
- **CDN fronting, port hopping and post-quantum handshakes** are the newer
  infrastructure-level responses.

The project already implements many of these. The prompts below cover only the ones
that the existing improvement file does not.

## What the project already has

These article-mentioned methods are already implemented, so they are not prompts:

| Method | Where in the project |
|---|---|
| VLESS + REALITY (and TLS/no security) over TCP, WS, gRPC, HTTPUpgrade, XHTTP | `crates/vpn-core/src/backend/xray`, `.../singbox`, `configs/` |
| `xtls-rprx-vision` for raw TCP | `VISION_FLOW`, `supports_vision()` |
| mKCP, including an encrypted mKCP packet mask | `vless-kcp` connector, `finalmask.udp.mkcp-aes128gcm` |
| Hysteria2, TUIC, NaiveProxy, Shadowsocks-2022 | sing-box backend and `configs/sing-box/` |
| AmneziaWG with junk packets, padding, header protection, `I1`-`I5` | `crates/vpn-core/src/backend/amneziawg/` |
| Split routing by country/service, exits, connectors | `singbox/routing.rs`, `connector/`, `install-split` |
| Custom DNS servers, local resolver, DoH/DoT/DoQ | `backend/dns.rs` |

## What is new

| Article method (2026) | Project today | Prompt |
|---|---|---|
| **FinalMask**: TCP fragmentation, `header-custom`, UDP `noise`, `udphop`, `xdns`, `xicmp` | Only `mkcp-aes128gcm` inside the `vless-kcp` connector; no settings/link/template support | **N1** |
| **AnyTLS**: padding scheme + session reuse against TLS-in-TLS fingerprints | Not supported; sing-box manages 7 user types, none is `anytls` | **N2** |
| **VLESS Encryption** (`mlkem768x25519plus`, ML-KEM-768 + X25519) | Only the `vless-kcp` connector; normal VLESS links always render `encryption=none` | **N3** |
| **CDN fronting, XHTTP over HTTP/3, split uplink/downlink** | `--address`/`--port` can point a link at a CDN, but there is no profile, validation, H3 path or split path | **N4** |
| **Hysteria2 port hopping / UDP hop** | Hysteria2 is supported, but without `server_ports`/`hop_interval` and without a port-range redirect helper | **N5** |
| **REALITY ML-DSA-65** post-quantum certificate verification | `mldsa65Seed` is redacted but never generated or parsed; links have no `pqv` | **N6** |
| ECH | Not supported | **Not recommended as a default in Russia**: TSPU censors ClientHello messages carrying ECH, especially Cloudflare's. If ever added, it must be opt-in with an explicit warning and a fallback. |
| Zapret/nfqws-style local desync | Not supported (client-side, a different subsystem) | Out of scope for server templates. FinalMask (N1) is the in-core equivalent. |

---

## Common requirements for every prompt

Work in `/home/matswuuu/RustroverProjects/vpn-manager`. Read `README.md`, `AGENTS.md`
if present, the relevant crates, existing tests and pinned core versions before editing.

Preserve, and test:

- safe config replacement (`xray run -test`, `sing-box check`, temp file + rename,
  restart only after validation),
- reinstall idempotence,
- secret redaction (`crates/vpn-core/src/backend/redact.rs`),
- generated share-link correctness,
- existing APIs where practical,
- backwards compatibility: a new feature must not change the meaning of an existing
  explicit config.

Do not weaken tests, fabricate output, or claim verification that was not run.
Unsupported core fields must fail explicitly (`Unsupported`) or use a verified
equivalent; they must not be silently dropped.

Minimum checks:

```sh
cargo fmt --check
cargo test
cargo clippy --workspace --all-targets -- -D warnings
```

Run targeted `xray run -test -config …`, `sing-box check -c …`, generated-link
round trips, and ignored real-core tests when `xray` / `sing-box` are available. If a
check cannot run, report exactly why.

---

## N1. Add FinalMask support to Xray settings, templates and links

### Current state

- `crates/vpn-core/src/backend/xray/connector.rs` (`kcp_stream`) is the only
  producer of `streamSettings.finalmask`: for `VlessKcp` it writes
  `udp: [{ "type": "mkcp-aes128gcm", "settings": { "password": … } }]`. Its connector
  test asserts exactly that shape.
- `crates/vpn-core/src/backend/xray/settings.rs`: `Transport` has only
  `Tcp`, `WebSocket`, `Grpc`, `HttpUpgrade`, `XHttp`; `parse_inbound` ignores
  `streamSettings.finalmask`; `transport_stream` writes the transport block but never
  `finalmask`.
- `crates/vpn-core/src/backend/xray/link.rs`: `url_link` writes `encryption=none`,
  `flow` and the stream params; there is no `fm` parameter. `client_json` has no
  finalmask.
- `crates/vpn-core/src/backend/template.rs` has no finalmask placeholder.
- `configs/xray/*` have no `finalmask`.
- The pinned xray supports FinalMask: TCP `filter`, `fragment`, `header-custom`,
  `proxy-protocol`, `sudoku`, `xmc`; UDP `filter`, `header-custom`, `mkcp-legacy`,
  `noise`, `salamander`, `sudoku`, `xdns`, `xicmp`, `realm`, `udphop`. Verify the
  exact list and field names in the pinned version.
- sing-box-extended applies FinalMask to outbound dial fields only; inbounds do not
  take it (verify against the pinned docs).

### Goal

Add a typed FinalMask model that can be parsed from a server config, rendered into an
inbound or outbound, carried in a share link (`fm=`) and in a generated client
config, and validated before anything is written.

Support at least:

- TCP `fragment` (ClientHello/stream fragmentation),
- TCP `header-custom` (scripted protocol prefix),
- UDP `noise`,
- UDP `udphop` (port hopping, see also N5),
- the existing UDP `mkcp-aes128gcm`,
- optionally UDP `xdns` / `xicmp` as last-resort DNS/ICMP fallbacks.

Do **not** change the existing templates' defaults. Add new example configs instead.

### Model

```rust
// crates/vpn-core/src/backend/xray/settings.rs (or a new finalmask.rs)
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FinalMask {
    #[serde(default)] pub tcp: Vec<TcpMask>,
    #[serde(default)] pub udp: Vec<UdpMask>,
}

pub enum TcpMask {
    Fragment(FragmentMask),
    HeaderCustom(HeaderCustomTcp),
    // Sudoku, Xmc, Filter, ProxyProtocol only after verifying the pinned schema.
}

pub enum UdpMask {
    MkcpAes128Gcm { password: String },
    Noise(NoiseMask),
    UdpHop(UdpHop),
    Xdns(XdnsMask),
    Xicmp(XicmpMask),
}
```

Add `#[serde(default)] finalmask: Option<FinalMask>` to `InboundSettings` and to
`XrayClientOptions` / `XrayClientConfig`.

Suggested field models (verify every name in the pinned Xray docs/source; do not copy
the normalized panel shapes from 3x-ui or v2rayA):

```rust
pub struct FragmentMask {
    pub packets: FragmentPackets,   // "tlshello" or a write range such as "1-3"
    pub lengths: Vec<IntRange>,     // fragment size ranges
    pub delays: Vec<IntRange>,      // delay ranges, ms
    pub max_split: Option<IntRange>,
}

pub struct UdpHop {
    pub mode: Vec<UdpHopMode>,       // intervalLocal, intervalRemote, perConnRemote
    pub interval: IntRange,         // seconds, min 5
    pub remote_ips: Vec<String>,    // CIDR where supported
    pub remote_ports: PortRanges,
}
```

Reuse one `IntRange { min: u32, max: u32 }` type across finalmask (and other features
that need ranges) rather than inventing several. Define one `PortRange` type and reuse
it for `udphop` here and Hysteria2 in N5.

### Rendering

- `transport_stream` appends `"finalmask": { "tcp": [...], "udp": [...] }` after the
  transport-specific block.
- The inbound side renders server-only masks (for example `filter`, `xdns`, `xicmp`).
- The client side renders client-usable masks. A mask that is server-only must never
  appear in a share link or client config.
- `url_link` adds `fm=<percent-encoded compact JSON>` only when at least one
  shareable mask exists. `fm` must be omitted otherwise, never `fm=`.
- `client_json` puts the same finalmask in the proxy outbound's `streamSettings`.
- Keep `vless-kcp`'s `mkcp-aes128gcm` output byte-for-byte the same.

### Validation

Reject, with a clear error:

- unknown mask `type`,
- empty required lists,
- negative, reversed or overflowing ranges,
- `maxSplit` of 0,
- `udphop` interval below 5 seconds or invalid mode,
- `remotePorts` outside 1-65535 or reversed,
- `xdns` without domains/resolvers, or with an EDNS0 size that is too small for QUIC,
- `xdns` / `xicmp` not last in the UDP chain, or combined in one chain when the core
  does not allow it,
- `udphop` on an inbound (client-only),
- `xdns` / `xicmp` in a share link when the core treats them as server-only,
- header-custom random bounds outside 0-255,
- a mask requested on a backend that cannot render it: return `Unsupported`, do not
  silently drop it.

### CLI / API

- `XrayClientOptions.finalmask` and the matching `AddUserRequest` field.
- `xray add-user … --finalmask FILE` (JSON or path) and `--no-finalmask`.
- Template placeholder `{{RANDOM_VLESS_ENCRYPTION}}` is N3; for finalmask add a
  literal example rather than a partial string placeholder, because the template
  engine replaces whole string values only.
- App: a JSON editor for finalmask on the install/add-user form, or structured
  controls for fragment/noise/udphop. Validate on the server side too.

### Tests

- Parse/render round trip for every supported mask.
- `parse_inbound` reads a config with `finalmask` and keeps it.
- Share link contains `fm=` that decodes to the same JSON; client JSON contains it.
- `xray run -test` on the new example(s), and on a client config.
- The `vless-kcp` connector output and its test are unchanged.
- Reinstall keeps the same finalmask (same tag/place), and reapplying is idempotent.
- Invalid cases above fail before any write.
- On sing-box, requesting finalmask on an inbound fails with `Unsupported`; if the
  pinned extended supports outbound finalmask, render it in the client config and test
  `sing-box check`.

### Docs

Add a README section: what each mask does, which side it belongs on, which masks need
the same mask on both ends, client support (`fm=` is not understood by every client),
and the honest caveat from the Russian writeups: fragmentation/obfuscation is an
additional layer, not a replacement for a plausible transport.

---

## N2. Add AnyTLS to the sing-box backend

### Current state

- `crates/vpn-core/src/backend/singbox/settings.rs`: `USER_TYPES` is
  `["vless", "vmess", "trojan", "shadowsocks", "hysteria2", "tuic", "naive"]`.
- `InboundProtocol` has no `AnyTls`; `parse_inbound` rejects an unknown `type`.
- `crates/vpn-core/src/backend/singbox/client.rs`: `Credentials` has no AnyTLS.
- `crates/vpn-core/src/backend/singbox/link.rs`: `outbound` and the link builders have
  no AnyTLS.
- No `configs/sing-box/anytls.json`.
- The pinned sing-box-extended supports AnyTLS (sing-box 1.12+). Verify the exact
  inbound/outbound fields in the pinned docs.

### Goal

Make AnyTLS a first-class sing-box user type: parse it from a server config, add and
remove users, generate its client link and client config, and ship a checked example.

AnyTLS is a TLS-shaped tunnel with a configurable padding scheme and session reuse. It
targets TLS-in-TLS fingerprints by shaping packet sizes rather than by pretending to be
a website. It needs a real TLS certificate (or the pinned core's verified equivalent);
it does not replace REALITY's handshake-borrowing.

### Model

```rust
pub enum InboundProtocol {
    // …
    AnyTls {
        /// Padding scheme lines; empty means the core's default.
        padding_scheme: Vec<String>,
    },
}

pub enum Credentials {
    // …
    AnyTls { password: String },
}
```

Add `"anytls"` to `USER_TYPES`.

Client-side options (on `SingBoxClientOptions` or a nested struct):

```rust
pub struct AnyTlsClientOptions {
    pub padding_scheme: Vec<String>,
    pub idle_session_check_interval: Option<Duration>,
    pub idle_session_timeout: Option<Duration>,
    pub min_idle_session: Option<u32>,
}
```

### Rendering

- Inbound: `type: "anytls"`, `users: [{ "name", "password" }]`,
  `padding_scheme` when set, `tls` (certificate path or ACME as the project already
  supports for other TLS inbounds).
- Outbound: `type: "anytls"`, `server`, `server_port`, `password`, `tls` with
  `server_name`, `utls` (reuse the existing fingerprint option; do not add new
  fingerprint rules here), and the padding/session fields.
- Link: the AnyTLS URI form, e.g.
  `anytls://<pct(password)>@host:port/?sni=…&fp=…&alpn=…#remark`.
  Verify the `padding-scheme` parameter name and whether it can be a path or inline
  lines before emitting it. If a client cannot import padding, omit it from the link
  and put it in the client config instead.

### Validation

- TLS is required; reject AnyTLS without TLS.
- REALITY is allowed only if the pinned sing-box-extended accepts `tls.reality` on an
  AnyTLS inbound/outbound. Otherwise reject it with a clear message.
- Padding scheme grammar: `stop=<n>`; `<n>=<range>[,c,<range>…]`; ranges `min-max` with
  `min <= max`; indices unique and below `stop`; `c` only between ranges; numbers
  within the core's bounds.
- Password non-empty and without control characters.
- Xray backend: return `Unsupported` for AnyTLS, never silently map it to Trojan or
  VLESS.

### Tests

- `parse_inbound` for a valid AnyTLS inbound with users and a padding scheme.
- `add_user` / `remove_user`, including password reuse rules on reinstall.
- Link exact string and client JSON (`type: "anytls"`, `tls.utls`, padding).
- Invalid padding schemes and missing TLS are rejected.
- `sing-box check` on the example and on a generated client config.
- `show-config` hides the password.
- App form round trip.

### Docs

Add AnyTLS to the README protocol table, the sing-box user-type table and the example
table; explain padding and that client support is narrower than VLESS.

---

## N3. Generalize VLESS Encryption (`mlkem768x25519plus`)

### Current state

- `crates/vpn-core/src/backend/connector/vless.rs` (`VlessKcp`) is the only place
  that uses VLESS Encryption:
  - inbound `decryption()` = `mlkem768x25519plus.native.600s.<private key>`,
  - outbound `encryption()` = `mlkem768x25519plus.native.0rtt.<public key>`.
- `crates/vpn-core/src/backend/xray/settings.rs` does not read
  `settings.decryption`; its `InboundSettings` has no encryption field.
- `crates/vpn-core/src/backend/xray/link.rs` always emits `encryption=none` for
  VLESS links and `"encryption": "none"` in the client JSON.
- `configs/xray/*` use `"decryption": "none"`.
- `redact.rs` hides a `decryption` value (the private key) but keeps `encryption`
  visible, which is correct: the client string carries the server's public key.
- The pinned xray supports VLESS Encryption and `xray vlessenc`.

### Goal

Support VLESS Encryption on normal VLESS inbounds and outbounds, for every transport
(TCP/REALITY, XHTTP, gRPC, WS, HTTPUpgrade, mKCP), and in generated links/client
configs. Keep `none` as the default for existing configs.

VLESS Encryption is a stream layer inside VLESS: it hides the VLESS header and gives
the stream its own post-quantum key exchange. It works without TLS, but it does not
replace TLS for authentication; document that distinction.

### Model

```rust
pub struct VlessEncryption {
    /// The exact wire string, kept as the source of truth.
    pub raw: String,
    pub appearance: VlessAppearance, // Native, XorPub, Random
    pub handshake: VlessHandshake,    // OneRtt (server) / ZeroRtt (client)
    pub key: VlessKey,               // ServerPrivate or ServerPublic (base64url)
    pub padding: Vec<String>,        // padding blocks, preserved verbatim
}
```

- `InboundSettings.vless_encryption: Option<VlessEncryption>` from
  `settings.decryption`.
- `XrayClientConfig.encryption: Option<VlessEncryption>` (client form).
- Derive the client string from the server string: same appearance and padding,
  `0rtt` instead of the server ticket, and the X25519 public key derived from the
  server private key (`keys::reality_public_key` already does X25519 public-key
  derivation).

### Template placeholder

Add `{{RANDOM_VLESS_ENCRYPTION}}` as a whole-string placeholder. It expands to a
complete server `decryption` string with:

- `mlkem768x25519plus`,
- the default `native` appearance,
- a server ticket (verify the allowed format, e.g. `600s`),
- the repo's default padding blocks or none,
- a freshly generated X25519 private key.

The template engine replaces whole string values only, so do not support partial
placeholders such as `mlkem768x25519plus.native.600s.{{…}}`.

On reinstall, the placeholder keeps its previous value (same inbound tag and place),
like the REALITY key.

### Rendering

- `add-user` derives the client encryption string and puts it in:
  - the `vless://` link's `encryption=` parameter (instead of `none`),
  - the client JSON user's `"encryption"` field.
- `install` keeps the server's `decryption` as written or generated.
- Share links and client configs must never contain the server private key.
- `flow=xtls-rprx-vision` interactions: verify with the pinned core whether Vision
  and VLESS Encryption can be combined on raw TCP; if not, reject the combination
  explicitly.

### Validation

- Scheme must be exactly `mlkem768x25519plus`.
- Appearance is one of the verified values.
- Server side uses a server handshake/ticket; client side uses `0rtt`/`1rtt` as
  verified.
- Key is valid base64url and the expected length (32-byte X25519, or 1184-byte ML-KEM
  where the core accepts it).
- Padding blocks match the pinned grammar.
- Reject unknown fields or malformed strings before writing.
- Error messages must never echo the private key; redact it to `<hidden>`.

### Tests

- `none` still parses and renders exactly as before.
- Parse a valid server string; derive the client string; assert the public key is
  the X25519 public key of the private key.
- Link contains `encryption=mlkem…` and the client JSON matches.
- `xray run -test` on an example inbound and on a generated client config.
- Reinstall keeps the derived key; adding a user twice is deterministic for the same
  server key.
- Malformed strings are rejected; `show-config` hides `decryption` and keeps the link's
  `encryption` usable.
- The `vless-kcp` connector's strings and tests are unchanged.

### Docs

Add a README section on VLESS Encryption: what it protects (the VLESS header and
stream), what it does not (server authentication without TLS/REALITY), client support,
and the `xray vlessenc` workflow. Add an example config such as
`configs/xray/vless-encryption-xhttp.json` (or mKCP) that works without TLS.

---

## N4. Add a CDN / fronting profile with XHTTP over HTTP/3 and split uplink/downlink

### Current state

- `XrayClientOptions` has `address`, `port` and `server_name`, so a user can already
  point a link at a CDN. Nothing validates the host/SNI/Host relationship, and no
  template or profile sets one up.
- `Transport::XHttp { path, host, mode }` renders `xhttpSettings` with `path`, `host`
  and `mode`.
- `TlsSettings` carries `server_name`, certificate paths and `alpn`; the client link
  reuses them.
- There is no `downloadSettings` (separate uplink/downlink), no HTTP/3 example, and no
  origin-behind-CDN config in `configs/xray/`.
- The pinned xray supports XHTTP over HTTP/3 when TLS is enabled and ALPN is exactly
  `h3` (server listens on UDP; a real Nginx/Caddy in front is usually preferable).
- Do not re-litigate the transport recommendation or add XHTTP tuning fields here;
  that belongs to the existing improvement file.

### Goal

Add a checked "CDN/front" mode for XHTTP:

- origin Xray behind a CDN (Cloudflare, CloudFront, Fastly, …), with TLS at the edge,
- HTTP/2 or HTTP/3 on the client,
- optional split uplink/downlink (`downloadSettings`),
- optional front/whitelist SNI with honest warnings,
- generated client link and config that agree with the origin.

### Model / CLI

```rust
pub struct CdnOptions {
    /// Client-facing CDN host: goes into address, SNI and HTTP Host.
    pub domain: String,
    pub port: u16,                  // default 443
    pub alpn: CdnAlpn,               // H2 (default), H3
    pub path: String,
    pub mode: XHttpMode,
    /// Optional separate downlink endpoint.
    pub download: Option<CdnDownload>,
    /// Optional SNI to present instead of `domain` (whitelist mode).
    pub front: Option<String>,
}

pub struct CdnDownload {
    pub address: String,
    pub port: u16,
    pub server_name: String,
    pub alpn: CdnAlpn,
}
```

CLI (names can follow the repo style):

- `xray add-user … --cdn-domain example.com [--cdn-alpn h2|h3]`
- `--download-address HOST --download-port PORT --download-sni NAME`
- `--front-domain NAME` with `--allow-sni-mismatch`
- `--cdn-origin` on `install` to render an origin config with TLS.

Alternatively put the same fields in a JSON `--cdn FILE`; keep the app form in sync.

### Origin template

Add `configs/xray/vless-xhttp-cdn-origin.json`:

- VLESS + XHTTP, TLS (certificate files), listening on a private address/port that
  the CDN reaches,
- `alpn` matching the CDN (h2, h3 or both),
- a non-root random path,
- no REALITY,
- no `vision`,
- the same path the client profile uses.

Optionally add an Nginx/Caddy note in the README; do not add a web server the project
does not manage.

### Validation

- CDN mode requires TLS, never REALITY. An HTTP CDN terminates TLS, so REALITY cannot
  work through it. Allow a verified L4/TCP-passthrough proxy only behind an explicit
  `--allow-l4` and document it.
- `host` must equal the CDN domain by default (the Host header the CDN routes on).
- `sni` must equal the CDN domain by default. `--front-domain` is allowed only with
  `--allow-sni-mismatch`, and the output warns that the CDN may reset the connection.
- `path` starts with `/`, is not `/`, has no spaces/`?`/`#`, is at most 128 bytes, and
  is identical on both ends.
- HTTP/3:
  - requires TLS and `alpn` exactly `h3` (per the pinned docs),
  - origin must listen on UDP,
  - if the CDN does not support H3, `--cdn-alpn h3` must warn or fail unless
    `--force`.
- `download` fields must be complete; a partial download config is an error.
- `mode`: `packet-up` is the most CDN-compatible; `stream-up` requires gRPC support in
  the CDN; `stream-one` only where verified. Do not silently rewrite a requested mode.
- Reject `flow=xtls-rprx-vision` with XHTTP.
- Whitelist mode is best effort: never claim that a front domain guarantees passage.

### Link / config

The generated link must carry:

- `address` = CDN domain (or an optimized CDN IP when the user gives `--address`),
- `port` = CDN port,
- `sni` = CDN domain (or the front domain),
- `host` = CDN domain,
- `type=xhttp`, `path`, `mode`, `alpn=h2|h3`,
- no `flow`,
- no private keys.

The client config must put `downloadSettings` under `xhttpSettings.extra` (verify the
exact location for the pinned version) and the same TLS/ALPN on the downlink.

### Tests

- `xray run -test` on the origin template and on a generated client config.
- Link round trip: all CDN fields present and consistent.
- Reject REALITY+CDN, vision+XHTTP, partial download settings, H3 without TLS,
  mismatched path.
- H2 and H3 variants; H3 uses UDP in the origin port check.
- Idempotent add-user; reinstall keeps the profile.
- No secret leaks.

### Docs

A README CDN section with the topology diagram, the CDN settings to enable (verify
gRPC for stream-up and WebSockets where needed), the origin certificate choice,
idle-timeout/keepalive guidance, and the whitelist-mode caveat.

---

## N5. Add Hysteria2 port hopping (UDP hop) with a server-side port-range redirect

### Current state

- `crates/vpn-core/src/backend/singbox/settings.rs`:
  `InboundProtocol::Hysteria2 { obfs_password }` only.
- `crates/vpn-core/src/backend/singbox/link.rs` writes `sni`, `alpn`, `obfs` and
  `obfs-password` for `hysteria2://`, and `server_port`, `password`, `obfs`, `tls` in
  the client JSON.
- `SingBoxClientOptions` has no port-hopping fields; `configs/sing-box/` has no
  Hysteria2 example.
- `crates/vpn-core/src/backend/firewall.rs` opens single ports, not ranges, and does
  not install a DNAT redirect.
- The pinned sing-box `hysteria2` outbound supports `server_ports`, `hop_interval` and
  `hop_interval_max` (1.11 / 1.14).

### Goal

Let a Hysteria2 server advertise a UDP port range, have clients hop within it, and
make the server accept every port of the range by redirecting it to the real listen
port. This is the UDP counterpart of N1's `udphop` and directly addresses
single-UDP-port traffic analysis.

### Model

```rust
pub struct PortRange { pub from: u16, pub to: u16 }

pub struct Hysteria2Settings {
    pub obfs_password: Option<String>,
    pub server_ports: Vec<PortRange>,
    pub hop_interval: Option<Duration>,      // min 5s, default 30s
    pub hop_interval_max: Option<Duration>,  // >= hop_interval
}
```

Parse both `20000-30000` and `20000:30000`; accept comma-separated lists and single
ports.

### Link and client config

- Official Hysteria2 URI form puts the range in the authority:
  `hysteria2://pw@host:443,20000-30000/?sni=…&hop-interval=30#name` (verify the exact
  interval parameter name in the pinned clients).
- Some clients (`v2rayN`) read `mport=20000-30000` instead. Choose the official form
  by default; add `--hy2-mport` for the other. Never emit both with different ranges.
- Client JSON: `"server_ports": ["20000:30000"]`, `"hop_interval": "30s"`,
  `"hop_interval_max": "60s"` when set.

### Server-side range redirect

Add an idempotent helper, e.g. `sing-box port-hop install --interface … --ports
20000-30000 --to 443` (or fields on `sing-box install`):

- nftables or iptables DNAT/REDIRECT from the UDP range to the Hysteria2 listen port,
- open the range in the server's firewall (ufw/firewalld/iptables) using the existing
  firewall detection,
- a named table/chain and a systemd unit or drop-in so it survives reboots,
- removed by `sing-box uninstall` / `port-hop remove`,
- prints exactly what it changed.

Validation and safety:

- UDP only; port 0 is invalid; `from <= to`.
- Cap the range (for example 1024 ports by default; a larger range needs an explicit
  flag) so a typo cannot open 60k ports.
- Refuse ranges that overlap the SSH port or another managed inbound, unless
  `--force`.
- `hop_interval >= 5s`; `hop_interval_max >= hop_interval`.
- Do not start a second proxy; the range only redirects to the one listener.

### Tests

- Parse/render ranges, including reversed and overlapping ones.
- Link forms (official and `mport`) and client JSON.
- `sing-box check` on an example server and client config.
- Firewall/redirect script golden output with a fake `nft`/`iptables` (as the existing
  firewall tests do), idempotent re-apply, removal.
- No secrets in logs.
- Out-of-range and overlapping-port errors.

### Docs

Explain that the range must be opened on the server and any provider firewall, that
clients need `server_ports` support, and that hopping changes the server address port,
not the IP.

---

## N6. Add REALITY ML-DSA-65 post-quantum verification

### Current state

- `crates/vpn-core/src/backend/xray/settings.rs`: `RealitySettings { dest,
  server_names, private_key, short_ids }`; `ClientSecurity::Reality { server_name,
  fingerprint, public_key, short_id }`.
- `crates/vpn-core/src/backend/keys.rs` only has X25519 helpers.
- `crates/vpn-core/src/backend/redact.rs` hides any key containing `seed`, so
  `mldsa65Seed` is already hidden by name, but nothing generates or parses it.
- `crates/vpn-core/src/backend/xray/link.rs` emits `pbk`, `sid`, `fp`, `sni`, `spx`,
  but no `pqv`.
- The pinned xray supports `xray mldsa65` (prints `Seed:` and `Verify:`), server
  `mldsa65Seed`, client `mldsa65Verify`, and share-link `pqv`.

### Goal

Optionally add ML-DSA-65 to REALITY so the server's certificate carries an extra
post-quantum signature that clients can verify. This is hardening against future
quantum-enabled impersonation and active probing; it is not a substitute for the
other DPI work.

### Implementation

- Add `mldsa65_seed: Option<String>` to `RealitySettings`.
- Add `mldsa65_verify: Option<String>` to `ClientSecurity::Reality`.
- Generate a seed with a reviewed Rust ML-DSA-65 crate (verify maintenance, license,
  `no_std`/platform support and constant-time claims), or with `xray mldsa65` only if
  the binary is guaranteed to be available where the placeholder is resolved. Prefer a
  Rust crate so remote installs and the app do not depend on a local xray.
- Add `{{RANDOM_REALITY_MLDSA65_SEED}}` as a whole-string placeholder. On install,
  generate the seed, derive the verify key, and write the seed into the inbound.
- `add-user` derives `mldsa65Verify` from the inbound seed and writes it into the
  client JSON and the `pqv=` link parameter.
- `show-config` hides the seed (already by key name) and keeps the verify key visible.
- On reinstall, keep the seed for the same inbound tag/place.

### Validation

- Base64 decode, exact expected lengths, and seed→verify consistency when derivable.
- Reject a verify key without a matching seed (or warn if the core allows an
  independent key).
- Never print the seed in errors or logs.

### Tests

- Seed generation is valid and stable for a fixed fixture.
- Derived verify key round trips into the link (`pqv=`) and client JSON.
- `xray run -test` on a REALITY inbound with ML-DSA and on the client config.
- Redaction: seed hidden, verify visible.
- Existing REALITY configs without ML-DSA are unchanged.
- Invalid lengths/base64 rejected.

### Docs

A short REALITY section: what ML-DSA-65 adds, what it costs (larger certificate,
client support), and that both ends must be updated.

---

## Consolidated implementation order

1. **N1 Finalmask** — the broadest immediate anti-DPI gain; applies to every TCP/UDP
   outbound and reuses the existing mKCP code.
2. **N3 VLESS Encryption** — removes the VLESS header's dependence on TLS and pairs
   naturally with N1.
3. **N2 AnyTLS** — the sing-box alternative with padding and session reuse.
4. **N4 CDN / HTTP/3 / split path** — topology work on top of XHTTP.
5. **N5 Hysteria2 port hopping** — UDP path; needs the firewall range helper.
6. **N6 REALITY ML-DSA-65** — optional hardening.

Cross-cutting tests for every prompt: xray and sing-box, share links, client configs,
app forms, vpn-server API types, reinstall/render idempotence, secret redaction,
IPv4/IPv6, and DNS where relevant.

Do not silently downgrade a requested feature to make tests pass. If the pinned core
does not support a field, fail explicitly with `Unsupported` and document the verified
alternative.
