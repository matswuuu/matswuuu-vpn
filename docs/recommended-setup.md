# Recommended setup: VLESS + REALITY + XHTTP

On the networks that matter today (Region's TSPU in particular), VLESS + REALITY over
**raw TCP** is cut massively: the connection works for the first ~16 KB, then stalls.
`xtls-rprx-vision` on raw TCP doesn't help against that. **XHTTP** sends the proxied
traffic as ordinary HTTP/2 requests inside the REALITY TLS session, which is what
passes. So the recommended shape, and what the quick start installs, is:

- **VLESS + REALITY + XHTTP**: `configs/xray/vless-reality-xhttp-self-steal.json` (or
  `vless-reality-xhttp.json` without a domain); for sing-box-extended the files of the same
  names in `configs/sing-box/`.
- **Self-steal SNI**: REALITY borrows the handshake of your own site on your own domain
  ([`self-steal install`](cli.md#xray-self-steal-installrendercheck-own-domain-reality)), not of a
  foreign one such as `dl.google.com` that obviously isn't hosted on a VPS. `{{AUTO_REALITY_TARGET}}`
  (probing well-known sites) still works for backwards compatibility, but it picks a foreign
  site too: it is not the recommended setup.
- **No flow.** XHTTP doesn't carry `xtls-rprx-vision` over TLS/REALITY; `add-user` leaves
  the flow off on XHTTP inbounds, and links have no `flow=`.
- **No Mux.Cool.** XHTTP multiplexes by itself (XMUX) and pads its requests
  (`x_padding_bytes` / `xPaddingBytes`); don't turn on the legacy `mux` (sing-box
  `multiplex`) on an XHTTP outbound.

## XHTTP anti-pattern tuning

Explicit `XHttpTuning` (all fields optional; `Default` emits nothing new;
`XHttpTuning::non_patterned()` picks per-instance randomized safe in-range values).
`RangeU32` renders a number or `"min-max"`; rejects negative, reversed, overflow and
invalid strings; render `"min-max"` instead of a fixed value where a range is allowed.
Shipped `vless-reality-xhttp*` templates render conservative per-instance ranges;
reinstall reuses existing values; explicitly rendered values win; reapplying a template
keeps XHTTP tuning. Ranges are chosen per connection inside `[min,max]`, not a startup
burst; `xmux.maxConcurrency` lets connections grow with load (not `maxConnections`,
which would open up to N connections; don't set both; `0` isn't rendered);
`maxConcurrency=1`, `maxConnections`, reuse, `hMaxRequestTimes`, `hMaxReusableSecs`
and keepalive are only rendered in core-accepted combinations.

Fields (names verified against **pinned Xray-core 26.12.31** and
**sing-box-extended 1.14.10-extended-2.7.6**; stock sing-box doesn't take XHTTP):

| `XHttpTuning` | Xray `xhttpSettings` | sing-box `transport` | Side | Applies `mode` | Security + transport | Requested-but-unsupported → error |
|---|---|---|---|---|---|---|
| `x_padding_bytes` | `xPaddingBytes` | `x_padding_bytes` | client + server; both read matching range | all modes | VLESS + REALITY + XHTTP and any XHTTP | invalid range; sing-box requires padding, repo renders `100-1000` default when `None` |
| `x_padding_obfs_mode` | `xPaddingObfsMode` | `x_padding_obfs_mode` | client + server | all | XHTTP | invalid bool; both ends must match |
| `x_padding_key` | `xPaddingKey` | `x_padding_key` | client + server | all when obfs mode; rendered when set | XHTTP | invalid HTTP token; mismatch breaks padding |
| `x_padding_header` | `xPaddingHeader` | `x_padding_header` | client + server | all when obfs mode; rendered when set | XHTTP | invalid header-name token |
| `x_padding_placement` | `xPaddingPlacement` | `x_padding_placement` | client + server | all when obfs mode; rendered when set | XHTTP | `queryInHeader`, `query`, `header`, `cookie` only |
| `x_padding_method` | `xPaddingMethod` | `x_padding_method` | client + server | all when obfs mode; rendered when set | XHTTP | `repeat-x`, `tokenish` only |
| `sc_max_each_post_bytes` | `scMaxEachPostBytes` | `sc_max_each_post_bytes` | client chunking + server clamp | `packet-up` | XHTTP; not `stream-one`, `stream-up` per P3 checks | `min >= 1`, `min <= max`; rejected for incompatible rendered modes |
| `sc_min_posts_interval_ms` | `scMinPostsIntervalMs` | `sc_min_posts_interval_ms` | client | `packet-up` | XHTTP; not `stream-one`, `stream-up` | invalid range; rejected for incompatible rendered modes |
| `sc_max_buffered_posts` | `scMaxBufferedPosts` | `sc_max_buffered_posts` | server | `packet-up`; not `stream-one`, `stream-up` | XHTTP | number `>= 1`, no range; rejected for incompatible rendered modes |
| `sc_stream_up_server_secs` | `scStreamUpServerSecs` | `sc_stream_up_server_secs` | server | `stream-up`; `packet-up` where required; not `stream-one` | XHTTP | `min >= 1`, `min <= max`; rejected for incompatible rendered modes |
| `xmux.max_concurrency` | `xmux.maxConcurrency` | `xmux.max_concurrency` | client | `auto`, `packet-up`, `stream-up`, `stream-one` | XHTTP; with or without REALITY | `min >= 1`; conflicts with `maxConnections` |
| `xmux.max_connections` | `xmux.maxConnections` | `xmux.max_connections` | client | `auto`, `packet-up`, `stream-up`, `stream-one` | XHTTP; with or without REALITY | `min >= 1`; conflicts with `maxConcurrency`; not shipped |
| `xmux.c_max_reuse_times` | `xmux.cMaxReuseTimes` | `xmux.c_max_reuse_times` | client | `auto`, `packet-up`, `stream-up`, `stream-one` | XHTTP; with or without REALITY | `min >= 1` |
| `xmux.h_max_request_times` | `xmux.hMaxRequestTimes` | `xmux.h_max_request_times` | client | `auto`, `packet-up`, `stream-up`, `stream-one` | XHTTP; with or without REALITY | `min >= 1` |
| `xmux.h_max_reusable_secs` | `xmux.hMaxReusableSecs` | `xmux.h_max_reusable_secs` | client | `auto`, `packet-up`, `stream-up`, `stream-one` | XHTTP; with or without REALITY | `min >= 1` |
| `xmux.h_keep_alive_period` | `xmux.hKeepAlivePeriod` | `xmux.h_keep_alive_period` | client | `auto`, `packet-up`, `stream-up`, `stream-one` | XHTTP; with or without REALITY | positive seconds or unset; `0`, `-1`, negative rejected; core `-1` disable isn't rendered; no range |

Generated Xray + sing-box `client-config`, VLESS share links (XHTTP `extra`, base64url
JSON, where supported; `type=xhttp`, `mode`, `path`, `host`, `fp=chrome`, `sni`, `pbk`,
`sid`, `encryption=none`, no `flow`) render chosen fields; requested unsupported or
mode-incompatible fields are rejected, not silently dropped. `XrayClientOptions` /
`SingBoxClientOptions` `xhttp_tuning` can override per client. REALITY itself doesn't
change XHTTP; raw TCP + REALITY + VLESS is legacy, XHTTP + REALITY + VLESS is
recommended; no XHTTP + `xtls-rprx-vision`; no Mux.Cool; XHTTP uses XMUX /
`x_padding_bytes`, not `multiplex`. `mode=stream-one` emits no incompatible packet-up
fields; `mode=packet-up`, `mode=stream-up`, `mode=auto`, `mode=stream-one` differ;
`scMaxEachPostBytes`, `scMinPostsIntervalMs`, `scMaxBufferedPosts`,
`scStreamUpServerSecs` render only on cores/modes that read them; `xmux` never renders
on server-only output. `xPadding*`, `sc*`, `xmux`, `x_padding_*`, `sc_*` placeholders
(see shipped templates) preserve tuning across reinstall; `{{XHTTP_X_PADDING_BYTES}}`
etc. render per instance.

Omitted `scMaxConcurrentPosts` / `scMaxReusableSecs`: pinned Xray-core has no such
XHTTP fields (`hMaxReusableSecs`, `hMaxRequestTimes` are XMUX); don't render unknown
JSON. `xPadding*`, `sc*` core version requirements: Xray-core `xhttpSettings`, pinned
26.12.31; sing-box-extended XHTTP transport, pinned 1.14.10-extended-2.7.6; stock
sing-box unsupported.
- **A browser's TLS fingerprint**: Xray renders `fingerprint=chrome`; sing-box renders
  `tls.utls.fingerprint=chrome`; share links render `fp=chrome`. CLI `--fingerprint` /
  API `fingerprint`, `fp`, `fingerprint`, uTLS, Xray + sing-box outputs require a real
  browser/randomized uTLS name, not `go`. `chrome` is `DEFAULT_FINGERPRINT`; accepted
  names are `chrome`, `firefox`, `safari`, `ios`, `android`, `edge`, `random`,
  `randomized`, `360`, `qq`, and every accepted choice is preserved on reinstall.
  Reject case-insensitive `go`, `Go`, `GO`, `go `, `Go\t`, `golang`, `none`, `off`,
  `disable`, `disabled`, `unsafe`, `native`, `tls`, `tls-go`, `raw`, `""`, whitespace-only,
  unknown names; `null` where it would mean Go's default; nothing converts `go` or `Go`
  to `chrome`. **Rationale:** Go's implicit/default TLS fingerprint exposes proxying;
  use browser uTLS `fp=chrome`. Sing-box QUIC has no uTLS; `None` is ok when no
  fingerprint applies, but an explicitly passed `go` is rejected.
- **Sniffing on and `IPOnDemand`**: the shipped xray templates sniff `http`, `tls` and
  `quic` and route with `domainStrategy: "IPOnDemand"`, so the `geoip:private` → `block`
  (blackhole) rule also catches domains that resolve to private addresses.

A link of the recommended setup looks like
`vless://UUID@www.your-domain.net:443?encryption=none&security=reality&sni=www.your-domain.net&fp=chrome&pbk=…&sid=…&type=xhttp&path=%2F…&mode=auto#alice`;
`--output client-config` gives the same as an xray (or sing-box) client config.

The raw-TCP templates (`vless-reality-vision.json`, `trojan-reality.json`,
`multi-inbound.json`, sing-box's `split-ru-multi.json`) are **legacy**: they still install,
reinstall and take users exactly as before, and existing configs are never rewritten, but
don't start new servers with them. gRPC, WebSocket, HTTPUpgrade, mKCP, Shadowsocks-2022,
Hysteria2, TUIC, NaiveProxy and AmneziaWG stay available as explicit **alternatives**. The
[template tables](server-settings.md#example-configs) mark each file.

To check a config against all this, use [`xray lint`](cli.md#xray-lint-and-install---modern-only)
(`sing-box lint`), or `install --modern-only`, which refuses to install a config that fails
it. Neither is on by default.
