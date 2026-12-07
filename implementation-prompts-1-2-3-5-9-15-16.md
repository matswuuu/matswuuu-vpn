# Detailed implementation prompts: findings 1, 2, 3, 5, 9, 15, 16

Source: comparison of `vpn-manager` with Habr article `https://habr.com/ru/articles/1103460/`, especially Rule 1 (DPI-safe Xray VLESS + REALITY + XHTTP, self-steal SNI, uTLS), Rule 2 (separate entry/exit, WARP, `blackhole`, failover), Rule 4 (Russian cascade ordering and DNS), and Rule 3 ordering checks.

## Numbering map

The original findings list is numbered 1–18 across sections. Selected printed items:

- **Finding 1:** Add “self-steal SNI” REALITY provisioning.
- **Finding 2:** Make XHTTP + REALITY + VLESS recommended; move raw TCP templates to legacy.
- **Finding 3:** Expose XHTTP anti-pattern tuning with ranges.
- **Finding 5:** Reject insecure/default TLS fingerprints. *(Finding 4 is connection bursts; finding 5 is fingerprints.)*
- **Finding 9:** Add WARP preset.
- **Finding 15:** Complete Russian-node ordering; add blocked / available-only-inside rules.
- **Finding 16:** Complete Russian-node DNS reserve.

Below, `P1`, `P2`, … are only file ordering; the source finding is named explicitly.

---

## Common instructions for every implementation prompt

Work in `/home/matswuuu/RustroverProjects/vpn-manager`. Read `README.md`, `AGENTS.md` if present, relevant crates, existing tests, and pinned core versions before editing. Preserve safe config replacement (`xray run -test`, `sing-box check`, temp-file + rename, restart only after validation), reinstall idempotence, secret redaction, generated share-link correctness, and current APIs where practical.

Do not weaken tests, fabricate output, or claim verification that was not run. Keep backwards compatibility unless explicitly asked. Newly recommended behavior should not break legacy explicit configs.

Minimum checks:

```sh
cargo fmt --check
cargo test
cargo clippy --workspace --all-targets -- -D warnings
```

Run targeted `xray run -test -config …`, `sing-box check -c …`, generated-link round trips, and ignored real-core tests when `xray` / `sing-box` are available. If a check can’t run, report exactly why.

Relevant existing code:

- Xray settings/links: `crates/vpn-core/src/backend/xray/settings.rs`, `link.rs`
- Xray templates/discovery: `xray/template.rs`, `xray/discover.rs`, `backend/template.rs`
- Xray connectors: `xray/connector.rs`
- Connector API/CLI: `backend/connector/`, `vpn-api/src/connector.rs`, `vpn-cli/src/main.rs`
- Sing-box settings/links: `singbox/settings.rs`, `singbox/link.rs`
- Sing-box routing: `singbox/routing.rs`
- Shipped templates: `configs/xray/`, `configs/sing-box/`, `configs/connectors/`
- App templates: `crates/vpn-app/build.rs`, `forms`, `view`
- Cloud DNS: `crates/vpn-server/src/cloud/dns/`
- Fingerprint validation: `crates/vpn-core/src/backend/mod.rs`

---

## P1 — Finding 1: Add self-steal SNI REALITY provisioning

```text
Implement self-steal-SNI provisioning for VLESS + REALITY + XHTTP in vpn-manager.

CURRENT STATE
- Xray shipped REALITY targets are foreign: www.microsoft.com, dl.google.com, www.example.com.
- configs/xray/vless-reality-xhttp.json uses target dl.google.com:443 and serverNames [dl.google.com].
- {{AUTO_REALITY_TARGET}} / {{AUTO_REALITY_SERVER_NAME}} runs `xray::discover`, which probes built-in FOREIGN sites and fills the best one.
- `VlessReality` has target/server_name; shipped connector examples use dl.google.com.
- Article recommends self-steal SNI: own real domain, real local website on same server; no foreign SNI.

GOAL
Add `self-steal` mode + checked templates. Provision own domain, local TLS website, certificate, REALITY inbound, share links. Render Xray; render sing-box too where supported. Local web server serves real content; unauthenticated connections see normal web server.

CLI / API (names can match repo style)
- `xray reality-self-steal install|render|check`
- `xray install --settings …` support `{{SELF_STEAL_REALITY_TARGET}}` / `{{SELF_STEAL_REALITY_SERVER_NAME}}`, or `SelfSteal`.
- `sing-box reality-self-steal …`, or checked template + docs.
- Options: `--domain`, `--email`, `--web-root`, `--listen-port`, `--https-port`, `--cert`, `--key`, `--cert-path`, `--key-path`, `--site-dir`, `--dns-provider`, `--dns`, `--server-name`, `--xhttp-path`, `--no-dns`, `--no-cert`, `--render-only`.
- Validate domain: FQDN, no wildcard/IP/foreign domain; DNS resolves to server public address; don’t take over existing DNS/site; refuse or render-only.
- If using `cloud::dns::DnsProvider`, create/replace ONLY the A record for `domain`; confirm before replacing; support externally managed DNS. No invented cloud APIs.
- Certificate + key: reuse existing, or ACME HTTP-01/DNS-01; verified `certbot`, `acme.sh`, Caddy automatic HTTPS, or sing-box `certificate_provider`. Certificate for `domain`. Never invent cloud provider APIs. Handle renewal; ports 80/443; don’t kill unrelated services.
- Web server on `127.0.0.1:<local-https-port>`, real homepage; serve certificate for `domain`. Caddy/nginx on same server; don’t replace existing web server or content.

XRAY RENDER
- protocol `vless`, transport `xhttp`, `xhttpSettings.path` random `/<hex>`, explicit `mode`
- `xhttpSettings` + `security=reality`
- `realitySettings.target="127.0.0.1:<local-https-port>"` (`dest` alias accepted)
- `realitySettings.serverNames=[domain]`
- generated/reused `realitySettings.privateKey`, `shortIds`
- `realitySettings.show=false`, `xver=0`
- inbound port 443; local web port private;
- share link `vless://…@domain:443?encryption=none&security=reality&sni=domain&fp=chrome&pbk=…&sid=…&type=xhttp&path=…#…`; no `fp=go`, no foreign `sni`.

SING-BOX RENDER IF SUPPORTED
- `tls.enabled=true`, `tls.server_name=domain`
- `tls.reality.enabled=true`, `private_key`, `short_id`
- `tls.reality.handshake.server=127.0.0.1`, `server_port=<local-https-port>`
- `transport.type=xhttp`, `path`, `mode`
- verify pinned sing-box-extended, not stock sing-box assumptions.

STRICT VALIDATION
- `--reject-foreign-sni` or `self-steal=true`
- reject REALITY `target` not loopback unless `--allow-foreign-sni`
- reject `serverNames` / `server_name` not matching `domain`
- never render foreign `sni`, `dl.google.com`, `www.microsoft.com`, `dns.google`, `www.example.com`.
- Reinstall preserves private key, short ids, XHTTP path, site/cert references, existing clients; no duplicate keys/paths.

CHECKS + TESTS
1. local HTTPS `https://127.0.0.1:<port>/` with `Host/SNI=domain`, cert validation, real response.
2. direct `https://domain/`, when safe, real response.
3. `xray run -test` / `sing-box check`.
4. unauthenticated `curl -v https://domain/` sees normal web server, not Xray response/certificate error/empty target.
5. REALITY client fetches test sites; share-link output correct.
6. `show-config` hides private keys, private key, UUID, short ids, etc.;
7. domain validation, rejects wildcard/IP/foreign domain/foreign target; renders loopback target + own server name; idempotence; no destructive writes; no secret leaks; sing-box equivalent if implemented.
```

---

## P2 — Finding 2: Make XHTTP + REALITY + VLESS recommended; raw TCP legacy

```text
Change recommended templates, ordering, validation, generated outputs, and docs in vpn-manager.

CURRENT STATE
- `configs/xray/vless-reality-xhttp.json`: VLESS + REALITY + XHTTP + sniffing.
- `Transport::XHttp`, `XHttpMode`, rendered Xray `xhttpSettings`.
- Xray `supports_vision`: raw `Transport::Tcp` + VLESS + TLS/REALITY + non-None gets `xtls-rprx-vision`.
- Raw TCP templates remain: Xray `vless-reality-vision`, `multi-inbound`, `trojan-reality`, `vless-reality-grpc`, `vmess-ws`, sing-box raw VLESS + Vision / Trojan / etc.
- Article: raw VLESS + REALITY over bare TCP is massively cut; raw TCP can’t be used; XHTTP required; first ~16 KB then stall; XHTTP sends ordinary HTTP/2 requests; raw TCP + Vision insufficient.
- Sing-box XHTTP requires pinned sing-box-extended; stock sing-box doesn’t accept it.

GOAL
Make **VLESS + REALITY + XHTTP** recommended. Keep old protocols/transports working; label raw-TCP / non-XHTTP templates “legacy” or explicit opt-in. Don’t silently rewrite user configs.

IMPLEMENTATION
- README quick start and app/GUI template ordering/defaults: `vless-reality-xhttp-self-steal.json` if P1, else `vless-reality-xhttp.json`; XHTTP + REALITY + VLESS first. Self-steal SNI recommended.
- `configs/xray/vless-reality-xhttp.json` improvements: `sniffing.enabled=true`, `destOverride=["http","tls","quic"]`,  `IPOnDemand` if `geoip` / `geosite` rules; `geoip:private`; `block`; `blackhole`. Don’t route user traffic `freedom` unless separate fail-closed finding applies. Xray `block` = `blackhole`.
- Apply P3 XHTTP padding/multiplexing explicitly if implemented; no reliance on changing core defaults.
- Add checked sing-box XHTTP + REALITY + VLESS template if pinned version supports. `x_padding_bytes`, `mode`, `xmux`,
- `xray add-user`: prefer XHTTP inbound when `multi-inbound` has raw + XHTTP; document `--inbound`.
- Preserve `vless-reality-vision`, `multi-inbound`, `trojan-reality`, `vless-reality-grpc`, `vmess-ws`, sing-box raw `vless-reality-vision`, `trojan-reality`, `multi-inbound`,  Docs labels “legacy”; don’t delete; `xray install` still accepts. Keep `vless-kcp`, gRPC, WebSocket, HTTPUpgrade, Hysteria2, TUIC, Shadowsocks, AmneziaWG explicit alternatives.
- Add opt-in `xray lint`, `sing-box lint`, `xray install --modern-only`, `--fix`, `render`, `check`. Rules:
  - reject VLESS raw TCP + REALITY unless `--allow-raw-tcp`
  - reject raw TCP + `xtls-rprx-vision` unless `--allow-raw-tcp`
  - reject `network=raw|tcp` + `security=reality` + `protocol=vless`
  - reject foreign REALITY target in strict self-steal
  - reject `fingerprint=go`, `Go`, `GO`
  - reject `domainStrategy=AsIs` when `geoip` / `geosite` rules need matching; suggest `IPOnDemand`
  - reject disabled `sniffing`
- Docs correctness: XHTTP + REALITY + VLESS; self-steal; no raw TCP; XHTTP doesn’t combine with `xtls-rprx-vision`; XHTTP uses XMUX / `x_padding_bytes`, not legacy Mux.Cool;
- Render Xray `client-config`, Xray `vless://`, sing-box `client-config`, `vless://`, `type=xhttp`, `mode`, `path`, `host`, `fp=chrome`, `sni`, `pbk`, `sid`, `encryption=none`; no `flow=xtls-rprx-vision`.
- Replace recommendation `{{AUTO_REALITY_TARGET}}`; retain it for backwards compatibility but don’t call it best practice. Recommend own-domain self-steal.

TESTS
- recommended template `xray run -test`; share link `type=xhttp`, no `flow`, `fp=chrome`, `security=reality`, `encryption=none`, `sni`, `pbk`, `sid`, `path`.
- `supports_vision` raw-TCP backwards compatibility test; recommended selection picks XHTTP.
- raw templates still validate + reinstall idempotently; docs table marks legacy; generated client checks Xray + sing-box.
```

---

## P3 — Finding 3: XHTTP padding, connection lifetime, requests per connection, ranges

```text
Implement explicit XHTTP anti-pattern controls in vpn-manager. Xray first; sing-box-extended where supported.

CURRENT STATE
- `Transport::XHttp { path, host, mode }` only.
- `XHttpMode`: auto, packet-up, stream-up, stream-one.
- Xray renders `xhttpSettings.path`, optional `host`, `mode`.
- Xray shipped `vless-reality-xhttp`, `multi-inbound`: `path` + `mode=auto`; no `xPadding*`, `sc*`, XMUX.
- Sing-box `transport_json`: `type=xhttp`, `path`, `mode`, `x_padding_bytes="100-1000"`, optional `host`; this one range is good but incomplete. Current tests require it.
- Article: no fixed value where range is allowed; avoid identical intervals; padding; connection lifetime; number of requests per connection; explicitly render multiplexing, not core defaults; no startup burst; connections opened as load requires; minimize parallel TLS handshakes to one SNI.

GOAL
Add validated `XHttpTuning`, prefer randomized in-range values over fixed values. Do NOT invent core field names; verify pinned Xray-core + sing-box-extended docs/source/tests. Separate client-only `xmux` from server-only `sc*` / `xPadding*`; render fields on correct side only unless core requires both.

CANDIDATE FIELDS (verify names + types + versions)
- Xray `xhttpSettings.xPaddingBytes`
- `xPaddingObfsMode`, `xPaddingKey`, `xPaddingHeader`, `xPaddingPlacement`, `xPaddingMethod`
- `scMaxEachPostBytes`, `scMinPostsIntervalMs`, `scMaxBufferedPosts`, `scStreamUpServerSecs`
- `xmux.maxConcurrency`, `xmux.maxConnections`, `xmux.cMaxReuseTimes`, `xmux.hMaxRequestTimes`, `xmux.hMaxReusableSecs`, `xmux.hKeepAlivePeriod`
- check `scMaxConcurrentPosts`, `scMaxReusableSecs`, `scStreamUpServerSecs`, `scMaxEachPostBytes`, `scMinPostsIntervalMs`, `scMaxBufferedPosts`,
- accept core `"min-max"`, numeric, or object range syntax exactly as pinned version.
- sing-box `x_padding_bytes`; check XHTTP `xmux`, `x_padding_*`, `sc_*`; render only verified fields. Keep `x_padding_bytes="100-1000"` at minimum. Replace fixed value with randomized in-range or `"min-max"` if supported; current test mandates `"100-1000"`, preserve it unless tests are intentionally updated in repo.
- `RangeU32`, optional range fields, `XMux`. `Default` backwards-compatible; add `XHttpTuning::non_patterned()` producing per-instance randomized safe ranges.

CLI / API
- extend `XrayClientOptions`, `SingBoxClientOptions`, XHttp construction, rendering, share links if supported, placeholders, shipped template.
- choose explicit `stream-one`, `stream-up`, `packet-up`, `auto`. Article/Xray recommend `stream-one` for REALITY if core recommends; repo sing-box maps `auto` + REALITY → `stream-one`. Verify Xray `mode=auto`.
- `mode=packet-up`: `scMaxEachPostBytes`, `scMinPostsIntervalMs`, `scMaxBufferedPosts`, `scStreamUpServerSecs` only where required; `mode=stream-up`: `scStreamUpServerSecs`; `mode=stream-one`: don’t emit incompatible packet-up fields.
- `maxConcurrency` and `maxConnections` compete; reject both if core rejects. `0` semantics must match core; don’t emit invalid zero. No startup burst; connections grow with load. Avoid conflicting `maxConcurrency=1`, `maxConnections`, reuse, `hMaxRequestTimes`, `hMaxReusableSecs`, keepalive combinations not accepted by core.
- Explicitly render chosen fields; if core can’t render a requested field return `Unsupported`, don’t silently drop. If no repo value, render verified conservative explicit value accepted by pinned core, not silently inherit unknown defaults.

VALIDATION TESTS
- numeric + `"min-max"`; reject negative, reversed, overflow, invalid strings, invalid `xPaddingPlacement`, `xPaddingMethod`, `xPaddingHeader`, `xPaddingKey`, invalid mode fields, conflicting XMUX, fixed intervals where range allowed,
- roundtrip `xray::settings::parse_inbound`, `singbox::settings::parse_inbound`, `client_json`, share links.
- generated output contains chosen values; `xray run -test`; `sing-box check`.
- reinstall preserves tuning; reapply idempotent; document field applies to client/server, mode, REALITY, transport, version;
```

---

## P5 — Finding 5: Reject insecure or default-fallback TLS fingerprints

```text
Harden uTLS fingerprint validation + rendering in vpn-manager.

CURRENT STATE
- `DEFAULT_FINGERPRINT="chrome"`; generated share links `fp=chrome`.
- `XrayClientOptions.fingerprint`, `SingBoxClientOptions.fingerprint`, `VlessReality.fingerprint`, CLI `--fingerprint`, `VlessConnectorSettings.fingerprint`, app conversion paths.
- `validate_fingerprint` currently checks only syntax `is_fingerprint`. `fingerprint=go`, `Go`, `GO`, etc. are not rejected.
- Xray client `fingerprint`; sing-box `tls.utls.fingerprint`; share `fp`. `xray_from_singbox` uses `chrome` when `None`.
- Article: real browser TLS fingerprint; Go’s implicit/default fingerprint reveals proxying; `fingerprint` / `fp=chrome`, uTLS.

GOAL
Reject `fingerprint=go` / Go defaults everywhere repo-generated Xray/sing-box outputs. Keep `chrome` default. Require valid browser uTLS where uTLS applies. Reject insecure + unknown values at CLI, API, connector, render, share-link layers. Do not silently convert rejected `go` to `chrome`; return clear error.

ACCEPTED
- At minimum `chrome`, `firefox`, `safari`, `ios`, `android`, `edge`, `random`, `randomized`.
- Add `360`, `qq`, `chrome_auto`, `chrome120`, `firefox120`, etc. ONLY after checking pinned-core support.
- Reject case-insensitive `go`, `Go`, `GO`, `go `, `Go\t`, `golang`, `none`, `off`, `disable`, `disabled`, `unsafe`, `native`, `tls`, `tls-go`, `""`, whitespace-only. Reject `null` only where it would mean core Go default. Reject `fingerprint=raw`, `--fingerprint raw`, `--allow-go`.
- `None` in `SingBoxClientOptions` means repo `chrome`, not omit uTLS, but verify rendered `tls_json`. `ClientSecurity::Reality` always emits `utls`. Sing-box QUIC (`hysteria2`, `tuic`) has no uTLS; passed `fingerprint` isn’t applied. Reject `go`, don’t reject `None`.
- Normalize case only if core requires lowercase. Error: `invalid fingerprint "go": Go's default TLS fingerprint exposes proxying; use "chrome", "firefox", "safari", "random", or "randomized"`. List accepted.
- Shared validation called by `VlessReality::validate`, `VlessConnectorSettings`, Xray + sing-box `add-user`, CLI `UserArgs`, generated output, app conversions.
- Preserve `DEFAULT_FINGERPRINT`. Ensure no `fp=go`, `"fingerprint":"go"`, `"fingerprint":"Go"`, `"utls":{"fingerprint":"go"}`; don’t omit `fp` where uTLS applies.
- Docs: browser `fingerprint`, `fp`, uTLS, `chrome`, reject `go`, article rationale.

TESTS
- rejects listed invalid + unknown; accepts default + listed browser/randomized values.
- Xray `add-user --fingerprint go`; sing-box equivalent; connector `fingerprint=go`; direct API render rejects `go`, `Go`, `GO`; share-link rendering rejects `go`.
- generated Xray + sing-box configs contain `fingerprint=chrome` / `utls.fingerprint=chrome` / `fp=chrome`; no `go`.
- reinstall preserves `firefox`, `safari`, `random`, `randomized`, etc.; reinstall rejects `go`.
- real `xray run -test` + `sing-box check` accepted fingerprints; negative checks if harness supports.
```

---

## P9 — Finding 9: Add WARP preset

```text
Add Cloudflare WARP as optional output/failover in vpn-manager. WARP complements separate gateway or second source IP; it isn’t mandatory. NEVER fall back to `freedom`, `direct`, or entry address. Fail closed.

CURRENT STATE
- Connector types: `socks5`, `interface`, `vless`, `vless-kcp`, `amneziawg`.
- Xray connector supports `Socks5`, `LinuxInterface`, `VlessReality`, `VlessKcp`, `AwgTun`, `freedom`, `socks`, `tun`, `vless`; native Xray WireGuard isn’t rendered by repo.
- `LinuxInterface` can bind existing `wgcf`, `wg0`, `awg0`, `CloudflareWARP`, etc.; doesn’t provision WARP.
- Xray connector inserts connector outbound at position 0; connector outbound becomes default. Sing-box adds outbound first but rejects incompatible `route.final`.
- No WARP registration/outbound; no `fallbackTag`; no gateway → WARP → `blackhole`.

GOAL
`--type warp` / `ConnectorType::Warp`, or separate `warp install`, rendering verified WARP output on Xray + sing-box; optional safe failover. Reuse `LinuxInterface` for existing interface. Implement native registration only after verifying current Cloudflare WARP + pinned-core requirements.

CLI + SETTINGS
- Fit repo `connector` two-node model or choose separate `warp install`; don’t invent `server-b` if not required. Required output-side `ConnectorSide::Outbound`.
- `mode`: `warp-only`, `gateway-fallback`, `warp-fallback`, `russian-direct-rest-warp`, `existing-interface`; `gateway_connector`, `id`, `fail_open=false`. Reject `fail_open=true`.
- Native WireGuard fields if verified: `private_key`, `address`, `peer_public_key`, `endpoint`, `preshared_key`, `reserved`, `mtu`, `allowed_ips`,  Xray examples (`secretKey`, `address`, `peers[].publicKey`, `peers[].endpoint`, `peers[].allowedIPs`, `peers[].presharedKey`, `reserved`, `mtu`) are hypotheses; verify. Don’t render unknown JSON. Cloudflare endpoint e.g. `engage.cloudflareclient.com:2408` only if verified/current.
- `mode=existing-interface`: verify `ip link show <iface>`; create `LinuxInterface`; don’t start second WARP.

PROVISIONING
- `mode=warp-only`: provision/reuse WARP. Choose verified `wgcf`, `warp-cli`, `warp-go`, `cloudflare-warp`, Cloudflare WARP API, or pinned-core native WireGuard. No silent `curl` registration. Explicit user opt-in, rate limits, clear failure, render-only.
- Secrets: `private_key`, account/device token, preshared key, reserved etc. stored with repo `secrets` / state mode 0600 / app secret store; never log; redact `show-config`, `render`, errors, `ConnectorSettings` `Debug`, committed templates, test snapshots. Re-running reuses registration; support `rotate`, `remove`, `uninstall`, `render-only`. Real rendered secrets only in tests as fixtures.

ROUTING + FAIL-CLOSED
- `block` / Xray `blackhole`, never `freedom`, `direct`, entry. Sing-box `block` name per pinned version. Xray `fallbackTag=block`, never `fallbackTag=freedom`.
- `mode=warp-only`: WARP only user output; `block` as `route.final`, `fallbackTag`,  Insert `block` if absent.
- `mode=gateway-fallback`: **gateway → WARP → block**, not gateway → WARP → freedom. Use finding 7 Xray `observatory`, `routing.balancers`, `selector`, `leastPing` / `leastLoad`, `fallbackTag=block`, WARP, never `freedom`, if implemented.  Sing-box `urltest` `[gateway,warp]`; explicit `block` when no member alive if supported. Don’t claim ordered failover unless implemented.
- `mode=russian-direct-rest-warp`: optional; `geosite-category-ru`, `geoip-ru`, `dns`. Blocked-vs-Russian ordering from finding 15. Russian `direct` remains only if permitted; don’t block Russian merely because WARP can’t see it.
- If `route.final` already `exit-*`, use sing-box `ExitOutbound::Existing`,
- Service connections explicitly listed; WARP endpoint reachable outside WARP; avoid WARP inside itself; no unlisted traffic leaves entry. Only WARP output address exposed; entry address hidden. Check `sendThrough`, `route`.
- Source address check output IPv4 + IPv6 vs entry; check `fallbackTag`.
- IPv6: disable if WARP doesn’t carry it; don’t leak `::/0`. Check `ipv4_only`, `queryStrategy`.
- Connectivity: `cp.cloudflare.com`, inside/outside IP checks, output address != entry address, DNS,

TESTS
- connector validation; generated Xray + sing-box WireGuard shapes verified; `existing-interface`; `xray run -test`; `sing-box check`.
- `mode=warp-only`; `mode=gateway-fallback`; `mode=russian-direct-rest-warp`; no exits / WARP restart / no checks / unreachable / recovery; `fallbackTag`, `route.final`,
- no `freedom` / `direct` fallback; no secrets; redaction; reinstall replaces `connector-<id>-*`; idempotence; cleanup;
- docs + `configs/connectors/warp.json`.
```

---

## P15 — Finding 15: Russian-node ordering + blocked / available-only-inside

```text
Extend `vpn_core::backend::singbox::routing` for a Russian cascade node according to article Rule 4 table. Preserve existing `RoutingPlan`; add fields backwards-compatibly.

CURRENT STATE
- `RoutingPlan { exits, default, services, dns }`; `RoutingExit`, `ExitOutbound`, `DefaultExit`, `ServiceRule`;
- `RU_DOMAIN_SUFFIXES`, `RU_GEOSITE="geosite-category-ru"`, `RU_GEOIP="geoip-ru"`, `DIRECT`, `resolve_rule`, `ru_ip_rule`, `remote_rule_set`.
- Current generated order after settings-file rules: `resolve`, `geoip-ru`, `services`, country rules, `route.final`. `sniff` inserted at 0.
- Shipped `split-ru`, `split-ru-multi`, `split-ru-socks5`: `sniff`, `ip_is_private`, Russian TLDs, `geosite-category-ru`, `geoip-ru` → `direct`.
- Settings-file rules currently run before generated rules. Generated `services` can’t override earlier `direct`.
- No checked `blocked-in-Russia`, `available-only-inside`, `blocked_domain`, `blocked_ip`, `ru_gateway`.

ARTICLE TABLE
1. kernel DNS queries; local resolver reserve → `freedom`, service. *(Finding 16.)*
2. sites accessible only from Russia → `freedom` or Russian gateway
3. blocked in Russia, by domain and address → foreign node
4. Russian, by domain and address → `freedom` or Russian gateway
5. rest → foreign node

CRITICAL ORDERING
- Blocked checks BEFORE Russian checks, or blocked sites in Russian segment match `direct`.
- Blocked checks include domain + address.
- Blocked checks inserted before existing `geoip-ru`, `geosite-category-ru`, RU TLD `direct`; don’t append at end.
- `resolve` for address matching inserted before `geoip` address checks; ensure earlier `geoip-ru` can’t match first.
- Blocked-in-Russia sites possibly in Russian `.ru` / `geosite-category-ru` / `geoip-ru`; test explicitly.
- Blocked-in-Russia target foreign; never `direct`.
- Foreign output must never go through `direct`.

API (adjust repo naming)
```rust
pub struct RoutingPlan {
    // existing fields…
    #[serde(default)] pub blocked_in_russia: BlockedInRussia,
    #[serde(default)] pub available_only_inside: Vec<String>,
    #[serde(default)] pub russian_gateway: Option<String>,
}
pub struct BlockedInRussia {
    pub domain_rule_sets: Vec<String>,
    pub ip_rule_sets: Vec<String>,
    pub domain_suffix: Vec<String>,
    pub domain_keyword: Vec<String>,
    pub ip_cidr: Vec<String>,
}
```
Minimum fields can be `blocked_in_russia_domain`, `blocked_in_russia_ip`, `blocked_in_russia`, `available_only_inside`, `ru_direct`, `ru_gateway`. Keep `deny_unknown_fields`, serde defaults. Render API for vpn-server, CLI `install-split`, app `RoutingEditor`, docs.

RENDER ORDER
1 `sniff`
2 private → `direct`
3 blocked-in-Russia domain checks → named `exit-*` / connector / `route.final` foreign
4 `resolve` if needed for address checks
5 blocked-in-Russia address checks → foreign
6 `available_only_inside` checks → `direct` / `russian_gateway`
7 Russian domain checks: `RU_DOMAIN_SUFFIXES`, `geosite-category-ru`, explicit domains → `direct` / `russian_gateway`
8 Russian address checks: `geoip-ru`, explicit CIDRs; `resolve` if needed → `direct` / `russian_gateway`
9 generated `services`; explicitly test precedence vs `direct`, `available_only_inside`, `blocked_in_russia`,
10 generated country rules → `exit-*`
11 `route.final` foreign

Implementation options:
- insert generated `blocked` rules at proper `rules` insertion index after `sniff` + `ip_is_private`; don’t just `rules.extend`.
- find first Russian `direct` match in shipped templates and insert before it.
- OR move Russian checks into `apply` and remove duplicates from shipped `split-ru*`; keep user rules untouched.
- If preserving “settings-file rules first,” generated `blocked` must still precede matching Russian `direct`.
- don’t let `services` accidentally match earlier `direct`.

RULE-SET SOURCES
- Before emitting URLs, check `https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/<tag>.srs` or sing-geoip URL returns 200. Existing `remote_rule_set`.
- VERIFIED in repo environment: `geosite-category-ru.srs` exists. NOT verified: `geosite-category-ru-blocked`, `geosite-category-ru-blocked-all`, `geosite-category-ru-blocked-domain`, `geosite-category-ru-blocked-ip`, `geosite-category-ru-available-only-inside`. Don’t use them unless rechecked.
- Check `category-ru-available-only-inside`, `category-ru-blocked`, `category-ru-blocked-all`, `category-ru-blocked-domain`, `category-ru-blocked-ip`, `category-ru-whitelisted`, `category-ru`, `geosite-category-media-ru-blocked`,
- If no upstream lists: custom `.srs`, local/remote rule sets, verified vendor list. Build custom `.srs` from verified source data, not invented domains. Don’t name upstream lists without verification.
- Keep `download_detour=direct`; no downloads routed through unavailable exits. DNS for rule-set downloads handled separately.

TARGETS
- `blocked_in_russia` `route` target named `exit-*`, connector `connector-*-out`, or `ExitOutbound::Existing`, or default `route.final` foreign. Validate target exists / generated. Never `direct`,
- `available_only_inside` target `direct` or `russian_gateway`; verify. `russian_gateway` separate Russian gateway / `freedom` / `direct`, not mislabeled foreign `exit-*`; implement `ExitOutbound`,
- If no `russian_gateway`, `available_only_inside` → `direct`.

TESTS
- synthetic domains `.ru`, `.xn--p1ai`, `vk.com`, `yandex.com`, `ozon.ru`, `gosuslugi.ru`, etc.; don’t invent rule-set contents; test logic independently.
- `blocked_in_russia` `.ru` domain otherwise matching `RU_DOMAIN_SUFFIXES`; blocked check wins.
- blocked IP inside `geoip-ru`; blocked check wins.
- `available_only_inside` `.ru`; `direct`, not blocked/foreign.
- non-blocked Russian → `direct` / `russian_gateway`; rest → foreign.
- `services` precedence tested + documented.
- `strip` removes generated `blocked`, `available`, `resolve`, `geoip`. Reapply idempotent; empty plan restores original; render reapply.
- `sing-box check`; real `.srs` download if network available.
```

---

## P16 — Finding 16: Russian-node DNS reserve

```text
Implement kernel DNS fallback for Russian cascade node. Article Rule 4 condition 1: kernel DNS queries, `freedom`, service; local resolver reserve. Foreign DoH resolvers called from Russia can periodically fail; without reserve node stops opening Russian resources. Xray second DNS server: local/system resolver (`localhost`, `local`, `127.0.0.1`, `::1`, `/etc/resolv.conf`).

CURRENT STATE
- `backend/dns.rs`.
- `DnsServer`, `DnsTransport::{Udp,Tcp,Tls,Https,Quic,H3,Local}`; `"local"` / `"localhost"` parse to `Local`.
- Xray `apply_xray` replaces `dns.servers`; emits `"localhost"` for `Local`; doesn’t append `Local` if only foreign DoH.
- `XrayServerSettings::set_dns`.
- Sing-box `apply_singbox`: custom servers first; `final=dns-custom-0`; `route.default_domain_resolver`;
- Sing-box doc in repo: NO fallback between servers; `Local` only if listed.
- `DnsSettings { direct, remote, resolve }`; `direct=local`, `remote=1.1.1.1`, `resolve=true`.
- Split routing `dns-direct` (`local` or UDP IP); `dns-remote` DoH `remote` over `default`; Russian domains → `dns-direct`; rest → `dns-remote`.

GOAL
Add explicit local reserve for kernel DNS, separate from Russian `dns-direct`, without breaking existing DNS. Verify service connections.

XRAY IMPLEMENTATION
- `apply_xray_reserve`, `apply_xray_with_local_fallback`, `XrayServerSettings::set_dns_with_local_fallback`, or `DnsSettings` flag.
- Russian node output order: `[ <foreign DoH resolver …>, "localhost" ]`, local reserve second. Prefer `DnsTransport::Https`, e.g. `https://1.1.1.1/dns-query`. Domain-named DoH uses `https+local`, not unsupported bare domain. Repo `xray_server()` chooses `https+local://` for domain.
- Append `"localhost"` if no `DnsTransport::Local`; no duplicate. Existing `Local`, preserve order but recommend position 2. If only `Local`, don’t add foreign DoH unless requested. Don’t replace `localhost` with `1.1.1.1`.
- Preserve existing `hosts`, `queryStrategy`, and rendering options.
- Condition finding 15 `freedom`, service. Verify generated Xray routing; catch-all to foreign doesn’t accidentally capture kernel DNS incorrectly; kernel DNS queries.
- Check `queryStrategy`, `IPOnDemand`, `UseIPv4Only` / `UseIPv4v6`; don’t conflate with reserve.

SING-BOX
- Since repo says no ordered DNS fallback, verify pinned sing-box-extended before implementing. At minimum render `{ type: local, tag: dns-local-reserve }` when `local_reserve`; don’t pretend `dns.final` ordered fallback. Add explicit rules only when verified. Otherwise document Xray-specific requirement; sing-box `dns-direct=local`,

RUSSIAN PRESET + API
- `DnsSettings` add `local_reserve` / `reserve_local` / `local_fallback`, default policy decided + tested.
- Russian `install-split` render `[DoH, localhost]`.
-

TESTS
- Xray `apply_xray` `[https://1.1.1.1/dns-query, local]` given `local_reserve`; output `[https…, localhost]`; no duplicate `Local`; `[local,DoH]` ordering; `local` + `localhost`;
- `hosts`, `queryStrategy`,
-
- sing-box explicit local server; test no ordered-fallback claim;
- `xray run -test`; `sing-box check`.
```

---

## Consolidated implementation order

1. P2 switch recommended transport while preserving legacy.
2. P1 self-steal REALITY provisioning + own-domain template.
3. P3 verified XHTTP padding / XMUX / lifetime ranges.
4. P5 fingerprint validation across CLI/API/render.
5. P9 WARP connector; pair with separate fail-closed + balancer findings; require `block`, never `freedom`.
6. P15 Russian-node ordering + blocked / available-only-inside; verify actual `.srs` lists; correct `resolve` + `geoip-ru` ordering.
7. P16 DNS local reserve + service routing.
8. Cross-cutting tests: Xray + sing-box, share links, app, vpn-server, reinstall + render idempotence, secret redaction, IPv6, DNS,

Do not silently downgrade `self-steal`, `XHTTP`, `WARP`, `blocked`, `available-only-inside`, `local_reserve`, or fingerprint checks to make tests pass. Unsupported pinned-core fields must fail explicitly or use verified equivalents; document limitations.
