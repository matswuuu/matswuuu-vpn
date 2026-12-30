//! Android: the VPN's notification while connected. It stays for as long as the VPN is up,
//! and shows what the VPN connects through, with which protocol, how fast data moves now and
//! how much has moved since connecting.
//!
//! The counts come from where the traffic passes: tun2proxy counts what it carries between
//! the TUN and the core's SOCKS inbound (xray, sing-box); amneziawg-go reports its peer's
//! byte counters on stdout ([`Counters`]).

use std::collections::VecDeque;
use std::time::{Duration, Instant};

use vpn_api::AddUserResponse;
use vpn_i18n::tr;

use super::TunnelConfig;

/// Bytes moved: received (down) and sent (up).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct Totals {
    pub rx: u64,
    pub tx: u64,
}

impl Totals {
    /// What was moved after `base` was.
    pub fn since(self, base: Self) -> Self {
        Self {
            rx: self.rx.saturating_sub(base.rx),
            tx: self.tx.saturating_sub(base.tx),
        }
    }
}

/// What the speed is averaged over: the counters move in steps of about a second.
const SPEED_WINDOW: Duration = Duration::from_secs(3);

/// The speed from successive [`Totals`].
#[derive(Debug, Default)]
pub(crate) struct Meter {
    samples: VecDeque<(Instant, Totals)>,
}

impl Meter {
    /// Add the totals counted at `at`; returns bytes per second over the last
    /// [`SPEED_WINDOW`] (zero until there are two samples).
    pub fn push(&mut self, at: Instant, totals: Totals) -> Totals {
        self.samples
            .retain(|(then, _)| at.saturating_duration_since(*then) <= SPEED_WINDOW);
        let speed = match self.samples.front() {
            Some(&(then, old)) => {
                let secs = at.saturating_duration_since(then).as_secs_f64();
                let moved = totals.since(old);
                if secs > 0.0 {
                    Totals {
                        rx: (moved.rx as f64 / secs) as u64,
                        tx: (moved.tx as f64 / secs) as u64,
                    }
                } else {
                    Totals::default()
                }
            }
            None => Totals::default(),
        };
        self.samples.push_back((at, totals));
        speed
    }
}

/// How `config` connects, for showing: `VLESS · REALITY · TCP`, `Hysteria2`, `AmneziaWG`.
pub(crate) fn protocol(config: &TunnelConfig) -> String {
    match config {
        TunnelConfig::Single(c) => protocol_of(c),
        TunnelConfig::Split(split) => tr!("Split routing · {n} exits", n = split.exits.len()),
    }
}

fn protocol_of(config: &AddUserResponse) -> String {
    use vpn_api::{singbox, ClientSecurity, InboundProtocol};
    let parts = match config {
        AddUserResponse::Xray(c) => vec![
            match c.inbound_protocol {
                InboundProtocol::Vless => "VLESS",
                InboundProtocol::Vmess => "VMess",
                InboundProtocol::Trojan => "Trojan",
            },
            match c.security {
                ClientSecurity::None => "",
                ClientSecurity::Tls { .. } => "TLS",
                ClientSecurity::Reality { .. } => "REALITY",
            },
            network(c.transport.network()),
        ],
        AddUserResponse::SingBox(c) => {
            let name = match c.credentials {
                singbox::Credentials::Vless { .. } => "VLESS",
                singbox::Credentials::Vmess { .. } => "VMess",
                singbox::Credentials::Trojan { .. } => "Trojan",
                singbox::Credentials::Shadowsocks { .. } => "Shadowsocks",
                singbox::Credentials::Hysteria2 { .. } => "Hysteria2",
                singbox::Credentials::Tuic { .. } => "TUIC",
                singbox::Credentials::Naive { .. } => "NaiveProxy",
            };
            // QUIC (and naive) always run over TLS, without a v2ray transport.
            if matches!(
                c.credentials,
                singbox::Credentials::Hysteria2 { .. }
                    | singbox::Credentials::Tuic { .. }
                    | singbox::Credentials::Naive { .. }
            ) {
                vec![name]
            } else {
                vec![
                    name,
                    match c.security {
                        singbox::ClientSecurity::None => "",
                        singbox::ClientSecurity::Tls { .. } => "TLS",
                        singbox::ClientSecurity::Reality { .. } => "REALITY",
                    },
                    network(c.transport.network()),
                ]
            }
        }
        AddUserResponse::AmneziaWg(_) => vec!["AmneziaWG"],
        AddUserResponse::NaiveProxy(_) => vec!["NaiveProxy"],
    };
    parts
        .into_iter()
        .filter(|p| !p.is_empty())
        .collect::<Vec<_>>()
        .join(" · ")
}

/// A transport's share-link name as it is usually written.
fn network(name: &str) -> &str {
    match name {
        "tcp" => "TCP",
        "ws" => "WebSocket",
        "grpc" => "gRPC",
        "httpupgrade" => "HTTPUpgrade",
        "xhttp" => "XHTTP",
        other => other,
    }
}

/// One line amneziawg-go printed, if it is its counters (`traffic RX TX`).
pub(crate) fn awg_traffic(line: &str) -> Option<Totals> {
    let mut fields = line.strip_prefix("traffic ")?.split_whitespace();
    let rx = fields.next()?.parse().ok()?;
    let tx = fields.next()?.parse().ok()?;
    Some(Totals { rx, tx })
}

#[cfg(target_os = "android")]
pub(crate) use android::*;

#[cfg(target_os = "android")]
mod android {
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::{Arc, Once};

    use tauri::{AppHandle, Manager};
    use tauri_plugin_vpn_tunnel::{NotificationArgs, VpnTunnelExt};

    use super::*;
    use crate::tunnel::Watch;
    use crate::App;

    /// How often the notification is brought up to date.
    const TICK: Duration = Duration::from_secs(1);

    /// Byte counters one side writes and another reads.
    #[derive(Debug, Default)]
    pub(crate) struct Counters {
        rx: AtomicU64,
        tx: AtomicU64,
    }

    impl Counters {
        const fn new() -> Self {
            Self {
                rx: AtomicU64::new(0),
                tx: AtomicU64::new(0),
            }
        }

        pub fn set(&self, totals: Totals) {
            self.rx.store(totals.rx, Ordering::Relaxed);
            self.tx.store(totals.tx, Ordering::Relaxed);
        }

        pub fn get(&self) -> Totals {
            Totals {
                rx: self.rx.load(Ordering::Relaxed),
                tx: self.tx.load(Ordering::Relaxed),
            }
        }
    }

    /// tun2proxy's totals, over every connection this process made (it never resets them).
    static PROXIED: Counters = Counters::new();

    unsafe extern "C" fn proxied(
        status: *const tun2proxy::TrafficStatus,
        _: *mut std::ffi::c_void,
    ) {
        // SAFETY: tun2proxy passes its totals, valid for the call.
        if let Some(status) = unsafe { status.as_ref() } {
            // tun2proxy's tx is what it read from the TUN: sent.
            PROXIED.set(Totals {
                rx: status.rx,
                tx: status.tx,
            });
        }
    }

    /// Where a connection's counts come from.
    #[derive(Debug, Clone)]
    pub(crate) enum Traffic {
        /// tun2proxy's ([`proxied`]), less what they were at connecting.
        Proxied { base: Totals },
        /// The core's own, as it last reported them.
        Own(Arc<Counters>),
    }

    impl Traffic {
        /// Counting what tun2proxy carries from now on; before it starts.
        pub fn proxied() -> Self {
            static CALLBACK: Once = Once::new();
            CALLBACK.call_once(|| {
                // SAFETY: `proxied` only reads the pointer it is given, during the call; the
                // context pointer is unused. tun2proxy counts nothing without a callback.
                unsafe {
                    tun2proxy::tun2proxy_set_traffic_status_callback(
                        1,
                        Some(proxied),
                        std::ptr::null_mut(),
                    );
                }
            });
            Self::Proxied {
                base: PROXIED.get(),
            }
        }

        fn totals(&self) -> Totals {
            match self {
                Self::Proxied { base } => PROXIED.get().since(*base),
                Self::Own(counters) => counters.get(),
            }
        }
    }

    /// Keep the VPN's notification up to date, until stopped: connected through `server`
    /// with `protocol` since `since` (Unix time, s), with what `traffic` counts. With the
    /// details turned off in the settings it only says it is connected, through `server`.
    pub(crate) fn spawn(
        app: AppHandle,
        server: String,
        protocol: String,
        since: u64,
        traffic: Traffic,
    ) -> Watch {
        Watch::spawn(|mut stopped| async move {
            let mut meter = Meter::default();
            // Without details the notification doesn't change: it is shown once (per language),
            // in the language it was shown in.
            let mut shown_plain: Option<String> = None;
            loop {
                let totals = traffic.totals();
                let speed = meter.push(Instant::now(), totals);
                // As set now: this task's own language is the one it started in.
                let (details, locale) = app.state::<App>().notification_settings();
                let args = NotificationArgs {
                    server: server.clone(),
                    protocol: protocol.clone(),
                    rx: totals.rx,
                    tx: totals.tx,
                    rx_speed: speed.rx,
                    tx_speed: speed.tx,
                    since,
                    locale,
                    details,
                };
                if details || shown_plain.as_deref() != Some(args.locale.as_str()) {
                    // Failing changes nothing: the VPN service is gone (disconnecting), or the
                    // next tick shows the numbers anyway.
                    let _ = app.vpn_tunnel().update_notification(&args).await;
                }
                shown_plain = (!details).then(|| args.locale.clone());
                tokio::select! {
                    _ = &mut stopped => return,
                    () = tokio::time::sleep(TICK) => {}
                }
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tunnel::config::tests::{singbox_user, xray_user};

    #[test]
    fn speed_is_averaged_over_the_last_seconds() {
        let start = Instant::now();
        let at = |s: u64| start + Duration::from_secs(s);
        let t = |rx: u64, tx: u64| Totals { rx, tx };
        let mut meter = Meter::default();
        assert_eq!(meter.push(at(0), t(0, 0)), t(0, 0));
        assert_eq!(meter.push(at(1), t(1000, 100)), t(1000, 100));
        // The counters stood still for a second: still the average.
        assert_eq!(meter.push(at(2), t(1000, 100)), t(500, 50));
        assert_eq!(meter.push(at(3), t(4000, 400)), t(1333, 133));
        // At 4 s the 0 s sample is out of the window.
        assert_eq!(meter.push(at(4), t(4000, 400)), t(1000, 100));
        assert_eq!(meter.push(at(7), t(4000, 400)), t(0, 0));
        // A counter going back (a reset) reads as nothing moved.
        assert_eq!(meter.push(at(8), t(0, 0)), t(0, 0));
    }

    #[test]
    fn amneziawg_reports_its_counters() {
        assert_eq!(
            awg_traffic("traffic 1234 56"),
            Some(Totals { rx: 1234, tx: 56 })
        );
        assert_eq!(awg_traffic("handshake"), None);
        assert_eq!(awg_traffic("traffic 12"), None);
    }

    #[test]
    fn protocols_are_named_as_usually_written() {
        let single = |c| protocol(&TunnelConfig::Single(c));
        assert_eq!(
            single(AddUserResponse::Xray(xray_user())),
            "VLESS · REALITY · TCP"
        );
        let mut plain = xray_user();
        plain.inbound_protocol = vpn_api::InboundProtocol::Vmess;
        plain.security = vpn_api::ClientSecurity::None;
        assert_eq!(single(AddUserResponse::Xray(plain)), "VMess · TCP");
        assert_eq!(
            single(AddUserResponse::SingBox(singbox_user(
                vpn_api::singbox::Credentials::Trojan {
                    password: "pw".into()
                }
            ))),
            "Trojan · TLS · WebSocket"
        );
        assert_eq!(
            single(AddUserResponse::SingBox(singbox_user(
                vpn_api::singbox::Credentials::Hysteria2 {
                    password: "pw".into(),
                    obfs_password: None,
                }
            ))),
            "Hysteria2"
        );
        let split = crate::tunnel::split::tests::split();
        let exits = split.exits.len();
        assert_eq!(
            protocol(&TunnelConfig::Split(split)),
            format!("Split routing · {exits} exits")
        );
    }
}
