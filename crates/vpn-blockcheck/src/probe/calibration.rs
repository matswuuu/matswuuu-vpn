//! Finding the DPI by its reaction to a blocked name: pairs of connections, one sending a
//! harmless name ("control") and one the blocked name, each ClientHello with the same limited
//! TTL. Below the DPI both expire at a router; from the DPI on, the blocked one is reset (or
//! silently dropped) while the control still expires further out. Each boundary is confirmed
//! a few times, and must hold above it, before it is trusted.

use std::io::{self, Write};
use std::net::SocketAddr;
use std::time::{Duration, Instant};

use super::capture::TcpCapture;
use super::icmp::{self, Flow};
use super::ttl::{client_hello, connect_with_port, set_ttl, CONNECT_TIMEOUT, HOP_TIMEOUT};

/// The most all attempts may take.
const BUDGET: Duration = Duration::from_secs(45);
const REPEATS: usize = 3;

/// What one TTL-limited ClientHello got.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Attempt {
    Reset,
    Expired,
    /// The other end closed the connection (FIN).
    Closed,
    /// The other end answered.
    Response,
    Timeout,
}

/// A control attempt and a blocked-name attempt with the same TTL.
#[derive(Debug, Clone, Copy)]
struct Pair {
    control: Attempt,
    test: Attempt,
}

impl Pair {
    /// Both expired: the DPI is further out.
    fn clear(self) -> bool {
        self.control == Attempt::Expired && self.test == Attempt::Expired
    }

    fn control_expired(self) -> bool {
        self.control == Attempt::Expired
    }

    /// Only the blocked name vanished.
    fn differential_drop(self) -> bool {
        self.control_expired() && self.test == Attempt::Timeout
    }

    /// Only the blocked name was reset.
    fn differential_reset(self) -> bool {
        matches!(self.control, Attempt::Expired | Attempt::Timeout) && self.test == Attempt::Reset
    }
}

/// Where a calibration found the DPI.
#[derive(Debug, Default, PartialEq, Eq)]
pub(super) struct Boundary {
    /// Where probes past the DPI start from (an upper bound on it; 0 for the first hop).
    pub(super) hop: u8,
    /// The blocked name was dropped, not reset.
    pub(super) silent: bool,
    /// The last TTL where both names expired.
    pub(super) last_clear: Option<u8>,
    /// The first TTL where the blocked name was reset or dropped.
    pub(super) first: u8,
    /// A TTL at or above `first` where the control expired.
    pub(super) witness: Option<u8>,
}

/// Look for the DPI on the way to `target` with the blocked name `sni`, up to `max_ttl` hops;
/// why it was not found otherwise.
pub(super) fn calibrate(target: SocketAddr, sni: &str, max_ttl: u8) -> Result<Boundary, String> {
    // The control must differ from the tested name.
    let control_sni = if sni
        .trim_end_matches('.')
        .eq_ignore_ascii_case("example.com")
    {
        "example.net"
    } else {
        "example.com"
    };
    let deadline = Instant::now() + BUDGET;
    scan(max_ttl, |ttl, control| {
        attempt(
            target,
            if control { control_sni } else { sni },
            ttl,
            deadline,
        )
    })
}

fn scan(
    max_ttl: u8,
    mut observe: impl FnMut(u8, bool) -> Result<Attempt, String>,
) -> Result<Boundary, String> {
    let mut pair = |ttl: u8| -> Result<Pair, String> {
        Ok(Pair {
            control: observe(ttl, true)?,
            test: observe(ttl, false)?,
        })
    };
    let mut last_clear = None;
    for ttl in 1..=max_ttl {
        let observation = pair(ttl)?;
        if observation.clear() {
            last_clear = Some(ttl);
        }
        // Positive controls at and above the drop are needed; a clear lower hop isn't: the
        // DPI may act at the first hop.
        if observation.differential_drop() {
            if let Some(lower) = last_clear {
                for _ in 0..REPEATS {
                    if !pair(lower)?.clear() {
                        return Err("unstable_lower_boundary".into());
                    }
                }
            }
            for _ in 1..REPEATS {
                if !pair(ttl)?.differential_drop() {
                    return Err("unstable_drop_boundary".into());
                }
            }
            let higher = ttl
                .checked_add(1)
                .filter(|h| *h <= max_ttl)
                .ok_or("no_control_expiry_beyond_drop")?;
            for _ in 0..REPEATS {
                if !pair(higher)?.differential_drop() {
                    return Err("non_monotonic_drop_boundary".into());
                }
            }
            // A drop at the first hop is hop 0: probes of targets start past it.
            return Ok(Boundary {
                hop: if ttl == 1 { 0 } else { ttl },
                silent: true,
                last_clear,
                first: ttl,
                witness: Some(higher),
            });
        }
        if observation.differential_reset() {
            let mut witness = observation.control_expired().then_some(ttl);
            // Routers may not answer: recheck the last clear hop, adjacent or not.
            if let Some(lower) = last_clear {
                for _ in 0..REPEATS {
                    if !pair(lower)?.clear() {
                        return Err("unstable_lower_boundary".into());
                    }
                }
            }
            for _ in 1..REPEATS {
                let confirmation = pair(ttl)?;
                if !confirmation.differential_reset() {
                    return Err("unstable_reset_boundary".into());
                }
                witness = witness.or(confirmation.control_expired().then_some(ttl));
            }
            // A control expiring at or above the reset rules out the host itself resetting;
            // the reset must hold above the boundary too (at least one hop up).
            for higher in (ttl..max_ttl).map(|t| t + 1) {
                let confirmation = pair(higher)?;
                if !confirmation.differential_reset() {
                    return Err("non_monotonic_reset_boundary".into());
                }
                witness = witness.or(confirmation.control_expired().then_some(higher));
                if witness.is_some() {
                    break;
                }
            }
            if witness.is_none() {
                return Err("no_control_expiry_beyond_reset".into());
            }
            // An upper bound on the DPI; probes of targets start past it.
            return Ok(Boundary {
                hop: ttl,
                silent: false,
                last_clear,
                first: ttl,
                witness,
            });
        }
        if observation.test == Attempt::Reset {
            return Err("control_not_clear_at_reset".into());
        }
    }
    Err("no_repeatable_reset_boundary".into())
}

/// The remaining time before `deadline`, at most `limit`.
fn remaining(deadline: Instant, limit: Duration) -> Result<Duration, String> {
    let left = deadline.saturating_duration_since(Instant::now());
    if left.is_zero() {
        Err("rst_calibration_budget_exhausted".into())
    } else {
        Ok(left.min(limit))
    }
}

/// Connect to `target` (normal TTL), send a ClientHello for `sni` with `ttl`, and see what
/// comes back.
fn attempt(target: SocketAddr, sni: &str, ttl: u8, deadline: Instant) -> Result<Attempt, String> {
    let timeout = remaining(deadline, CONNECT_TIMEOUT)?;
    let icmp = icmp::socket(target.ip()).map_err(|e| e.to_string())?;
    // Only a capture tells an injected reset from a FIN, a TLS alert or a local error.
    let capture = TcpCapture::start(target);
    let (port, connection) = connect_with_port(target, timeout);
    let mut router = None;
    let mut hello_ms = None;
    let measured = (|| -> io::Result<()> {
        let mut tcp = connection?;
        tcp.set_nodelay(true)?;
        tcp.set_write_timeout(Some(
            remaining(deadline, CONNECT_TIMEOUT).map_err(io::Error::other)?,
        ))?;
        let local = tcp.local_addr()?;
        icmp.bind(&SocketAddr::new(local.ip(), 0).into())?;
        // Only the ClientHello is TTL-limited; the TTL stays for retransmissions.
        set_ttl(&tcp, target, ttl)?;
        let hello = client_hello(sni)?;
        hello_ms = Some(capture.elapsed_ms());
        tcp.write_all(&hello)?;
        let flow = Flow {
            local_ip: Some(local.ip()),
            local_port: local.port(),
            target,
        };
        let wait = remaining(deadline, HOP_TIMEOUT).map_err(io::Error::other)?;
        router = icmp::wait_for_time_exceeded(&icmp, flow, wait)?;
        Ok(())
    })();
    let captured = capture.finish(port);
    if let Some(error) = captured.error {
        return Err(format!("rst_capture_unavailable: {error}"));
    }
    let after_hello = |observed_ms: u64| hello_ms.is_some_and(|sent| observed_ms >= sent);
    let reset = captured
        .segments
        .iter()
        .any(|s| s.rst && after_hello(s.observed_ms));
    Ok(if reset {
        // Seen even if the write failed because of it.
        Attempt::Reset
    } else if router.is_some() {
        Attempt::Expired
    } else if let Err(e) = measured {
        return Err(e.to_string());
    } else if captured.segments.iter().any(|s| s.fin) {
        Attempt::Closed
    } else if captured.segments.iter().any(|s| s.payload_bytes > 0) {
        Attempt::Response
    } else {
        Attempt::Timeout
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use Attempt::{Expired, Reset, Timeout};

    #[test]
    fn brackets_a_reset_and_takes_its_upper_bound() {
        let found = scan(8, |ttl, control| {
            Ok(if !control && ttl >= 4 { Reset } else { Expired })
        })
        .unwrap();
        assert_eq!(found.hop, 4);
        assert_eq!(found.last_clear, Some(3));
        assert_eq!(found.first, 4);
        assert!(!found.silent);
    }

    #[test]
    fn finds_a_silent_drop() {
        let found = scan(15, |ttl, control| {
            Ok(if ttl < 8 || control { Expired } else { Timeout })
        })
        .unwrap();
        assert_eq!(
            found,
            Boundary {
                hop: 8,
                silent: true,
                last_clear: Some(7),
                first: 8,
                witness: Some(9),
            }
        );
    }

    #[test]
    fn a_drop_at_the_first_hop_is_hop_zero() {
        let found = scan(6, |_, control| Ok(if control { Expired } else { Timeout })).unwrap();
        assert_eq!(found.hop, 0);
        assert_eq!(found.last_clear, None);
        assert_eq!(found.witness, Some(2));
    }

    #[test]
    fn transient_or_changing_boundaries_are_refused() {
        for changing_lower in [false, true] {
            let mut counts = HashMap::new();
            let result = scan(6, |ttl, control| {
                let count = counts.entry((ttl, control)).or_insert(0);
                *count += 1;
                let dropped = !control
                    && ((ttl >= 3 && (changing_lower || *count == 1))
                        || (changing_lower && ttl == 2 && *count > 1));
                Ok(if dropped { Timeout } else { Expired })
            });
            assert_eq!(
                result.unwrap_err(),
                if changing_lower {
                    "unstable_lower_boundary"
                } else {
                    "unstable_drop_boundary"
                }
            );
        }
    }

    #[test]
    fn a_drop_must_hold_above_and_have_a_control_beyond() {
        let result = scan(6, |ttl, control| {
            Ok(if ttl == 3 && !control {
                Timeout
            } else {
                Expired
            })
        });
        assert_eq!(result.unwrap_err(), "non_monotonic_drop_boundary");
        let result = scan(4, |ttl, control| {
            Ok(if ttl < 4 || control { Expired } else { Timeout })
        });
        assert_eq!(result.unwrap_err(), "no_control_expiry_beyond_drop");
    }

    #[test]
    fn resets_need_a_clear_control_and_a_witness() {
        assert_eq!(
            scan(8, |_, _| Ok(Reset)).unwrap_err(),
            "control_not_clear_at_reset"
        );
        let result = scan(4, |_, control| Ok(if control { Timeout } else { Reset }));
        assert_eq!(result.unwrap_err(), "no_control_expiry_beyond_reset");
        let mut injected = false;
        let result = scan(6, |ttl, control| {
            let reset = ttl == 3 && !control && !injected;
            injected |= reset;
            Ok(if reset { Reset } else { Expired })
        });
        assert_eq!(result.unwrap_err(), "unstable_reset_boundary");
        let result = scan(6, |ttl, control| {
            Ok(if ttl == 3 && !control { Reset } else { Expired })
        });
        assert_eq!(result.unwrap_err(), "non_monotonic_reset_boundary");
    }

    #[test]
    fn gaps_in_router_answers_keep_a_range() {
        let found = scan(8, |ttl, control| {
            Ok(if !control && ttl >= 4 {
                Reset
            } else if (3..=5).contains(&ttl) {
                Timeout
            } else {
                Expired
            })
        })
        .unwrap();
        assert_eq!(found.hop, 4);
        assert_eq!(found.last_clear, Some(2));
        assert_eq!(found.witness, Some(6));
    }

    #[test]
    fn nothing_answering_finds_nothing() {
        assert!(scan(4, |_, _| Ok(Timeout)).is_err());
        let result = scan(6, |ttl, _| {
            if ttl == 3 {
                Err("connection timed out".to_string())
            } else {
                Ok(Expired)
            }
        });
        assert_eq!(result.unwrap_err(), "connection timed out");
    }
}
