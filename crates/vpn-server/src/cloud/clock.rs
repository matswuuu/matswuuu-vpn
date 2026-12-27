//! UTC calendar time, for the dates request signatures carry.

use std::time::{SystemTime, UNIX_EPOCH};

/// A moment in UTC, split into its calendar parts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Utc {
    /// Days since 1970-01-01 (a Thursday).
    pub(crate) days: u64,
    pub(crate) year: i64,
    /// 1-12.
    pub(crate) month: u8,
    /// 1-31.
    pub(crate) day: u8,
    pub(crate) hour: u8,
    pub(crate) minute: u8,
    pub(crate) second: u8,
}

impl Utc {
    /// `t`, or the epoch for times before it.
    pub(crate) fn of(t: SystemTime) -> Self {
        let secs = t.duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs());
        let days = secs / 86400;
        let rem = secs % 86400;
        // Civil date from days since 1970-01-01 (Howard Hinnant's algorithm).
        let z = days as i64 + 719_468;
        let era = z.div_euclid(146_097);
        let doe = z.rem_euclid(146_097);
        let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
        let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
        let mp = (5 * doy + 2) / 153;
        let day = doy - (153 * mp + 2) / 5 + 1;
        let month = if mp < 10 { mp + 3 } else { mp - 9 };
        let year = yoe + era * 400 + i64::from(month <= 2);
        // Each part is in range by construction: month 1-12, day 1-31, and the time of day.
        Self {
            days,
            year,
            month: month as u8,
            day: day as u8,
            hour: (rem / 3600) as u8,
            minute: (rem % 3600 / 60) as u8,
            second: (rem % 60) as u8,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    #[test]
    fn calendar_parts() {
        let at = |secs| Utc::of(UNIX_EPOCH + Duration::from_secs(secs));
        let epoch = at(0);
        assert_eq!(
            (epoch.year, epoch.month, epoch.day, epoch.days),
            (1970, 1, 1, 0)
        );
        let leap = at(951_782_400); // 2000-02-29
        assert_eq!((leap.year, leap.month, leap.day), (2000, 2, 29));
        let t = at(1_796_169_600 + 3_723); // 2026-12-02 01:02:03
        assert_eq!(
            (t.year, t.month, t.day, t.hour, t.minute, t.second),
            (2026, 12, 2, 1, 2, 3)
        );
    }
}
