// Copyright (c) 2026 Aryamind SARL.
// Licensed under the Apache License, Version 2.0.

//! ISO 8601 / RFC 3339 timestamp formatting per design doc §3.3.
//! Format: `YYYY-MM-DDTHH:MM:SSZ`. UTC zone designator `Z`, no fractional
//! seconds, no offset other than `Z`. Sub-second components are truncated
//! (not rounded).

/// Format a UNIX timestamp (seconds since epoch) as `YYYY-MM-DDTHH:MM:SSZ`.
/// Pure pre-`chrono` implementation so the helper compiles without pulling
/// the full `chrono::format` machinery into the WASM bundle.
pub fn format(secs: i64) -> String {
    // Algorithm cribbed from Howard Hinnant's date library: integer-only
    // conversion from days-since-1970 to (year, month, day). 86400 secs/day.
    let total_secs = secs;
    let mut day_secs = total_secs.rem_euclid(86_400);
    let mut days = total_secs.div_euclid(86_400);

    let hour = day_secs / 3600;
    day_secs -= hour * 3600;
    let minute = day_secs / 60;
    let second = day_secs - minute * 60;

    // Shift epoch to 0000-03-01 (so leap years sit at the end of each year).
    days += 719_468;
    let era = days.div_euclid(146_097);
    let doe = (days - era * 146_097) as u32; // [0, 146096]
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365; // [0, 399]
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100); // [0, 365]
    let mp = (5 * doy + 2) / 153; // [0, 11]
    let d = doy - (153 * mp + 2) / 5 + 1; // [1, 31]
    let m = if mp < 10 { mp + 3 } else { mp - 9 }; // [1, 12]
    let year = if m <= 2 { y + 1 } else { y };
    let _ = days; // silence unused after shadow

    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
        year, m, d, hour, minute, second
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn epoch() {
        assert_eq!(format(0), "1970-01-01T00:00:00Z");
    }

    #[test]
    fn known_2026() {
        // 2026-05-12T14:32:18Z = 1778596338
        // Verify by re-derivation via the chrono test below in design doc spec.
        assert_eq!(format(1_778_596_338), "2026-05-12T14:32:18Z");
    }

    #[test]
    fn pre_epoch_negative() {
        // 1969-12-31T23:59:59Z = -1
        assert_eq!(format(-1), "1969-12-31T23:59:59Z");
    }

    #[test]
    fn leap_year_feb29() {
        // 2024-02-29T12:00:00Z = 1709208000
        assert_eq!(format(1_709_208_000), "2024-02-29T12:00:00Z");
    }
}
