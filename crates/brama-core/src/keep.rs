// SPDX-License-Identifier: GPL-3.0-or-later
//! How long polkit keeps an authorization given with a password.
//!
//! firewalld lets polkit ask for the password on every call, reads included.
//! A check made at the start of a read is therefore not enough: when the
//! authorization runs out before the last call of that read, a password
//! dialog appears that nobody asked for (docs/recon.md §14). polkit does not
//! tell when an authorization of a process ends, so Brama counts the time
//! itself and stops reading a little earlier.

use std::time::{Duration, Instant};

/// Where polkitd looks for its configuration; the first file found counts.
pub const POLKITD_CONFS: [&str; 4] = [
    "/etc/polkit-1/polkitd.conf",
    "/run/polkit-1/polkitd.conf",
    "/usr/lib/polkit-1/polkitd.conf",
    "/usr/share/polkit-1/polkitd.conf",
];

/// Used by polkitd when no file says otherwise.
pub const DEFAULT_KEEP: Duration = Duration::from_secs(300);

/// More than one read of the whole state takes.
const MARGIN: Duration = Duration::from_secs(5);

/// `ExpirationSeconds` of a `polkitd.conf`.
pub fn keep_time(conf: Option<&str>) -> Duration {
    let mut ours = false;
    let mut keep = DEFAULT_KEEP;
    for line in conf.unwrap_or_default().lines().map(str::trim) {
        if line.starts_with('[') {
            ours = line == "[Polkitd]";
        } else if ours
            && let Some((key, value)) = line.split_once('=')
            && key.trim() == "ExpirationSeconds"
            && let Ok(seconds) = value.trim().parse()
        {
            keep = Duration::from_secs(seconds);
        }
    }
    keep
}

/// Follows one kept authorization after another, by the ids polkit gives.
#[derive(Debug)]
pub struct KeepClock {
    keep: Duration,
    seen: Option<(String, Instant)>,
}

impl KeepClock {
    pub fn new(keep: Duration) -> Self {
        Self { keep, seen: None }
    }

    /// Whether the authorization `id`, valid at `now`, will stay valid long
    /// enough for a read.
    pub fn lasts(&mut self, id: &str, now: Instant) -> bool {
        let since = match &self.seen {
            Some((seen, since)) if seen == id => *since,
            _ => {
                self.seen = Some((id.to_owned(), now));
                now
            }
        };
        // Kept for a few seconds only: use at least half of them.
        let margin = MARGIN.min(self.keep / 2);
        now.saturating_duration_since(since) < self.keep - margin
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_the_keep_time() {
        let ubuntu = "[Polkitd]\n#ExpirationSeconds=300\n";
        assert_eq!(keep_time(None), DEFAULT_KEEP);
        assert_eq!(keep_time(Some(ubuntu)), DEFAULT_KEEP);
        assert_eq!(
            keep_time(Some("[Polkitd]\n ExpirationSeconds = 60 \n")),
            Duration::from_secs(60)
        );
        assert_eq!(
            keep_time(Some("[Other]\nExpirationSeconds=60\n")),
            DEFAULT_KEEP
        );
        assert_eq!(
            keep_time(Some("[Polkitd]\nExpirationSeconds=soon\n")),
            DEFAULT_KEEP
        );
    }

    #[test]
    fn stops_before_the_end() {
        let start = Instant::now();
        let at = |seconds| start + Duration::from_secs(seconds);
        let mut clock = KeepClock::new(DEFAULT_KEEP);
        assert!(clock.lasts("a", start));
        assert!(clock.lasts("a", at(294)));
        assert!(!clock.lasts("a", at(295)));
        // A new password starts a new authorization.
        assert!(clock.lasts("b", at(296)));
        assert!(clock.lasts("b", at(590)));
        assert!(!clock.lasts("b", at(591)));
    }

    #[test]
    fn a_short_keep_time_is_still_used() {
        let start = Instant::now();
        let mut clock = KeepClock::new(Duration::from_secs(4));
        assert!(clock.lasts("a", start));
        assert!(!clock.lasts("a", start + Duration::from_secs(2)));
        let mut never = KeepClock::new(Duration::ZERO);
        assert!(!never.lasts("a", start));
    }
}
