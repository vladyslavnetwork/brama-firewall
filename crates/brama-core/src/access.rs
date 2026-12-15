// SPDX-License-Identifier: GPL-3.0-or-later
//! How much of firewalld the application may read without asking for a
//! password (docs/architecture.md, «Рівні доступу»).
//!
//! The level is never stored or assumed: it is derived from non-interactive
//! polkit checks (`CheckAuthorization` with flags = 0) made just before the
//! data is needed, so it drops back silently when a retained authorization
//! expires.

/// Results of the non-interactive polkit checks for this process.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct AuthorizationChecks {
    /// `org.fedoraproject.FirewallD1.config.info`: runtime zone contents.
    pub config_info: bool,
    /// `org.fedoraproject.FirewallD1.config`: changes and permanent config.
    pub config: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum AccessLevel {
    /// Only `info` methods: zone names, active zones, panic mode.
    /// The default on Ubuntu (server polkit policy of firewalld).
    Locked,
    /// Runtime zone contents are readable without a password (the
    /// administrator chose the desktop polkit policy of firewalld).
    RuntimeReadable,
    /// Everything, for as long as polkit retains the authorization obtained
    /// with «Unlock».
    Unlocked,
}

impl AccessLevel {
    pub fn from_checks(checks: AuthorizationChecks) -> Self {
        if checks.config {
            Self::Unlocked
        } else if checks.config_info {
            Self::RuntimeReadable
        } else {
            Self::Locked
        }
    }

    /// Runtime contents of zones (services, ports, …) may be read
    /// automatically, without risking a password dialog.
    pub fn can_read_runtime(self) -> bool {
        self >= Self::RuntimeReadable
    }

    /// Permanent configuration may be read automatically.
    pub fn can_read_permanent(self) -> bool {
        self == Self::Unlocked
    }

    /// «Unlock» makes sense: something is still hidden.
    pub fn can_unlock(self) -> bool {
        self != Self::Unlocked
    }

    /// The overview shows the «rule details are hidden» banner.
    pub fn hides_rule_details(self) -> bool {
        self == Self::Locked
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn level(config_info: bool, config: bool) -> AccessLevel {
        AccessLevel::from_checks(AuthorizationChecks {
            config_info,
            config,
        })
    }

    #[test]
    fn level_from_checks() {
        assert_eq!(level(false, false), AccessLevel::Locked);
        assert_eq!(level(true, false), AccessLevel::RuntimeReadable);
        assert_eq!(level(true, true), AccessLevel::Unlocked);
        // `all` implies both, but `config` alone is enough to read everything.
        assert_eq!(level(false, true), AccessLevel::Unlocked);
    }

    #[test]
    fn expiry_falls_back_by_policy() {
        // Server policy: after the retained authorization expires.
        assert_eq!(level(false, false), AccessLevel::Locked);
        // Desktop policy: config.info stays allowed.
        assert_eq!(level(true, false), AccessLevel::RuntimeReadable);
    }

    #[test]
    fn permissions() {
        use AccessLevel::*;
        assert!(!Locked.can_read_runtime());
        assert!(RuntimeReadable.can_read_runtime());
        assert!(Unlocked.can_read_runtime());

        assert!(!Locked.can_read_permanent());
        assert!(!RuntimeReadable.can_read_permanent());
        assert!(Unlocked.can_read_permanent());

        assert!(Locked.can_unlock());
        assert!(RuntimeReadable.can_unlock());
        assert!(!Unlocked.can_unlock());

        assert!(Locked.hides_rule_details());
        assert!(!RuntimeReadable.hides_rule_details());
        assert!(!Unlocked.hides_rule_details());
    }
}
