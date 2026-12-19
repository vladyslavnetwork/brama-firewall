// SPDX-License-Identifier: GPL-3.0-or-later
//! Rules Brama opened «for 1 hour», with the time they close.
//!
//! firewalld does not tell how long a rule with a timeout has left, so Brama
//! notes `(zone, item, until)` itself when it opens one. The notes are only
//! believed while they agree with what firewalld applies.

use crate::zone_rules::ZoneItem;

/// A rule Brama opened with a timeout.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TimedRule {
    pub zone: String,
    pub item: ZoneItem,
    /// Unix time, in seconds, when firewalld removes it.
    pub until: i64,
}

/// Keeps the notes that still describe a rule of Brama's.
///
/// `present` tells whether the rule is in the runtime configuration of the
/// zone now: `Some(false)` when it is not (expired, `--reload`, removed by
/// someone), `None` when the zone's rules are not known (locked, or another
/// zone than the one read): such notes stay as they are.
///
/// A rule that is still there after its time is no longer the temporary
/// rule Brama opened (someone added it again), so its note goes too.
pub fn reconcile(
    rules: &[TimedRule],
    now: i64,
    present: impl Fn(&str, &ZoneItem) -> Option<bool>,
) -> Vec<TimedRule> {
    rules
        .iter()
        .filter(|rule| match present(&rule.zone, &rule.item) {
            None => true,
            Some(false) => false,
            Some(true) => rule.until > now,
        })
        .cloned()
        .collect()
}

/// Replaces the note of the same rule, if any, with a new one.
pub fn record(rules: &mut Vec<TimedRule>, rule: TimedRule) {
    rules.retain(|r| !(r.zone == rule.zone && r.item == rule.item));
    rules.push(rule);
}

/// When the rule closes, if it is one Brama opened and its time has not
/// passed.
pub fn until(rules: &[TimedRule], zone: &str, item: &ZoneItem, now: i64) -> Option<i64> {
    rules
        .iter()
        .find(|r| r.zone == zone && &r.item == item && r.until > now)
        .map(|r| r.until)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::zone_rules::{Port, Protocol};

    fn rule(zone: &str, item: ZoneItem, until: i64) -> TimedRule {
        TimedRule {
            zone: zone.into(),
            item,
            until,
        }
    }

    fn ssh() -> ZoneItem {
        ZoneItem::Service("ssh".into())
    }

    fn port() -> ZoneItem {
        ZoneItem::Port(Port {
            start: 8080,
            end: 8080,
            protocol: Protocol::Tcp,
        })
    }

    #[test]
    fn kept_while_present_and_in_time() {
        let rules = vec![rule("home", ssh(), 1000), rule("home", port(), 1000)];
        assert_eq!(reconcile(&rules, 500, |_, _| Some(true)), rules);
    }

    #[test]
    fn gone_from_firewalld() {
        let rules = vec![rule("home", ssh(), 1000), rule("home", port(), 1000)];
        let kept = reconcile(&rules, 500, |_, item| Some(item != &ssh()));
        assert_eq!(kept, vec![rule("home", port(), 1000)]);
    }

    #[test]
    fn present_after_its_time_is_someone_elses() {
        let rules = vec![rule("home", ssh(), 1000)];
        assert_eq!(reconcile(&rules, 1000, |_, _| Some(true)), vec![]);
        assert_eq!(reconcile(&rules, 2000, |_, _| Some(true)), vec![]);
    }

    #[test]
    fn unknown_zones_keep_their_notes() {
        let rules = vec![rule("home", ssh(), 1000), rule("work", ssh(), 1000)];
        let kept = reconcile(&rules, 2000, |zone, _| (zone == "work").then_some(false));
        assert_eq!(kept, vec![rule("home", ssh(), 1000)]);
    }

    #[test]
    fn record_replaces_and_until_looks_up() {
        let mut rules = vec![rule("home", ssh(), 1000)];
        record(&mut rules, rule("home", ssh(), 4600));
        record(&mut rules, rule("work", ssh(), 2000));
        assert_eq!(rules.len(), 2);
        assert_eq!(until(&rules, "home", &ssh(), 500), Some(4600));
        assert_eq!(until(&rules, "work", &ssh(), 2000), None);
        assert_eq!(until(&rules, "home", &port(), 500), None);
    }
}
