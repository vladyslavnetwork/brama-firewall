// SPDX-License-Identifier: GPL-3.0-or-later
//! One word for the state of the computer, as the indicator shows it.

use crate::network::NetConnection;

/// What needs the user's attention.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Concern {
    /// ufw filters next to firewalld.
    Ufw,
    /// This connection of the user is in the trusted zone.
    Trusted(String),
    /// Something other than Brama changed the zone of this network, and the
    /// user has not looked since.
    ZoneChanged(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum Guard {
    #[default]
    Fine,
    Warning(Concern),
    /// Panic mode: nothing gets in or out.
    Blocked,
}

impl Guard {
    /// The worst of what is known. `changed` is the network whose zone was
    /// changed not through Brama, if the user has not seen it yet.
    pub fn new(
        panic: bool,
        ufw: bool,
        connections: &[NetConnection],
        changed: Option<&str>,
    ) -> Self {
        if panic {
            return Self::Blocked;
        }
        if ufw {
            return Self::Warning(Concern::Ufw);
        }
        if let Some(trusted) = connections.iter().find(|c| c.is_trusted()) {
            return Self::Warning(Concern::Trusted(trusted.name.clone()));
        }
        match changed {
            Some(name) => Self::Warning(Concern::ZoneChanged(name.to_owned())),
            None => Self::Fine,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::network::connection;

    #[test]
    fn worst_first() {
        let home = connection("a", Some("eth0"), Some("home"), Some("home"));
        let trusted = connection("b", Some("wlan0"), Some("trusted"), Some("trusted"));
        let both = [home.clone(), trusted.clone()];
        let changed = Some("Office");
        assert_eq!(Guard::new(true, true, &both, changed), Guard::Blocked);
        assert_eq!(
            Guard::new(false, true, &both, changed),
            Guard::Warning(Concern::Ufw)
        );
        assert_eq!(
            Guard::new(false, false, &both, changed),
            Guard::Warning(Concern::Trusted(trusted.name))
        );
        assert_eq!(
            Guard::new(false, false, std::slice::from_ref(&home), changed),
            Guard::Warning(Concern::ZoneChanged("Office".into()))
        );
        assert_eq!(Guard::new(false, false, &[home], None), Guard::Fine);
    }

    /// The bridges of LXD and Docker are in `trusted` by design.
    #[test]
    fn bridges_of_others_are_no_concern() {
        let bridge = NetConnection {
            external: true,
            ..connection("lxdbr0", Some("lxdbr0"), None, Some("trusted"))
        };
        assert_eq!(Guard::new(false, false, &[bridge], None), Guard::Fine);
    }
}
