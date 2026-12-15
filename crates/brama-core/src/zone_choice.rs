// SPDX-License-Identifier: GPL-3.0-or-later
//! The Home / Work / Public switcher of a network. `trusted` is left out on
//! purpose (docs/concept.md).

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ZoneChoice {
    Home,
    Work,
    Public,
}

impl ZoneChoice {
    pub const ALL: [Self; 3] = [Self::Home, Self::Work, Self::Public];

    /// The firewalld zone written to `connection.zone`.
    pub fn zone(self) -> &'static str {
        match self {
            Self::Home => "home",
            Self::Work => "work",
            Self::Public => "public",
        }
    }

    pub fn from_zone(zone: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|choice| choice.zone() == zone)
    }
}

/// What the switcher shows for a connection, from its `connection.zone`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SwitcherState {
    /// One of the three choices is selected.
    Selected(ZoneChoice),
    /// `connection.zone` is empty: not chosen yet, the default zone applies.
    NotChosen,
    /// Another zone (trusted, drop, …): nothing selected, the name is shown.
    Other(String),
}

impl SwitcherState {
    pub fn from_configured_zone(configured: Option<&str>) -> Self {
        match configured {
            None | Some("") => Self::NotChosen,
            Some(zone) => match ZoneChoice::from_zone(zone) {
                Some(choice) => Self::Selected(choice),
                None => Self::Other(zone.to_owned()),
            },
        }
    }

    pub fn selected(&self) -> Option<ZoneChoice> {
        match self {
            Self::Selected(choice) => Some(*choice),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn choices_round_trip() {
        for choice in ZoneChoice::ALL {
            assert_eq!(ZoneChoice::from_zone(choice.zone()), Some(choice));
        }
        assert_eq!(ZoneChoice::Home.zone(), "home");
        assert_eq!(ZoneChoice::Work.zone(), "work");
        assert_eq!(ZoneChoice::Public.zone(), "public");
        assert_eq!(ZoneChoice::from_zone("trusted"), None);
    }

    #[test]
    fn switcher_state() {
        use SwitcherState::*;
        assert_eq!(
            SwitcherState::from_configured_zone(Some("home")),
            Selected(ZoneChoice::Home)
        );
        assert_eq!(
            SwitcherState::from_configured_zone(Some("work")),
            Selected(ZoneChoice::Work)
        );
        assert_eq!(
            SwitcherState::from_configured_zone(Some("public")),
            Selected(ZoneChoice::Public)
        );
        assert_eq!(SwitcherState::from_configured_zone(None), NotChosen);
        assert_eq!(SwitcherState::from_configured_zone(Some("")), NotChosen);
        assert_eq!(
            SwitcherState::from_configured_zone(Some("trusted")),
            Other("trusted".into())
        );
        assert_eq!(
            SwitcherState::from_configured_zone(Some("drop")),
            Other("drop".into())
        );
        assert_eq!(Other("drop".into()).selected(), None);
        assert_eq!(NotChosen.selected(), None);
        assert_eq!(
            Selected(ZoneChoice::Work).selected(),
            Some(ZoneChoice::Work)
        );
    }
}
