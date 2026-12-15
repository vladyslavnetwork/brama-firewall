// SPDX-License-Identifier: GPL-3.0-or-later
//! firewalld keeps two configurations: the runtime one (what the kernel
//! enforces now) and the permanent one (what is loaded after a reload or a
//! reboot). [`Layered`] holds both views of the same thing.

/// The same value as seen in the runtime and in the permanent configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Layered<T> {
    pub runtime: T,
    pub permanent: T,
}

/// Where an element of a zone (a service, a port, …) is present.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LayerState {
    /// Enabled now and after a reboot.
    Both,
    /// Enabled now, gone after a reload or a reboot.
    RuntimeOnly,
    /// Not enabled now, enabled after a reload or a reboot.
    PermanentOnly,
}

impl<T: PartialEq> Layered<T> {
    /// Whether runtime and permanent configuration differ.
    pub fn is_diverged(&self) -> bool {
        self.runtime != self.permanent
    }
}

impl Layered<bool> {
    /// The state of an element, or `None` when it is present in neither layer.
    pub fn state(&self) -> Option<LayerState> {
        match (self.runtime, self.permanent) {
            (true, true) => Some(LayerState::Both),
            (true, false) => Some(LayerState::RuntimeOnly),
            (false, true) => Some(LayerState::PermanentOnly),
            (false, false) => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn presence(runtime: bool, permanent: bool) -> Layered<bool> {
        Layered { runtime, permanent }
    }

    #[test]
    fn state_of_presence() {
        assert_eq!(presence(true, true).state(), Some(LayerState::Both));
        assert_eq!(presence(true, false).state(), Some(LayerState::RuntimeOnly));
        assert_eq!(
            presence(false, true).state(),
            Some(LayerState::PermanentOnly)
        );
        assert_eq!(presence(false, false).state(), None);
    }

    #[test]
    fn divergence() {
        assert!(!presence(true, true).is_diverged());
        assert!(!presence(false, false).is_diverged());
        assert!(presence(true, false).is_diverged());
        assert!(presence(false, true).is_diverged());

        let zone = Layered {
            runtime: "home",
            permanent: "public",
        };
        assert!(zone.is_diverged());
    }
}
