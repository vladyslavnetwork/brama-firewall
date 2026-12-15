// SPDX-License-Identifier: GPL-3.0-or-later
//! Port names from `/etc/services`, readable by everyone: the fallback when
//! no firewalld service describes a port.

use std::collections::HashMap;

use brama_core::Protocol;

/// `(port, protocol)` → the first name `/etc/services` gives it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PortNames(HashMap<(u16, Protocol), String>);

impl PortNames {
    /// Reads `/etc/services`; without it there are no names.
    pub fn read() -> Self {
        std::fs::read_to_string("/etc/services")
            .map(|text| Self::parse(&text))
            .unwrap_or_default()
    }

    pub fn parse(text: &str) -> Self {
        let mut names = HashMap::new();
        for line in text.lines() {
            let line = line.split('#').next().unwrap_or_default();
            let mut words = line.split_ascii_whitespace();
            let (Some(name), Some(port)) = (words.next(), words.next()) else {
                continue;
            };
            let Some((number, protocol)) = port.split_once('/') else {
                continue;
            };
            let (Ok(number), Some(protocol)) =
                (number.parse::<u16>(), Protocol::from_firewalld(protocol))
            else {
                continue;
            };
            names
                .entry((number, protocol))
                .or_insert_with(|| name.to_owned());
        }
        Self(names)
    }

    pub fn get(&self, port: u16, protocol: Protocol) -> Option<&str> {
        self.0.get(&(port, protocol)).map(String::as_str)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_names() {
        let names = PortNames::parse(
            "# comment\n\
             ssh\t\t22/tcp\t\t\t\t# SSH Remote Login Protocol\n\
             domain\t\t53/tcp\nDomain\t\t53/udp\n\
             snmp\t\t161/udp\n\
             broken\t\tabc/tcp\nnoport\n\
             mdns\t\t5353/udp\tzeroconf\n\
             other\t\t22/tcp\n",
        );
        assert_eq!(names.get(22, Protocol::Tcp), Some("ssh"));
        assert_eq!(names.get(53, Protocol::Udp), Some("Domain"));
        assert_eq!(names.get(161, Protocol::Udp), Some("snmp"));
        assert_eq!(names.get(161, Protocol::Tcp), None);
        assert_eq!(names.get(5353, Protocol::Udp), Some("mdns"));
    }
}
