// SPDX-License-Identifier: GPL-3.0-or-later
//! ufw next to firewalld.
//!
//! Ubuntu ships ufw. When a user installs firewalld, ufw may stay on: both
//! load their rules into the kernel, and a packet must pass both. What Brama
//! reads from firewalld is then not the whole truth, so the overview says so.
//!
//! systemd alone cannot tell whether ufw filters: `ufw.service` is a oneshot
//! unit that stays «active (exited)» even when ufw is disabled. ufw-init
//! loads the rules only when `/etc/ufw/ufw.conf` has `ENABLED=yes`, which
//! `ufw enable` writes and `ufw disable` turns back to `no` (docs/recon.md,
//! «Пакування»). The file is readable by every user.

/// The systemd unit that loads ufw's rules at boot.
pub const UFW_UNIT: &str = "ufw.service";
/// ufw's own switch, read by ufw-init as a shell file.
pub const UFW_CONF: &str = "/etc/ufw/ufw.conf";

/// Whether `ufw.conf` turns ufw on. The file is sourced by a shell, so the
/// last assignment wins; quotes and blanks around the value are allowed.
pub fn ufw_enabled(conf: &str) -> bool {
    conf.lines()
        .rev()
        .map(str::trim)
        .filter(|line| !line.starts_with('#'))
        .find_map(|line| line.strip_prefix("ENABLED="))
        .is_some_and(|value| {
            value
                .trim()
                .trim_matches(|c| c == '"' || c == '\'')
                .eq_ignore_ascii_case("yes")
        })
}

/// ufw filters packets: its unit ran and its switch is on.
pub fn ufw_active(unit_active: bool, conf: Option<&str>) -> bool {
    unit_active && conf.is_some_and(ufw_enabled)
}

#[cfg(test)]
mod tests {
    use super::*;

    const UBUNTU_DEFAULT: &str = "# /etc/ufw/ufw.conf\n#\n\n# Set to yes to start on boot. If setting this remotely, be sure to add a rule\n# to allow your remote connection before starting ufw. Eg: 'ufw allow 22/tcp'\nENABLED=no\n\n# Please use the 'ufw' command to set the loglevel. Eg: 'ufw logging medium'.\n# See 'man ufw' for details.\nLOGLEVEL=low\n";

    #[test]
    fn reads_the_switch() {
        assert!(!ufw_enabled(UBUNTU_DEFAULT));
        assert!(ufw_enabled(
            &UBUNTU_DEFAULT.replace("ENABLED=no", "ENABLED=yes")
        ));
        assert!(ufw_enabled("ENABLED=\"yes\"\n"));
        assert!(ufw_enabled("  ENABLED='YES'  \n"));
        assert!(!ufw_enabled("#ENABLED=yes\n"));
        assert!(!ufw_enabled(""));
        assert!(!ufw_enabled("ENABLED=yes\nENABLED=no\n"), "last wins");
        assert!(ufw_enabled("ENABLED=no\nENABLED=yes\n"), "last wins");
    }

    #[test]
    fn needs_unit_and_switch() {
        let on = "ENABLED=yes\n";
        assert!(ufw_active(true, Some(on)));
        assert!(
            !ufw_active(false, Some(on)),
            "unit stopped or not installed"
        );
        assert!(!ufw_active(true, Some(UBUNTU_DEFAULT)), "disabled ufw");
        assert!(!ufw_active(true, None), "no ufw.conf");
    }
}
