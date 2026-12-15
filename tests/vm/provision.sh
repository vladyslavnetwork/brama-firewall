#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
#
# Runs inside the brama-test VM as root (called by create-vm.sh).
# Idempotent: every step either checks state or overwrites a file we own.

set -euo pipefail
export DEBIAN_FRONTEND=noninteractive

log() { printf '  -> %s\n' "$*"; }

log "Installing packages"
apt-get update -q
apt-get install -y -q \
    ubuntu-desktop-minimal \
    network-manager \
    firewalld \
    nftables \
    cargo rustc rust-clippy rustfmt \
    meson ninja-build pkg-config \
    libgtk-4-dev libadwaita-1-dev blueprint-compiler libsystemd-dev \
    gettext desktop-file-utils appstream libglib2.0-dev-bin libxml2-utils \
    git locales strace

log "Generating the Ukrainian locale for translation tests"
locale-gen uk_UA.UTF-8 >/dev/null

log "Disabling ufw, enabling firewalld"
if systemctl list-unit-files ufw.service >/dev/null 2>&1; then
    ufw disable >/dev/null 2>&1 || true
    systemctl disable --now ufw.service >/dev/null 2>&1 || true
fi
systemctl enable --now firewalld.service

log "Handing the network over to NetworkManager"
# Same file the Ubuntu desktop installer writes: NetworkManager manages
# every device and creates its default "Wired connection 1".
# On a re-run nothing changes and `netplan apply` is skipped: it would take
# the link down, and NetworkManager would take it back as an external
# connection that has no firewalld zone.
netplan_changed=false
nm_yaml='# Let NetworkManager manage all devices on this system
network:
  version: 2
  renderer: NetworkManager'
if [ "$(cat /etc/netplan/01-network-manager-all.yaml 2>/dev/null)" != "$nm_yaml" ]; then
    printf '%s\n' "$nm_yaml" > /etc/netplan/01-network-manager-all.yaml
    netplan_changed=true
fi
chmod 600 /etc/netplan/01-network-manager-all.yaml
if [ -e /etc/netplan/50-cloud-init.yaml ]; then
    rm -f /etc/netplan/50-cloud-init.yaml
    netplan_changed=true
fi
systemctl enable NetworkManager.service
if ! systemctl is-active --quiet NetworkManager.service \
    || [ "$(nmcli -t -f RUNNING general 2>/dev/null)" != "running" ]; then
    systemctl start NetworkManager.service
fi
if [ "$netplan_changed" = true ]; then
    netplan apply
fi
systemctl disable --now systemd-networkd.service systemd-networkd.socket >/dev/null 2>&1 || true

log "Configuring GDM automatic login for the test user"
cat > /etc/gdm3/custom.conf <<'EOF'
# Written by brama-firewall tests/vm/provision.sh
[daemon]
AutomaticLoginEnable=true
AutomaticLogin=brama

[security]

[xdmcp]

[chooser]

[debug]
EOF

log "Keeping the test session awake and unlocked"
# Screenshots and AT-SPI checks need a visible desktop. System dconf
# defaults, so the test user keeps no local state for it.
mkdir -p /etc/dconf/profile /etc/dconf/db/local.d
cat > /etc/dconf/profile/user <<'EOF2'
user-db:user
system-db:local
EOF2
cat > /etc/dconf/db/local.d/00-brama-test <<'EOF2'
[org/gnome/desktop/session]
idle-delay=uint32 0

[org/gnome/desktop/screensaver]
lock-enabled=false
ubuntu-lock-on-suspend=false

[org/gnome/settings-daemon/plugins/power]
sleep-inactive-ac-type='nothing'
EOF2
dconf update

# The test user does not need the first-login welcome (gnome-initial-setup).
install -d -o brama -g brama /home/brama/.config
install -o brama -g brama -m 644 /dev/null /home/brama/.config/gnome-initial-setup-done

systemctl set-default graphical.target >/dev/null

log "Provisioning finished"
