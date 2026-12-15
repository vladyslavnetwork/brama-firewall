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
    gettext desktop-file-utils appstream libglib2.0-dev-bin \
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
cat > /etc/netplan/01-network-manager-all.yaml <<'EOF'
# Let NetworkManager manage all devices on this system
network:
  version: 2
  renderer: NetworkManager
EOF
chmod 600 /etc/netplan/01-network-manager-all.yaml
rm -f /etc/netplan/50-cloud-init.yaml
systemctl enable NetworkManager.service
if ! systemctl is-active --quiet NetworkManager.service \
    || [ "$(nmcli -t -f RUNNING general 2>/dev/null)" != "running" ]; then
    systemctl start NetworkManager.service
fi
netplan apply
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

systemctl set-default graphical.target >/dev/null

log "Provisioning finished"
