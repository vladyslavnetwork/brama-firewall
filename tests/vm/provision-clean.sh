#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
#
# Runs inside the brama-clean VM as root (BRAMA_VM_PROVISION=provision-clean.sh
# create-vm.sh). Makes the machine look like a fresh Ubuntu desktop install:
# the desktop, NetworkManager and ufw as shipped; no firewalld, no build
# tools. Only what the tests need to drive the session is added (automatic
# login, no screen lock).

set -euo pipefail
export DEBIAN_FRONTEND=noninteractive

log() { printf '  -> %s\n' "$*"; }

log "Installing the desktop"
apt-get update -q
apt-get install -y -q ubuntu-desktop-minimal network-manager ufw

log "Handing the network over to NetworkManager"
nm_yaml='# Let NetworkManager manage all devices on this system
network:
  version: 2
  renderer: NetworkManager'
if [ "$(cat /etc/netplan/01-network-manager-all.yaml 2>/dev/null)" != "$nm_yaml" ]; then
    printf '%s\n' "$nm_yaml" > /etc/netplan/01-network-manager-all.yaml
    chmod 600 /etc/netplan/01-network-manager-all.yaml
    rm -f /etc/netplan/50-cloud-init.yaml
    systemctl enable --now NetworkManager.service
    netplan apply
    systemctl disable --now systemd-networkd.service systemd-networkd.socket >/dev/null 2>&1 || true
fi

log "Configuring GDM automatic login for the test user"
cat > /etc/gdm3/custom.conf <<'EOF2'
# Written by brama-firewall tests/vm/provision-clean.sh
[daemon]
AutomaticLoginEnable=true
AutomaticLogin=brama
EOF2

log "Keeping the test session awake and unlocked"
mkdir -p /etc/dconf/profile /etc/dconf/db/local.d
printf 'user-db:user\nsystem-db:local\n' > /etc/dconf/profile/user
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

install -d -o brama -g brama /home/brama/.config
install -o brama -g brama -m 644 /dev/null /home/brama/.config/gnome-initial-setup-done

systemctl set-default graphical.target >/dev/null

log "Provisioning finished"
