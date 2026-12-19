#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
#
# Creates (or brings up to date) the LXD virtual machine "brama-test" used for
# all integration and manual testing of Brama Firewall.
#
# BRAMA_VM=brama-clean BRAMA_VM_PROVISION=provision-clean.sh creates instead
# a fresh desktop without firewalld and build tools, for installing the
# package the way a new user would.
#
# Idempotent: running it again on an existing VM does not recreate it; it only
# starts the VM, makes sure the project folder is attached and re-runs the
# in-guest provisioning (which is itself idempotent).

set -euo pipefail

VM="${BRAMA_VM:-brama-test}"
IMAGE="${BRAMA_VM_IMAGE:-ubuntu:26.04}"
CPUS="${BRAMA_VM_CPUS:-4}"
MEMORY="${BRAMA_VM_MEMORY:-8GiB}"
DISK="${BRAMA_VM_DISK:-40GiB}"
PROVISION="${BRAMA_VM_PROVISION:-provision.sh}"

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_DIR="$(cd "$HERE/../.." && pwd)"

log() { printf '==> %s\n' "$*"; }

exists() { lxc info "$VM" >/dev/null 2>&1; }

wait_for_agent() {
    log "Waiting for the LXD agent in $VM"
    for _ in $(seq 1 180); do
        if lxc exec "$VM" -- true >/dev/null 2>&1; then
            return 0
        fi
        sleep 2
    done
    echo "LXD agent in $VM did not come up" >&2
    exit 1
}

if exists; then
    log "$VM already exists, reusing it"
else
    log "Creating $VM from $IMAGE"
    lxc init "$IMAGE" "$VM" --vm \
        -c limits.cpu="$CPUS" \
        -c limits.memory="$MEMORY" \
        -d root,size="$DISK" \
        -c cloud-init.user-data="$(cat "$HERE/user-data.yaml")"
fi

# The project folder is shared read-write at /src (virtiofs). The test user is
# created with uid 1000, matching the owner of the folder on the host.
if ! lxc config device get "$VM" src source >/dev/null 2>&1; then
    log "Attaching $PROJECT_DIR as /src"
    lxc config device add "$VM" src disk source="$PROJECT_DIR" path=/src
fi

if [ "$(lxc list "$VM" -c s -f csv)" != "RUNNING" ]; then
    log "Starting $VM"
    lxc start "$VM"
fi

wait_for_agent

log "Waiting for cloud-init"
lxc exec "$VM" -- cloud-init status --wait >/dev/null || true

log "Provisioning"
lxc exec "$VM" -- bash "/src/tests/vm/$PROVISION"

if lxc exec "$VM" -- test -f /run/reboot-required \
    || ! lxc exec "$VM" -- systemctl is-active --quiet gdm; then
    log "Rebooting $VM to start the graphical session"
    lxc restart "$VM"
    wait_for_agent
fi

log "Done. Open the desktop with: lxc console $VM --type=vga"
