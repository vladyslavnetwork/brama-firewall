#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
#
# Drives Brama Firewall inside the GNOME session of the brama-test VM from the
# host. Used for the manual test scenarios in docs/tests/.
#
#   session.sh start [LOCALE]     start the installed app (default uk_UA.UTF-8)
#   session.sh stop               stop it
#   session.sh tree               print what the window shows (AT-SPI)
#   session.sh click NAME [--last] [--in CONTAINER]
#                                 activate the first (last) widget called NAME (AT-SPI)
#   session.sh shot FILE          screenshot of the session, copied to FILE on the host
#   session.sh run CMD...         run CMD in the session (as the test user)
set -eu

VM="${BRAMA_VM:-brama-test}"
in_session() {
    lxc exec "$VM" -- systemd-run --user -M brama@ --wait --pipe --quiet "$@"
}

case "${1:-}" in
start)
    locale="${2:-uk_UA.UTF-8}"
    lxc exec "$VM" -- systemctl --user -M brama@ stop brama-app 2>/dev/null || true
    lxc exec "$VM" -- systemctl --user -M brama@ reset-failed brama-app 2>/dev/null || true
    lxc exec "$VM" -- systemd-run --user -M brama@ --unit=brama-app \
        --setenv=LANG="$locale" --setenv=LANGUAGE= /usr/local/bin/brama-firewall
    sleep 3
    ;;
stop)
    lxc exec "$VM" -- systemctl --user -M brama@ stop brama-app
    ;;
tree)
    in_session /usr/bin/python3 /src/tests/vm/atspi-dump.py brama-firewall
    ;;
click)
    shift
    in_session /usr/bin/python3 /src/tests/vm/atspi-dump.py brama-firewall --click "$@"
    ;;
shot)
    in_session /usr/bin/python3 /src/tests/vm/screenshot.py /tmp/brama-shot.png >/dev/null
    lxc file pull "$VM/tmp/brama-shot.png" "$2"
    ;;
run)
    shift
    in_session "$@"
    ;;
*)
    sed -n '4,14p' "$0"
    exit 2
    ;;
esac
