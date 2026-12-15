# Test VM `brama-test`

All integration and manual testing happens in an LXD virtual machine: a real
kernel, NetworkManager, firewalld and a GNOME session. The application is never
run on the host.

| | |
| --- | --- |
| Image | `ubuntu:26.04`, `--vm` |
| Resources | 4 CPUs, 8 GiB RAM, 40 GiB disk (override with `BRAMA_VM_CPUS`, `BRAMA_VM_MEMORY`, `BRAMA_VM_DISK`) |
| Desktop | `ubuntu-desktop-minimal`, GDM logs in `brama` automatically |
| Network | managed by NetworkManager (same netplan file as a desktop install) |
| Firewall | firewalld enabled, ufw disabled |
| User | `brama` (uid 1000, groups `adm`, `sudo`, …), password `brama` — test only |
| Project | this repository is shared read-write at `/src` |

## Create or update

```sh
tests/vm/create-vm.sh
```

The script is idempotent: on an existing VM it only starts it, makes sure
`/src` is attached and re-runs `provision.sh`. The first run downloads the
desktop and takes a while.

To start over: `lxc delete --force brama-test` and run the script again.

## Open the graphical session

```sh
lxc console brama-test --type=vga
```

This needs a SPICE viewer on the host (`sudo apt install virt-viewer`).
GDM logs in `brama` automatically (Wayland session).

## Build and run inside the VM

```sh
lxc exec brama-test -- sudo -iu brama
```

Then, as `brama`:

```sh
meson setup ~/build /src --prefix=/usr/local -Dprofile=development
meson compile -C ~/build
meson test -C ~/build
sudo meson install -C ~/build --no-rebuild
```

The build directory lives in the VM user's home, so it never clashes with a
build directory on the host. The VM builds with the archive `rustc`, which is
also the MSRV check.

Start the application inside the GNOME session from the host. `systemd-run
--user` starts it in the user's `app.slice`, the same place GNOME starts
applications, so polkit treats it as part of the active local session:

```sh
lxc exec brama-test -- systemd-run --user -M brama@ --unit=brama-app \
    --setenv=LANG=uk_UA.UTF-8 /usr/local/bin/brama-firewall
lxc exec brama-test -- systemctl --user -M brama@ stop brama-app
```

`tests/vm/atspi-dump.py brama-firewall` (run the same way, with `--wait
--pipe`) prints what the window shows through the accessibility bus.

## Recon helpers

`tests/vm/recon/` holds the scripts used for `docs/recon.md`, for example
`nm-set-zone.py UUID ZONE`, which changes `connection.zone` with
`Settings.Connection.Update2` exactly as the application will.
