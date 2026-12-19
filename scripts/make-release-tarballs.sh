#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
#
# Makes the two release tarballs from a git tag (or any commit):
#
#   brama-firewall-VERSION.tar.xz          the sources, `git archive` of REF
#   brama-firewall-VERSION-vendor.tar.xz   the crates of Cargo.lock, `cargo vendor`
#
# usage: scripts/make-release-tarballs.sh [REF] [OUTDIR]
#   REF     default: vTHE_VERSION_IN_meson.build
#   OUTDIR  default: dist
#
# Unpack the second one next to the first as `vendor/` and Meson builds
# offline from it (src/meson.build). For Debian the same files are the
# orig tarballs brama-firewall_VERSION.orig.tar.xz and
# brama-firewall_VERSION.orig-vendor.tar.xz (docs/release.md).
#
# Deterministic: file order, owners, permissions and times in both tarballs
# come from REF alone, so two runs give the same sha256. Needs git, cargo,
# python3, GNU tar and xz; cargo downloads the crates once (network).

set -eu

here=$(cd "$(dirname "$0")/.." && pwd)
cd "$here"

version=$(sed -n "s/^ *version: '\([^']*\)',.*/\1/p" meson.build | head -n 1)
if [ -z "$version" ]; then
    echo "no version in meson.build" >&2
    exit 1
fi
ref=${1:-v$version}
outdir=${2:-dist}
name=brama-firewall-$version

commit=$(git rev-parse --verify "$ref^{commit}")
# The time of the commit becomes the time of every file.
mtime=$(git log -1 --format=%ct "$commit")
ref_version=$(git show "$commit:meson.build" | sed -n "s/^ *version: '\([^']*\)',.*/\1/p" | head -n 1)
if [ "$ref_version" != "$version" ]; then
    echo "$ref has version $ref_version in meson.build, the working tree $version" >&2
    exit 1
fi

mkdir -p "$outdir"
outdir=$(cd "$outdir" && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

# Same settings for both: sorted names, no owner names, fixed times,
# permissions without the umask, no access/change times in PAX headers.
pack() { # pack OUTPUT DIR (relative to the current directory)
    tar --sort=name --format=pax \
        --owner=0 --group=0 --numeric-owner \
        --mtime="@$mtime" --mode='u+rw,go+rX,go-w' \
        --pax-option=exthdr.name=%d/PaxHeaders/%f,delete=atime,delete=ctime \
        -cf - "$2" | xz -9 -T1 > "$1"
}

echo "==> $name.tar.xz from $ref ($commit)"
# `git archive` honours export-ignore in .gitattributes (debian/ is not part
# of the upstream tarball). Repacked with the same settings as the vendor
# tarball.
git archive --format=tar --prefix="$name/" "$commit" | tar -xf - -C "$work"
(cd "$work" && pack "$outdir/$name.tar.xz" "$name")

echo "==> $name-vendor.tar.xz"
# The crates are vendored from the sources just packed, not from the
# working tree.
(
    cd "$work/$name"
    cargo vendor --locked --versioned-dirs --quiet vendor >/dev/null
)
vendor=$work/$name/vendor

# Files of other platforms and builds that Brama does not use are removed,
# with their entries in the checksums Cargo verifies:
# - gettext-sys carries a copy of GNU gettext (a 10 MB tarball); Brama links
#   the gettext of glibc instead (feature gettext-system in Cargo.toml);
# - winapi-*-pc-windows-gnu carry prebuilt Windows import libraries (about
#   100 MB of .a files), used only when building for Windows.
python3 - "$vendor" <<'PYEOF'
import json
import pathlib
import sys

vendor = pathlib.Path(sys.argv[1])
PRUNE = [
    ("gettext-sys-*", "gettext-*.tar.*"),
    ("winapi-*-pc-windows-gnu-*", "lib/**/*"),
]
for crates, files in PRUNE:
    found = sorted(vendor.glob(crates))
    if not found:
        sys.exit(f"vendor/{crates}: not found, update the list in this script")
    for crate in found:
        sums = crate / ".cargo-checksum.json"
        data = json.loads(sums.read_text())
        doomed = sorted(p for p in crate.glob(files) if p.is_file())
        if not doomed:
            sys.exit(f"{crate.name}: nothing matches {files}")
        for path in doomed:
            path.unlink()
            del data["files"][path.relative_to(crate).as_posix()]
        for path in sorted(crate.glob(files), reverse=True):
            if path.is_dir():
                path.rmdir()
        if (crate / "lib").is_dir() and not any((crate / "lib").iterdir()):
            (crate / "lib").rmdir()
        sums.write_text(json.dumps(data, sort_keys=True, separators=(",", ":")))
PYEOF

(cd "$work/$name" && pack "$outdir/$name-vendor.tar.xz" vendor)

cd "$outdir"
sha256sum "$name.tar.xz" "$name-vendor.tar.xz" | tee "$name.sha256"
