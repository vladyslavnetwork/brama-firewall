#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Writes debian/copyright (machine-readable format 1.0) from the vendored crates.

usage: scripts/gen-copyright.py VENDOR_DIR > debian/copyright

VENDOR_DIR is `vendor/` of brama-firewall_VERSION.orig-vendor.tar.xz, made by
scripts/make-release-tarballs.sh. Each crate gets a paragraph built from its
Cargo.toml: `authors` for the copyright (or «the NAME developers» when there
are none) and `license`, an SPDX expression, converted to DEP-5 names. The same
`license` fields are checked by `cargo deny check licenses` (deny.toml); an
identifier this script does not know stops it, so a new licence is never
written down unseen.

Licence texts in /usr/share/common-licenses are referenced; the others, and the
exceptions, are copied from the crates that carry them.
"""

import re
import sys
import tomllib
from pathlib import Path

# SPDX identifier -> DEP-5 short name.
LICENSES = {
    "MIT": "Expat",
    "Apache-2.0": "Apache-2.0",
    "Unlicense": "Unlicense",
    "Unicode-3.0": "Unicode-3.0",
    "LGPL-2.1-or-later": "LGPL-2.1+",
    "GPL-3.0-or-later": "GPL-3+",
}
# SPDX exception -> DEP-5 «with … exception» name.
EXCEPTIONS = {
    "LLVM-exception": "LLVM",
    "GCC-exception-2.0": "GCC",
}

EXPAT = """\
Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE."""

COMMON = {
    "Apache-2.0": ("Apache License, Version 2.0", "Apache-2.0"),
    "LGPL-2.1+": ("GNU Lesser General Public License, version 2.1 or later", "LGPL-2.1"),
    "GPL-3+": ("GNU General Public License, version 3 or later", "GPL-3"),
}

TOKEN = re.compile(r"\(|\)|/|[A-Za-z0-9.+-]+")


def die(message):
    sys.exit(f"gen-copyright: {message}")


def dep5(expression, crate):
    """An SPDX expression in DEP-5 syntax, and the licence names it uses."""
    words = TOKEN.findall(expression)
    if "".join(words) != re.sub(r"\s+", "", expression):
        die(f"{crate}: cannot read the licence «{expression}»")
    out, used, i = [], set(), 0
    while i < len(words):
        word = words[i]
        if word in ("(", ")"):
            out.append(word)
        elif word in ("OR", "/"):
            out.append("or")
        elif word == "AND":
            out.append("and")
        elif word in LICENSES:
            name = LICENSES[word]
            if i + 2 < len(words) and words[i + 1] == "WITH":
                exception = words[i + 2]
                if exception not in EXCEPTIONS:
                    die(f"{crate}: unknown licence exception {exception}")
                name = f"{name} with {EXCEPTIONS[exception]} exception"
                i += 2
            out.append(name)
            used.add(name)
        else:
            die(f"{crate}: unknown licence {word}; check it with cargo deny first")
        i += 1
    text = " ".join(out).replace("( ", "(").replace(" )", ")")
    return text, used


def indent(text):
    """A licence text as a DEP-5 continuation field."""
    lines = []
    for line in text.strip("\n").splitlines():
        line = line.rstrip()
        lines.append(" " + line if line else " .")
    return "\n".join(lines)


def read_text(path, start=None, stop=None):
    """A part of a licence file shipped by a crate."""
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as err:
        die(f"{path}: {err}")
    if start is not None:
        index = text.find(start)
        if index < 0:
            die(f"{path}: «{start}» not found")
        text = text[index:]
    if stop is not None:
        index = text.find(stop)
        if index < 0:
            die(f"{path}: «{stop}» not found")
        text = text[:index]
    return text


def crate_dir(vendor, prefix):
    found = sorted(vendor.glob(prefix + "-*"))
    if not found:
        die(f"no vendored crate {prefix}")
    return found[-1]


def license_texts(vendor, names):
    """Standalone License paragraphs for every name in use."""
    paragraphs = []
    for name in sorted(names):
        if name == "Expat":
            body = EXPAT
        elif name in COMMON:
            title, file = COMMON[name]
            body = (
                f"On Debian systems, the complete text of the {title} can be\n"
                f"found in «/usr/share/common-licenses/{file}»."
            )
        elif name == "Unlicense":
            body = read_text(crate_dir(vendor, "memchr") / "UNLICENSE")
        elif name == "Unicode-3.0":
            body = read_text(crate_dir(vendor, "unicode-ident") / "LICENSE-UNICODE")
        elif name == "Apache-2.0 with LLVM exception":
            wasi = crate_dir(vendor, "wasi")
            body = (
                "On Debian systems, the complete text of the Apache License,\n"
                "Version 2.0 can be found in «/usr/share/common-licenses/Apache-2.0».\n\n"
                + read_text(
                    wasi / "LICENSE-Apache-2.0_WITH_LLVM-exception",
                    start="--- LLVM Exceptions",
                )
            )
        elif name == "LGPL-2.1+ with GCC exception":
            systemd = crate_dir(vendor, "systemd")
            body = (
                read_text(systemd / "COPYING", stop="\n--\n")
                + "\nOn Debian systems, the complete text of the GNU Lesser General\n"
                "Public License, version 2.1 can be found in\n"
                "«/usr/share/common-licenses/LGPL-2.1»."
            )
        else:
            die(f"no text for the licence {name}")
        paragraphs.append(f"License: {name}\n{indent(body)}")
    return paragraphs


def main():
    if len(sys.argv) != 2:
        die("usage: gen-copyright.py VENDOR_DIR")
    vendor = Path(sys.argv[1])
    crates = sorted(p for p in vendor.iterdir() if (p / "Cargo.toml").is_file())
    if not crates:
        die(f"{vendor}: no crates")

    used = {"GPL-3+"}
    paragraphs = [
        "Format: https://www.debian.org/doc/packaging-manuals/copyright-format/1.0/\n"
        "Upstream-Name: brama-firewall\n"
        "Upstream-Contact: Vladyslav Verkhusha <vladyslav.network@gmail.com>\n"
        "Source: https://github.com/vladyslavnetwork/brama-firewall\n"
        "Comment: The vendored crates below come in the second orig tarball\n"
        " (component «vendor»). This file is generated by scripts/gen-copyright.py\n"
        " from their Cargo.toml files; do not edit it by hand.",
        "Files: *\n"
        "Copyright: 2026 Vladyslav Verkhusha\n"
        "License: GPL-3+",
    ]
    for crate in crates:
        try:
            manifest = tomllib.loads((crate / "Cargo.toml").read_text(encoding="utf-8"))
        except (OSError, tomllib.TOMLDecodeError) as err:
            die(f"{crate}: {err}")
        package = manifest.get("package", {})
        name = package.get("name") or die(f"{crate}: no package name")
        expression = package.get("license") or die(
            f"{crate.name}: no SPDX licence (license-file only); write it down by hand"
        )
        license, names = dep5(expression, crate.name)
        used |= names
        authors = [a.strip() for a in package.get("authors", []) if a.strip()]
        holders = authors or [f"the {name} developers"]
        copyright = "\n ".join(holders)
        paragraphs.append(
            f"Files: vendor/{crate.name}/*\nCopyright: {copyright}\nLicense: {license}"
        )
    paragraphs.extend(license_texts(vendor, used))
    sys.stdout.write("\n\n".join(paragraphs) + "\n")


if __name__ == "__main__":
    main()
