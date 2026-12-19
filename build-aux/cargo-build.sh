#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Called by src/meson.build: builds the application with Cargo and copies the
# binary to the path Meson expects.
#   cargo-build.sh CARGO MANIFEST TARGET_DIR PROFILE OUTPUT [CARGO_ARGS…]
# CARGO_ARGS: the vendored sources, when the release tarballs are used.
set -eu

cargo=$1
manifest=$2
target_dir=$3
profile=$4
output=$5
shift 5

if [ "$profile" = release ]; then
    "$cargo" build --locked --release --manifest-path "$manifest" --target-dir "$target_dir" --bin brama-firewall "$@"
else
    "$cargo" build --locked --manifest-path "$manifest" --target-dir "$target_dir" --bin brama-firewall "$@"
fi
cp "$target_dir/$profile/brama-firewall" "$output"
