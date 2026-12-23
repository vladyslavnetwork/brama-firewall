# SPDX-License-Identifier: GPL-3.0-or-later

if get_option('profile') == 'development'
  rust_profile = 'debug'
else
  rust_profile = 'release'
endif

cargo_build = find_program(meson.project_source_root() / 'build-aux' / 'cargo-build.sh')

# Release tarballs come with a second one of vendored crates
# (scripts/make-release-tarballs.sh). When it is unpacked as `vendor/`, Cargo
# builds offline from it: the Launchpad builders have no network.
cargo_source_args = []
vendor_dir = meson.project_source_root() / 'vendor'
if import('fs').is_dir(vendor_dir)
  cargo_source_args = [
    '--offline',
    '--config', 'source.crates-io.replace-with="vendored-sources"',
    '--config', 'source.vendored-sources.directory="@0@"'.format(vendor_dir),
  ]
endif

# Cargo is driven by Meson; the paths below end up in src/config.rs.
cargo_env = environment()
cargo_env.set('CARGO_HOME', meson.project_build_root() / 'cargo-home')
cargo_env.set('BRAMA_LOCALEDIR', localedir)
cargo_env.set('BRAMA_BIN_PATH', bindir / meson.project_name())
cargo_env.set('BRAMA_VERSION', meson.project_version())
cargo_env.set('BRAMA_SCHEMA_DIR', datadir / 'glib-2.0' / 'schemas')
cargo_env.set('BRAMA_RESOURCES_FILE', pkgdatadir / 'resources.gresource')

custom_target(
  'cargo-build',
  build_by_default: true,
  build_always_stale: true,
  output: meson.project_name(),
  console: true,
  install: true,
  install_dir: bindir,
  depends: resources,
  env: cargo_env,
  command: [
    cargo_build,
    cargo,
    meson.project_source_root() / 'Cargo.toml',
    meson.project_build_root() / 'target',
    rust_profile,
    '@OUTPUT@',
    cargo_source_args,
  ],
)

# The workspace tests in two parts. «core» needs nothing from the system
# (pure logic and the D-Bus layer against in-memory backends) and runs in the
# package build too (debian/rules); «system» reads the running kernel, /proc
# and the GTK resources.
cargo_test_parts = {
  'core': ['-p', 'brama-core', '-p', 'brama-dbus'],
  'system': ['-p', 'brama-sys', '-p', 'brama-firewall'],
}
foreach part, packages : cargo_test_parts
  test(
    'cargo-test-' + part,
    cargo,
    args: [
      'test', '--locked',
      packages,
      cargo_source_args,
      '--manifest-path', meson.project_source_root() / 'Cargo.toml',
      '--target-dir', meson.project_build_root() / 'target',
    ],
    env: cargo_env,
    suite: part,
    timeout: 600,
    is_parallel: false,
  )
endforeach
