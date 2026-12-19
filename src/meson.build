# SPDX-License-Identifier: GPL-3.0-or-later

if get_option('profile') == 'development'
  rust_profile = 'debug'
else
  rust_profile = 'release'
endif

cargo_build = find_program(meson.project_source_root() / 'build-aux' / 'cargo-build.sh')

# Cargo is driven by Meson; the paths below end up in src/config.rs.
cargo_env = environment()
cargo_env.set('CARGO_HOME', meson.project_build_root() / 'cargo-home')
cargo_env.set('BRAMA_LOCALEDIR', localedir)
cargo_env.set('BRAMA_BIN_PATH', bindir / meson.project_name())
cargo_env.set('BRAMA_VERSION', meson.project_version())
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
  ],
)

test(
  'cargo-test',
  cargo,
  args: [
    'test', '--locked', '--workspace',
    '--manifest-path', meson.project_source_root() / 'Cargo.toml',
    '--target-dir', meson.project_build_root() / 'target',
  ],
  env: cargo_env,
  timeout: 600,
)
