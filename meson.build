# SPDX-License-Identifier: GPL-3.0-or-later
project(
  'brama-firewall',
  version: '0.1.1',
  license: 'GPL-3.0-or-later',
  meson_version: '>= 1.4.0',
)

i18n = import('i18n')
gnome = import('gnome')

application_id = 'io.github.vladyslavnetwork.BramaFirewall'
gettext_package = meson.project_name()

dependency('gtk4', version: '>= 4.22')
dependency('libadwaita-1', version: '>= 1.9')
# sd-journal for the «Log» screen (crate systemd).
dependency('libsystemd')

cargo = find_program('cargo')
blueprint_compiler = find_program('blueprint-compiler')

prefix = get_option('prefix')
bindir = prefix / get_option('bindir')
datadir = prefix / get_option('datadir')
localedir = prefix / get_option('localedir')
pkgdatadir = datadir / meson.project_name()

subdir('data')
subdir('po')
subdir('src')

gnome.post_install(
  glib_compile_schemas: true,
  gtk_update_icon_cache: true,
  update_desktop_database: true,
)
