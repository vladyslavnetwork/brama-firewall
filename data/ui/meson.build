# SPDX-License-Identifier: GPL-3.0-or-later

# Each output is named, so a changed .blp rebuilds the resource bundle
# (a directory output would not change its timestamp).
blueprints = custom_target(
  'blueprints',
  input: files('window.blp', 'overview.blp'),
  output: ['window.ui', 'overview.ui'],
  command: [
    blueprint_compiler, 'batch-compile', '@OUTDIR@', '@CURRENT_SOURCE_DIR@', '@INPUT@',
  ],
)
