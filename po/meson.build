# SPDX-License-Identifier: GPL-3.0-or-later
i18n.gettext(
  gettext_package,
  args: ['--from-code=UTF-8', '--keyword=gettext', '--keyword=_', '--keyword=C_:1c,2'],
  preset: 'glib',
)

# Every translation must be valid, plural forms included.
msgfmt = find_program('msgfmt')
foreach lang : import('fs').read('LINGUAS').strip().split()
  test(
    'msgfmt-' + lang,
    msgfmt,
    args: ['--check', '--output-file=/dev/null', files(lang + '.po')],
  )
endforeach
