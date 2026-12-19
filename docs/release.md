# Випуск Brama Firewall: інструкція для власника

Покрокова інструкція до першого випуску 0.1.0 у PPA `ppa:vatchen/brama-firewall`.
Усе, що можна було підготувати без ключів і без публікації, уже зроблено й перевірено
(звіт — `docs/tests/09-release.md`). Лишилися дії, які потребують твого GPG-ключа, облікових
записів або є публікацією. Їх робиш ти.

Скрізь `VERSION=0.1.0`. Команди виконуються на хості в `~/Projects/brama-firewall`, якщо не
сказано інше.

## 0. Перед початком

- Робоча тека чиста, `main` збігається з `origin/main`: `git status`, `git log -1`.
- Перевірки пройдено (`docs/tests/09-release.md`, розділ «Перевірки»). Якщо після них щось
  змінювалося — повтори перевірки з `CLAUDE.md`.
- Перевір марку «BRAMA» в TMview (класи 9 і 42), див. `docs/release-plan.md` §4.

## 1. PPA і ключ у Launchpad (одноразово)

1. GPG-ключ для підпису пакетів. Якщо він уже є в Launchpad (ти завантажував debdiff/SRU), цей
   крок пропусти. Інакше:
   ```sh
   gpg --full-generate-key            # RSA 4096 або ed25519, твоє ім'я і пошта Maintainer
   gpg --keyserver keyserver.ubuntu.com --send-keys KEYID
   ```
   Потім у Launchpad: <https://launchpad.net/~vatchen/+editpgpkeys> → вставити відбиток, підтвердити
   лист, який прийде зашифрованим.
2. Пошта в `debian/changelog` і `debian/control` — `vladyslav.network@gmail.com`. Ключ має містити
   цю адресу як UID, інакше Launchpad відхилить завантаження. Якщо ключ на іншу адресу — додай UID
   (`gpg --edit-key KEYID` → `adduid`) і знову надішли ключ на keyserver.
3. Створи PPA: <https://launchpad.net/~vatchen/+activate-ppa>
   - URL: `brama-firewall`, назва: «Brama Firewall», опис: один абзац із README.
   - Для пробного прогону можна спершу створити `brama-test` (план, крок 4) і пройти розділи 2–4
     з ним, а потім повторити з `brama-firewall`.

## 2. Тарболи

Тег ставиться пізніше (розділ 6), а тарболи будуються з коміту, тому для пакета беремо `main`:

```sh
scripts/make-release-tarballs.sh main
```

Скрипт перевіряє, що версія в `meson.build` збігається, і кладе в `dist/`:

- `brama-firewall-0.1.0.tar.xz` — код (`git archive`, без `debian/`, див. `.gitattributes`);
- `brama-firewall-0.1.0-vendor.tar.xz` — вендорені crates (`cargo vendor --locked`), без
  вбудованого вихідного коду gettext і без готових Windows-бібліотек `winapi-*-gnu`, які
  не потрібні для Linux і є прекомпільованими бінарниками;
- `brama-firewall-0.1.0.sha256`.

Скрипт детермінований: повторний запуск на тому самому коміті дає ті самі sha256 (час у
тарболах — час коміту). Тож тарболи в PPA і в GitHub Release будуть однакові, якщо їх
збудувати з одного коміту. Після того як поставиш тег (розділ 6), перевір:
`scripts/make-release-tarballs.sh v0.1.0 /tmp/check && diff dist/*.sha256 /tmp/check/*.sha256`.

**Якщо змінювався `Cargo.lock`**, перегенеруй `debian/copyright` і закоміть його:

```sh
mkdir -p /tmp/v && tar -C /tmp/v -xf dist/brama-firewall-0.1.0-vendor.tar.xz
scripts/gen-copyright.py /tmp/v/vendor > debian/copyright
git diff --stat debian/copyright
```

## 3. Пакет вихідних кодів і завантаження

```sh
mkdir -p ../brama-build && cd ../brama-build
cp ../brama-firewall/dist/brama-firewall-0.1.0.tar.xz        brama-firewall_0.1.0.orig.tar.xz
cp ../brama-firewall/dist/brama-firewall-0.1.0-vendor.tar.xz brama-firewall_0.1.0.orig-vendor.tar.xz
tar -xf brama-firewall_0.1.0.orig.tar.xz
tar -C brama-firewall-0.1.0 -xf brama-firewall_0.1.0.orig-vendor.tar.xz
cp -r ../brama-firewall/debian brama-firewall-0.1.0/
cd brama-firewall-0.1.0
debuild -S -sa -d
```

- `-sa` включає обидва orig-тарболи (перше завантаження цієї версії в PPA).
- `-d` — не перевіряти Build-Depends на хості: пакет збирає Launchpad.
- debuild підпише `.dsc` і `.changes` твоїм ключем (спитає пароль ключа).

Перед завантаженням — lintian на вихідний пакет (необов'язково, вже перевірено в sbuild):

```sh
lintian -i --pedantic ../brama-firewall_0.1.0-0ppa1~resolute1_source.changes
```

Завантаження:

```sh
dput ppa:vatchen/brama-firewall ../brama-firewall_0.1.0-0ppa1~resolute1_source.changes
```

Протягом кількох хвилин прийде лист «Accepted» (або «Rejected» з причиною).

## 4. Перевірка збірки в Launchpad

- Сторінка збірок: <https://launchpad.net/~vatchen/+archive/ubuntu/brama-firewall/+packages>.
- Збірка amd64 триває ~10–20 хвилин (повний LTO-реліз Rust). Журнал — за посиланням «amd64» →
  «buildlog». Збирачі Launchpad без мережі; якщо в журналі є спроба завантажити crate —
  це помилка вендорингу, напиши мені.
- Після «Successfully built» пакет публікується ще за ~10–30 хвилин.
- Перевірка в чистій VM (як у звіті 09):
  ```sh
  BRAMA_VM=brama-clean tests/vm/create-vm.sh     # якщо VM видалено; або lxc restore brama-clean fresh
  lxc exec brama-clean -- sh -c 'add-apt-repository -y ppa:vatchen/brama-firewall && apt-get install -y brama-firewall'
  ```
  Далі — сценарії з `docs/tests/09-release.md`, розділ «Чиста система».

Інші архітектури: пакет `Architecture: any`, тож Launchpad збирає й arm64, якщо його ввімкнено в
налаштуваннях PPA («Change details» → «Processors»). Перевірено лише amd64.

Нова ревізія пакета без зміни коду (виправлення в `debian/`): додай запис у `debian/changelog`
з версією `0.1.0-0ppa2~resolute1` (`dch -v 0.1.0-0ppa2~resolute1 -D resolute`), збери з
`debuild -S -sd -d` (без orig-тарболів, вони вже в PPA) і завантаж так само.

## 5. Публічний репозиторій

1. GitHub → репозиторій → **Settings → General → Danger Zone → Change visibility → Public**.
2. **Settings → Code security → Private vulnerability reporting → Enable.** Без цього посилання
   в `SECURITY.md` і `.github/ISSUE_TEMPLATE/config.yml` не працюватиме.
3. **Issues → Labels:** створи мітки `translation` і `verdict` (мітка `bug` уже є). Форми
   issue ставлять їх автоматично, але лише якщо мітки існують.
4. **Settings → General → Features:** Issues увімкнено; Wiki і Projects можна вимкнути.
5. Опис репозиторію (About, праворуч): «A GNOME app for firewalld: what is reachable from the
   network, who is knocking, and why», сайт — порожньо, теми `firewalld gnome gtk4 rust ubuntu`.

## 6. Підписаний тег і GitHub Release

Тег — на той самий коміт, з якого зібрано пакет (розділ 2):

```sh
git tag -s v0.1.0 -m "Brama Firewall 0.1.0" main
git tag -v v0.1.0
git push origin v0.1.0
```

Скріншоти в metainfo посилаються на `raw.githubusercontent.com/…/v0.1.0/data/screenshots/…`,
тож вони почнуть відкриватися саме після пушу тегу (і лише для публічного репозиторію).

Release: GitHub → **Releases → Draft a new release**:

- Tag: `v0.1.0`; назва: «Brama Firewall 0.1.0 (beta)»; позначка **Set as a pre-release**.
- Текст: розділ 0.1.0 з `CHANGELOG.md`, плюс встановлення з PPA і абзац «AI disclosure» з README.
- Файли: `dist/brama-firewall-0.1.0.tar.xz`, `dist/brama-firewall-0.1.0-vendor.tar.xz`,
  `dist/brama-firewall-0.1.0.sha256`. Ці самі імена очікує `debian/watch`.

Або через `gh`:

```sh
gh release create v0.1.0 --verify-tag --prerelease --title "Brama Firewall 0.1.0 (beta)" \
  --notes-file /tmp/notes.md dist/brama-firewall-0.1.0*.tar.xz dist/brama-firewall-0.1.0.sha256
```

Перевірка `debian/watch` (після публікації Release):

```sh
uscan --report --verbose
```

## 7. Оголошення

Чернетки й місця — `docs/announce-0.1.0.md`. Публікувати після того, як PPA зібрався,
репозиторій публічний і Release створено.

## Попередження lintian і чому вони лишаються

Повний вивід — `docs/tests/09-release.md`, розділ «lintian». Помилок немає. Пояснення до
попереджень і зауважень:

Запуск: `sbuild --chroot-mode=unshare -d resolute --run-lintian --lintian-opts="--info
--display-info --pedantic"` (lintian 2.129.0ubuntu2.2). Лишилося одне зауваження рівня **info**:

- `older-debian-watch-file-standard 4 [debian/watch]` — lintian радить новий формат watch-файлу
  версії 5 (deb822). Формат 4 повністю підтримується `uscan` у resolute, а перевірити watch-файл
  можна лише після публікації GitHub Release (розділ 6). Переходити на 5 варто разом із першим
  `uscan`, який реально скачає тарболи.

Що lintian знаходив і що виправлено, а не приховано:

| Тег | Виправлення |
| --- | --- |
| `debug-file-with-no-debug-symbols` (warning) | `CARGO_PROFILE_RELEASE_DEBUG=line-tables-only` у `debian/rules`: пакет `-dbgsym` має таблиці рядків для зворотних трасувань |
| `no-manual-page` (warning) | `data/brama-firewall.1`, ставиться Meson |
| `file-references-package-build-path` (info) | `RUSTFLAGS += --remap-path-prefix=$(CURDIR)=/usr/src/brama-firewall` |
| `out-of-date-standards-version` (info) | `Standards-Version: 4.7.3` |
| `redundant-priority-optional-field`, `redundant-rules-requires-root-no-field` (pedantic) | поля прибрано: dpkg ≥ 1.22.13 у resolute ставить ці значення сам |

`lintian-overrides` немає.

`appstreamcli validate --pedantic` дає одне pedantic-зауваження `cid-contains-uppercase-letter`
(ID `io.github.vladyslavnetwork.BramaFirewall`). Це формат, який вимагає Flathub, і ID фіксується
до випуску, тож зауваження лишається свідомо (див. `docs/recon.md` §12).
