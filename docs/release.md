# Випуск Brama Firewall: інструкція для власника

Покрокова інструкція до випуску в PPA `ppa:vatchen/brama-firewall`.
Усе, що можна було підготувати без ключів і без публікації, уже зроблено й перевірено
(звіти — `docs/tests/09-release.md` для 0.1.0, `docs/tests/10-manual.md` для 0.1.1). Лишилися
дії, які потребують твого GPG-ключа, облікових записів або є публікацією. Їх робиш ти.

Приклади — для 0.1.1; для іншого випуску підстав його версію. Команди виконуються
на хості в `~/Projects/brama-firewall`, якщо не сказано інше.

## 0. Перед початком

- Робоча тека чиста, `main` збігається з `origin/main`: `git status`, `git log -1`.
- Перевірки пройдено (розділ «Перевірки» у звіті випуску). Якщо після них щось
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
4. **Процесори PPA: увімкни і amd64, і amd64v3** — сторінка PPA → «Change details» → «Processors».
   - Чому: Ubuntu має варіант архітектури amd64v3 (процесори рівня x86-64-v3). Коли в системі
     задано `APT::Architecture-Variants "amd64v3"` (хмарні образи 26.04 — за замовчуванням,
     ноутбуки — якщо власник увімкнув), apt читає з PPA індекс `binary-amd64v3`, а Launchpad
     публікує його в `Release` незалежно від того, чи є в ньому пакунки. Без збірки amd64v3 індекс
     порожній, і `apt install brama-firewall` каже «Unable to locate package», хоча пакунок
     amd64 у PPA є. Саме так сталося з `0.1.0-0ppa1`.
   - Увімкнений процесор діє лише на **нові** завантаження: пакунок, завантажений раніше, треба
     перезбирати новою ревізією (розділ 4.1).
   - Докладно: [Introducing architecture variants: amd64v3 now available in Ubuntu 25.10](https://discourse.ubuntu.com/t/introducing-architecture-variants-amd64v3-now-available-in-ubuntu-25-10/71312),
     [Architecture Variants Support in Ubuntu Cloud Images](https://ubuntu.com/cloud/public-cloud/docs/all-clouds-explanation/architecture-variants/),
     [Architecture variants for Debian / Ubuntu](https://wiki.debian.org/ArchitectureVariants).

## 2. Тарболи

Тег ставиться пізніше (розділ 6), а тарболи будуються з коміту, тому для пакета беремо `main`:

```sh
scripts/make-release-tarballs.sh main
git rev-parse main        # запиши: на цей коміт стане тег (розділ 6)
```

Скрипт перевіряє, що версія в `meson.build` збігається, і кладе в `dist/`:

- `brama-firewall-0.1.1.tar.xz` — код (`git archive`, без `debian/`, див. `.gitattributes`);
- `brama-firewall-0.1.1-vendor.tar.xz` — вендорені crates (`cargo vendor --locked`), без
  вбудованого вихідного коду gettext і без готових Windows-бібліотек `winapi-*-gnu`, які
  не потрібні для Linux і є прекомпільованими бінарниками;
- `brama-firewall-0.1.1.sha256`.

Скрипт детермінований: повторний запуск на тому самому коміті дає ті самі sha256 (час у
тарболах — час коміту). Тож тарболи в PPA і в GitHub Release будуть однакові, якщо їх
збудувати з одного коміту. Після того як поставиш тег (розділ 6), перевір:
`scripts/make-release-tarballs.sh v0.1.1 /tmp/check && diff dist/brama-firewall-0.1.1.sha256 /tmp/check/`.

**Якщо змінювався `Cargo.lock`**, перегенеруй `debian/copyright` і закоміть його:

```sh
mkdir -p /tmp/v && tar -C /tmp/v -xf dist/brama-firewall-0.1.1-vendor.tar.xz
scripts/gen-copyright.py /tmp/v/vendor > debian/copyright
git diff --stat debian/copyright
```

## 3. Пакет вихідних кодів і завантаження

```sh
mkdir -p dist/deb && cd dist/deb
cp ../brama-firewall-0.1.1.tar.xz        brama-firewall_0.1.1.orig.tar.xz
cp ../brama-firewall-0.1.1-vendor.tar.xz brama-firewall_0.1.1.orig-vendor.tar.xz
tar -xf brama-firewall_0.1.1.orig.tar.xz
tar -C brama-firewall-0.1.1 -xf brama-firewall_0.1.1.orig-vendor.tar.xz
cp -r ../../debian brama-firewall-0.1.1/
cd brama-firewall-0.1.1
debuild -S -sa -d
```

- Тека збірки — `dist/deb` усередині проєкту (`dist/` є в `.gitignore`). Не видаляй її після
  випуску: з неї збираються наступні ревізії тієї самої версії (розділ 4.1).
- `-sa` включає обидва orig-тарболи (перше завантаження цієї версії в PPA).
- `-d` — не перевіряти Build-Depends на хості: пакет збирає Launchpad.
- debuild підпише `.dsc` і `.changes` твоїм ключем (спитає пароль ключа).

Перед завантаженням — lintian на вихідний пакет (необов'язково, вже перевірено в sbuild):

```sh
lintian -i --pedantic ../brama-firewall_0.1.1-0ppa1~resolute1_source.changes
```

Завантаження:

```sh
dput ppa:vatchen/brama-firewall ../brama-firewall_0.1.1-0ppa1~resolute1_source.changes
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
- **Та сама перевірка на системі з amd64v3** (процесор хоста має підтримувати x86-64-v3:
  `/lib64/ld-linux-x86-64.so.2 --help | grep v3` → `supported`):
  ```sh
  lxc restore brama-clean fresh && lxc start brama-clean
  lxc exec brama-clean -- sh -c 'echo "APT::Architecture-Variants \"amd64v3\";" > /etc/apt/apt.conf.d/99enable-amd64v3'
  lxc exec brama-clean -- sh -c 'add-apt-repository -y ppa:vatchen/brama-firewall && apt-get update && apt-cache policy brama-firewall && apt-get install -y brama-firewall'
  ```
  `apt-cache policy` має показати рядок PPA з `amd64v3`. Якщо пакунка немає — у PPA не ввімкнено
  процесор amd64v3 або його збірка ще не опублікована (розділ 1, п. 4).

Інші архітектури: пакет `Architecture: any`, тож Launchpad збирає й arm64, якщо його ввімкнено в
налаштуваннях PPA («Change details» → «Processors»). Перевірено лише amd64.

### 4.1 Нова ревізія без зміни коду

Коли треба лише перезібрати пакет або виправити щось у `debian/`. Orig-тарболи лишаються ті самі:
Launchpad відхилить інший вміст під тим самим ім'ям, тож **не** запускай тут
`make-release-tarballs.sh`. Так зроблено `0.1.0-0ppa2~resolute1`:

```sh
cd ~/Projects/brama-firewall
DEBFULLNAME="Vladyslav Verkhusha" DEBEMAIL="vladyslav.network@gmail.com" \
  dch -v 0.1.1-0ppa2~resolute1 -D resolute "Що змінилося і чому."
git diff debian/
git commit -am "debian: 0.1.1-0ppa2~resolute1, коротко про причину"
git push

cd dist/deb
cp ../../debian/changelog brama-firewall-0.1.1/debian/changelog
cd brama-firewall-0.1.1
debuild -S -sd -d
cd ..
dput ppa:vatchen/brama-firewall brama-firewall_0.1.1-0ppa2~resolute1_source.changes
```

- `DEBFULLNAME`/`DEBEMAIL` — щоб підпис запису збігався з ключем GPG; без них `dch` візьме
  ім'я і пошту системи.
- Якщо крім changelog змінювалися інші файли в `debian/`, онови їх усі:
  `rm -r brama-firewall-0.1.1/debian && cp -r ../../debian brama-firewall-0.1.1/`.
- `-sd` — без orig-тарболів, вони вже в PPA.
- Нова ревізія **не** рухає тег: код той самий (розділ 6).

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

Тег ставиться на **той коміт, з якого зібрано тарболи** (розділ 2), а не на `main`: час файлів у
тарболах — це час коміту, тож з іншого коміту вийдуть інші sha256, ніж у PPA. Якщо після збірки
з'явилися коміти лише в `debian/` (нова ревізія), `main` уже не той коміт. Приклад: тег `v0.1.0`
стоїть на `2ce7daf`, хоча `main` тоді вже мав коміт ревізії `0ppa2`.

```sh
COMMIT=…                  # записаний у розділі 2
git tag -s v0.1.1 -m "Brama Firewall 0.1.1" "$COMMIT"
git tag -v v0.1.1
git push origin v0.1.1
```

Скріншоти в metainfo посилаються на `raw.githubusercontent.com/…/v0.1.1/data/screenshots/…`,
тож вони почнуть відкриватися саме після пушу тегу (і лише для публічного репозиторію).

Release: GitHub → **Releases → Draft a new release**:

- Tag: `v0.1.1`; назва: «Brama Firewall 0.1.1 (beta)»; позначка **Set as a pre-release**.
- Текст: розділ 0.1.1 з `CHANGELOG.md`, плюс встановлення з PPA і абзац «AI disclosure» з README.
- Файли: `dist/brama-firewall-0.1.1.tar.xz`, `dist/brama-firewall-0.1.1-vendor.tar.xz`,
  `dist/brama-firewall-0.1.1.sha256`. Ці самі імена очікує `debian/watch`.

Або через `gh`:

```sh
gh release create v0.1.1 --verify-tag --prerelease --title "Brama Firewall 0.1.1 (beta)" \
  --notes-file /tmp/notes.md dist/brama-firewall-0.1.1*.tar.xz dist/brama-firewall-0.1.1.sha256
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
