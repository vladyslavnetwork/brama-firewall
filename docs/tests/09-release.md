# Завдання 09: підготовка випуску 0.1.0 — звіт

Дата: 19.12.2026. VM: `brama-test` (розробка, rustc 1.93.1), `brama-clean` (чиста Ubuntu 26.04
desktop, `tests/vm/provision-clean.sh`), контейнер LXD `brama-sbuild` (sbuild).

## 1. Розвідка (докладно — `docs/recon.md` §12)

- rustc/cargo у resolute — 1.93.1; MSRV 1.93 правильний, Brama ним збирається.
- Усі залежності збірки є в resolute: meson 1.10.1, blueprint-compiler 0.19.0, libgtk-4-dev 4.22.4,
  libadwaita-1-dev 1.9.1, libsystemd-dev 259.9, gettext 0.23.2, desktop-file-utils 0.28, appstream 1.1.2.
- ID `io.github.vladyslavnetwork.BramaFirewall` однаковий скрізь (105 входжень), перейменування
  не потрібне.
- Ліцензії: `LICENSE` — повний GPL-3; SPDX `GPL-3.0-or-later` у Cargo, Meson, metainfo, About.
  141 залежність, усі сумісні з GPL-3 (`cargo deny check licenses` → ok), заміни не знадобилися.
- **Розбіжність із завданням:** на чистій Ubuntu `ufw.service` завжди `active (exited)`, навіть коли
  ufw вимкнено, тож перевірка «лише через systemd» дала б хибне попередження кожному. Brama дивиться
  на `ufw.service` (systemd по D-Bus, без root) **і** на `ENABLED=yes` у `/etc/ufw/ufw.conf`.

## 2. Що зроблено

- **Перевірка ufw поряд із firewalld** (її не було):
  - `brama_core::ufw` — розбір `ufw.conf` і рішення, з тестами;
  - `brama_dbus::systemd` — `SystemdBackend` (`GetUnit` → `ActiveState`, `NoSuchUnit` → не активний)
    і `MockSystemd`;
  - `brama_sys::read_ufw_conf`;
  - на «Огляді» червоний банер «ufw is active too: what Brama shows may be wrong» (пріоритет після
    паніки) і кнопка «Details» з поясненням і командою `sudo ufw disable`. Brama ufw не змінює.
- **Metainfo:**
  - опис зі списком можливостей, абзац про polkit, абзац про бету й розкриття ШІ;
  - розробник «Vladyslav Verkhusha»;
  - чотири скріншоти з підписами (`data/screenshots/`, посилання на `raw.githubusercontent.com/…/v0.1.0/…`);
  - нотатки до 0.1.0, `branding`, `contribute`.
  - Тест Meson — `appstreamcli validate --pedantic`.
- **Скріншоти** зняті в `brama-test` англійською: Overview, Zones, Listeners, Log. Для журналу
  LogDenied тимчасово вмикався, потім повернуто `off`.
- **Переклади** нових рядків (24) — у всі 7 мов, `msgfmt --check` проходить; усі 310 рядків перекладено.
- **Тарболи:** `scripts/make-release-tarballs.sh` — код і вендорені crates; детерміновані (два запуски
  на одному коміті — однакові sha256). З vendor прибрано вбудований gettext і готові Windows-бібліотеки
  (12.8 → 10.0 МБ).
- **Meson:** офлайн-збірка з `vendor/`, якщо він є; cargo-тести поділено на набори `core` (ядро і
  D-Bus на моках) і `system` (ядро системи, `/proc`, ресурси GTK).
- **`debian/`:** `3.0 (quilt)` з компонентом `vendor`, `dh` + Meson, `CARGO_NET_OFFLINE`,
  `CARGO_HOME` у теці збірки, тести `core` + валідація даних у `dh_auto_test`, `debian/copyright`
  генерується `scripts/gen-copyright.py`, `debian/watch` на GitHub Releases, man-сторінка.
- **Документи:** README (англійською + абзац українською), SECURITY.md, форми issue, CHANGELOG,
  `docs/release.md`.

## 3. sbuild і lintian

```
sbuild --chroot-mode=unshare -d resolute --no-arch-all --run-lintian \
  --lintian-opts="--info --display-info --pedantic" brama-firewall_0.1.0-0ppa1~resolute1.dsc
```

- Chroot: `mmdebstrap --variant=buildd --components=main,universe resolute` у контейнері
  `brama-sbuild` (Ubuntu 26.04, sbuild 0.91.2ubuntu3). Режим `unshare` вимикає мережу під час збірки:
  Cargo зібрав усе з `vendor/` без жодного звернення до crates.io.
- `Status: successful`, збірка 130 с, пакування 168 с. `dh_auto_test`: 11/11 OK (`cargo-test-core`,
  валідація `.desktop`, metainfo, gschema, `msgfmt` для 7 мов).
- `brama-firewall_0.1.0-0ppa1~resolute1_amd64.deb`: 1.4 МБ, Installed-Size 4115 КБ.
  `Depends: firewalld, network-manager, polkitd, xdg-desktop-portal-gnome | xdg-desktop-portal-backend,
  libadwaita-1-0 (>= 1.9), libc6 (>= 2.39), libgcc-s1 (>= 4.2), libglib2.0-0t64 (>= 2.72.0),
  libgtk-4-1 (>= 4.22), libsystemd0, dconf-gsettings-backend | gsettings-backend`.

### lintian (остаточний вивід)

```
I: brama-firewall source: older-debian-watch-file-standard 4 [debian/watch]
I: Lintian run was successful.
```

Помилок і попереджень немає. Що було на першому прогоні й як виправлено — `docs/release.md`, розділ
«Попередження lintian».

Знахідка під час збірки: `dh_clean` видаляє `*.orig`, а крейти містять `Cargo.toml.orig`, записаний
у `.cargo-checksum.json`. Виправлено `dh_clean -Xvendor/`.

## 4. Чиста система

VM `brama-clean`: `ubuntu:26.04` + `ubuntu-desktop-minimal`, NetworkManager, ufw (як у звичайній
установці). Знімок `fresh` — до встановлення Brama.

### 4.1 Встановлення

`apt install ./brama-firewall_0.1.0-0ppa1~resolute1_amd64.deb`:

```
The following NEW packages will be installed:
  brama-firewall firewalld ipset libipset13 python3-cap-ng python3-firewall
  python3-nftables
```

firewalld одразу `active`, зона за замовчуванням `public`, `enp5s0` у `public`. `ufw.service` —
`active`, `ufw status` — `inactive`.

### 4.2 Що бачить новий користувач

- **ufw вимкнено (як після установки Ubuntu):** «Огляд» — «Wired connection 1 · Wired · enp5s0»,
  перемикач Home / Work / Public без вибору, «Not chosen yet: the default zone “Public” applies.»,
  сірий банер «Rule details are hidden by the system policy» з кнопкою «Unlock», лічильники
  сервісів і програм з замком, «Refused in the last hour: 0». Попередження про ufw немає — правильно.
- **`sudo ufw --force enable` поряд із firewalld:** при наступному завантаженні «Огляду» —
  червоний банер «ufw is active too: what Brama shows may be wrong» з кнопкою «Details». Діалог
  «Two Firewalls Are Active» пояснює, що з'єднання має пройти обидва фаєрволи, і показує
  `sudo ufw disable` (виділяється для копіювання). Українською:
  «ufw теж увімкнено: те, що показує Brama, може бути неправдою».
- **`sudo ufw disable`** → банер зник, знову «Unlock».
- Банер ufw з'являється, коли «Огляд» перечитує стан (запуск, зміни firewalld чи NetworkManager). Окремого сигналу про `ufw enable` немає: `ufw.conf` — звичайний файл, а юніт
  лишається `active` в обох випадках.
- Поки активний ufw, банер «Unlock» на «Огляді» не видно (пріоритет: паніка → ufw → trusted →
  locked): два фаєрволи важливіші за прихований вміст правил.

**Знахідка й виправлення:** перший прогін на чистій VM показав тост «Could not read the network
state: … ServiceUnknown: The name org.freedesktop.systemd1.Manager…». Згенерований проксі systemd
бере назву служби з назви інтерфейсу. Тепер служба й шлях задаються явно, як для firewalld. У
`brama-test` цього не було видно, бо скріншоти знімалися зі старою збіркою. Після виправлення
пакет перезібрано, VM відкочено до `fresh`, і всі сценарії пройдено заново.

### 4.3 Вибіркові сценарії (02–08)

| Сценарій | Результат |
| --- | --- |
| Зона: «Home» на «Огляді» | `connection.zone` = `home`, firewalld `home` для `enp5s0`; без діалогу пароля |
| Unlock (агент пароля `tests/vm/password-agent.py`) | доступ «Unlocked»: «Services allowed in this zone» 4, «Programs visible from the network» 5 |
| Слухачі | «Visible from the Network»: ssh.socket ×2, NetworkManager (546/udp), avahi ×2; «Listening, but Blocked»: python3 :8000. З хоста: `22/tcp` — відкрито, `8000/tcp` — недосяжний. Вердикти збігаються |
| Журнал | «Change…» → «Packets to this computer» → Apply: `firewall-cmd --get-log-denied` = `unicast`; стукіт з хоста → «4 refused packets», `10.209.73.1 → 8000/tcp`, `→ 3389/tcp (ms-wbt-server)` |
| Нова мережа | veth + `nmcli connection add type ethernet … brama-test-eth`: діалог «You Connected to “brama-test-eth”» з Home / Work / Public (recommended); «Work» → `connection.zone` = `work`, firewalld `work` |
| Мова | `language = uk` у налаштуваннях без локалі `uk_UA` в системі: інтерфейс українською (`LANGUAGE=uk`) |

### 4.4 Видалення

- `apt remove brama-firewall`: пакет без conffiles, тож видаляється повністю (немає стану `rc`).
  З 54 файлів пакета не лишилося жодного; лишилися тільки спільні теки (`/usr/share/locale/uk/…`
  тощо), які належать іншим пакетам.
- `apt purge brama-firewall`: те саме. Поза `/home` — жодних файлів Brama (знайдені
  `/etc/dconf/db/local.d/00-brama-test`, `99-brama-disable-network-config.cfg` і
  `AccountsService/users/brama` належать тестовій VM і користувачу `brama`).
- firewalld лишається встановленим і активним (`apt autoremove` запропонує його прибрати).
- **У домашній теці лишаються:**
  - налаштування в dconf `/io/github/vladyslavnetwork/BramaFirewall/`, якщо користувач щось
    змінював (тут dconf порожній: усе за замовчуванням);
  - `~/.config/autostart/io.github.vladyslavnetwork.BramaFirewall.desktop` — його пише портал
    Background, бо фоновий режим увімкнено за замовчуванням (завдання 07). Після видалення пакета
    gnome-session при вході пише один рядок «…couldn't be parsed, or references a missing TryExec
    binary» і пропускає запис.
  - Як прибрати обидва — у README («Back to ufw»).

## 5. Перевірки

| Перевірка | Результат |
| --- | --- |
| `cargo fmt --all --check` | ok |
| `cargo clippy --workspace --all-targets -- -D warnings` | ok |
| `cargo test --workspace` | 138 passed, 0 failed |
| `meson test -C build` | 12/12 OK (desktop, gschema, metainfo `--pedantic`, msgfmt ×7, cargo core, cargo system) |
| `appstreamcli validate --pedantic` | ok, одне pedantic-зауваження `cid-contains-uppercase-letter` (свідомо) |
| `desktop-file-validate` | ok |
| `msgfmt --check` (7 мов) | ok |
| `cargo deny --offline check licenses` | licenses ok |
| sbuild (resolute, без мережі) + lintian `--pedantic` | successful; 0 E, 0 W, 1 I |
| Чиста VM: install / сценарії / remove / purge | див. розділ 4 |

Усе — на rustc 1.93.1 з архіву resolute.

## 6. Що лишилося власнику

За `docs/release.md`:

1. Перевірити марку «BRAMA» в TMview.
2. Ключ GPG у Launchpad (якщо ще немає з адресою `vladyslav.network@gmail.com`), створити PPA
   `brama-firewall`.
3. `scripts/make-release-tarballs.sh main`, `debuild -S -sa -d`, `dput ppa:vatchen/brama-firewall …`.
4. Перевірити збірку в Launchpad і встановити з PPA у `brama-clean` (`lxc restore brama-clean fresh`).
5. Зробити репозиторій публічним, увімкнути Private vulnerability reporting, створити мітки
   `translation` і `verdict`.
6. `git tag -s v0.1.0`, `git push origin v0.1.0`, GitHub Release (pre-release) з тарболами й sha256.
7. Оголошення за `docs/announce-0.1.0.md`.

Тег не створено, в PPA нічого не завантажено, репозиторій лишився приватним.
