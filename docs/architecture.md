# Brama Firewall — архітектура

Погоджено: 15.12.2026; оновлено 15.12.2026 за результатами розвідки (docs/recon.md). Мова: Rust. Концепція: docs/concept.md.

## Ідентифікатори
- App ID: `io.github.vladyslavnetwork.BramaFirewall`
- Бінарник: `brama-firewall`
- Назва: Brama Firewall (uk: Брама)
- Репозиторій: github.com/vladyslavnetwork/brama-firewall
- Ліцензія: GPL-3.0-or-later
- Папка: `~/Projects/brama-firewall` — усе, що стосується проєкту, лише тут (код, документи, скрипти тестового середовища, пакування). Виняток, який неможливо уникнути: диск LXD-VM живе в пулі зберігання LXD; визначення VM і скрипти — у папці проєкту.

## Стек (версії підтверджено розвідкою, §1)
- MSRV **1.93** (rustc за замовчуванням в архіві Ubuntu 26.04).
- `gtk4` 0.11 з `v4_22`, `libadwaita` 0.9 з `v1_9`, `zbus` 6, `gettext-rs` 0.9 (`gettext-system`).
- UI-шаблони: Blueprint (`.blp`), composite templates.
- D-Bus: типізовані проксі zbus, згенеровані `build-aux/generate-dbus-proxies.sh` з XML у `dbus/`.
- Сокети: sock_diag (`netlink-packet-sock-diag` + `netlink-sys`) без привілеїв; inode→PID лише для власних процесів; **cgroup id сокета → systemd-юніт** для будь-якого сокета.
- Журнал: sd-journal, повідомлення ядра (`_TRANSPORT=kernel`); користувач у групі `adm`.
- Помилки: `thiserror` у бібліотеках; у застосунку — AdwToast / AdwAlertDialog. Жодних `unwrap()` на зовнішніх даних.
- Збірка: Meson обгортає Cargo.

## MSRV і вендоринг (для PPA)
- Збирачі Launchpad без мережі → `cargo vendor` у source-пакет.
- `Cargo.lock` генерується MSRV-сумісним резолвером; CI перевіряє збірку архівним rustc.

## Структура репозиторію
```
brama-firewall/
├── Cargo.toml              # workspace
├── meson.build, meson_options.txt
├── build-aux/              # допоміжні скрипти збірки (генерація проксі тощо)
├── crates/
│   ├── brama-core/         # доменна модель, без GTK і без I/O
│   ├── brama-dbus/         # проксі firewalld / NetworkManager / systemd / polkit + бекенди
│   └── brama-sys/          # sock_diag, /proc, cgroup, журнал
├── src/                    # застосунок GTK
├── data/                   # .desktop, metainfo, gschema, іконки, ui/*.blp
├── dbus/                   # introspection XML зовнішніх служб
├── po/                     # переклади
├── tests/vm/               # LXD-VM і скрипти
├── docs/                   # концепція, архітектура, розвідка, завдання
├── debian/                 # пакування deb
└── flatpak/                # маніфест (пізніше)
```

## Шари
1. **brama-core** — чисті типи й логіка: `Zone`, `ServiceRule`, `PortRule`, `NetConnection`, `Listener`, `DenyEvent`, `AccessLevel`; розрахунок експозиції (сокет × зона → Exposed / Blocked / LocalOnly / Possibly / Unknown з причиною); модель runtime/permanent (`Layered<T>` → `Both | RuntimeOnly | PermanentOnly`; `ApplyMode::RuntimeAndPermanent | RuntimeOnly { timeout }`). Повністю покривається юніт-тестами.
2. **brama-dbus** — трейти бекендів (`FirewallBackend`, `NetworkBackend`, `AuthorityBackend`) + реалізації на zbus; мок-бекенди для тестів.
3. **brama-sys** — читачі сокетів, cgroup і журналу з парсерами на фікстурах.
4. **Застосунок** — відображення та дії; стан оновлюється з сигналів D-Bus (повне перечитування об'єкта після сигналу) — лише в межах поточного рівня доступу.

## Рівні доступу (рішення 15.12.2026)
Факт розвідки (§2.2): в Ubuntu 26.04 firewalld використовує server-політику polkit; без пароля доступні лише `info`-методи; читання вмісту зон вимагає `config.info`, читання permanent — `config`; firewalld завжди запитує авторизацію інтерактивно.

`AccessLevel` у brama-core:
- **Locked** (за замовчуванням на чистій Ubuntu): лише `info`-методи firewalld + NetworkManager + sock_diag + журнал. Вміст зон невідомий; UI показує це явно.
- **RuntimeReadable**: `config.info` дозволено без пароля (адміністратор сам переключив firewalld на desktop-політику через `update-alternatives`). Визначається автоматично.
- **Unlocked**: після «Розблокувати» → `authorizeAll()` → пароль. Повний доступ на час `auth_admin_keep`.

Правила:
1. **Застосунок ніколи не ініціює діалог пароля сам** — лише у відповідь на явну дію користувача (Розблокувати, зміна правила, паніка).
2. Перед кожним автоматичним зверненням до методів вище `info` застосунок перевіряє авторизацію через `org.freedesktop.PolicyKit1.Authority.CheckAuthorization` **без взаємодії** (flags = 0) для суб'єкта `system-bus-name` = власне унікальне ім'я на системній шині. Не авторизовано → рівень знижується до Locked/RuntimeReadable, UI тихо оновлюється, діалогу немає. Дозвіл, отриманий паролем, Брама вважає закінченим за 5 с до його кінця (`ExpirationSeconds` у `polkitd.conf`, типово 300 с): інакше він може скінчитися посеред читання, і firewalld сам покаже діалог (рішення 22.12.2026, розвідка §14.6).
3. Фоновий режим працює лише з NetworkManager і `info`-методами firewalld.
4. Застосунок і пакунок **не встановлюють жодних правил polkit** і не змінюють вибір політики firewalld (варіант «Б2» відхилено).
5. Довідка пояснює, як адміністратор може свідомо ввімкнути desktop-політику, і що це дає/коштує.

## firewalld
- `info` (без пароля): `getDefaultZone`, `getZones`, `getActiveZones`, `getZoneOfInterface`, `queryPanicMode`, `listServices`.
- `config.info`: runtime-вміст зон (`getZoneSettings2`, …), `getLogDenied`.
- `config`: усі зміни runtime, panic mode, LogDenied і **будь-яка робота з permanent-об'єктами**, включно з читанням.
- Тимчасовий доступ: runtime-виклики з timeout.
- Підписка на сигнали змін і `Reloaded`.

## NetworkManager (підтверджено розвідкою, §2.3, §3)
- Джерело правди для зони мережі. `changeZoneOfInterface` не використовується.
- Поточна мережа: `PrimaryConnection`; усі активні: `ActiveConnections`.
- Зміна зони: `GetSettings` → змінити лише `connection.zone` → `Update2(settings, 0x1 TO_DISK, {})`. Для активного з'єднання застосовується одразу (< 0,2 с). В Ubuntu зберігається в netplan (`passthrough`).
- З'єднання ідентифікуються **лише за UUID** (шляхи об'єктів Settings змінюються після перезавантаження).
- Порожній `connection.zone` = «ще не питали» (діє зона за замовчуванням).
- Для користувача з групи `sudo`/`netdev` в активній сесії зміна зони не потребує пароля — для будь-якої зони, включно з `trusted` (правило Ubuntu). Brama не може це обмежити, тому **виявляє**: фоновий режим стежить за змінами `connection.zone` і сповіщає про зміни, зроблені не Brama; «Огляд» показує попередження, якщо з'єднання (крім `lxdbr0`) у зоні `trusted`.

## Процес і фоновий режим
- Один бінарник, одна GApplication (single instance).
- Автозапуск: `brama-firewall --background` — без вікна; стежить за NM; сповіщення через `gio::Notification` з діями (`app.classify-network`, `app.show-overview`).
- Відкриття з лаунчера активує той самий процес. Закриття вікна не завершує процес, якщо фоновий режим увімкнено.
- Свої зміни зони Brama позначає в пам'яті процесу (UUID + очікувана зона), щоб відрізнити їх від сторонніх.

## Мова інтерфейсу
- GSettings-ключ `language` ('' = системна); мови й локалі-кандидати — `brama_core::language`.
- `setenv` у процесі не викликається, `unsafe` немає. GSettings запускає власні потоки, тож змінити середовище після читання ключа не можна (розвідка §11.1). Замість цього на самому початку `main()` Brama обчислює потрібне середовище й, якщо воно відрізняється від поточного, замінює себе (`exec`) тим самим бінарником з тими самими аргументами.
- Що задається: `LANGUAGE=<код>`. Якщо локаль повідомлень — C/POSIX або не встановлена (glibc тоді ігнорує `LANGUAGE`), ще й `LC_MESSAGES` — перша встановлена локаль вибраної мови, інакше `en_US`; `LC_ALL` переноситься в `LANG`.
- Початкові значення зберігаються в `BRAMA_SYSTEM_*` (і маркер `BRAMA_SYSTEM_LOCALE`), тож «Як у системі» відновлює середовище точно.
- Зміна мови → AdwToast «Перезапустити». Дія завершує головний цикл; після `run()` процес синхронно звільняє ім'я на шині (`ReleaseName`) і робить `exec` себе: з вікном, якщо воно показане, інакше з `--background`. PID і дозвіл polkit зберігаються.
- Переклади GTK/libadwaita — з `language-pack-gnome-<мова>`; без нього «Налаштування» називають пакет.

## Тестування
- Юніт-тести на хості, без доступу до системи.
- Інтеграційні й ручні тести — лише в LXD-VM `brama-test`, у **двох режимах політики firewalld**: server (за замовчуванням) і desktop.
- Застосунок, що змінює правила, на робочій системі не запускається.

## Внески upstream (окремо від коду)
- firewalld: getter-и permanent-об'єктів вимагають `config` замість `config.info`.
- firewalld: декоратор polkit ігнорує D-Bus-прапорець `ALLOW_INTERACTIVE_AUTHORIZATION`.

## Пакування і випуск
- deb через PPA: Meson + debhelper, вендорені crates, MSRV архіву.
- Flatpak — пізніше, окремий аналіз.
- Стратегію випуску для інших користувачів аналізуємо після MVP (див. docs/concept.md).
