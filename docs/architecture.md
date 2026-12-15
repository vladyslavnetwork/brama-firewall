# Brama Firewall — архітектура

Погоджено: 15.12.2026. Мова: Rust. Концепція: docs/concept.md.

## Ідентифікатори
- App ID: `io.github.vladyslavnetwork.BramaFirewall`
- Бінарник: `brama-firewall`
- Назва: Brama Firewall (uk: Брама)
- Репозиторій: github.com/vladyslavnetwork/brama-firewall
- Ліцензія: GPL-3.0-or-later
- Папка: `~/Projects/brama-firewall` — усе, що стосується проєкту, лише тут (код, документи, скрипти тестового середовища, пакування). Виняток, який неможливо уникнути: диск LXD-VM живе в пулі зберігання LXD; визначення VM і скрипти — у папці проєкту.

## Стек
- GTK4 через `gtk4` (gtk4-rs), libadwaita через `libadwaita` (імпорт як `adw`), з feature-прапорцем версії, що відповідає libadwaita в Ubuntu 26.04 (мінімум `v1_7` для AdwToggleGroup).
- UI-шаблони: Blueprint (`.blp`), composite templates.
- D-Bus: `zbus` (типізовані проксі, згенеровані `zbus-xmlgen` з introspection XML, який зберігається в репозиторії в `dbus/`).
- Сокети: `netlink-packet-sock-diag` + `netlink-sys` (працює без привілеїв); зіставлення inode→PID через `procfs` лише для власних процесів.
- Журнал: `systemd` crate (sd-journal) — читання повідомлень ядра; користувач має бути в групі `adm` або `systemd-journal`.
- i18n: `gettext-rs` + meson i18n, каталоги в `po/`.
- Помилки: `thiserror` у бібліотечних crate-ах; у застосунку — показ через AdwToast / AdwAlertDialog. Жодних `unwrap()` на зовнішніх даних.
- Збірка: Meson обгортає Cargo (стандарт GNOME Rust-застосунків) — встановлює .desktop, metainfo, gschema, іконки, переклади.

## MSRV і вендоринг (важливо для PPA)
- Збирачі Launchpad не мають доступу до мережі → залежності вендоряться (`cargo vendor`) у source-пакет.
- MSRV = версія rustc, доступна в архіві Ubuntu 26.04, а не остання з rustup. Фіксується в `rust-version` у Cargo.toml і перевіряється в CI.

## Структура репозиторію
```
brama-firewall/
├── Cargo.toml              # workspace
├── meson.build, meson_options.txt
├── crates/
│   ├── brama-core/         # доменна модель, без GTK і без I/O
│   ├── brama-dbus/         # проксі firewalld / NetworkManager / systemd + бекенди
│   └── brama-sys/          # sock_diag, /proc, журнал
├── src/                    # застосунок GTK (main, application, window, pages/, dialogs/)
├── data/                   # .desktop, metainfo, gschema, іконки, ui/*.blp
├── dbus/                   # introspection XML зовнішніх служб
├── po/                     # переклади
├── tests/vm/               # визначення LXD-VM, скрипти підготовки
├── docs/                   # концепція, архітектура, завдання
├── debian/                 # пакування deb (корінь — вимога dpkg-buildpackage)
└── flatpak/                # маніфест (пізніше)
```

## Шари
1. **brama-core** — чисті типи й логіка: `Zone`, `ServiceRule`, `PortRule`, `NetConnection`, `Listener`, `DenyEvent`; розрахунок експозиції (сокет × зона → Exposed / Blocked / LocalOnly / Possibly з причиною); модель runtime/permanent:
   - `Layered<T> { runtime, permanent }` → стан елемента: `Both | RuntimeOnly | PermanentOnly`.
   - Режим запису: `ApplyMode::RuntimeAndPermanent | RuntimeOnly { timeout }`.
   - Повністю покривається юніт-тестами.
2. **brama-dbus** — трейти бекендів (`FirewallBackend`, `NetworkBackend`) + реалізації на zbus. Трейти дозволяють підставляти мок-бекенд для тестів UI.
3. **brama-sys** — читачі сокетів і журналу з парсерами, протестованими на фікстурах.
4. **Застосунок** — лише відображення та дії; стан оновлюється тільки з сигналів D-Bus (повне перечитування об'єкта після сигналу, без інкрементального латання).

## firewalld
- Читання runtime: `org.fedoraproject.FirewallD1.zone` на `/org/fedoraproject/FirewallD1`.
- Читання/запис permanent: об'єкти `/org/fedoraproject/FirewallD1/config/zone/N`.
- Тимчасовий доступ: runtime-виклики з timeout.
- Panic mode: `enablePanicMode` / `disablePanicMode` / `queryPanicMode`.
- Підписка на сигнали змін і `Reloaded`.
- Виклики, що змінюють стан, позначаються прапорцем дозволу інтерактивної автентифікації (polkit-агент — GNOME Shell).

## NetworkManager
- Джерело правди для зони мережі. `changeZoneOfInterface` firewalld для інтерфейсів NM не використовується.
- Поточна мережа: `PrimaryConnection`; усі активні: `ActiveConnections`.
- Зміна зони: `Settings.Connection.Update2` з `connection.zone` (на диск). Перевірити в VM, що для активного з'єднання зміна застосовується одразу.
- Порожній `connection.zone` = «ще не питали».

## Процес і фоновий режим
- Один бінарник, одна GApplication (single instance).
- Автозапуск при вході: `brama-firewall --background` — без вікна, стежить за NM, надсилає `gio::Notification` з діями (`app.classify-network` з UUID з'єднання).
- Відкриття з лаунчера активує той самий процес і показує вікно. Закриття вікна не завершує процес, якщо фоновий режим увімкнено.

## Мова інтерфейсу
- GSettings-ключ `language` ('' = системна).
- На самому початку `main()`, до створення будь-яких потоків і до ініціалізації GTK, встановлюється `LANGUAGE` (у Rust 2024 `set_var` — unsafe, тому лише тут, з коментарем-обґрунтуванням).
- Зміна мови → AdwToast «Перезапустити».

## Polkit
- Застосунок не має привілейованих компонентів і не встановлює правил, що розширюють права.
- Завдання на перевірку: які дії firewalld і NetworkManager і з якими значеннями (`yes` / `auth_admin_keep` / `auth_admin`) діють в Ubuntu 26.04 для активної локальної сесії; окремо — чи може процес користувача без пароля змінити `connection.zone`. За результатом — рішення про правило polkit, що звужує права.

## Тестування
- Юніт-тести (`brama-core`, парсери `brama-sys`) — на хості, без доступу до системи.
- Інтеграційні й ручні тести — лише в LXD-VM `brama-test` (Ubuntu 26.04, ubuntu-desktop-minimal, firewalld, NetworkManager): справжнє ядро, NM і GNOME. Папка проєкту монтується у VM як disk-пристрій.
- Застосунок, що змінює правила, на робочій системі не запускається.

## Пакування (етап після MVP)
- deb через PPA: Meson + debhelper, вендорені crates, MSRV архіву.
- Flatpak: GNOME runtime + rust-stable SDK extension, `--system-talk-name` для firewalld і NM; пункти 4–5 потребують окремого аналізу.
