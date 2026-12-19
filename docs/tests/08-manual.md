# Завдання 08 — ручні сценарії: мова, «Налаштування», «Про програму», тимчасові правила, довірені мости

VM `brama-test`: Ubuntu 26.04.1, GNOME 50.1, GTK 4.22.4, libadwaita 1.9.1, NetworkManager 1.54.3,
firewalld 2.3.1, rustc 1.93.1, 2026-12-19. Користувач `brama` входить автоматично. Системна
локаль VM — `LANG=C.UTF-8`; сесія запускається з `C.UTF-8` (`session.sh start C.UTF-8`) або з
`uk_UA.UTF-8` (`session.sh start`).

**Методика:**

- **Запити пароля:** рахує `tests/vm/password-agent.py`, зареєстрований для PID застосунку.
- **Сповіщення:** записує `dbus-monitor --session "interface=org.gtk.Notifications"`.
- **Середовище процесу:** читається з `/proc/<PID>/environ`.
- **Перезапуск:** натиснуто «Перезапустити» в тості (і вказівником, і через AT-SPI), або дію
  `app.restart` викликано через `gapplication action`.

## 1. Кожна мова: перезапуск, «Огляд» і «Налаштування»

Мову вибрано в «Налаштуваннях» (uk, de, fr, es, it, pl, pt, en), потім «Перезапустити». Для
перевірки стандартних кнопок тимчасово встановлено `language-pack-gnome-{uk,de,fr,es,it,pl,pt}-base`;
після сценаріїв їх видалено.

| Мова | PID до → після | Середовище після перезапуску | «Огляд» | «Налаштування» |
|---|---|---|---|---|
| de | 12557 (старт) | `LANGUAGE=de LC_MESSAGES=de_DE.UTF-8` | Übersicht; Zuhause / Arbeit / Öffentlich | Allgemein / Protokollierung; Sprache der Oberfläche: Deutsch |
| fr | 14651 (новий старт після падіння, див. нижче) | `LANGUAGE=fr LC_MESSAGES=fr_FR.UTF-8` | Vue d’ensemble; Domicile / Travail / Public | Général / Journalisation |
| es | 14651 → 14651 | `LANGUAGE=es LC_MESSAGES=es_ES.UTF-8` | Vista general; Casa / Trabajo / Pública | — |
| it | 16024 → 16024 | `LANGUAGE=it LC_MESSAGES=it_IT.UTF-8` | Panoramica; Casa / Lavoro / Pubblica | — |
| pl | 16024 → 16024 | `LANGUAGE=pl LC_MESSAGES=pl_PL.UTF-8` | Przegląd; Dom / Praca / Publiczna | Ogólne / Rejestrowanie; Język interfejsu: Polski |
| pt | 16024 → 16024 | `LANGUAGE=pt LC_MESSAGES=pt_PT.UTF-8` | Vista geral; Casa / Trabalho / Pública | — |
| uk | 16024 → 16024 | `LANGUAGE=uk LC_MESSAGES=uk_UA.UTF-8` | Огляд; Дім / Робота / Публічна | Загальні / Журналювання |
| en | 16024 → 16024 | `LANGUAGE=en LC_MESSAGES=en_US.UTF-8` | Overview | General / Logging |

- **Стандартні кнопки libadwaita мовою вибору (з пакетом):** «Про програму» німецькою —
  «Webseite», «Ein Problem melden», «Mitwirkende», «Rechtshinweis»; тост «Neu starten».
- **Множина:** «0 Paquet» (fr: 0 — однина), «0 Pakietów» (pl), «0 Pakete» (de), «0 Пакетів» (uk).
- **Список мов** у комбо-рядку: «Wie im System», «Українська», «English», «Deutsch»,
  «Français», «Español», «Italiano», «Polski», «Português» — назви мовою самої мови.
- **Без пакета** (після видалення мовних пакетів, вибрано pl): підзаголовок «Стандартні кнопки й
  діалоги залишаться англійською, доки не встановлено пакет language-pack-gnome-pl». З пакетом
  підзаголовка немає.

**Знайдено й виправлено:** «Neu starten», натиснуте через AT-SPI (`DoAction`, як Orca), валило
процес (SIGABRT, `g_variant_new: expected GVariant of type '(so)'`): `quit()` у самій активації
кнопки знищував вікна до відповіді доступності. Вказівником перезапуск працював. Тепер
завершення відкладено до простою головного циклу. Повтор через AT-SPI: «Reiniciar» → той самий
PID 16024, інтерфейс італійською.

## 2. «Як у системі» з uk і en

- **З en (`C.UTF-8`):** після англійської (останньої в сценарії 1) — «Як у системі» + перезапуск. PID 16024 той
  самий; середовище знову `LANG=C.UTF-8`, `LANGUAGE=`; `BRAMA_SYSTEM_*` немає; «Overview».
- **З uk:** сесія з `LANG=uk_UA.UTF-8`, ключ `''`. Процес не перезапускався (ні маркера, ні
  змін); «Огляд», у комбо-рядку «Як у системі».

## 3. `LANG=C.UTF-8` + вибрана мова

Усі запуски сценарію 1 — у сесії з `LANG=C.UTF-8`. Brama додає `LC_MESSAGES` встановленої локалі
вибраної мови (розвідка §11.1), і переклад діє. Для англійської — `en_US.UTF-8`.

## 4. Перезапуск з вікном і у фоні

- **З вікном:** сценарій 1 — один процес, PID не змінюється; вікно відкривається знову.
- **У фоні:**
  - вікно закрито (процес лишився, `background=true`), ключ `de`, `gapplication action … restart`;
  - PID 62937 той самий, командний рядок `/usr/local/bin/brama-firewall --background`, вікна
    немає, `LANGUAGE=de`. `LC_MESSAGES` не додано: сесійна локаль `uk_UA.UTF-8` встановлена.
- **Сповіщення німецькою:**
  - після перезапуску: «Sie sind mit „Wired connection 1“ verbunden» — «Was ist das für ein
    Netzwerk? Bis Sie wählen, gilt die Standardzone „Öffentlich“.», кнопки «Zuhause», «Arbeit»…;
  - `nmcli … connection.zone home`: «Zone von „Wired connection 1“ nicht über Brama auf
    „Zuhause“ geändert» — «In NetworkManager geändert; vorher war es „Nicht gewählt“.»;
  - повернення зони: «Zone von „Wired connection 1“ nicht über Brama zurückgesetzt».
- **Запитів пароля** від початку сценарію: **0**. Процес один.
- Після нового відкриття вікна «Огляд» розблоковано без пароля: дозвіл polkit прив'язаний до PID
  і часу старту, а `exec` їх не змінює.

## 5. «Працювати у фоні»: файл автозапуску

- Увімкнено (типово) → `~/.config/autostart/io.github.vladyslavnetwork.BramaFirewall.desktop` є,
  `Exec=/usr/local/bin/brama-firewall --background`, `X-XDP-Autostart=…`.
- Вимикач вимкнено → `background=false`, файлу немає.
- Увімкнено знову → `background=true`, файл знову є.

## 6. LogDenied з «Налаштувань»

- Вкладка «Журналювання»:
  - до розблокування: «Стан журналювання невідомий — системна політика приховує його, доки ви
    не розблокуєте» і кнопка «Розблокувати»;
  - після «Розблокувати» (1 запит пароля): «Вимкнено — відхилені пакети не записуються» і
    «Змінити…»; головне вікно теж розблоковане.
- **«Змінити…»** відкриває той самий діалог, що й на сторінці «Журнал», з однаковим текстом:
  «Записувати відхилені пакети?», «Пакети до цього комп'ютера (рекомендовано)», «Усі пакети»,
  «Вимкнено», «Скасувати» / «Застосувати».
- **З тимчасовим правилом** (сценарій 8) вибір «Усі пакети» + «Застосувати» показує те саме
  попередження, що й «Журнал»: «Незбережені правила зникнуть» — «• Зона «Публічна»: порт
  8765/tcp», «Змінити й втратити їх» / «Скасувати». Скасовано.
- **Зміни поза діалогом:** `firewall-cmd --set-log-denied=unicast`, потім `off`, при відкритих
  «Налаштуваннях». Рядок показав «Пакети до цього комп'ютера», потім «Вимкнено — …», кожного разу
  за ≤1,5 с.
  - Спершу рядок перечитувався на кожен із ~300 сигналів перезавантаження firewalld, і
    відповідь запізнювалася на секунди.
  - Тепер сигнали зливаються, як на сторінках вікна (150 мс), а запізніла відповідь не
    перекриває новішу.

## 7. «Про програму»

- Головне меню (☰ на бічній панелі) → «Про програму».
- **Вікно:** «Brama Firewall», Vladyslav Verkhusha, версія **0.1.0** (з Meson), рядки «Webseite»
  і «Ein Problem melden» зі значком зовнішнього посилання. Адреси (репозиторій GitHub і його
  issues) задано в коді; браузер у VM не відкривався.
- **«Mitwirkende»:** «Code von — Vladyslav Verkhusha», «Übersetzung von — Mitwirkende von Brama
  Firewall».
- **«Rechtshinweis»:** «© 2026 Vladyslav Verkhusha», «GNU General Public License, Version 3 oder
  neuer».

## 8. «Відкрити на 1 годину»

- Тестовий слухач `python3 -m http.server 8765` (unit `brama-listen`).
- **Відкриття:** «Слухачі» → «Слухає, але заблоковано» → python3 → «Дозволити в зоні
  «Публічна»…» → «На 1 годину» (без запиту пароля: процес уже розблоковано в сценарії 6).
  - Час VM 08:15. Runtime: `8765/tcp`; permanent: порожньо.
  - `~/.local/state/brama-firewall/timed.json`: `{"zone":"public","port":"8765","protocol":"tcp","until":1797671751}`.
- **Показ:**
  - «Слухачі»: «Дозволено портом 8765/tcp — тимчасово, до 09:15», рядок перейшов у «Видно
    ззовні»;
  - «Зони» → «Публічна» → порт `8765/tcp`: «тимчасово, до 09:15» (замість «лише до
    перезавантаження»).
- **Перезапуск Brama:**
  - новий процес; правила сховані політикою, запис у `timed.json` лишився, бо стан невідомий;
  - після розблокування «Зони» — «тимчасово, до 09:15», «Слухачі» — «… — тимчасово, до 09:15».
- **`firewall-cmd --set-log-denied=unicast`** (перезавантажує firewalld, як `--reload`):
  - порт зник із runtime;
  - сторінки перечитали стан, і запис видалено: `timed.json` → `"rules": []`.

## 9. Міст у trusted і власне з'єднання в trusted

- **Міст:** `ip link add brtest0 type bridge`, адреса 10.99.0.1/24, `firewall-cmd --zone=trusted
  --add-interface=brtest0`. NM: `brtest0:connected (externally)`.
  - «Огляд»: банера немає.
  - «Інші з'єднання»: «brtest0 — Зовнішній міст · Довірена (усе вхідне дозволено)»; рядок не
    клікабельний, без стрілки.
  - «Видно ззовні»: 6, бо через довірений міст досяжні всі слухачі.
- **Власне з'єднання:** `nmcli … connection.zone trusted`.
  - Червоний банер про довірену зону є.
  - Сповіщення «Зону мережі «Wired connection 1» змінено на «trusted» не через Brama» з кнопками
    «Знову скинути зону» / «Відкрити».
  - Міст лишився спокійним рядком.
- **Код:** у ньому немає назв інтерфейсів як винятків; `lxdbr0` трапляється лише в тестових
  даних (`external: true`).

## Відновлення

- **Процеси:** зупинено застосунок, агент пароля, монітор сповіщень і тестовий слухач.
- **Пакети:** `language-pack-*` видалено (`purge`); список пакетів збігається з початковим;
  `locale -a` — знову `C C.utf8 POSIX en_US.utf8 uk_UA.utf8`.
- **Налаштування:**
  - автозапуск вимкнено через портал (`background-portal.py … false`), `~/.config/autostart`
    порожній;
  - `language` і `background` скинуто (`gsettings reset`);
  - `~/.local/state/brama-firewall` видалено.
- **Мережа:** `brtest0` видалено, enp5s0 — `connection.zone` порожня, ефективна зона `public`.
- **firewalld:** «Публічна» — `dhcpv6-client ssh`, портів немає (runtime і permanent);
  LogDenied `off`; паніки немає.
- **Тимчасові файли** у VM (`/tmp/lp`, `/tmp/fw`, архіви термінології, мітки часу) прибрано.
