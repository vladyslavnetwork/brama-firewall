# Завдання 07 — ручні сценарії: фоновий режим, нові мережі, сторонні зміни зон

VM `brama-test`: Ubuntu 26.04.1, GNOME 50.1, NetworkManager 1.54.3, firewalld 2.3.1, rustc 1.93.1,
2026-12-16. Користувач `brama` (група `sudo`) входить автоматично через GDM. enp5s0 — з'єднання
«Wired connection 1» із порожньою зоною, тож діє зона за замовчуванням «Публічна».

**Методика:**

- **Запити пароля:** рахує тестовий агент `tests/vm/password-agent.py`, зареєстрований для PID
  фонового процесу. Кожен запит — рядок `password prompt #N`.
- **Сповіщення:** `dbus-monitor --session "interface=org.gtk.Notifications"` у сесії записує
  кожен `AddNotification`/`RemoveNotification` з ідентифікатором (`question-<uuid>`,
  `zone-<uuid>`). Так видно і сповіщення, яких не було.
- **Кнопки сповіщень:** натискаються справжнім вказівником (`tests/vm/input.py`; нова команда
  `move` розгортає сповіщення наведенням).
- **Сторонні зміни:** `nmcli` запускається **в сесії** (`session.sh run`). Поза сесією NM
  відмовляє: `Insufficient privileges`, як у розвідці §2.3.

## 1. Автозапуск після повторного входу

- Перший звичайний запуск (`session.sh start`) при `background=true` (типово). Застосунок
  викликав портал Background, і той створив `~/.config/autostart/io.github.vladyslavnetwork.BramaFirewall.desktop`
  з `Exec=/usr/local/bin/brama-firewall --background`.
- Повторний вхід (перезавантаження VM, автовхід GDM):
  - процес `/usr/local/bin/brama-firewall --background` є (scope
    `app-gnome-io.github.vladyslavnetwork.BramaFirewall-1984.scope`, запущений
    `gnome-session-service`);
  - вікна немає: на шині доступності `brama-firewall` відсутній;
  - одразу з'явилося питання «You connected to “Wired connection 1”»: процес, запущений під час
    входу, питає про вже підключені мережі без зони.
- `gsettings set … background false` у сесії (процес без вікна): портал прибрав файл
  автозапуску (`~/.config/autostart` порожній).
- Повторний вхід (перезавантаження) при `false`: **процесу немає**.

Знахідка для розвідки: автозапуск у GNOME 50 виконує сам `gnome-session-service`, а не генератор
systemd. Тестовий файл з `AutostartCondition=GSettings … background` запустився попри `false`, тож
висновок §10.1(а) підтверджено практикою (виправлено в `docs/recon.md`).

## 2. Нове з'єднання NM → «Робота»

`ip link add vext0 type veth peer name vext1`, `nmcli device set vext1 managed yes`,
`nmcli connection add type ethernet ifname vext1 con-name brama-test-eth …`.

- **Сповіщення:** «You connected to “brama-test-eth”» — «What is this network? Until you choose, the
  default zone “Public” applies.». Після розгортання кнопок три: **Home / Work / Public**.
- **«Work»:**
  - `connection.zone` → `work`;
  - `firewall-cmd --get-zone-of-interface=vext1` → `work`;
  - запитів пароля — 0.
- **Повторних сповіщень про власну зміну немає:** у моніторі за цим UUID лише одне
  `AddNotification question-…`, жодного `zone-…`.

## 3. Закрили без вибору → зона порожня → питання знову

Нове з'єднання `brama-test-b` на veth `vx1`.

- `AddNotification question-8abd…` → закрито хрестиком.
  - `connection.zone` = `` (порожньо), firewalld застосовує `public`.
  - «Огляд» показує «Ще не вибрано: діє зона за замовчуванням «Публічна»» (видно у сценарії 8).
- `nmcli connection down brama-test-b` → `RemoveNotification question-8abd…` (з'єднання зникло).
- `nmcli connection up brama-test-b` → `AddNotification question-8abd…` — питання знову.

Окремо, з **відкритим вікном**:

- перепідключення `brama-test-b` показало у вікні діалог «You Connected to “brama-test-b”» замість
  сповіщення: три варіанти з поясненнями, «Public (recommended)» вибрано;
- «Home» → «Choose»: `connection.zone=home`, firewalld `home`, сповіщення `zone-…` немає.

## 4. Згенеровані з'єднання

- **Міст, як у LXD:** `lxdtest0` з адресою й veth у ньому, ще й переведений
  `firewall-cmd --zone=trusted --add-interface=lxdtest0`. NM: «connected (externally)»,
  `settings.flags=…|EXTERNAL`, `state_flags=…|EXTERNAL`.
- **Veth поза NM з адресою:** `vplain0` (`unmanaged`).

Жодного `AddNotification`: ні питання, ні сповіщення про `trusted`.

(Банер «Огляду» вікна про `lxdtest0` у trusted показується, бо банер навмисно лишився як був і
виняток у ньому — лише для імені `lxdbr0`.)

## 5. `connection.zone` → trusted не через Brama → «Повернути»

`nmcli connection modify brama-test-eth connection.zone trusted` у сесії: NM погодився без пароля,
firewalld `trusted`.

- **Сповіщення `zone-7aa1…`** (`URGENT`): «Zone of “brama-test-eth” changed to “trusted” not
  through Brama».
  - Текст: «Everything coming in from this network is now allowed: any device on it can reach every
    service of this computer. Changed in NetworkManager; before, it was “Work”.»
  - Кнопки: **Return “Work”** і **Open**.
- **«Return “Work”»:**
  - `connection.zone=work`, firewalld `work`;
  - `RemoveNotification zone-7aa1…` і жодного нового сповіщення: власну зміну розпізнано;
  - запитів пароля — 0.

## 6. `firewall-cmd --zone=trusted --change-interface=vext1`

`connection.zone` лишилася `work`, firewalld — `trusted`.

- **Сповіщення `zone-7aa1…`:** «Zone of “brama-test-eth” changed to “trusted” outside
  NetworkManager».
  - Текст: «… The interface vext1 was moved directly in firewalld; NetworkManager means it to be in
    “Work”.»
  - Єдина кнопка — **Open**: «Повернути» тут немає, бо `changeZoneOfInterface` не
    використовується.
- **«Open»** відкриває вікно в тому самому процесі (PID 1984). На «Огляді» з'являється діалог «Zone
  Changed Outside NetworkManager»: що сталося, і що зону поверне перепідключення або
  `sudo firewall-cmd --reload`.
- **Перевірка поради:** `nmcli connection up brama-test-eth` → firewalld знову `work`, нового
  сповіщення немає (повернення до того, що каже NM, — не перехід для сповіщення).

## 7. Закриття вікна

- **`background=true`:**
  - вікно закрито → процес живе (перевірено через 12–15 с, двічі: звичайний запуск і фоновий
    процес);
  - `gapplication launch io.github.vladyslavnetwork.BramaFirewall` (як лаунчер, через D-Bus)
    відкрив вікно в тому самому процесі.
- **`background=false`** (змінено, поки вікно відкрите): файл автозапуску прибрано. Після
  закриття вікна процесу немає.

## 8. Пароль із фону, мови

- **Запити пароля від фонового процесу — 0:** англійська сесія (PID 1984, сценарії 2–7) і
  українська (`LANG=uk_UA.UTF-8`, PID 3327).
- **Англійською:** знімки сценаріїв 2–6.
- **Українською:**
  - питання «Ви підключилися до «Wired connection 1»» — «Що це за мережа? Доки ви не вибрали, діє
    зона за замовчуванням «Публічна».», кнопки **Дім / Робота / Публічна**;
  - сповіщення «Зону мережі «brama-test-eth» змінено на «trusted» не через Brama» з «Тепер
    дозволено все вхідне з цієї мережі: …» і кнопками **Повернути «Робота»** / **Відкрити**;
  - «Повернути» спрацювало (`work`);
  - вікно «Огляд»: «Ще не вибрано: діє зона за замовчуванням «Публічна»», «Інші з'єднання:
    brama-test-eth · Зона: Робота».
- **Дія без запущеного процесу:** питання про `brama-test-b` надіслано, процес зупинено
  (`systemctl --user stop`), у списку сповіщень натиснуто «Робота».
  - D-Bus запустив `brama-firewall --gapplication-service`
    («Successfully activated service 'io.github.vladyslavnetwork.BramaFirewall'»);
  - `connection.zone=work`.

## Відновлення

- **Процеси:** зупинено фонові процеси, агент пароля й монітор сповіщень.
- **Автозапуск:** вимкнено через портал (`background-portal.py … false`); ключ `background`
  скинуто (`gsettings reset`).
- **Мережа:**
  - видалено з'єднання `brama-test-eth`, `brama-test-b` і їхні veth;
  - з runtime-зони `work` знято залишки `vext1`, `vx1`;
  - тестові файли розвідки в `/tmp` прибрано.
- **Стан:** «Публічна» — `dhcpv6-client ssh`, лише enp5s0; LogDenied `off`; паніки немає;
  `~/.config/autostart` порожній.
