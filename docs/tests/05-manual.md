# Завдання 05 — ручні сценарії: досяжність за моделлю weak host

VM `brama-test` (Ubuntu 26.04.1, firewalld 2.3.1), 2026-12-15. enp5s0 — `10.209.73.151/24` у зоні
«Публічна» (`dhcpv6-client ssh`). Хост — `10.209.73.1` (lxdbr0). Кожен вердикт Brama звірено зі
справжнім підключенням: з хоста (через enp5s0) і з мережевого простору імен `brama-t`, що стоїть за
veth у зоні trusted.

Стенд (від root у VM):

```sh
ip netns add brama-t
ip link add veth-brama type veth peer name veth-ns
ip link set veth-brama addrgenmode none
ip link set veth-ns netns brama-t
ip addr add 10.98.0.1/24 dev veth-brama
ip link set veth-brama up
ip -n brama-t link set veth-ns addrgenmode none
ip -n brama-t addr add 10.98.0.2/24 dev veth-ns
ip -n brama-t link set veth-ns up
ip -n brama-t route add 10.209.73.151/32 via 10.98.0.1
firewall-cmd --zone=trusted --add-interface=veth-brama   # лише runtime
```

Сокети — `tests/vm/listen.py` як юніти користувача `brama`. Застосунок розблоковано тестовим агентом
пароля (`tests/vm/password-agent.py`), щоб правила зон було видно.

## 1. Конкретна адреса + маршрутизований trusted veth

`listen.py tcp 10.209.73.151 8010` — адреса enp5s0, порт закритий у «Публічній».

- **Brama:**
  - секція «Видно ззовні»;
  - підпис «10.209.73.151:8010/tcp · лише через маршрутизацію»;
  - у розгорнутому рядку:
    - «enp5s0 · Публічна — Заблоковано: жодне правило зони його не дозволяє» з кнопкою «Дозволити…»;
    - підзаголовок «Також досяжно через маршрутизацію» з поясненням;
    - «veth-brama · trusted — Дозволено: зона дозволяє все вхідне», без кнопки.
- **Реальність:**
  - з хоста: `nc: connect to 10.209.73.151 port 8010 (tcp) failed: No route to host` (відхилено
    firewalld);
  - з `brama-t`: `Connection to 10.209.73.151 8010 port [tcp/*] succeeded!`.

До завдання 05 цей сокет був би в «Слухає, але заблоковано» — хибнонегативний вердикт.

## 2. Той самий сокет із SO_BINDTODEVICE=enp5s0

`listen.py tcp 10.209.73.151 8010 --device enp5s0` (форма `device=enp5s0` теж працює). `ss` показує
`10.209.73.151%enp5s0:8010`.

- **Brama:** «Слухає, але заблоковано», «· лише на enp5s0», єдиний шлях — enp5s0.
- **Реальність:**
  - з хоста: `No route to host`;
  - з `brama-t`: `Connection refused` — пакет пройшов trusted, але сокет на veth його не бере.

## 3. Сокет на 127.0.0.1 і route_localnet

`listen.py tcp 127.0.0.1 8011`. У `brama-t` маршрут `127.0.0.1/32 via 10.98.0.1 dev veth-ns`,
`route_localnet=1` на veth-ns.

У самому просторі імен довелося прибрати локальні маршрути `127.0.0.0/8` і `127.0.0.1` з таблиці
`local`. Інакше пакет до 127.0.0.1 не виходить із простору імен, і перевірка нічого не показує.

- **`route_localnet=0` на veth-brama:**
  - Brama: «Лише на цьому комп'ютері».
  - Реальність: з `brama-t` `timed out` — ядро відкидає пакет як martian.
- **`sysctl -w net.ipv4.conf.veth-brama.route_localnet=1`:**
  - Brama:
    - сокет переходить у «Видно ззовні», «· лише через маршрутизацію»;
    - у рядку — підзаголовок «Також досяжно через route_localnet» із поясненням;
    - «veth-brama · trusted — Дозволено».
  - Реальність: з `brama-t` `Connection to 127.0.0.1 8011 port [tcp/*] succeeded!`.
  - Разом із ним у «Видно ззовні» перейшли й системні сокети на 127.0.0.0/8: cups 631,
    systemd-resolved 127.0.0.54:53, chrony 323. Звірка для cups: з `brama-t`
    `Connection to 127.0.0.1 631 port [tcp/ipp] succeeded!` — вердикт правдивий.
- **Знову `route_localnet=0`:** Brama — «Лише на цьому комп'ютері»; з `brama-t` — `timed out`.

## 4. Wildcard-сокет і trusted-інтерфейс без IPv4

`listen.py tcp 0.0.0.0 8012`. З veth-brama знято IPv4:

```sh
ip addr del 10.98.0.1/24 dev veth-brama
ip route add 10.98.0.2/32 dev veth-brama
ip -n brama-t route replace 10.209.73.151/32 dev veth-ns
```

- **Brama:** «Видно ззовні», «0.0.0.0:8012/tcp · лише через маршрутизацію»; enp5s0 — Заблоковано
  (Direct); veth-brama — Дозволено під «Також досяжно через маршрутизацію».
- **Реальність:**
  - з хоста: `No route to host`;
  - з `brama-t`: `Connection to 10.209.73.151 8012 port [tcp/*] succeeded!`.

## 5. Інтерфейс опущено

`ip link set veth-brama down`.

- **Brama:** 8012 переходить у «Слухає, але заблоковано»; veth-brama зник з усіх вердиктів (у дереві
  AT-SPI його назви немає).
- **Реальність:**
  - з `brama-t`: `timed out`;
  - з хоста: `No route to host`.

Після `ip link set veth-brama up` і повернення маршрутів (`up` їх не відновлює) 8012 знову з'являється
у «Видно ззовні».

## Лічильник «Огляду»

Значення те саме — кількість сокетів із підсумком «Видно ззовні», маршрутизовані шляхи враховано. На
стенді 4 воно показувало 7, стільки ж, скільки на сторінці «Слухачі»:

- ssh ×2;
- dhcpv6-клієнти на link-local ×2;
- avahi ×2;
- 8012.

## Відновлення VM

- Зупинено юніти `brama-l8010`, `brama-l8011`, `brama-l8012`, `brama-agent` і застосунок.
- `firewall-cmd --zone=trusted --remove-interface=veth-brama`.
- Видалено veth (`ip link del veth-brama`) і простір імен (`ip netns del brama-t`).
- Перевірка:
  - активна лише `public (default)` з enp5s0;
  - у «Публічній» `dhcpv6-client ssh` в обох шарах, портів немає;
  - permanent trusted без інтерфейсів;
  - veth немає, сокетів 8010–8012 немає.
