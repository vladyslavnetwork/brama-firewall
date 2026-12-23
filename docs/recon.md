# Brama Firewall — розвідка (завдання 01)

Дата: 15.12.2026. Середовище: LXD-VM `brama-test` (`tests/vm/`), Ubuntu 26.04.1 LTS, сесія GNOME
(Wayland), користувач `brama` (uid 1000, групи `adm`, `sudo`, `cdrom`, `dip`, `plugdev`) — як перший
користувач після встановлення desktop. Команди нижче виконано у VM; `S` — запуск у сесії користувача:

```sh
S="systemd-run --user -M brama@ --wait --pipe --quiet"
```

Процес, запущений так, сидить у `user@1000.service/app.slice` — там само, де GNOME запускає застосунки
(scope під `app.slice`). polkit зараховує його до активної локальної сесії (перевірено `pkcheck`, див. §2).

> ⚠️ **Головне: архітектура потребує рішення.** У firewalld 2.3.1 з Ubuntu 26.04 читання вмісту зон
> (runtime і permanent) вимагає пароля адміністратора, а запит polkit завжди інтерактивний. Деталі — §2.2,
> наслідки — §7.

## 1. Версії та збірка

| Компонент | Версія в Ubuntu 26.04 | Звідки |
| --- | --- | --- |
| rustc / cargo (пакет `rustc`) | **1.93.1** | `apt-cache policy rustc` → `1.93.1ubuntu1` (resolute/main) |
| rustc-1.97 (версійний пакет) | 1.97.1 | `resolute-updates`; лише як `rustc-1.97`, не за замовчуванням |
| GTK | 4.22.4 (реліз: 4.22.2) | `libgtk-4-dev 4.22.4+ds-0ubuntu0.2` |
| libadwaita | 1.9.1 (реліз: 1.9.0) | `libadwaita-1-dev 1.9.1-0ubuntu0.2` |
| blueprint-compiler | 0.19.0 | |
| meson | 1.10.1 | |
| firewalld | 2.3.1 | `dpkg-query -W firewalld` у VM |
| NetworkManager | 1.54.3 | |
| polkitd | 127 | |
| gnome-shell | 50.1 | |

Рішення:
- **MSRV = 1.93** (`rust-version` у `Cargo.toml`): це `rustc` за замовчуванням в архіві; Launchpad
  збиратиме з ним без версійного пакета. `Cargo.lock` згенеровано MSRV-сумісним резолвером
  (`Locking 126 packages to highest Rust 1.93 compatible versions`).
- **`gtk4` 0.11 з `v4_22`** (crate MSRV 1.92), **`libadwaita` 0.9 з `v1_9`** (вимога архітектури
  «мінімум `v1_7`» виконана), `gettext-rs` 0.9 з `gettext-system`, `zbus` 6.
- Перевірка MSRV: у VM застосунок зібрано архівним toolchain:

```
$ cargo --version
cargo 1.93.1 (083ac5135 2025-12-15) (built from a source tarball)
$ cargo clippy --locked --workspace --all-targets -- -D warnings
    Finished `dev` profile [unoptimized + debuginfo] target(s) in 51.21s
$ cargo fmt --all --check && echo fmt-ok
fmt-ok
$ meson test -C ~/build
1/4 brama-firewall:validate-desktop  OK
2/4 brama-firewall:validate-gschema  OK
3/4 brama-firewall:validate-metainfo OK
4/4 brama-firewall:cargo-test        OK
```

- У gettext-rs 0.9 `setlocale` — `unsafe`. Він і не потрібен: GTK сам викликає `setlocale(LC_ALL, "")`
  у `gtk_init`, тому застосунок лише прив'язує каталог (`bindtextdomain`), а перекладені рядки
  запитує після `startup`. Встановлення `LANGUAGE` (архітектура, розділ «Мова інтерфейсу») лишається
  єдиним місцем з `unsafe`.

Порожнє вікно в сесії VM з `LANG=uk_UA.UTF-8` (дерево доступності, `tests/vm/atspi-dump.py`):

```
application: brama-firewall
  frame: Брама
      grouping: Брама
          label: Огляд
          label: Зони
          label: Слухачі
          label: Журнал
      grouping: Огляд
          panel: Огляд
              label: Огляд
              label: Що видно ззовні і хто стукає
          ...
              button: Minimize / Maximize / Close
```

Кнопки заголовка — рядки самого GTK; у VM немає `language-pack-gnome-uk`, тому вони англійською.

## 2. Polkit

### 2.1 Дії та фактичний результат для активної локальної сесії

Неявні значення — з `pkaction --verbose`; фактичний результат — `pkcheck --process <pid gnome-shell
користувача brama>` (сесія 2, `Active=yes Remote=no Type=wayland`), тобто з урахуванням правил
`/usr/share/polkit-1/rules.d`. `challenge` = потрібен пароль (код 2).

| Дія | any | inactive | active | **факт** |
| --- | --- | --- | --- | --- |
| org.fedoraproject.FirewallD1.all | auth_admin_keep | auth_admin_keep | auth_admin_keep | challenge |
| org.fedoraproject.FirewallD1.config | auth_admin_keep | auth_admin_keep | auth_admin_keep | challenge |
| org.fedoraproject.FirewallD1.config.info | auth_admin_keep | auth_admin_keep | auth_admin_keep | **challenge** |
| org.fedoraproject.FirewallD1.direct | auth_admin_keep | auth_admin_keep | auth_admin_keep | challenge |
| org.fedoraproject.FirewallD1.direct.info | auth_admin_keep | auth_admin_keep | auth_admin_keep | challenge |
| org.fedoraproject.FirewallD1.info | yes | yes | yes | authorized |
| org.fedoraproject.FirewallD1.policies | auth_admin_keep | auth_admin_keep | auth_admin_keep | challenge |
| org.fedoraproject.FirewallD1.policies.info | auth_admin_keep | auth_admin_keep | auth_admin_keep | challenge |
| org.freedesktop.NetworkManager.checkpoint-rollback | auth_admin_keep | auth_admin_keep | auth_admin_keep | challenge |
| org.freedesktop.NetworkManager.enable-disable-connectivity-check | no | no | yes | authorized |
| org.freedesktop.NetworkManager.enable-disable-network | no | no | yes | authorized |
| org.freedesktop.NetworkManager.enable-disable-statistics | no | no | yes | authorized |
| org.freedesktop.NetworkManager.enable-disable-wifi | no | no | yes | authorized |
| org.freedesktop.NetworkManager.enable-disable-wimax | no | no | yes | authorized |
| org.freedesktop.NetworkManager.enable-disable-wwan | no | no | yes | authorized |
| org.freedesktop.NetworkManager.network-control | auth_admin | yes | yes | authorized |
| org.freedesktop.NetworkManager.reload | auth_admin_keep | auth_admin_keep | auth_admin_keep | challenge |
| org.freedesktop.NetworkManager.settings.modify.global-dns | auth_admin_keep | auth_admin_keep | auth_admin_keep | challenge |
| org.freedesktop.NetworkManager.settings.modify.hostname | auth_admin_keep | auth_admin_keep | auth_admin_keep | challenge |
| org.freedesktop.NetworkManager.settings.modify.own | auth_self_keep | yes | yes | authorized |
| org.freedesktop.NetworkManager.settings.modify.system | auth_admin_keep | auth_admin_keep | auth_admin_keep | **authorized** (правило Ubuntu) |
| org.freedesktop.NetworkManager.sleep-wake | no | no | no | not authorized |
| org.freedesktop.NetworkManager.wifi.scan | auth_admin | yes | yes | authorized |
| org.freedesktop.NetworkManager.wifi.share.open | no | no | yes | authorized |
| org.freedesktop.NetworkManager.wifi.share.protected | no | no | yes | authorized |

`settings.modify.system` дозволено правилом
`/usr/share/polkit-1/rules.d/org.freedesktop.NetworkManager.rules`:

```js
if (action.id == "org.freedesktop.NetworkManager.settings.modify.system" &&
    subject.local && subject.active &&
    (subject.isInGroup ("sudo") || subject.isInGroup ("netdev"))) {
    return polkit.Result.YES;
}
```

Для користувача поза `sudo`/`netdev` діє `auth_admin_keep`. Той самий процес поза сесією
(`sudo -u brama`) отримує challenge:

```
## in session (systemd-run --user):
org.freedesktop.NetworkManager.settings.modify.system: rc=0
org.fedoraproject.FirewallD1.config.info: rc=2
org.fedoraproject.FirewallD1.info: rc=0
## no session (sudo -u brama):
org.freedesktop.NetworkManager.settings.modify.system: rc=2
org.fedoraproject.FirewallD1.config.info: rc=2
org.fedoraproject.FirewallD1.info: rc=0
```

### 2.2 firewalld: в Ubuntu встановлено «серверну» політику

firewalld постачає два варіанти політики; Ubuntu вибирає серверний (вищий пріоритет у
`update-alternatives`):

```
$ update-alternatives --display org.fedoraproject.FirewallD1.policy
org.fedoraproject.FirewallD1.policy - auto mode
  link currently points to /usr/share/polkit-1/actions/org.fedoraproject.FirewallD1.server.policy.choice
/usr/share/polkit-1/actions/org.fedoraproject.FirewallD1.desktop.policy.choice - priority 10
/usr/share/polkit-1/actions/org.fedoraproject.FirewallD1.server.policy.choice - priority 20
```

Варіант desktop відрізняється лише `*.info`-діями (`config.info`, `direct.info`,
`policies.info` = `yes`); `config`, `all`, `direct`, `policies` — `auth_admin_keep` в обох.

Яку дію вимагає кожен метод (код `/usr/lib/python3/dist-packages/firewall/server/*.py`; методи без
власного декоратора отримують `default_polkit_auth_required = PK_ACTION_CONFIG`). Без пароля доступні
лише методи з дією `info`:

| Дія | Методи (вибірка) |
| --- | --- |
| `info` (yes) | `getDefaultZone`, `getZones`, `getActiveZones`, `getZoneOfInterface`, `getZoneOfSource`, `queryPanicMode`, `listServices`, `getPolicies`, `getActivePolicies`, `getHelpers`, `getIPSets` |
| `config.info` | **runtime-вміст зон**: `getZoneSettings2`, `getServices`, `queryService`, `getPorts`, `queryPort`, `getRichRules`, `queryMasquerade`, `getForwardPorts`, …; `getServiceSettings2`, `getPolicySettings`, **`getLogDenied`** |
| `config` | усі зміни runtime (`addService`, `enablePanicMode`, `setLogDenied`, …) **і всі методи permanent-об'єктів, зокрема читання**: `config.getZoneNames`, `config.getZoneByName`, `config.zone.getSettings2`, а також `Properties.Get/GetAll` основного об'єкта |

Перевірка викликами (поза сесією — polkit відповідає одразу, назва дії видна в помилці):

```
org.fedoraproject.FirewallD1.getDefaultZone             ('public',)
org.fedoraproject.FirewallD1.zone.getActiveZones        ({'public': {'interfaces': ['enp5s0'], 'sources': []}},)
org.fedoraproject.FirewallD1.queryPanicMode             (false,)
org.fedoraproject.FirewallD1.zone.getZoneSettings2      DENIED Not Authorized(polkit): org.fedoraproject.FirewallD1.config.info
org.fedoraproject.FirewallD1.getLogDenied               DENIED Not Authorized(polkit): org.fedoraproject.FirewallD1.config.info
org.fedoraproject.FirewallD1.config.getZoneNames        DENIED Not Authorized(polkit): org.fedoraproject.FirewallD1.config
org.fedoraproject.FirewallD1.config.zone.getSettings2   DENIED Not Authorized(polkit): org.fedoraproject.FirewallD1.config
Properties.GetAll(org.fedoraproject.FirewallD1)         DENIED Not Authorized(polkit): org.fedoraproject.FirewallD1.config
```

**Запит авторизації завжди інтерактивний.** `firewall/server/decorators.py` викликає
`CheckAuthorization(..., flags=1 /* AllowUserInteraction */, ...)` незалежно від прапорця
`ALLOW_INTERACTIVE_AUTHORIZATION` у D-Bus-повідомленні, з тайм-аутом 60 с. У сесії читання зони
відкриває діалог пароля GNOME Shell і висить до його закриття:

```
$ time $S gdbus call --system --timeout 70 --dest org.fedoraproject.FirewallD1 \
    --object-path /org/fedoraproject/FirewallD1 \
    --method org.fedoraproject.FirewallD1.zone.getZoneSettings2 public
Error: GDBus.Error:org.freedesktop.DBus.Error.NoReply: Did not receive a reply. ...
0.00user 0.00system 1:00.13elapsed
$ journalctl -t polkitd
polkitd[5900]: Operator of unix-session:1 FAILED to authenticate to gain authorization for action
  org.fedoraproject.FirewallD1.config.info for system-bus-name::1.192 [<unknown>] (owned by unix-user:brama)
```

`auth_admin_keep` зберігає авторизацію для того самого суб'єкта (імені на шині) на кілька хвилин, тож
довгоживучий процес питатиме пароль повторно.

### 2.3 Чи змінюється `connection.zone` без пароля

**Так**, для користувача в групі `sudo` або `netdev` в активній локальній сесії: Update2 проходить без
запиту, для будь-якої зони, включно з `trusted`. Поза сесією — відмова:

```
## no session (sudo -u brama):
Update2 refused: GDBus.Error:org.freedesktop.NetworkManager.Settings.PermissionDenied: Insufficient privileges
## in session:
Update2 ok: /org/freedesktop/NetworkManager/Settings/2 connection.zone='home'
## trusted, in session:
Update2 ok: /org/freedesktop/NetworkManager/Settings/2 connection.zone='trusted'
trusted
```

(`tests/vm/recon/nm-set-zone.py` — той самий виклик, що робитиме застосунок: `GetSettings` → змінено
лише `connection.zone` → `Update2(settings, flags=0x1 TO_DISK, {})`.)

Чи можна звузити права до певних зон правилом polkit, не перевірялося: це залежить від того, чи
передає NetworkManager у запит polkit подробиці зміни.

## 3. Update2 з новим `connection.zone` для активного з'єднання

**Так, зміна застосовується одразу**, без перепідключення: firewalld переносить інтерфейс у нову зону
менш ніж за 0,2 с, applied connection пристрою теж оновлюється.

```
zone(nm)="" zone(firewalld)=public
09:15:05.784  Update2 ok: /org/freedesktop/NetworkManager/Settings/2 connection.zone='home'
09:15:05.946
zone(nm)="home" zone(firewalld)=home        # 09:15:06.120
$ firewall-cmd --get-active-zones
home
  interfaces: enp5s0
public (default)
applied connection zone: "zone" s "home"
```

Порожнє значення повертає інтерфейс у зону за замовчуванням (`public`).

Зберігання (Ubuntu: NetworkManager пише в netplan). До першої зміни «Wired connection 1» жило лише в
`/run/NetworkManager/system-connections/`; Update2 з `TO_DISK` створив
`/etc/netplan/90-NM-<uuid>.yaml`, де зона лежить у `passthrough`:

```yaml
      networkmanager:
        uuid: "007ba712-33cb-30be-b6be-61a037c9a739"
        name: "Wired connection 1"
        passthrough:
          connection.zone: "home"
```

Очищення записує `connection.zone: ""`. Після перезавантаження VM зона збереглася
(`after reboot: nm=home firewalld=home`). **Шлях об'єкта Settings після перезавантаження змінився**
(`Settings/2` → `Settings/1`), тому з'єднання ідентифікуємо лише за UUID.

## 4. Формат LogDenied (nftables-бекенд)

`firewall-cmd --set-log-denied=unicast|all`; з хоста надіслано TCP SYN, UDP і broadcast на закриті
порти VM. Префікси правил:

```
$ nft list ruleset | grep "log prefix"      # LogDenied=all
ct state invalid log prefix "STATE_INVALID_DROP: "
log prefix "FINAL_REJECT: "
ip6 daddr { ... } log prefix "RFC3964_IPv4_REJECT: " reject with icmpv6 addr-unreachable
iifname "enp5s0" log prefix "filter_IN_public_REJECT: "
log prefix "filter_IN_public_REJECT: "
iifname "enp5s0" oifname "enp5s0" log prefix "filter_FWD_public_REJECT: "
meta nfproto ipv6 fib saddr . mark . iif check missing log prefix "rpfilter_DROP: " drop
```

У режимі `unicast` до кожного правила логування додано `meta pkttype host` (broadcast і multicast не
журналюються), у режимі `all` — ні. Правило `rpfilter_DROP` логує завжди.

Формат: `filter_<IN|FWD>_<зона>_<REJECT|DROP>: ` + стандартний рядок nf_log ядра
(`IN= OUT= MAC= SRC= DST= LEN= … PROTO= SPT= DPT= …`), **з пробілом у кінці**. Ціль залежить від зони
(`public` → `REJECT`, `drop` → `DROP`). Повідомлення ядра: `_TRANSPORT=kernel`, `SYSLOG_FACILITY=0`.

Фікстури (8 реальних рядків: IPv4 і IPv6, TCP/UDP, broadcast, REJECT і DROP):
- `crates/brama-sys/tests/fixtures/logdenied-nftables.txt` — поле `MESSAGE`, по рядку;
- `crates/brama-sys/tests/fixtures/logdenied-nftables.jsonl` — `journalctl -k -o json` з
  `MESSAGE, PRIORITY, SYSLOG_FACILITY, SYSLOG_IDENTIFIER, _TRANSPORT, _SOURCE_MONOTONIC_TIMESTAMP`.

```
filter_IN_public_REJECT: IN=enp5s0 OUT= MAC=00:16:3e:91:bc:62:00:16:3e:29:80:4f:08:00 SRC=10.209.73.1 DST=10.209.73.151 LEN=60 TOS=0x00 PREC=0x00 TTL=64 ID=35945 DF PROTO=TCP SPT=33478 DPT=2222 WINDOW=64240 RES=0x00 SYN URGP=0 
filter_IN_public_REJECT: IN=enp5s0 OUT= MAC=00:16:3e:91:bc:62:00:16:3e:29:80:4f:86:dd SRC=fd42:7070:c5e0:355a:0000:0000:0000:0001 DST=fd42:7070:c5e0:355a:0170:7c32:7254:96f5 LEN=80 TC=0 HOPLIMIT=64 FLOWLBL=674723 PROTO=TCP SPT=53090 DPT=4444 WINDOW=64800 RES=0x00 SYN URGP=0 
filter_IN_drop_DROP: IN=enp5s0 OUT= MAC=00:16:3e:91:bc:62:00:16:3e:29:80:4f:08:00 SRC=10.209.73.1 DST=10.209.73.151 LEN=29 TOS=0x00 PREC=0x00 TTL=64 ID=31603 DF PROTO=UDP SPT=46190 DPT=161 LEN=9 
```

Член групи `adm` читає ці рядки без sudo:

```
$ sudo -u brama journalctl -k -g filter_IN_ -n 2 -q --no-pager
2026-12-15T09:15:56+00:00 brama-test kernel: filter_IN_drop_DROP: IN=enp5s0 OUT= MAC=...
```

Зауваги: повторні SYN дають окремі рядки (групування «джерело → порт» це враховує); IPv6-адреси
записано повністю, без скорочень.

Після перевірки LogDenied у VM повернуто в `off`, зону — в порожню.

## 5. sock_diag без привілеїв

`ss` працює через `NETLINK_SOCK_DIAG`:

```
$ sudo -u brama strace -f -e trace=socket ss -H -ltn
socket(AF_NETLINK, SOCK_RAW|SOCK_CLOEXEC, NETLINK_SOCK_DIAG) = 3
socket(AF_NETLINK, SOCK_RAW|SOCK_CLOEXEC, NETLINK_ROUTE) = 4
```

Непривілейований користувач отримує всі слухаючі сокети системи з uid та inode (`ss` не друкує
`uid:0`, тобто без `uid:` — root):

```
$ sudo -u brama ss -H -ltnue
tcp LISTEN 0 4096   127.0.0.54:53   0.0.0.0:* uid:989  ino:7933  cgroup:/system.slice/systemd-resolved.service
tcp LISTEN 0 4096      0.0.0.0:22   0.0.0.0:*          ino:16056 cgroup:/system.slice/ssh.socket
tcp LISTEN 0 4096    127.0.0.1:631  0.0.0.0:*          ino:26771 cgroup:/system.slice/system-cups.slice/cups.service
tcp LISTEN 0 5         0.0.0.0:8000 0.0.0.0:* uid:1000 ino:61341 cgroup:/user.slice/user-1000.slice/user@1000.service/app.slice/brama-listener.service
tcp LISTEN 0 4096         [::]:22      [::]:*          ino:15294 cgroup:/system.slice/ssh.socket v6only:1
udp UNCONN 0 0         0.0.0.0:5353 0.0.0.0:* uid:104  ino:24947 cgroup:/system.slice/avahi-daemon.service
udp UNCONN 0 0       127.0.0.1:323  0.0.0.0:*          ino:24955 cgroup:/system.slice/chrony.service
```

Ім'я процесу (`-p`) — лише для власних сокетів, як і очікувалося:

```
$ sudo -u brama ss -H -ltnp
LISTEN 0 4096   0.0.0.0:22   0.0.0.0:*
LISTEN 0 5      0.0.0.0:8000 0.0.0.0:* users:(("python3",pid=15376,fd=3))
```

**Додаткова знахідка:** sock_diag без привілеїв повертає й cgroup сокета (`INET_DIAG_CGROUP_ID`). Звідси
видно systemd-юніт будь-якого сокета, зокрема чужого і socket-activated (`ssh.socket`), без вгадувань за
номером порту. Це точніше, ніж «системний процес + uid» у концепції. Як зіставляти cgroup id з юнітом
(шлях у cgroupfs чи systemd D-Bus), вирішимо в завданні зі «Слухачами».

### 5.1. cgroup id = inode каталогу (завдання 04)

Ядро 7.0.0-48, cgroup v2. Скрипт `tests/vm/recon/sockdiag-dump.py` від імені користувача без привілеїв
читає сокети через `NETLINK_SOCK_DIAG` (TCP LISTEN і UDP у стані CLOSE, IPv4 та IPv6). Потім обходить
`/sys/fs/cgroup` і зіставляє `INET_DIAG_CGROUP_ID` з номерами inode каталогів:

```
tcp4 state=10 0.0.0.0:22 if=0 uid=0 ino=16468 v6only=None cgroup=4273 -> /system.slice/ssh.socket
udp4 state=7 10.209.73.151:68 if=2 uid=998 ino=124846 v6only=None cgroup=15053 -> /system.slice/systemd-networkd.service
tcp6 state=10 :::22 if=0 uid=0 ino=15862 v6only=1 cgroup=4273 -> /system.slice/ssh.socket
udp6 state=7 fe80::68ff:9a8a:b0a4:b360:546 if=2 uid=998 ino=65987 v6only=1 cgroup=15053 -> /system.slice/systemd-networkd.service
cgroup ids resolved by directory inode: 15, not resolved: 0
```

- Усі 15 id знайдено як inode каталогів. Обхід дерева без привілеїв не натрапив на нечитабельні
  каталоги, тож systemd D-Bus для цього не потрібен.
- `idiag_if` — це `SO_BINDTODEVICE`. Наприклад, networkd прив'язує DHCP-сокет до `enp5s0` (if=2), а
  resolved слухає `127.0.0.53` з прив'язкою до `lo` (if=1).
- `INET_DIAG_SKV6ONLY` і `INET_DIAG_CGROUP_ID` приходять без запиту в `idiag_ext`.
- Адреси інтерфейсів видно через `RTM_GETADDR`, а імена й прапорець loopback — через `RTM_GETLINK`; обидва
  працюють без привілеїв.

Сирі відповіді netlink і список шляхів cgroup з VM лежать у `crates/brama-sys/tests/fixtures/`. На них
тестуються розбірники.

## 6. Introspection XML і проксі zbus

`dbus/` — повний XML об'єктів (`gdbus introspect --system --xml`):

| Файл | Інтерфейси |
| --- | --- |
| `org.fedoraproject.FirewallD1.xml` | FirewallD1, .zone, .policy, .policies, .direct, .ipset |
| `org.fedoraproject.FirewallD1.config.xml` | config, config.policies, config.direct |
| `org.fedoraproject.FirewallD1.config.zone.xml` | config.zone |
| `org.fedoraproject.FirewallD1.config.service.xml` | config.service |
| `org.fedoraproject.FirewallD1.config.policy.xml` | config.policy |
| `org.freedesktop.NetworkManager.xml` | NetworkManager |
| `org.freedesktop.NetworkManager.Settings.xml` | Settings |
| `org.freedesktop.NetworkManager.Settings.Connection.xml` | Settings.Connection |
| `org.freedesktop.NetworkManager.Connection.Active.xml` | Connection.Active |
| `org.freedesktop.NetworkManager.Device.Wired.xml` | Device, Device.Wired, Device.Statistics |
| `org.freedesktop.systemd1.Manager.xml` | systemd1.Manager |
| `org.freedesktop.systemd1.Socket.xml` | systemd1.Unit, systemd1.Socket |

Проксі: `build-aux/generate-dbus-proxies.sh` (zbus-xmlgen 6.0.2) → `crates/brama-dbus/src/proxies/`,
по модулю на XML-файл. У NetworkManager є застарілий метод `state` і властивість `State`; xmlgen робить
з обох `fn state`, тож скрипт дає методу Rust-ім'я `state_method` (D-Bus-ім'я незмінне). Проксі
проходять `clippy -D warnings`.

## 7. Що це означає для архітектури (потрібне рішення)

Факти з §2.2 суперечать припущенням `docs/architecture.md` («Читання runtime: `…FirewallD1.zone`»,
«Читання/запис permanent: `config/zone/N`») і концепції («Огляд»: лічильник дозволених сервісів, банер
runtime≠permanent; «Зони»; розрахунок експозиції в «Слухачах»):

1. Без пароля застосунок бачить лише назви зон, активні зони, зону за замовчуванням і стан panic mode.
   Вміст жодної зони (сервіси, порти) — ні runtime, ні permanent — без пароля адміністратора не читається.
2. Читання permanent-конфігурації вимагає `config` — тієї самої дії, що й запис, і в обох варіантах
   політики. Перемикання Ubuntu на desktop-політику цього не змінює.
3. Будь-яке таке читання відкриває діалог пароля (firewalld не зважає на прапорець інтерактивності), тож
   фоновий агент не може торкатися цих методів, а «оновлення лише із сигналів D-Bus + повне перечитування»
   означатиме повторні запити пароля після закінчення `auth_admin_keep`.
4. `getLogDenied` теж вимагає `config.info`: навіть показати, чи увімкнено LogDenied, без пароля неможливо.

Варіанти, які варто обговорити в чаті проєкту (тут не реалізовано):
- (а) Пароль один раз на запуск вікна й один процес-власник авторизації; фоновий агент працює лише з
  NetworkManager та `info`-методами.
- (б) Правило polkit або вибір desktop-політики дають `config.info` активній сесії. Це розширює права й
  суперечить пункту архітектури «не встановлює правил, що розширюють права», а permanent все одно
  лишається за `config`.
- (в) Повідомити upstream firewalld / Ubuntu про `default_polkit_auth_required = PK_ACTION_CONFIG` для
  getter-ів permanent-об'єктів.

## 8. Механізм «Розблокувати» (завдання 02, п. 0)

Скрипт `tests/vm/recon/unlock-check.py` запускається в сесії (`$S python3 …`). Він реєструє для себе
`pkttyagent --process <свій pid>`: діалогом GNOME Shell зі скрипта не покеруєш. Агент відповідає
тестовим паролем із `tests/vm/user-data.yaml` і **рахує кожен запит пароля**, тож «без нового діалогу»
виміряно, а не припущено. Перевірки доступу — `PolicyKit1.Authority.CheckAuthorization` з
`flags = 0`, суб'єкт `("system-bus-name", {"name": <власне унікальне ім'я>})`.

### 8.1 `authorizeAll()` відкриває `config.info` і `config`

Так. У політиці дія `all` має анотацію
`org.freedesktop.policykit.imply = info config config.info direct direct.info policies policies.info`.
Сам `authorizeAll()` у firewalld порожній (`pass`), уся робота — у polkit. Server-політика:

```
[    0.0s] unique name :1.154, pid 3938
[    0.0s] before CheckAuthorization(flags=0) info         authorized=True  challenge=False {} (5 ms)
[    0.0s] before CheckAuthorization(flags=0) config.info  authorized=False challenge=True  {'polkit.retains_authorization_after_challenge': '1', 'polkit.result': 'auth_admin_keep'} (11 ms)
[    0.0s] before CheckAuthorization(flags=0) config       authorized=False challenge=True  {... 'polkit.result': 'auth_admin_keep'} (6 ms)
[    0.0s] before CheckAuthorization(flags=0) all          authorized=False challenge=True  {... 'polkit.result': 'auth_admin_keep'} (4 ms)
[    1.6s] agent: password prompt #1
[    1.7s] .authorizeAll: () (0.15 s)
[    1.7s] after  CheckAuthorization(flags=0) config.info  authorized=True  challenge=False {'polkit.temporary_authorization_id': 'tmpauthz0'} (7 ms)
[    1.7s] after  CheckAuthorization(flags=0) config       authorized=True  challenge=False {'polkit.temporary_authorization_id': 'tmpauthz0'} (6 ms)
[    1.7s] after  CheckAuthorization(flags=0) all          authorized=True  challenge=False {'polkit.temporary_authorization_id': 'tmpauthz0'} (4 ms)
[    1.7s] .zone.getZoneSettings2: ({'short': <'Public'>, 'description': <'For use in public areas. ... (0.01 s)
[    1.7s] .config.getZoneNames: (['block', 'dmz', 'drop', 'external', 'home', 'internal', 'nm-shared', 'public', 'trusted' (0.01 s)
[    1.7s] .getLogDenied: ('off',) (0.01 s)
[    1.7s] .enablePanicMode: () (0.01 s)
[    1.7s] .queryPanicMode: (true,) (0.00 s)
[    1.7s] .disablePanicMode: () (0.01 s)
[    1.7s] .queryPanicMode: (false,) (0.00 s)
[    1.7s] new prompts during the calls above: 0
```

Один пароль на `authorizeAll()` — і `getZoneSettings2` (`config.info`), `config.getZoneNames` і
`enablePanicMode` (`config`) проходять без нового запиту, кожен за ~10 мс.

### 8.2 Неінтерактивна перевірка й тривалість утримання

- До розблокування `CheckAuthorization(flags=0)` повертає `authorized=False challenge=True` за 3–11 мс,
  без діалогу (агент не отримав жодного запиту).
- Після розблокування — `authorized=True`, а в `details` з'являється `polkit.temporary_authorization_id`.
  Так відрізняємо «розблоковано паролем» від «дозволено політикою» (§8.3).
- **Утримання прив'язане до процесу, а не до з'єднання**: друге з'єднання D-Bus того самого процесу
  (`conn2`, нове унікальне ім'я) теж авторизоване тим самим `tmpauthz0`.
- **Тривалість: 301 с** (стандартні 5 хвилин polkit). Перевірка кожні 5 с з тим самим процесом:

```
[  303.1s] all: authorization expired after 301 s
[  303.1s] config: authorization expired after 301 s
[  303.1s] config.info: authorization expired after 301 s
[  303.1s] expired CheckAuthorization(flags=0) config.info  authorized=False challenge=True  {... 'polkit.result': 'auth_admin_keep'} (10 ms)
[  303.1s] prompts in total: 1
```

  Перевірки `CheckAuthorization` кожні 5 с відлік не скидають. Чи скидають його виклики firewalld,
  не перевірялося: у цьому прогоні їх після розблокування не було.
- Для якої дії питати: на рівень впливають `config.info` (читання вмісту) і `config` (permanent і
  зміни). Обидві після `authorizeAll()` спливають одночасно, тож достатньо перевіряти саме ці дві.
  `all` окремо не потрібна.
- Сигнал `org.freedesktop.PolicyKit1.Authority.Changed` під час спостереження приходив
  (`dbus-monitor`, кілька разів поруч зі спливанням і завершенням процесу), але за цими даними його не
  прив'язати однозначно до спливання. Тому застосунок перевіряє рівень повторно і за `Changed`, і
  періодично, поки рівень — Unlocked. Обидві перевірки тихі.
- Залишковий ризик: між успішною перевіркою й викликом `config.info` минають мілісекунди. Якщо
  утримання спливе саме в цьому проміжку, firewalld (який завжди питає інтерактивно, §2.2) покаже
  діалог. Уникнути цього повністю на боці клієнта неможливо; ймовірність — порядку 10 мс на 300 с.

### 8.3 Desktop-політика

`update-alternatives --set org.fedoraproject.FirewallD1.policy …desktop.policy.choice` **сам по собі
не діє**: polkitd не перечитує дію, бо файл у `/usr/share/polkit-1/actions/` — той самий symlink, змінилася
лише ціль у `/etc/alternatives`:

```
$ update-alternatives --set org.fedoraproject.FirewallD1.policy …/org.fedoraproject.FirewallD1.desktop.policy.choice
$ pkaction --verbose --action-id org.fedoraproject.FirewallD1.config.info | grep implicit
  implicit any:      auth_admin_keep
  implicit inactive: auth_admin_keep
  implicit active:   auth_admin_keep
```

Після `systemctl restart polkit` (або перезавантаження):

```
  implicit active:   yes
[    0.0s] before CheckAuthorization(flags=0) info         authorized=True  challenge=False {} (5 ms)
[    0.0s] before CheckAuthorization(flags=0) config.info  authorized=True  challenge=False {} (3 ms)
[    0.0s] before CheckAuthorization(flags=0) config       authorized=False challenge=True  {... 'polkit.result': 'auth_admin_keep'} (6 ms)
[    0.0s] before CheckAuthorization(flags=0) all          authorized=False challenge=True  {... 'polkit.result': 'auth_admin_keep'} (4 ms)
## call without unlock (new process, no agent):
(['ssh', 'dhcpv6-client'],)
```

`config.info` дозволено без пароля й без `temporary_authorization_id`: це ознака desktop-політики,
за нею визначається рівень RuntimeReadable. `config` вимагає пароль, як і в server-політиці.
Довідка для адміністратора має згадати потрібний перезапуск polkit.

Після перевірки у VM повернуто server-політику (`update-alternatives --auto` + `systemctl restart polkit`):

```
Value: /usr/share/polkit-1/actions/org.fedoraproject.FirewallD1.server.policy.choice
  implicit active:   auth_admin_keep
```

## 9. Журнал і LogDenied (завдання 06, п. 0)

VM `brama-test`, firewalld 2.3.1, systemd 259, 2026-12-15.

### 9.1 `setLogDenied` перезавантажує firewalld — runtime-only правила зникають

```
# firewall-cmd --zone=public --add-port=7777/tcp           # лише runtime
# gdbus call ... -m org.fedoraproject.FirewallD1.setLogDenied unicast
# firewall-cmd --zone=public --list-ports
                                                            # порожньо: 7777/tcp зник
```

З `gdbus monitor` на кожен виклик — два сигнали: `LogDeniedChanged ('all',)`, потім `Reloaded ()`.
Разом зі зміною LogDenied зникли:

- runtime-only порт;
- джерело (`--add-source=192.0.2.0/24`);
- сервіс із таймаутом (`--add-service=http --timeout=1h`);
- прив'язка не-NM-інтерфейсу (`dummy7` у trusted).

Інтерфейс під керуванням NetworkManager повертається в зону зі свого `connection.zone`, а коли
вона порожня — у зону за замовчуванням. Тобто зміна зони NM-інтерфейсу в обхід NM теж
втрачається:

```
# firewall-cmd --zone=home --change-interface=enp5s0     # connection.zone порожня
# firewall-cmd --reload
# firewall-cmd --get-zone-of-interface=enp5s0
public
```

Висновок для UI: перед зміною LogDenied треба перелічити все, що є в runtime і відсутнє в permanent,
для зон і політик. Ключі `getZoneSettings2` / `config.zone.getSettings2` і `getPolicySettings` /
`config.policy.getSettings` порівнюються загальним способом, ключ за ключем:

- масиви — елементи runtime, яких немає в permanent;
- скаляри — розбіжні значення.

У permanent немає `interfaces` для NM-інтерфейсів, тому `interfaces` порівнюється окремо. Прив'язка
зникає, якщо:

- інтерфейса немає в permanent зоні;
- і для NM-з'єднання очікувана зона (`connection.zone` або зона за замовчуванням) — не ця.

Rich rules зон — ключ `rules_str`, політик — `rich_rules`. Читання permanent вимагає `config`, а
зміна LogDenied однаково вимагає пароля. Тому перелік складається після `authorizeAll`.

### 9.2 Читання журналу з Rust: крейт `systemd` 0.11.1

- Обгортка libsystemd: `libsystemd-sys` 0.10, pkg-config `libsystemd`, у VM `libsystemd-dev` 259.
- Ліцензія LGPL-2.1-or-later WITH GCC-exception-2.0 (сумісна з GPL-3.0-or-later). Edition 2018.
- `unsafe` лише всередині крейта. API, що нам потрібне, безпечне:
  - `OpenOptions::system(true).local_only(true).open()`;
  - `match_add("_TRANSPORT", "kernel")`, `seek_realtime_usec`, `next`, `get_data("MESSAGE")`,
    `timestamp_usec`, `cursor`, `seek_cursor`;
  - **`fd()`** (`sd_journal_get_fd`) і **`process()`** (`sd_journal_process`).
- Отже, нові записи чекаємо через `glib_unix::unix_fd_add_local` (крейт `glib-unix` 0.22 з
  gtk-rs-core, MSRV 1.92; у `glib` 0.22 цієї функції вже немає) на дескрипторі, без опитування.
- `Journal` не `Send` (сирий вказівник). Тому:
  - читання проміжку відкриває власний `Journal` у потоці `gio::spawn_blocking` і повертає
    розібрані події та курсор останнього запису;
  - стеження ведеться в головному потоці з окремим `Journal`, що стає за цей курсор.
- Альтернатива — крейт `sd-journal` 0.1.0: AGPL-3.0, не підходить. Чистий Rust `libsystemd` 0.7.2
  читача журналу не має.

### 9.3 Користувач без доступу до журналу

Тестовий користувач `brama-noadm` (лише власна група):

```
$ journalctl -k -n 3
Hint: You are currently not seeing messages from other users and the system.
      Users in groups 'adm', 'systemd-journal' can see all messages.
No journal files were opened due to insufficient permissions.          # код виходу 1
$ python3 -c 'open("/var/log/journal/<machine-id>/system.journal","rb")'
PermissionError: [Errno 13] Permission denied
```

Файли журналу: `root:systemd-journal 0640` + ACL `group:adm:r--`. `sd_journal_open` із
`SD_JOURNAL_SYSTEM` при цьому успішний, але без жодного файла: порожньо, без помилки.

Надійна ознака: `Journal::usage()` (`sd_journal_get_usage`, сума розмірів **відкритих** файлів)
дорівнює 0 для журналу з `SD_JOURNAL_SYSTEM`. Тоді показуємо статус-сторінку «немає доступу».

### 9.4 Інші префікси та формати

`nft list ruleset | grep "log prefix"` при `LogDenied=all`, з інтерфейсами в public, block і drop та
icmp-block у public:

```
STATE_INVALID_DROP: ×2           FINAL_REJECT: ×2          RFC3964_IPv4_REJECT: ×2
rpfilter_DROP:                   filter_IN_<зона>_<REJECT|DROP>:   filter_FWD_<зона>_<REJECT|DROP>:
filter_zone_public_HOST_ICMP_BLOCK:                               # новий — icmp-block зони
```

Префікси `filter_*` з'являються лише для зон з інтерфейсами чи джерелами. Політики з ціллю
`CONTINUE` (як `allow-host-ipv6`) не логують.

Справжні рядки (стенд: мережевий простір імен за veth з VLAN 10, `tests/vm/recon/logdenied-craft.py`
для штучних пакетів), 12 штук у `crates/brama-sys/tests/fixtures/logdenied-extra.{txt,jsonl}`:

- **ICMP/ICMPv6 (icmp-block echo-request, ping з хоста):**
  `filter_zone_public_HOST_ICMP_BLOCK: … PROTO=ICMP TYPE=8 CODE=0 ID=36536 SEQ=1` і
  `… PROTO=ICMPv6 TYPE=128 CODE=0 …`.
  - Ключ `ID=` трапляється двічі (IP і ICMP).
- **ICMP-помилка** (port-unreachable про пакет, якого не було) → `STATE_INVALID_DROP`.
  - Цитований пакет іде в дужках зі своїми `SRC=`/`DST=`/`DPT=`:
    `PROTO=ICMP TYPE=3 CODE=3 [SRC=10.97.0.1 DST=10.97.0.2 … PROTO=UDP SPT=5353 DPT=9 LEN=8 ]`.
  - Поля в дужках не належать зовнішньому пакету.
- **TCP із SYN і FIN** → `STATE_INVALID_DROP: … SYN FIN URGP=0`.
- **Підроблене IPv6-джерело** → `rpfilter_DROP: … SRC=2001:0db8:…:0005 … PROTO=UDP … DPT=7000`.
- **Фрагменти** (UDP 4000 байт IPv4, 3000 байт IPv6) збираються conntrack до фільтра. У журналі —
  один рядок із повним `LEN=4028`, без ознак фрагментації.
- **VLAN:**
  - `IN=veth-brama.10` (підінтерфейс);
  - `MAC=` — 14 байт без тегу (`…:08:00`).
- **Власний мультикаст, повернутий петлею** (avahi на `veth-brama.10`):
  `MAC=` **порожній**, `SRC=` — власна адреса, `DST=224.0.0.251` / `ff02::fb`.
- **Пересилання** (інтерфейс у drop, `ip_forward=1` тимчасово):
  `filter_FWD_drop_DROP: IN=veth-brama.10 OUT=enp5s0 …`.

Після розвідки:

- LogDenied — `off`;
- icmp-block знято;
- dummy-інтерфейси, veth і простір імен видалено;
- `ip_forward=0`;
- тестового користувача `brama-noadm` залишено до сценарію 7 завдання 06 і видалено після нього
  (`docs/tests/06-manual.md`).

## 10. Фоновий режим, нові мережі, сповіщення (завдання 07, п. 0)

VM `brama-test`: Ubuntu 26.04.1, gnome-session 50.1, gnome-shell 50.1, systemd 259.9,
xdg-desktop-portal 1.21.1 (+ xdg-desktop-portal-gnome 50.0), NetworkManager 1.54.3, 2026-12-16.

### 10.1 Автозапуск: умова GSettings не працює, портал Background працює

**(а) `/etc/xdg/autostart/…desktop` з `AutostartCondition=GSettings …`.**

- **Хто запускає автозапуск.** У сесії GNOME 50 це робить сам `gnome-session-service`
  (`GsmManager: *** Adding autostart apps …`; процес потрапляє в scope
  `app-gnome-<id>-<pid>.scope`, «Application launched by gnome-session-service»). Ціль systemd
  `xdg-desktop-autostart.target` у сесії неактивна.
- **`gnome-session-service`.** У рядках бінарника є `X-GNOME-Autostart-enabled` і
  `X-systemd-skip`, але немає `AutostartCondition`.
- **Перевірка на практиці** (повторний вхід після перезавантаження, ключ `background=false`).
  Тестовий `~/.config/autostart/cond-test.desktop` з
  `AutostartCondition=GSettings io.github.vladyslavnetwork.BramaFirewall background` усе одно
  запустився:
  `/tmp/cond-test-ran: Wed Dec 16 18:14:32 UTC 2026`. **Умова ігнорується.**
- **`systemd-xdg-autostart-generator`** (для сесій, що ним користуються) перетворює умову на
  `ExecCondition=gnome-systemd-autostart-condition …`. Цього бінарника в 26.04 немає: пакет
  `gnome-session-bin` 50.1 містить лише `gnome-session`, `-ctl`, `-init-worker`, `-service`.
  Тестовий файл (у тимчасовому `XDG_CONFIG_DIRS`, не в `/etc`):

  ```
  cond-test.desktop: ExecCondition executable gnome-systemd-autostart-condition not found, unit will not be started automatically: No such file or directory
  cond-test.desktop: symlinking app-cond\x2dtest@autostart.service in xdg-desktop-autostart.target/.wants…
  ```

  У згенерованому юніті умову лише закоментовано
  (`# ExecCondition using gnome-systemd-autostart-condition skipped due to missing binary.`), а
  `Wants=` створено, тобто юніт теж стартує завжди.
- **Як обходить Ubuntu.** Єдиний системний файл з такою умовою (`orca-autostart.desktop`) має
  `X-systemd-skip=true`.

Спосіб (а) ключа не враховує, тому відкинутий.

**(б) Портал `org.freedesktop.portal.Background`.** Перевірено скриптом
`tests/vm/recon/background-portal.py`:

- спершу `org.freedesktop.host.portal.Registry.Register(app_id)` — так портал знає ідентифікатор
  застосунку поза пісочницею;
- потім `RequestBackground("", {autostart, commandline: [brama-firewall, --background]})`.

Відповідь приходить одразу, без діалогу:

```
response: {'code': 0, 'results': {'background': True, 'autostart': True}}
autostart file: io.github.vladyslavnetwork.BramaFirewall.desktop
[Desktop Entry]
Type=Application
Name=Brama Firewall
X-XDP-Autostart=io.github.vladyslavnetwork.BramaFirewall
Exec=brama-firewall --background
```

- Файл пише сам портал у `~/.config/autostart`; `Name` бере з установленого .desktop.
- `autostart: false` → `{'background': True, 'autostart': False}`, файл видалено.
- Запису в PermissionStore для застосунку поза пісочницею немає (`No entry for background`).

**Рішення:** портал (б).

- Застосунок за кожного запуску й за кожної зміни ключа `background` викликає
  `RequestBackground(autostart = background)`. Сам він файлів не пише.
- Ключ можна змінити, коли процесу немає (`gsettings set`). Тоді файл лишається до наступного
  запуску, тому процес, запущений з `--background` при `background=false`, синхронізує автозапуск
  і завершується.
- Meson для автозапуску нічого не встановлює: портал бере назву з .desktop, який уже
  встановлюється.

### 10.2 Згенеровані («зовнішні») з'єднання NM

Перевірено скриптом `tests/vm/recon/nm-flags.py`. Стенд:

- міст `brt0` з адресою, як `lxdbr0`/`docker0`, з veth у ньому;
- окремий veth з адресою;
- veth, яким керує NM: `nmcli connection add type ethernet ifname vext1`;
- спільне з'єднання `ipv4.method=shared`.

```
'brt0' type=bridge if=brt0 zone='' settings.flags=UNSAVED|NM_GENERATED|VOLATILE|EXTERNAL state_flags=IS_MASTER|…|EXTERNAL
'lo' type=loopback if=lo zone='' settings.flags=UNSAVED|NM_GENERATED|VOLATILE|EXTERNAL state_flags=…|EXTERNAL
'brama-test-eth' type=802-3-ethernet if=vext1 zone='' ipv4.method=manual settings.flags=0 state_flags=LAYER2_READY|IP4_READY|IP6_READY
'brama-test-shared' type=802-3-ethernet if=vtest1 zone='' ipv4.method=shared settings.flags=0 …
'Wired connection 1' type=802-3-ethernet if=enp5s0 zone='' ipv4.method=auto settings.flags=0 …
```

- **Надійна ознака:**
  - `Connection.Active.StateFlags & 0x80` (`NM_ACTIVATION_STATE_FLAG_EXTERNAL`);
  - продубльована в `Settings.Connection.Flags & 0x8` (`NM_SETTINGS_CONNECTION_FLAG_EXTERNAL`,
    разом із `NM_GENERATED` 0x2).
  - Brama перевіряє обидва прапорці: досить будь-якого.
- **veth, якими NM не керує** (у Ubuntu veth типово `unmanaged`), узагалі не стають активними
  з'єднаннями.
- **Зовнішній міст** у firewalld лишається без зони (`no zone`): NM не передає firewalld інтерфейси
  зовнішніх з'єднань.
- **Спільне з'єднання:** NM сам кладе його в зону `nm-shared`. Питати про нього не можна:
  `ipv4.method=shared` (або `ipv6.method=shared`).
- **Мережі, створені netplan/nmcli** (як у «Wired connection 1»), мають прапорці 0: це з'єднання
  користувача.

### 10.3 `gio::Notification` з кнопками в GNOME Shell 50

Перевірено скриптом `tests/vm/recon/notify.py` від імені застосунку з установленим .desktop.
Shell отримує сповіщення через `org.gtk.Notifications` (`GtkNotificationDaemonNotification`).

- **Кнопки:**
  - звичайне сповіщення показує банер без кнопок, кнопки з'являються після наведення чи
    розгортання;
  - з 5 кнопок показано **3** перші («Home / Work / Public»), тож три кнопки — межа.
- **Дія з параметром:** натиск «Work» → у процесі `app.classify ('uuid-1', 'work')`, тобто дія
  з `(ss)` доходить.
  - GApplication мусить бути унікальним (ім'я на шині): з `NON_UNIQUE` дії не надходять.
- **Терміновий пріоритет** (`URGENT`) показує сповіщення одразу розгорнутим.
- **Процесу немає** (завершився після надсилання): натиск кнопки нічого не робить, у журналі
  Shell:
  `Failed to activate action for io.github.vladyslavnetwork.BramaFirewall: … ServiceUnknown: The name … was not provided by any .service files`.

Отже, щоб дії працювали без процесу, застосунок має бути D-Bus-активованим:

- `DBusActivatable=true` у .desktop;
- `share/dbus-1/services/io.github.vladyslavnetwork.BramaFirewall.service` з
  `Exec=… --gapplication-service`;
- обидва файли встановлює Meson.

### 10.4 Сигнали firewalld про зону інтерфейсу

`gdbus monitor --system --dest org.fedoraproject.FirewallD1` від користувача `brama` (без пароля,
без розблокування) під час змін:

```
firewall-cmd --zone=home --change-interface=vext1
  → zone.ZoneChanged ('home', 'vext1'), zone.ZoneOfInterfaceChanged ('home', 'vext1')
nmcli connection modify brama-test-eth connection.zone work
  → zone.ZoneChanged ('work', 'vext1'), zone.ZoneOfInterfaceChanged ('work', 'vext1')
nmcli connection modify brama-test-eth connection.zone ""
  → zone.ZoneOfInterfaceChanged ('public', 'vext1')
```

- Сигнали надходять непривілейованому процесу; `getZoneOfInterface` — метод `info`.
- Той самий сигнал firewalld шле і тоді, коли зону змінює NM. Тому зміну «поза NM» видно лише
  порівнянням:
  - ефективна зона ≠ `connection.zone` (або зоні за замовчуванням), і це стабільно після того,
    як надійшли сигнали обох служб.
  - Між сигналом `Updated` від NM і сигналом firewalld стан тимчасово розходиться, тож фон
    перечитує стан після короткої паузи без сигналів.

### 10.5 Режим паніки й перезавантаження firewalld (додатково до завдання 06)

```
# firewall-cmd --panic-on
# gdbus call --system … -m org.fedoraproject.FirewallD1.setLogDenied unicast
# firewall-cmd --query-panic        → yes
# firewall-cmd --reload
# firewall-cmd --query-panic        → yes
```

Режим паніки переживає перезавантаження, спричинене зміною LogDenied. Окреме попередження в
діалозі LogDenied не потрібне. Після перевірки: `--panic-off`, LogDenied `off`.

Стенд для сценаріїв завдання 07 (`brt0`, veth, з'єднання `brama-test-*`) прибирається після
сценаріїв (`docs/tests/07-manual.md`).

## 11. Мова інтерфейсу, переклади GTK, перезапуск (завдання 08, п. 0)

VM `brama-test`: Ubuntu 26.04.1, glibc 2.43, GTK 4.22, libadwaita 1.9, 2026-12-19.

### 11.1 `LANGUAGE` і локаль C

`/etc/default/locale` у VM — `LANG=C.UTF-8`; `locale -a`: `C`, `C.utf8`, `POSIX`,
`en_US.utf8`, `uk_UA.utf8`. Перевірка — `gettext -d brama-firewall Overview` з `LANGUAGE=uk`
(каталог `uk` встановлено):

| Середовище | Результат |
|---|---|
| `LANG=C.UTF-8` | Overview |
| `LANG=C` | Overview |
| без `LANG` | Overview |
| `LANG=de_DE.UTF-8` (локаль не згенеровано) | Overview |
| `LANG=en_US.UTF-8` | Огляд |
| `LANG=C.UTF-8 LC_MESSAGES=uk_UA.UTF-8` | Огляд |
| `LANG=C.UTF-8 LC_MESSAGES=en_US.UTF-8` | Огляд |
| `LANG=en_US.UTF-8 LC_MESSAGES=C.UTF-8` | Overview |
| `LANG=en_US.UTF-8 LC_ALL=C.UTF-8` | Overview |

- glibc ігнорує `LANGUAGE`, коли локаль повідомлень — C/POSIX або не встановлена. Самого
  `LANGUAGE` замало: потрібна ще встановлена локаль у `LC_MESSAGES`, причому будь-яка, не
  обов'язково тієї ж мови. `LC_ALL` перекриває `LC_MESSAGES`.
- **Потоки.** Ключ `language` читається з GSettings. У python gi `Gio.Settings.new(…)` піднімає
  кількість потоків у `/proc/self/task` з 1 до 4 (gmain, gdbus, dconf). Після читання ключа
  `setenv` уже небезпечний (`std::env::set_var` у Rust 2024 — `unsafe`, і саме через інші
  потоки). Припущення архітектури «встановити `LANGUAGE` на початку `main()` до будь-яких
  потоків» нездійсненне: ключ не прочитати без потоків.
- **Рішення (погоджене з автором):** `main()` спершу читає ключ. Якщо потрібне середовище
  відрізняється від поточного, процес замінює себе (`exec`) тим самим бінарником з тими самими
  аргументами й новим середовищем. `unsafe` немає. Оригінальні значення змінних зберігаються в
  `BRAMA_SYSTEM_*`, тож повернення до «Як у системі» відновлює їх точно.

### 11.2 Переклади GTK і libadwaita

- **У VM (хмарний образ)** немає жодного `language-pack*`, а отже й `gtk40.mo`, `libadwaita.mo`
  навіть для uk. Стандартні кнопки («Cancel», «Website», «Credits»…) лишаються англійськими.
- **Пакети:**
  - `language-pack-gnome-<мова>-base` містять
    `/usr/share/locale-langpack/<мова>/LC_MESSAGES/{gtk40,gtk40-properties,libadwaita}.mo`;
    перевірено для de, pl, pt (pt — і `pt`, і `pt_BR`).
  - Метапакет `language-pack-gnome-de` (1:26.04+20260818) тягне `language-pack-gnome-de-base` і
    `language-pack-de`.
  - Розмір: de-base завантажується ~2,3 МБ, після встановлення ~9,5 МБ.
- `check-language-support -l de` пропонує `language-pack-gnome-de` і `language-pack-de`. Brama
  показує назву `language-pack-gnome-<мова>`, коли `libadwaita.mo` немає ні в
  `/usr/share/locale-langpack`, ні в `/usr/share/locale`.
- Встановлення пакетів генерує локалі (`de_DE.utf8`, `pl_PL.utf8`, …); видалення (`purge`)
  прибирає їх, і `locale -a` повертається до початкового.

### 11.3 Перезапуск унікального застосунку

- Порядок: дія `app.restart` запам'ятовує аргументи й завершує головний цикл; після
  `app.run()` `main()` синхронно викликає `org.freedesktop.DBus.ReleaseName(APP_ID)` на з'єднанні
  застосунку, а потім робить `exec` себе.
  - Явний `ReleaseName` потрібен, бо glib звільняє ім'я асинхронно. Без нього новий образ процесу
    міг би застати ім'я зайнятим і стати «віддаленим» екземпляром самого себе.
- **Перевірка в сесії:**
  - PID 8276 до й після `exec` той самий;
  - `busctl --user status io.github.vladyslavnetwork.BramaFirewall` → власник PID 8276;
  - вікно українською при `LANG=C.UTF-8`; у `/proc/8276/environ`: `LANGUAGE=uk`,
    `LC_MESSAGES=uk_UA.UTF-8`, `BRAMA_SYSTEM_LOCALE=1`, `BRAMA_SYSTEM_LANG=C.UTF-8`,
    `BRAMA_SYSTEM_LANGUAGE=`.
- **Назад до «Як у системі» + перезапуск:** `LANG=C.UTF-8`, `LANGUAGE=` точно як було,
  `BRAMA_SYSTEM_*` зникли.
- **PID той самий** → тимчасовий дозвіл polkit (5 хв) не втрачається: суб'єкт polkit — PID +
  час старту процесу, `exec` їх не змінює. Після перезапуску пароль не питається (сценарій 4
  у `docs/tests/08-manual.md`).
- **Знахідка під час сценаріїв:** коли «Перезапустити» натискає клієнт доступності (AT-SPI
  `DoAction`, як Orca), `quit()` усередині активації кнопки знищує вікна до того, як GTK зібрав
  відповідь, і процес падає (`g_variant_new: expected GVariant of type '(so)'`, SIGABRT). Тому
  завершення відкладено до простою головного циклу (`idle_add_local_once`).

## 12. Пакування (завдання 09, п. 0)

### Rust у resolute

- `rustc` і `cargo` в архіві resolute — **1.93.1ubuntu1** (є також пакети `rustc-1.91`, `-1.92`,
  `-1.93`, `-1.97` з версійними іменами). Усі перевірки завдань 01–09 у VM `brama-test` ішли саме
  на 1.93.1, тож MSRV 1.93 у `Cargo.toml` (`rust-version = "1.93"`) правильний і в
  `Build-Depends` стоїть `rustc (>= 1.93), cargo (>= 1.93)`.
- `cargo-deny` новіший за 0.21.0 потребує rustc 1.95; у VM для перевірки ліцензій поставлено
  `cargo-deny@0.21.0` (не потрапляє в пакет і не впливає на збірку).

### Залежності збірки в resolute

| Пакет | Версія | Потрібно |
| --- | --- | --- |
| meson | 1.10.1 | ≥ 1.4 (`meson_version`) |
| blueprint-compiler | 0.19.0 | — |
| libgtk-4-dev | 4.22.4 | ≥ 4.22 |
| libadwaita-1-dev | 1.9.1 | ≥ 1.9 |
| libsystemd-dev | 259.9 | — |
| gettext | 0.23.2 | — |
| desktop-file-utils | 0.28 | тест `validate-desktop` |
| appstream | 1.1.2 | тест `validate-metainfo` |

Усі в main/universe resolute; sbuild із чистого chroot (`mmdebstrap --variant=buildd`,
main + universe) зібрав пакет (див. `docs/tests/09-release.md`).

### ID застосунку

- `io.github.vladyslavnetwork.BramaFirewall` однаковий у всіх 105 входженнях: gschema,
  `.desktop.in`, `metainfo.xml.in`, D-Bus `.service.in`, іконки (scalable і symbolic), шлях
  ресурсів `/io/github/vladyslavnetwork/BramaFirewall/`, `src/config.rs`. Перейменування не
  потрібне.
- Автозапуск через портал Background і кнопки сповіщень перевірені із цим ID у завданнях 07–08.
- `appstreamcli validate --pedantic` дає одне pedantic-зауваження `cid-contains-uppercase-letter`.
  Це формат ID, який Flathub вимагає для проєктів на GitHub (`io.github.user.AppName`), і ID
  фіксується до випуску, тож зауваження лишається свідомо. Помилок і попереджень немає.

### Ліцензії

- `LICENSE` — повний текст GPL-3 (sha256 збігається з `/usr/share/common-licenses/GPL-3`).
- SPDX `GPL-3.0-or-later` однаковий у `Cargo.toml` (робочий простір і всі crates), `meson.build`,
  `metainfo` (`project_license`) і «Про програму» (`gtk::License::Gpl30`, GTK показує «version 3
  or later»).
- Залежності: 141 crate. `cargo deny --offline check licenses` з `deny.toml` → «licenses ok».

  | Ліцензія (SPDX з Cargo.toml) | Crates |
  | --- | --- |
  | `MIT OR Apache-2.0` / `Apache-2.0 OR MIT` / `MIT/Apache-2.0` | 78 |
  | `MIT` | 52 |
  | `Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT` | 3 |
  | `Apache-2.0 WITH LLVM-exception` | 1 |
  | `Apache-2.0` | 1 |
  | `Unlicense OR MIT` (aho-corasick, memchr) | 2 |
  | `LGPL-2.1-or-later WITH GCC-exception-2.0` (systemd 0.11.1, libsystemd-sys 0.10.0) | 2 |
  | `MIT OR Apache-2.0 OR LGPL-2.1-or-later` (r-efi) | 1 |
  | `(MIT OR Apache-2.0) AND Unicode-3.0` (unicode-ident) | 1 |

  Усі сумісні з GPL-3.0-or-later; замінювати нічого не довелося. Apache-2.0 сумісна з GPL-3 (не з
  GPL-2); LGPL-2.1+ з винятком для лінкування дозволяє статичне лінкування в GPL-3-програму.
- `debian/copyright` генерується з `Cargo.toml` вендорених crates скриптом
  `scripts/gen-copyright.py` (ті самі поля `license`, що перевіряє cargo deny). Невідомий
  ідентифікатор ліцензії зупиняє скрипт.

### Вендоринг

- `cargo vendor --locked --versioned-dirs` дає 141 crate, 12.8 МБ у `.tar.xz`. Два зайві
  вкладення прибрано скриптом `scripts/make-release-tarballs.sh` (з правкою
  `.cargo-checksum.json`, поле `package` лишається, тож перевірка проти `Cargo.lock` працює):
  - `gettext-sys-*/gettext-1.0.tar.xz` (10 МБ) — вбудований вихідний код GNU gettext; з feature
    `gettext-system` не використовується;
  - `winapi-{x86_64,i686}-pc-windows-gnu-*/lib/` — ~2800 готових Windows-бібліотек `.a`
    (~106 МБ без стиснення); на Linux не потрібні, а прекомпільовані бінарники в orig-тарболі
    небажані.
  Після цього — 10.0 МБ. Три порожні `.a` у тестових фікстурах `system-deps` лишаються.
- `.cargo/config.toml` не може їхати у vendor-тарболі: dpkg-source розпаковує компонент
  `vendor` у `vendor/`, а не в корінь. Тому Meson сам передає Cargo `--offline` і
  `--config source.crates-io.replace-with="vendored-sources"` /
  `source.vendored-sources.directory=…`, якщо в корені є `vendor/` (`src/meson.build`). Без
  `vendor/` збірка для розробки йде як раніше.
- `dh_clean` за замовчуванням видаляє `*.orig`; крейти з crates.io містять `Cargo.toml.orig`,
  записаний у `.cargo-checksum.json`, і Cargo відмовляється збирати крейт без нього. Тому
  `debian/rules` викликає `dh_clean -Xvendor/`.

### ufw на чистій Ubuntu 26.04 desktop

Чиста VM `brama-clean` (образ `ubuntu:26.04` + `ubuntu-desktop-minimal`, `tests/vm/provision-clean.sh`):

- ufw встановлено, `ufw status` → `inactive`, у `/etc/ufw/ufw.conf` — `ENABLED=no`.
- Проте `ufw.service` увімкнено і він **`ActiveState=active`, `SubState=exited`**: це oneshot з
  `RemainAfterExit=yes`, `ExecStart=/usr/lib/ufw/ufw-init start quiet`, а `ufw-init` нічого не
  робить, коли `ENABLED=no`.
- **Висновок:** стан юніта systemd по D-Bus сам по собі не каже, чи ufw фільтрує — на
  кожній чистій Ubuntu він «active». Завдання 09 припускало перевірку лише через systemd; це
  дало б хибне попередження всім. Brama вважає ufw активним, коли `ufw.service` активний
  (systemd `GetUnit` → `ActiveState`, без root) **і** в `/etc/ufw/ufw.conf` стоїть
  `ENABLED=yes` (файл `-rw-r--r-- root`, читається будь-ким; `ufw enable`/`disable` міняють саме
  його). Код: `brama_core::ufw`, `brama_dbus::systemd`, `brama_sys::read_ufw_conf`.
- firewalld на чистій системі не встановлено; GDM і NetworkManager активні («Wired connection 1»
  на `enp5s0`).

## 13. Зони інтерфейсів (завдання 10, п. 0)

Перевірено у VM `brama-test` (firewalld 2.3.1 з архіву resolute, NetworkManager, справжні `docker.io` і
snap LXD): контейнер `c1` у мості `lxdbr0`, мережа Docker `br-8b88ca43c409`, `docker0` і
tap-пристрій у `lxdbr0`.

### 13.1 Звідки береться зона інтерфейсу

`getZoneOfInterface` повертає лише пряму прив'язку «інтерфейс → зона» з runtime-конфігурації
firewalld; порожній рядок означає, що прив'язки немає.

| Інтерфейс | `connection.zone` у NM | `getZoneOfInterface` | Хто прив'язав |
|---|---|---|---|
| `enp5s0`, зону не вибрано | порожня | `public` | NM явно передає firewalld зону за замовчуванням |
| `enp5s0`, у NM вибрано `home` | `home` | `home` | NM |
| `enp5s0`, `--zone=work --change-interface` (runtime) | порожня | `work`, після `--reload` знову `public` | firewalld, до перезавантаження правил |
| `lxdbr0`, `--permanent --zone=trusted --add-interface` | порожня | `trusted` | конфігурація зони у firewalld |
| `docker0`, `br-…` | порожня | `docker` | Docker через D-Bus firewalld |
| міст, доданий `--zone=public --add-interface` | порожня | `public` | firewalld (зона збігається із зоною за замовчуванням, але це пряма прив'язка) |
| міст, якого ніхто не прив'язав | порожня | порожньо | ніхто |
| `lo`, tap, veth | порожня | порожньо | ніхто |

- Мости LXD і Docker NM показує як зовнішні (`connected (externally)`), їх `connection.zone`
  порожня, і NM **не передає** їхню зону у firewalld. Тому перемикач зон NM на них не впливає.
- `firewall-cmd --permanent --zone=home --add-interface=enp5s0` для інтерфейсу під керуванням NM
  firewall-cmd сам переадресовує в NM («The interface is under control of NetworkManager, setting
  zone to 'home'»): у зоні його немає, `connection.zone` = `home`.
- **Інтерфейс без прив'язки фільтрують правила зони за замовчуванням**: контейнер не діставався
  порту 8099 на адресі моста, а після `--zone=public --add-port=8099/tcp` (`public` — зона за
  замовчуванням) дістався. Отже «без зони» не означає «без фільтра».
- **Правило для Brama:** належність до зони визначає firewalld, а не NM. «Зону не вибрано, діє
  зона за замовчуванням» — лише для з'єднань, якими керує NM, з порожньою `connection.zone` і
  зоною firewalld, що дорівнює зоні за замовчуванням. Зона зовнішнього з'єднання — завжди
  «призначено у firewalld». Інтерфейс без прив'язки не належить жодній зоні, але до нього
  застосовано правила зони за замовчуванням, і так це й треба називати.

### 13.2 Порт мосту

Контейнер `c1` підключено до `lxdbr0` через `veth…`; пробний сервер — на адресі моста, порт 8099:

| Зона `lxdbr0` | Зона порту `veth…` | Порт 8099 з контейнера |
|---|---|---|
| `trusted` | немає | відкрито |
| `public` | `trusted` | закрито |
| `trusted` | `drop` | відкрито |

- **Власна зона порту нічого не вирішує, фільтрує зона моста**: для ядра пакет приходить з
  інтерфейсу моста. (`br_netfilter` не завантажено, `net.bridge.*` немає.) firewalld дозволяє
  прив'язати порт до зони, але це ні на що не впливає для трафіку до цього комп'ютера.
- Порт мосту видно без привілеїв у `RTM_GETLINK`: `IFLA_MASTER` — індекс моста,
  `IFLA_LINKINFO`/`IFLA_INFO_SLAVE_KIND` = `bridge` (той самий `IFLA_MASTER` мають і порти bond
  чи VRF, тож тип треба перевіряти). У NM порт tap — «зовнішнє з'єднання» типу `tun`, veth
  контейнерів NM не показує.
- **Висновок для «Слухачів»:** порт мосту — не окремий шлях до сокета; його трафік уже враховує
  вердикт моста.

## 14. Зрозумілість і індикатор (завдання 11, п. 0)

Дата: 21.12.2026, VM `brama-test`: Ubuntu 26.04, GNOME Shell 50.1, firewalld 2.3.1, polkitd 127-2ubuntu1.1,
xdg-desktop-portal 1.21.1+ds-1ubuntu3.2.

### 14.1 Іконка в панелі (StatusNotifierItem)

- Розширення `ubuntu-appindicators@ubuntu.com` в Ubuntu 26.04 увімкнене за замовчуванням. На
  сесійній шині є `org.kde.StatusNotifierWatcher`, `IsStatusNotifierHostRegistered` = `true`;
  про появу й зникнення панелі кажуть сигнали `StatusNotifierHostRegistered` / `…Unregistered`
  і `NameOwnerChanged`.
- `ksni` 0.3.9 (Unlicense, MSRV 1.80) ліцензійно підходить, але тягне zbus 5 і tokio чи async-io
  поряд із нашим zbus 6. Тому реалізація власна, на zbus 6: `org.kde.StatusNotifierItem` і
  `com.canonical.dbusmenu` (`crates/brama-dbus/src/tray.rs`).
- **Для стану `NeedsAttention` розширення показує `AttentionIconName`, а не `IconName`**, і
  перечитує її лише після сигналу `NewAttentionIcon`. Без цього сигналу меню змінюється, а
  іконка лишається старою.
- Символьні SVG з класами `warning` і `error` панель фарбує: помаранчева й червона. Без класів —
  колір тексту панелі. Підказки (`ToolTip`) розширення не показує, тому стан словами — перший
  рядок меню.
- Розширення вимкнули — іконка зникає; увімкнули знову — з'являється без перезапуску Брами.

### 14.2 «Фонові програми» GNOME: недоступно

`org.freedesktop.portal.Background.SetStatus` для Брами **завжди** відмовляє: «Only sandboxed
applications can set background status». Реєстрація через `org.freedesktop.host.portal.Registry`
цього не змінює. Тобто пункт завдання «статус засобами GNOME» для пакунка deb нездійсненний.
Замість нього: сповіщення, коли панелі немає, рядок «Брама стежить у фоні» на «Огляді» і порада про
розширення AppIndicator у README.

### 14.3 Що відкрито в типах мереж за замовчуванням

| Зона | Служби |
|---|---|
| `home` | dhcpv6-client, mdns, samba-client, ssh |
| `work` | dhcpv6-client, ssh |
| `public` | dhcpv6-client, ssh |

У «Публічній» **відкрито SSH**. Речення «ззовні нічого не видно» було б неправдою, тож тексти кажуть
«відкрито лише дозволені вами служби».

### 14.4 Правила для окремих адрес (rich rules)

- Зараз: `zone.addRichRule(zone, rule, timeout)`; назавжди: `config.zone.addRichRule(rule)`.
  firewalld повертає правило в нормалізованому записі (з лапками), біти вузла в адресі підмережі
  зберігає як є. Тому свої правила треба розбирати, а не порівнювати рядками.
- Помилки: `INVALID_RULE`, `INVALID_ADDR`, `MISSING_FAMILY`, `INVALID_SERVICE`, `ALREADY_ENABLED`.
- `drop` (ланцюжок `_deny`) перевіряється раніше за `accept` (`_allow`): заблокована адреса не
  пройде, навіть якщо її підмережі щось дозволено. Перевірено підключенням.
- Уже встановлені з'єднання блокування не розриває.

### 14.5 Власні служби

- `config.addService2(name, a{sv})` створює `/etc/firewalld/services/<name>.xml`. Помилки:
  `NAME_CONFLICT`, `INVALID_NAME` (зокрема пробіл), `INVALID_PORT`.
- У зонах служба стає доступною лише після `reload`, а він губить незбережені правила. Про це
  Брама попереджає переліком.
- Власну службу відрізняє властивість `builtin` = `false`; `default` для цього не годиться.
  Опитати всі 262 служби — близько 0,4 с, тож відповідь зберігається до перезавантаження правил.
  `config.listServices` вимагає `config`, тому власні служби видно лише після розблокування.
- `remove` лишає `<name>.xml.old`.

### 14.6 Вікно пароля, якого ніхто не просив

firewalld на **кожен** виклик, зокрема читання, просить polkit з дозволом показати діалог. Брама
перевіряла доступ на початку читання; якщо дозвіл (`auth_admin_keep`) закінчувався до останнього
виклику, діалог з'являвся сам, по одному на кожен виклик у черзі. Це порушувало правило 1
«Рівнів доступу» в `docs/architecture.md`. У 0.1.x перевірка така сама, тож вада, найімовірніше, була й там (окремо не відтворювалося).

- Дізнатися в polkit час завершення не можна: `EnumerateTemporaryAuthorizations` приймає лише
  `unix-session`, а дозвіл прив'язано до процесу («Can only handle PolkitUnixSession objects for
  now»), і в списку сесії його немає.
- Тривалість задає `ExpirationSeconds` у `polkitd.conf` (`/etc`, `/run`, `/usr/lib`,
  `/usr/share/polkit-1/`), типово 300 с; файл читає будь-хто.
- **Рішення:** Брама рахує час від першої появи `polkit.temporary_authorization_id` і за 5 с до
  кінця вважає дозвіл закінченим (`brama_core::keep`).
- Перевірка (`ExpirationSeconds=20`, 250 с, відкрито «Програми в мережі»): було 13 запитів пароля
  на 7 натискань «Розблокувати» (два з них — подвійне натискання), стало 10 запитів, і кожен — у
  відповідь на натискання.
- Наслідок: якщо натиснути «Розблокувати» в ці останні 5 с, polkit ще не питає пароль, і сторінка
  лишається заблокованою до кінця старого дозволу. Друге натискання спрацьовує.

## 15. Оновлення пакунка, поки Брама працює у фоні

Дата: 23.12.2026, копії VM `brama-clean`, пакунки 0.1.0, 0.2.0 з PPA і пробні 0.2.1.

- Після `apt upgrade` у фоні лишається старий процес (`/proc/PID/exe` → `… (deleted)`), і GNOME
  відкриває його старе вікно: програма має `DBusActivatable=true`, тож запуск з меню йде до
  власника імені на шині, а новий файл не стартує. Так до наступного входу в сеанс.
- Дія `app.restart` (§11.3) у 0.1.0 і 0.2.0 вже запускає встановлений файл, якщо власного немає.
  `gapplication action io.github.vladyslavnetwork.BramaFirewall restart` замінює стару версію без
  виходу із сеансу. Перевірено для обох.
- **Рішення (`src/upgrade.rs`):** процес стежить за `/usr/bin/brama-firewall` і, коли пристрій та inode
  файла відрізняються від `/proc/self/exe`, перезапускає себе з `--background` тим самим способом.
  - Не раніше ніж за 5 с після останньої зміни: dpkg перейменовує файли по одному.
  - Не раніше, ніж `gschemas.compiled` стане новішим за нашу схему (за ctime, бо mtime у пакунку — час
    збірки): схеми компілює тригер dpkg, а без нового ключа GSettings завершує процес.
  - Поки вікно показане — чекає, доки його закриють.
  - Видалення пакунка перезапуску не викликає.
- Перевірено: оновлення у фоні — новий процес за 15 с, значок у панелі є; з відкритим вікном —
  старий до закриття, новий за 8 с після; видалення й повторне встановлення.
- Наслідок: після перезапуску про мережу, тип якої ще не вибрано, Брама питає знову, як після входу.
