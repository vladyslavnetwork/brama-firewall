# Оголошення Brama Firewall 0.1.0 (бета для тестувальників)

Публікувати після того, як: PPA зібрався, репозиторій публічний, GitHub Release 0.1.0 створено.

## Де писати

| Місце | Чому | Примітка |
| --- | --- | --- |
| Ubuntu Discourse, категорія Desktop (discourse.ubuntu.com/c/desktop) | Головна спільнота Ubuntu, там читають люди з досвідом | Тег `testing`. Ти вже відомий на Launchpad як vatchen, це додає довіри |
| r/Ubuntu | Широка аудиторія | Правила сабредиту щодо самопросування: читати перед постом |
| r/linux або r/linuxquestions | Ширше за Ubuntu | Краще після перших відгуків з Discourse |
| Українські спільноти Linux (Telegram-канали, linux.org.ua) | Перший повний переклад — український | Пост українською |
| **Не зараз:** This Week in GNOME, GNOME Discourse | GNOME Circle з травня 2026 має жорстку політику щодо коду, згенерованого ШІ, і спільнота GNOME до цього чутлива | Можна спробувати пізніше, з чесною позначкою |

Важливо: багато спільнот не люблять пости, написані ШІ. Нижче — чернетка змісту. Перепиши її своїми словами, хоча б частково, і відповідай на коментарі сам.

## Куди писати про баги (однаково у всіх постах)

- Баги: `https://github.com/vladyslavnetwork/brama-firewall/issues` (є окрема форма для хибних вердиктів «видно ззовні»)
- Вразливості: приватно, через `Security → Report a vulnerability` у репозиторії (див. SECURITY.md)
- Переклади: Issues з формою «Translation»

## Чернетка (англійською, для Discourse/Reddit)

**Title:** Brama Firewall 0.1.0 beta: a GNOME app that shows what your laptop exposes (firewalld) — testers wanted

Hi! I've been using firewalld instead of ufw on my Ubuntu 26.04 laptop and wanted a desktop app that answers one question: *what can other devices on this network actually reach, and who is knocking?*

Brama Firewall is a GTK4/libadwaita app for firewalld:
- current network and its zone, with a Home / Work / Public switch
- services and ports per zone, temporary "open for 1 hour"
- panic mode
- which processes listen and whether each one is reachable from outside — every verdict was checked with real connections during testing
- a readable log of blocked connection attempts
- asks what kind of network a new Wi-Fi is, and warns when something else moves a network to `trusted`

It never runs as root, uses only firewalld/NetworkManager D-Bus APIs with polkit, and never shows a password prompt unless you clicked something.

**Install (Ubuntu 26.04+):**
```
sudo add-apt-repository ppa:vatchen/brama-firewall
sudo apt install brama-firewall
```
If you use ufw, the README explains how to switch to firewalld and back.

**AI disclosure:** the code, tests and translations were written with AI assistance (Claude Code) under my direction; I defined the architecture and security requirements and reviewed the results. Translations other than Ukrainian are not yet reviewed by native speakers — corrections are very welcome.

**Feedback:** bugs → GitHub Issues (there's a special form for a wrong "reachable from outside" verdict, the most important bug type); security issues → private report via the repo's Security tab.

Source (GPL-3.0): https://github.com/vladyslavnetwork/brama-firewall

## Чернетка (українською)

**Brama Firewall 0.1.0 — шукаю тестувальників**

Зробив для себе графічну програму для firewalld на Ubuntu 26.04, і тепер шукаю людей, які допоможуть її перевірити. Brama показує, що з твого ноутбука видно в поточній мережі, хто до тебе стукає, і дає перемикач «Дім / Робота / Публічна» для мереж. Працює без root, лише через D-Bus і polkit, повністю українською.

Встановлення: `sudo add-apt-repository ppa:vatchen/brama-firewall && sudo apt install brama-firewall`. Якщо у вас ufw, у README є інструкція, як перейти на firewalld і як повернутися.

Код, тести й переклади зроблені за допомогою ШІ (Claude Code) під моїм керуванням і з моєю перевіркою.

Баги: https://github.com/vladyslavnetwork/brama-firewall/issues. Вразливості: приватно через вкладку Security в репозиторії.
