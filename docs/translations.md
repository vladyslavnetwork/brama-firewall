# Переклади

Каталоги — `po/<мова>.po`, шаблон — `po/brama-firewall.pot`, список мов — `po/LINGUAS`.
`meson test` перевіряє кожен каталог через `msgfmt --check`.

| Мова | Код | Переклав | Перевірив носій мови | Повнота |
|---|---|---|---|---|
| Українська | uk | Claude (Anthropic), за завданням автора | ні — автор україномовний, але переклад окремо не вичитував | 319/319 |
| Deutsch | de | Claude (машинний переклад) | ні | 319/319 |
| Français | fr | Claude (машинний переклад) | ні | 319/319 |
| Español | es | Claude (машинний переклад) | ні | 319/319 |
| Italiano | it | Claude (машинний переклад) | ні | 319/319 |
| Polski | pl | Claude (машинний переклад) | ні | 319/319 |
| Português (Portugal) | pt | Claude (машинний переклад) | ні | 319/319 |

Англійська — мова вихідних рядків, каталогу не має.

## Що це означає

- Жоден переклад, крім української, не перевіряла людина, для якої ця мова рідна. Можливі
  неприродні формулювання й неточності. Виправлення від носіїв мови вітаються: достатньо змінити
  `po/<мова>.po` і зазначити себе в таблиці.
- **Термінологія.** Терміни звірено з чинними перекладами GNOME (gnome-control-center,
  gnome-shell, libadwaita, NetworkManager, nautilus) і firewalld із мовних пакетів Ubuntu 26.04,
  наприклад: Firewall / Pare-feu / Cortafuegos / Zapora sieciowa; Zone / Zona / Strefa;
  Panik-Modus / Mode panique / Modo pánico / Tryb paniki. Назви зон, які показує Brama, —
  власні: Zuhause / Arbeit / Öffentlich, Domicile / Travail / Public тощо.
- **Форми множини:**
  - de, es, it, pt: `nplurals=2; plural=(n != 1);`
  - fr: `nplurals=2; plural=(n > 1);` (0 — однина);
  - pl: `nplurals=3; plural=(n==1 ? 0 : n%10>=2 && n%10<=4 && (n%100<10 || n%100>=20) ? 1 : 2);`
  - uk: 3 форми.
- **Подяка перекладачам** у вікні «Про програму» — «Brama Firewall contributors» у перекладі
  кожної мови (рядок `translator-credits`).
- **Стандартні кнопки й діалоги** (GTK, libadwaita) перекладає система, а не Brama. Їх дає пакет
  `language-pack-gnome-<мова>`; без нього «Налаштування» називають потрібний пакет.
