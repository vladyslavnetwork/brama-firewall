# CLAUDE.md — Brama Firewall

Правила для Claude, що працює з цим проєктом. Опис — `README.md`, концепція — `docs/concept.md`,
архітектура — `docs/architecture.md`, завдання — `docs/tasks/`.

- Усе, що стосується проєкту, — лише в `~/Projects/brama-firewall`. Виняток: диск LXD-VM `brama-test`
  у пулі LXD.
- Застосунок, що змінює правила firewalld / NetworkManager, на хості не запускати — лише у VM
  (`tests/vm/`).
- Якщо щось у `docs/concept.md` чи `docs/architecture.md` виявилося хибним — зупинитися й повідомити,
  а не обходити.
- Без костилів: жодних `unwrap()` на зовнішніх даних, жодних обхідних шляхів замість правильного рішення.
- `docs/` не перезаписувати без прохання; результати розвідки — у `docs/recon.md`.
- Перед комітом: `cargo fmt --all --check`, `cargo clippy --workspace --all-targets -- -D warnings`,
  `cargo test --workspace`, `meson test -C build`.
- MSRV 1.93 (rustc за замовчуванням в архіві Ubuntu 26.04); збірку з архівним rustc перевіряємо у VM.
- Вихідні рядки англійською, переклади в `po/`; README англійською, документи в `docs/` — українською.
- Спілкування українською.
