# resources/zapret

Платформы лежат раздельно и в поставку попадают выборочно (см. бриф v3, раздел 3.1):
установщик Windows не должен содержать macOS-ассетов, и наоборот.

- `strategies.json` (корень) — Windows-стратегии (24), источник правды для winws2.
- `windows/` — сюда агент кладёт Windows-ассеты апстрима (см. ниже).
- `macos/` — уже приложен эталонный набор из zapret-mac: `strategies.tsv` + `strategies/*.conf.in` (21 стратегия),
  `payload/*.sh` + plist-шаблон `app.nodus.zapret` (переименовать из io.github.flowseal.zapretmac при интеграции),
  `default-lists/`. Бинарник `utunws` собирается агентом из C-исходников `nfq/` апстрима (в репозитории его нет — он продукт сборки macOS-машины/CI).

Сюда агент кладёт ассеты апстрима zapret-discord-youtube (релиз с GitHub):

- `bin/` — `winws2.exe`, `cygwin1.dll`, `WinDivert.dll`, `WinDivert64.sys`, `*.bin`
- `lua/` — `blobs.lua`, `zapret-lib.lua`, `zapret-antidpi.lua`, `wssize-retry.lua`, `quic-upgrade.lua`
- `lists/` — `list-general.txt`, `list-google.txt`, `list-exclude.txt`, `ipset-exclude.txt`, `ipset-all.txt`
- `strategies.json` — уже сгенерирован (`scripts/extract_strategies.py`), перегенерировать после обновления ассетов
- `source-info.json` — создать агенту: версия апстрима (`.service/version.txt`) + SHA-256 каждого файла

Лицензия ассетов: MIT (bol-van, Flowseal) — см. THIRD_PARTY.md в корне проекта.
