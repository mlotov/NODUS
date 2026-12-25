# NODUS — стартовый набор кода (опорная точка для разработки)

Этот архив — **не готовое приложение**, а фундамент, с которого агент начинает разработку по брифу `BRIEF-NODUS-Tauri2.md` (версия v2 — актуальный бриф).

## Что внутри и в каком состоянии

### ✅ Реально работает и покрыто тестами (21 тест, проверено `cargo test` на Linux)

`crates/tg-core/` — чистое Rust-ядро TG-прокси без Tauri/tokio:

| Файл | Что |
|---|---|
| `src/consts.rs` | Константы протокола, IP всех DC, `ws_domains()` — паритет с Python `utils.py` |
| `src/config.rs` | `ProxyConfig` с дефолтами трей-версии апстрима, парсинг `DC:IP`, генерация секрета и `tg://`-ссылки |
| `src/crypto.rs` | Stateful AES-256-CTR (чанки = one-shot), `build_crypto_ctx` — паритет с `_build_crypto_ctx` |
| `src/handshake.rs` | `try_handshake`, `generate_relay_init` — паритет с Python, roundtrip-тесты клиент↔прокси↔Telegram |
| `src/msg_splitter.rs` | `MsgSplitter` (abridged/intermediate), тесты на частичные чанки и битую длину |
| `src/cf_domains.rs` | Декодер CF-доменов `_dd` + дефолтный пул из 20 доменов (сверено с Python) |
| `src/stats.rs` | Атомарные счётчики + `summary()` как у апстрима |
| `src/server.rs` | **Заглушка API**: `serve()` возвращает честную ошибку «ещё не реализован» с указанием этапа. Структура `ProxyHandle`/`LogSink` — финальная |

Проверка: `cd crates/tg-core && cargo test` → 21 passed.

### ✅ Работает (скрипт проверен на настоящем апстриме)

- **macOS-ассеты zapret** в `resources/zapret/macos/` — эталон из апстрима Flowseal/zapret-mac-discord-youtube: `strategies.tsv` + 21 стратегия `strategies/*.conf.in`, скрипты `payload/*.sh` (install/run/stop/restart/watchdog), plist-шаблон LaunchDaemon, `default-lists/`. Бинарника `utunws` в архиве нет — он собирается из C-исходников `nfq/` апстрима на macOS/CI (universal x86_64+arm64).
- `scripts/extract_strategies.py` — генератор стратегий zapret по правилам `:service_install` из `service.bat`.
  Результат уже сгенерирован: `resources/zapret/strategies.json` (24 стратегии, в `general` все плейсхолдеры `{GameFilterTCP}`, `{GameFilterUDP}`, `{YoutubeWSOptions}`, `{YoutubeWSProfile}` на месте).

### 🟡 Каркас (написан, доводится агентом по этапам брифа)

- `src-tauri/` — Tauri 2 каркас: `tauri.conf.json` (productName **NODUS**, identifier `app.nodus.desktop`), `capabilities/default.json`, `src/lib.rs` (AppState, ring-buffer логов на 1000 строк, команды IPC `get_dashboard`/`tg_set_enabled`/`tg_get_link`/`zapret_status`/`zapret_apply`/`get_logs`, трей, определение платформы Windows/macOS с feature-флагами, статус службы через `sc query` на Windows и `launchctl print` на macOS), `helper/` — elevated-хелпер с allowlist подкоманд (заглушка `install-service` — этап 6).
- `src/` + `index.html` — минимальный фронтенд (TypeScript, vanilla DOM): вкладки Обзор/Zapret/Telegram/Журналы/Настройки, карточки статусов, типы в `src/api.ts` согласованы с Rust DTO.
- `package.json`, `vite.config.ts` (порт 1420), `tsconfig.json`.

**Чего нет в стартере (сознательно):**

- иконок `src-tauri/icons/*` — генерируются из `C:\Users\dagly\Downloads\NODUS.png` первым шагом агента (`npx tauri icon`), исходник кладётся в `assets/branding/NODUS.png`;
- ассетов zapret (`bin/`, `lua/`, `lists/`) — скачиваются агентом скриптом/вручную из релиза апстрима в `resources/zapret/`, хэши фиксируются в `source-info.json`;
- реализации сетевого сервера TG, пулов, CF H2, Fake TLS, установки службы, диагностики, автообновления — это этапы 2–9 брифа.

## Как агент продолжает

1. Взять этот стартер за базу репозитория (не переписывать `tg-core` с нуля — расширять).
2. Шаг 0: скопировать иконку с машины заказчика, сгенерировать набор иконок Tauri. Выбор ОС встроен в сборку: Windows-установщик и macOS-установщик собираются отдельно и каждый содержит ТОЛЬКО свои ассеты (см. бриф v3, раздел 3.1).
3. Шаг 1 (каркас): `npm install`, `npm run tauri dev` на Windows; починить мелочи каркаса (иконки, capabilities), проверить destroy/recreate окна ради RAM.
4. Далее строго по этапам раздела 11 брифа (актуальный бриф — `BRIEF-NODUS-Tauri2-v3.md`, в архиве не лежит, прикладывается отдельно и ссылается на этот архив по хэшу).

## Известные несостыковки стартера (агент чинит на этапе 1 — они задокументированы, а не скрыты)

- В `src-tauri/src/lib.rs` окно при закрытии пока прячется (hide) — нужно заменить на destroy/recreate (WebView2 в RAM).
- `tg_set_enabled` пока только меняет флаг; нормальный путь — `tg_core::serve`.
- `zapret_apply` возвращает ошибку этапа 6 — так задумано, UI это показывает текстом.
- Плагины single-instance/autostart/opener не подключены в Cargo.toml (закомментированные подсказки на месте).

## Платформы (важно)

- **Windows**: `winws2.exe` + WinDivert, служба `NodusZapret`, 24 стратегии (`strategies.json`), Game Filter и YouTube WS доступны.
- **macOS 14+** (universal Intel/Apple Silicon): движок `utunws` (собирается из `nfq/` апстрима zapret-mac), LaunchDaemon `app.nodus.zapret`, 21 стратегия (`strategies.tsv` + `*.conf.in`), Game Filter вырезан, YouTube WS отсутствует, IPSet none/loaded/any — файлами `selected-strategy`/`ipset-mode` в `~/Library/Application Support/NODUS/`.
- TG-ядро (`crates/tg-core`) платформонезависимо и одинаково для обеих ОС.
- При установке пользователь получает только билд под свою ОС: чужие ассеты в бандл не попадают (CI собирает staging только текущей платформы), а рантайм-провижининг копирует только свою платформу и ничего не распаковывает от второй.
