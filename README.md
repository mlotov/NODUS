<div align="center">

<img src="https://raw.githubusercontent.com/mlotov/NODUS/main/src-tauri/icons/icon.png" alt="NODUS" width="96" />

# NODUS

**Десктоп-приложение для Windows: Zapret (YouTube / Discord) + Telegram MTProto-прокси в одном окне.**

Минимальное потребление RAM, значок в трее, один экземпляр, автозапуск и встроенный апдейтер.

[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Platform](https://img.shields.io/badge/platform-Windows%2010%2F11-0078D6?logo=windows&logoColor=white)](#)
[![Version](https://img.shields.io/badge/version-0.1.5-orange)](https://github.com/mlotov/NODUS/releases)
[![CI](https://github.com/mlotov/NODUS/actions/workflows/ci.yml/badge.svg)](https://github.com/mlotov/NODUS/actions/workflows/ci.yml)
[![Tauri](https://img.shields.io/badge/Tauri-2-24C8DB?logo=tauri&logoColor=white)](https://tauri.app)
[![Rust](https://img.shields.io/badge/Rust-stable-CE422B?logo=rust&logoColor=white)](https://www.rust-lang.org)
[![TypeScript](https://img.shields.io/badge/TypeScript-5-3178C6?logo=typescript&logoColor=white)](https://www.typescriptlang.org)

[Скачать](https://github.com/mlotov/NODUS/releases) · [Сообщить о проблеме](https://github.com/mlotov/NODUS/issues) · [Исходный код](https://github.com/mlotov/NODUS)

</div>

---

## 📖 О проекте

**NODUS** объединяет два инструмента в одном окне:

- **Zapret** — обход блокировок YouTube и Discord: устанавливает службу `NodusZapret` (winws2 + WinDivert), применяет стратегии из `resources/zapret/windows/strategies.json`, Game Filter, режимы YouTube WS и IPSet, диагностика.
- **Telegram MTProto-прокси** — локальный прокси с прямым WebSocket к DC Telegram, пулом WS, CF WebSocket, CF H2, TCP-fallback и Fake TLS. Одна кнопка — и готовая `tg://`-ссылка.

Всё управляется из интерфейса: дашборд, вкладки Zapret / Telegram / Журналы / Настройки.

## ✨ Возможности

| Zapret | Telegram-прокси |
|---|---|
| Служба `NodusZapret` (winws2 + WinDivert) | Прямой WS к DC Telegram |
| Стратегии из `strategies.json` | Пул WS + балансировщик CF-доменов |
| Game Filter (TCP/UDP, диапазоны портов) | CF WebSocket / CF H2 (медиа) |
| Режимы YouTube WS (ws-disorder и др.) | TCP-fallback с backoff |
| Фильтр IPSet (loaded / none / any) | Fake TLS (`ee`) — ClientHello/ServerHello |
| Диагностика и автопроверка hosts | Одна кнопка — `tg://`-ссылка |
| Обновление компонента и откат версии | Генерация секрета, статистика |

Общее: минимальный RAM-футпринт, значок в трее, один экземпляр, автозапуск, апдейтер.

## 📸 Скриншоты

> _Скриншоты интерфейса можно добавить сюда (папка `docs/screenshots` или ссылки на релиз)._

## 🚀 Установка

Готовые сборки публикуются в [Releases](https://github.com/mlotov/NODUS/releases). Скачайте установщик NSIS и запустите — приложение установится per-machine.

Апдейтер проверяет обновления автоматически (если включено в настройках).

## 🛠 Сборка из исходников (Windows 10/11 x64)

### Требования

- Node.js 20+
- Rust 1.97+ (тулчейн `x86_64-pc-windows-msvc`; версия закреплена в `rust-toolchain.toml`, Cargo.lock требует 1.97+)
- MSVC Build Tools (`link.exe`)
- WebView2 Runtime (встроен в Windows 11)

### Шаги

```shell
git clone https://github.com/mlotov/NODUS.git
cd NODUS
npm install
npm run build:helper          # nodus-admin-helper.exe (release)
npm run tauri build           # установщик -> src-tauri/target/release/bundle/nsis/
```

### Режим разработки

```shell
npm run tauri dev
```

## 📁 Структура проекта

```
crates/tg-core/            Rust-ядро: MTProto-крипто, handshake, транспорты WS/CF H2/Fake TLS
  src/consts.rs            константы протокола, IP DC, ws_domains()
  src/config.rs            ProxyConfig по умолчанию, парсинг DC:IP
  src/crypto.rs            AES-256-CTR-поток + CryptoCtx
  src/handshake.rs         try_handshake, generate_relay_init, build_crypto_ctx
  src/msg_splitter.rs      разбиение MTProto-пакетов
  src/raw_ws.rs            raw WebSocket-клиент (маскирование, фрагментация, ping/pong)
  src/pool.rs              пул WS к DC + балансировщик CF-доменов
  src/cf_domains.rs        декодер CF-доменов (_dd), пул по умолчанию, обновление с GitHub
  src/cf_h2.rs             MTProto поверх CF HTTP/2
  src/fake_tls.rs          Fake TLS (ee): ClientHello/ServerHello, маскирование, кэш replay
  src/server.rs            TCP-слушатель, цепочка fallback, мост client<->WS/TCP/H2
  src/stats.rs             атомарные счётчики
  tests/proxy_path.rs      интеграционные тесты (mock WS, roundtrip Fake TLS)
  examples/                live smoke-тесты (smoke, smoke_faketls, smoke_cf, smoke_h2)
src-tauri/                 Бэкенд Tauri 2 (команды, конфиг, трей, провижининг)
  src/lib.rs               состояние приложения, IPC-команды, трей, автозапуск, диагностика
  helper/src/main.rs       повышенный helper (allowlist: install/remove/start/stop service, ipset)
  tauri.conf.json          конфиг сборки (ресурсы: zapret windows assets + helper)
src/                       Фронтенд (TypeScript, вкладки: Обзор/Zapret/Telegram/Журналы/Настройки)
resources/zapret/windows/  Ассеты zapret (bin, lua, списки, strategies.json, LICENSE)
scripts/extract_strategies.py  пересобирает strategies.json из upstream general*.bat
.github/workflows/ci.yml   CI (rust + frontend + tauri build)
```

## 🔗 Цепочка fallback (tg-core)

1. Попадание в пул WS (DC из `dc_redirects`)
2. Прямой TLS+WS к DC (`kws{dc}.web.telegram.org`, `/apiws`)
3. CF Worker (`/apiws?dst=<IP>&dc=<dc>`, только если заданы домены воркеров)
4. CF H2 (медиа, `h2_enabled`) — `POST https://kws{dc}.{base}/api`
5. CF WebSocket (балансировочные домены, TLS/без TLS с cooldown)
6. TCP-fallback к IP DC:443 (backoff 30s ×2 до 3600s)

Fake TLS (`ee`) оборачивает клиентскую сторону: проверка ClientHello по HMAC → ServerHello → TLS application-data-записи.

## ✅ Проверка

```shell
cargo test --manifest-path crates/tg-core/Cargo.toml          # юнит и интеграционные тесты прокси
cargo run --example smoke --manifest-path crates/tg-core/Cargo.toml
cargo run --example smoke_faketls --manifest-path crates/tg-core/Cargo.toml
cargo run --example smoke_cf --manifest-path crates/tg-core/Cargo.toml
cargo run --example smoke_h2 --manifest-path crates/tg-core/Cargo.toml
```

Live smoke-тесты отправляют реальный MTProto `req_pq_multi` и ждут `resPQ` (0x05162463).

## ⚠️ Известные ограничения

- Апдейтер приложения проверяет подпись (pubkey в `tauri.conf.json`); для работы нужен подписанный `latest.json` в опубликованном релизе. Без секрета `TAURI_SIGNING_PRIVATE_KEY` workflow собирает установщик без `latest.json` (релиз публикуется как pre-release).
- Подписанный канал обновления zapret требует сборки с `NODUS_ZAPRET_PUBKEY` и опубликованного `zapret-manifest.json`. По умолчанию используется канал `upstream-direct`, который доверяет digest-у релиза GitHub.
- Прокси слушает только loopback (`127.0.0.1` / `::1`), внешние адреса запрещены.
- Установка службы Zapret требует UAC (повышенный helper); проверена логика, но не сам запрос UAC.
- Сборка только под Windows (бэкенд macOS удалён по ТЗ).

## 📄 Лицензия

[MIT](LICENSE) © mlotov / NODUS contributors.

---

<div align="center">
<sub>Сделано с ❤️ на Tauri 2 + Rust + TypeScript</sub>
</div>
