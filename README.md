# NODUS

Desktop app for Windows: Zapret (YouTube/Discord) + Telegram MTProto proxy in one window.

## Features

- **Zapret**: installs the `NodusZapret` Windows service (winws2 + WinDivert), applies strategies from `resources/zapret/windows/strategies.json`, Game Filter, YouTube WS modes, IPSet modes, diagnostics.
- **Telegram proxy**: local MTProto proxy (direct WebSocket to Telegram DCs, WS pool, CF WebSocket, CF H2, TCP fallback, Fake TLS), one-click `tg://` link.
- Minimum RAM footprint, tray icon, single-instance, autostart, updater.

## Build from source (Windows 10/11 x64)

### Prerequisites

- Node.js 20+
- Rust 1.88+ (stable, `x86_64-pc-windows-msvc` toolchain; lockfile uses icu 2.4)
- MSVC Build Tools (link.exe)
- WebView2 runtime (included in Windows 11)

### Steps

```bash
git clone https://github.com/mlotov/NODUS.git
cd NODUS
npm install
npm run build:helper          # nodus-admin-helper.exe (release)
npm run tauri build           # installer -> src-tauri/target/release/bundle/nsis/
```

### Dev mode

```bash
npm run tauri dev
```

## Project layout

```
crates/tg-core/          Rust core: MTProto crypto, handshake, WS/CF H2/Fake TLS transports
  src/consts.rs          protocol constants, DC IPs, ws_domains()
  src/config.rs          ProxyConfig defaults, DC:IP parsing
  src/crypto.rs          AES-256-CTR stream + CryptoCtx
  src/handshake.rs       try_handshake, generate_relay_init, build_crypto_ctx
  src/msg_splitter.rs    MTProto packet splitting
  src/raw_ws.rs          raw WebSocket client (masking, fragmentation, ping/pong)
  src/pool.rs            WS pool to DCs + CF domain balancer
  src/cf_domains.rs      CF domain decoder (_dd), default pool, GitHub refresh
  src/cf_h2.rs           MTProto over CF HTTP/2
  src/fake_tls.rs        Fake TLS (ee): ClientHello/ServerHello, masking, replay cache
  src/server.rs          TCP listener, fallback chain, client<->WS/TCP/H2 bridge
  src/stats.rs           atomic counters
  tests/proxy_path.rs    integration tests (mock WS, Fake TLS roundtrip)
  examples/              live smoke tests (smoke, smoke_faketls, smoke_cf, smoke_h2)
src-tauri/               Tauri 2 backend (commands, config, tray, provisioning)
  src/lib.rs             app state, IPC commands, tray, autostart, diagnostics
  helper/src/main.rs     elevated helper (allowlist: install/remove/start/stop service, ipset)
  tauri.conf.json        bundle config (resources: zapret windows assets + helper)
src/                     frontend (TypeScript, tabs: Dashboard/Zapret/Telegram/Logs/Settings)
resources/zapret/windows/  zapret assets (bin, lua, lists, strategies.json, LICENSE)
scripts/extract_strategies.py  regenerates strategies.json from upstream general*.bat
.github/workflows/ci.yml  CI (rust + frontend + tauri build)
```

## Fallback chain (tg-core)

1. WS pool hit (DC from `dc_redirects`)
2. Direct TLS+WS to DC (`kws{dc}.web.telegram.org`, `/apiws`)
3. CF Worker (`/apiws?dst=<IP>&dc=<dc>`, only if user worker domains set)
4. CF H2 (media, `h2_enabled`) — `POST https://kws{dc}.{base}/api`
5. CF WebSocket (balancer domains, TLS/no-TLS with cooldown)
6. TCP fallback to DC IP:443 (backoff 30s ×2 up to 3600s)

Fake TLS (`ee`) wraps the client side: ClientHello HMAC check → ServerHello → TLS application-data records.

## Verification

```bash
cargo test --manifest-path crates/tg-core/Cargo.toml          # 46 tests
cargo run --example smoke --manifest-path crates/tg-core/Cargo.toml
cargo run --example smoke_faketls --manifest-path crates/tg-core/Cargo.toml
cargo run --example smoke_cf --manifest-path crates/tg-core/Cargo.toml
cargo run --example smoke_h2 --manifest-path crates/tg-core/Cargo.toml
```

Live smoke tests send a real MTProto `req_pq_multi` and expect `resPQ` (0x05162463).

## Known limits

- Updater signing keys are not configured (updates are unsigned until keys are set).
- Zapret service install requires UAC (elevated helper); tested logic, not the UAC prompt itself.
- Windows-only build (macOS backend removed per brief).

## License

MIT
