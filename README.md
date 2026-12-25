# NODUS

Desktop app for Windows: Zapret (YouTube/Discord) + Telegram MTProto proxy in one window.

## Features

- **Zapret**: installs the `NodusZapret` Windows service (winws2 + WinDivert), applies strategies from `resources/zapret/strategies.json`, Game Filter, YouTube WS modes, diagnostics.
- **Telegram proxy**: local MTProto proxy (direct WebSocket to Telegram DCs, multi-domain retry, CF H2 fallback), one-click `tg://` link.
- Minimum RAM footprint, tray icon, single-instance, autostart, updater.

## Build from source (Windows 10/11 x64)

### Prerequisites

- Node.js 20+
- Rust (stable, `x86_64-pc-windows-gnu` toolchain)
- MSYS2 with `mingw64/bin` in PATH (for `dlltool`)
- WebView2 runtime (included in Windows 11)

### Steps

```bash
git clone https://github.com/mlotov/NODUS.git
cd NODUS
npm install
npm run tauri build
```

The installer is produced in `src-tauri/target/release/bundle/nsis/`.

### Dev mode

```bash
npm run tauri dev
```

## Project layout

```
crates/tg-core/     Rust core: MTProto crypto, handshake, WS/CF H2 transport
src-tauri/          Tauri backend (commands, config, tray, helper)
src/                Frontend (TypeScript)
resources/zapret/   Zapret assets (strategies.json, bin, lua, lists)
.github/workflows/  CI (rust + frontend + tauri build)
```

## License

MIT
