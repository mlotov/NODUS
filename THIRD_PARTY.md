# Third-party components

NODUS bundles and depends on the following third-party components:

- zapret (zapret-discord-youtube) — DPI bypass engine, bundled as a resource.
- WinDivert — kernel packet filter driver used by zapret.
- Tauri 2, tauri-plugin-updater, tauri-plugin-opener — desktop shell.
- Rust crates: see `src-tauri/Cargo.lock` and `crates/tg-core/Cargo.lock`.
- Frontend: see `package-lock.json`.

Each component retains its own license; see the respective upstream projects for full terms.