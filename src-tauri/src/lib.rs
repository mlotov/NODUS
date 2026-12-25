//! NODUS — Tauri 2 shell (стартер).
//!
//! Что здесь уже задано и агент продолжает, а не переизобретает:
//! - `AppState`: конфиг приложения + хэндл TG + ring-buffer логов (ограниченный размер!);
//! - команды IPC: `get_dashboard`, `tg_set_enabled`, `tg_get_link`,
//!   `zapret_status`, `zapret_apply` (заглушка этапа 6), `get_logs`;
//! - трей с быстрыми тумблерами;
//! - закрытие окна не завершает приложение (агент: заменить hide на destroy/recreate
//!   окна ради выгрузки WebView — см. BRIEF-NODUS раздел 7, шаг проверки на этапе 1).
//!
//! Чего здесь НЕТ и это работа агента по этапам брифа:
//! реализация `tg_core::serve`, служба zapret через elevated-хелпер, диагностика,
//! обновление ассетов, autostart, updater.

use std::collections::VecDeque;
use std::path::PathBuf;
use std::process::Command;
use std::sync::Mutex;

use serde::{Deserialize, Serialize};
use tauri::{
    menu::{Menu, MenuItem, PredefinedMenuItem},
    tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent},
    Manager, State, WindowEvent,
};

// ---------------------------------------------------------------- config

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppConfig {
    pub schema_version: u32,
    /// Платформа, выбранная при первом запуске: "windows" | "macos".
    #[serde(default)]
    pub platform: Option<String>,
    /// Последняя применённая стратегия zapret.
    #[serde(default)]
    pub zapret_strategy: Option<String>,
    #[serde(default = "default_game_filter")]
    pub game_filter_mode: String,
    #[serde(default = "default_youtube_ws")]
    pub youtube_ws_mode: String,
    /// Настройки TG-ядра (порт, секрет, DC-редиректы, флаги CF и т.д.)
    pub tg: ProxyConfigView,
    pub tg_enabled_on_start: bool,
    pub zapret_enabled_on_start: bool,
    /// Останавливать ли службу zapret при выходе из приложения (по умолчанию false)
    pub stop_zapret_on_exit: bool,
    pub check_updates_on_start: bool,
    #[serde(default)]
    pub autostart: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProxyConfigView {
    pub host: String,
    pub port: u16,
    pub secret: String,
    pub pool_size: usize,
}

impl Default for ProxyConfigView {
    fn default() -> Self {
        Self {
            host: "127.0.0.1".into(),
            port: 1443,
            secret: tg_core::config::generate_secret_hex(),
            pool_size: 4,
        }
    }
}

fn default_game_filter() -> String {
    "disabled".into()
}
fn default_youtube_ws() -> String {
    "ws-disorder".into()
}

impl Default for AppConfig {
    fn default() -> Self {
        Self {
            schema_version: 1,
            platform: None,
            tg: ProxyConfigView::default(),
            tg_enabled_on_start: true,
            zapret_enabled_on_start: true,
            zapret_strategy: None,
            game_filter_mode: default_game_filter(),
            youtube_ws_mode: default_youtube_ws(),
            stop_zapret_on_exit: false,
            check_updates_on_start: true,
            autostart: false,
        }
    }
}

impl AppConfig {
    /// Минимальный атомарный сейвер: tmp + rename.
    /// TODO(agent): при старте приложения читать из app_config_dir/config.json,
    /// при отсутствии — создавать дефолт и копировать zapret-ассеты в ProgramData.
    pub fn save_to(&self, path: &PathBuf) -> Result<(), String> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
        let tmp = path.with_extension("json.tmp");
        std::fs::write(&tmp, serde_json::to_string_pretty(self).map_err(|e| e.to_string())?)
            .map_err(|e| e.to_string())?;
        std::fs::rename(&tmp, path).map_err(|e| e.to_string())
    }

    pub fn load_from(path: &PathBuf) -> Self {
        match std::fs::read_to_string(path) {
            Ok(text) => serde_json::from_str(&text).unwrap_or_else(|_| {
                // Битый конфиг: дефолт + агент должен залогировать предупреждение.
                Self::default()
            }),
            Err(_) => Self::default(),
        }
    }
}

// ---------------------------------------------------------------- state

pub struct AppState {
    pub config: Mutex<AppConfig>,
    /// Handle запущенного TG-прокси (None — выключен). Тип появится, когда
    /// tg_core::serve будет реализован; сейчас храним только флаг+линк.
    pub tg_running: Mutex<bool>,
    pub tg_handle: Mutex<Option<tg_core::server::ProxyHandle>>,
    /// Ring-buffer логов UI: строго ограничен, никаких безразмерных Vec.
    pub logs: Mutex<VecDeque<String>>,
}

impl AppState {
    pub fn new(config: AppConfig) -> Self {
        Self {
            config: Mutex::new(config),
            tg_running: Mutex::new(false),
            tg_handle: Mutex::new(None),
            logs: Mutex::new(VecDeque::with_capacity(1000)),
        }
    }

    pub fn push_log(&self, line: String) {
        let mut q = self.logs.lock().unwrap();
        if q.len() >= 1000 {
            q.pop_front();
        }
        q.push_back(line);
    }
}

// ---------------------------------------------------------------- платформа (Windows / macOS)

/// Возможности текущей ОС: UI показывает только доступные настройки,
/// а установщик/провижининг не ставит чужие ассеты (см. BRIEF v3, раздел 3.1).
#[derive(Debug, Clone, Serialize)]
pub struct PlatformFeatures {
    pub os: String,
    /// Windows-only: Game Filter (winws2 --wf-*-out диапазоны). На macOS вырезан в апстриме.
    pub game_filter: bool,
    /// Windows-only: режим YouTube WS (Lua wssize). На macOS отсутствует.
    pub youtube_ws: bool,
    pub windows_service: bool,
    pub launch_daemon: bool,
}

pub fn current_os() -> &'static str {
    if cfg!(target_os = "windows") {
        "windows"
    } else if cfg!(target_os = "macos") {
        "macos"
    } else {
        std::env::consts::OS
    }
}

pub fn platform_features() -> PlatformFeatures {
    let os = current_os().to_string();
    match os.as_str() {
        "windows" => PlatformFeatures { os, game_filter: true, youtube_ws: true, windows_service: true, launch_daemon: false },
        "macos" => PlatformFeatures { os, game_filter: false, youtube_ws: false, windows_service: false, launch_daemon: true },
        _ => PlatformFeatures { os, game_filter: false, youtube_ws: false, windows_service: false, launch_daemon: false },
    }
}

// ---------------------------------------------------------------- DTO для фронта

#[derive(Debug, Clone, Serialize)]
pub struct TgStatus {
    pub running: bool,
    pub host: String,
    pub port: u16,
    pub link: String,
    /// Сюда агент подключит StatsSnapshot после реализации tg_core::serve.
    pub stats_summary: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ZapretStatus {
    /// "running" | "stopped" | "not_installed" | "error"
    pub service_state: String,
    pub strategy_id: Option<String>,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct Dashboard {
    pub platform: String,
    pub features: PlatformFeatures,
    pub tg: TgStatus,
    pub zapret: ZapretStatus,
    pub config: AppConfig,
}

// ---------------------------------------------------------------- команды

fn tg_link_for(cfg: &ProxyConfigView) -> String {
    format!(
        "tg://proxy?server={}&port={}&secret=dd{}",
        cfg.host, cfg.port, cfg.secret
    )
}

#[tauri::command]
fn get_dashboard(state: State<'_, AppState>) -> Dashboard {
    let cfg = state.config.lock().unwrap().clone();
    Dashboard {
        platform: current_os().to_string(),
        features: platform_features(),
        tg: TgStatus {
            running: *state.tg_running.lock().unwrap(),
            host: cfg.tg.host.clone(),
            port: cfg.tg.port,
            link: tg_link_for(&cfg.tg),
            stats_summary: None,
        },
        zapret: zapret_status_inner(),
        config: cfg,
    }
}

#[tauri::command]
fn tg_get_link(state: State<'_, AppState>) -> String {
    let cfg = state.config.lock().unwrap();
    tg_link_for(&cfg.tg)
}

/// Вкл/выкл TG. При enabled вызывает tg_core::serve; при disabled — handle.stop().
#[tauri::command]
async fn tg_set_enabled(state: State<'_, AppState>, enabled: bool) -> Result<bool, String> {
    if enabled {
        let cfg_view = state.config.lock().unwrap().tg.clone();
        let mut pc = tg_core::ProxyConfig::default();
        pc.host = cfg_view.host.clone();
        pc.port = cfg_view.port;
        pc.secret = cfg_view.secret.clone();
        pc.pool_size = cfg_view.pool_size;
        let sink: std::sync::Arc<dyn tg_core::server::LogSink> =
            std::sync::Arc::new(NullLogSinkAdapter);
        match tg_core::server::serve(pc, sink).await {
            Ok(handle) => {
                *state.tg_handle.lock().unwrap() = Some(handle);
                *state.tg_running.lock().unwrap() = true;
                state.push_log("[tg] запущен".into());
                Ok(true)
            }
            Err(e) => {
                state.push_log(format!("[tg] ошибка запуска: {e}"));
                Err(e)
            }
        }
    } else {
        if let Some(mut h) = state.tg_handle.lock().unwrap().take() {
            tg_core::server::stop_handle(&mut h);
        }
        *state.tg_running.lock().unwrap() = false;
        state.push_log("[tg] остановлен".into());
        Ok(false)
    }
}

#[tauri::command]
fn tg_update_config(state: State<'_, AppState>, host: String, port: u16, secret: String) -> Result<(), String> {
    if secret.len() != 32 || !secret.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err("секрет должен быть 32 hex-символа".into());
    }
    let mut cfg = state.config.lock().unwrap();
    cfg.tg.host = host;
    cfg.tg.port = port;
    cfg.tg.secret = secret;
    Ok(())
}

#[tauri::command]
fn zapret_status() -> ZapretStatus {
    zapret_status_inner()
}

/// Статус службы NodusZapret через `sc query`. На не-Windows — честный error.
fn zapret_status_inner() -> ZapretStatus {
    zapret_status_impl()
}

#[cfg(windows)]
fn zapret_status_impl() -> ZapretStatus {
    match Command::new("sc").args(["query", "NodusZapret"]).output() {
        Ok(out) => {
            let text = String::from_utf8_lossy(&out.stdout).to_string();
            if out.status.success() && text.contains("RUNNING") {
                ZapretStatus {
                    service_state: "running".into(),
                    strategy_id: None,
                    detail: text.trim().lines().last().unwrap_or("").to_string(),
                }
            } else if out.status.success() {
                ZapretStatus {
                    service_state: "stopped".into(),
                    strategy_id: None,
                    detail: "служба установлена, остановлена".into(),
                }
            } else {
                ZapretStatus {
                    service_state: "not_installed".into(),
                    strategy_id: None,
                    detail: "служба NodusZapret не установлена".into(),
                }
            }
        }
        Err(e) => ZapretStatus {
            service_state: "error".into(),
            strategy_id: None,
            detail: e.to_string(),
        },
    }
}

#[cfg(target_os = "macos")]
fn zapret_status_impl() -> ZapretStatus {
    // TODO(agent): label демона зафиксировать в брифе v3 (app.nodus.zapret),
    // проверить формат вывода `launchctl print system/<label>` на реальной macOS.
    match Command::new("/bin/launchctl")
        .args(["print", "system/app.nodus.zapret"])
        .output()
    {
        Ok(out) => {
            let text = String::from_utf8_lossy(&out.stdout).to_string();
            if out.status.success() && text.contains("state = running") {
                ZapretStatus {
                    service_state: "running".into(),
                    strategy_id: None,
                    detail: "LaunchDaemon app.nodus.zapret запущен".into(),
                }
            } else if out.status.success() {
                ZapretStatus {
                    service_state: "stopped".into(),
                    strategy_id: None,
                    detail: "LaunchDaemon установлен, остановлен".into(),
                }
            } else {
                ZapretStatus {
                    service_state: "not_installed".into(),
                    strategy_id: None,
                    detail: "LaunchDaemon app.nodus.zapret не установлен".into(),
                }
            }
        }
        Err(e) => ZapretStatus {
            service_state: "error".into(),
            strategy_id: None,
            detail: e.to_string(),
        },
    }
}

#[cfg(not(any(target_os = "windows", target_os = "macos")))]
fn zapret_status_impl() -> ZapretStatus {
    ZapretStatus {
        service_state: "error".into(),
        strategy_id: None,
        detail: format!(
            "zapret поддерживается только на Windows и macOS (текущая ОС: {})",
            current_os()
        ),
    }
}

/// Применение стратегии zapret (этап 6 брифа): вызов nodus-admin-helper.exe
/// (install-service --strategy <id>) через ShellExecuteW runas, ACL службы
/// для старт/стоп без UAC, TCP timestamps — внутри хелпера.
#[tauri::command]
fn zapret_apply(state: State<'_, AppState>, strategy_id: String) -> Result<(), String> {
    if strategy_id.chars().any(|c| !(c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == ' ' || c == '(' || c == ')')) {
        return Err(format!("Недопустимый id стратегии: {strategy_id}"));
    }
    #[cfg(target_os = "macos")]
    {
        // macOS: запуск через osascript с привилегиями администратора.
        let home = std::env::var("HOME").unwrap_or_default();
        let runtime = std::path::PathBuf::from(&home)
            .join("Library")
            .join("Application Support")
            .join("NODUS")
            .join("zapret");
        let utunws = runtime.join("utunws");
        if !utunws.exists() {
            return Err(format!(
                "utunws не найден в {} (нужна установка ассетов)",
                runtime.display()
            ));
        }
        let script = format!(
            "do shell script \"{} --strategy '{}' >/tmp/nodus-zapret.log 2>&1 &\" with administrator privileges",
            utunws.display(),
            strategy_id.replace('"', "\\\"")
        );
        let out = std::process::Command::new("osascript")
            .args(["-e", &script])
            .output()
            .map_err(|e| e.to_string())?;
        if out.status.success() {
            let mut cfg = state.config.lock().unwrap();
            cfg.zapret_strategy = Some(strategy_id.clone());
            return Ok(());
        }
        return Err(String::from_utf8_lossy(&out.stderr).to_string());
    }
    #[cfg(not(target_os = "macos"))]
    if current_os() != "windows" {
        return Err("zapret поддерживается только на Windows/macOS".into());
    }
    let exe_dir = std::env::current_exe().ok().and_then(|p| p.parent().map(|x| x.to_path_buf())).unwrap_or_default();
    let mut helper = exe_dir.join("nodus-admin-helper.exe");
    if !helper.exists() {
        let dev = exe_dir.join("..").join("helper").join("target").join("debug").join("nodus-admin-helper.exe");
        if dev.exists() { helper = dev; }
    }
    if !helper.exists() {
        return Err(format!("nodus-admin-helper.exe не найден (искали {})", helper.display()));
    }
    let verb = "RunAs";
    let (gf_mode, ytw_mode) = {
        let c = state.config.lock().unwrap();
        (c.game_filter_mode.clone(), c.youtube_ws_mode.clone())
    };
    let gf_tcp = if gf_mode == "disabled" || gf_mode == "udp-only" { "12".to_string() } else { "1024-65535".to_string() };
    let gf_udp = if gf_mode == "disabled" || gf_mode == "tcp-only" { "12".to_string() } else { "1024-65535".to_string() };
    let ps = format!(
        "Start-Process -FilePath '{}' -ArgumentList 'install-service','--strategy','{}','--game-filter-tcp','{}','--game-filter-udp','{}','--youtube-ws-mode','{}' -Verb {} -Wait -PassThru | Select-Object -ExpandProperty ExitCode",
        helper.display(),
        strategy_id.replace('\'', "'\'"),
        gf_tcp,
        gf_udp,
        ytw_mode,
        verb
    );
    let out = std::process::Command::new("powershell")
        .args(["-NoProfile", "-Command", &ps])
        .output()
        .map_err(|e| e.to_string())?;
    let code = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if code == "0" {
        let mut cfg = state.config.lock().unwrap();
        cfg.zapret_strategy = Some(strategy_id.clone());
        Ok(())
    } else {
        Err(format!("helper завершился с кодом {}{}", code, if out.stderr.is_empty() { String::new() } else { format!(": {}", String::from_utf8_lossy(&out.stderr)) }))
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct DiagItem {
    pub name: String,
    pub ok: bool,
    pub detail: String,
}

#[tauri::command]
fn get_diagnostics() -> Vec<DiagItem> {
    diag_impl()
}

#[cfg(windows)]
fn diag_impl() -> Vec<DiagItem> {
    let mut out = Vec::new();
    // BFE
    let bfe = std::process::Command::new("sc").args(["query", "BFE"]).output();
    let bfe_ok = bfe.as_ref().map(|o| o.status.success() && String::from_utf8_lossy(&o.stdout).contains("RUNNING")).unwrap_or(false);
    out.push(DiagItem { name: "BFE (Base Filtering Engine)".into(), ok: bfe_ok, detail: if bfe_ok { "запущен".into() } else { "не запущен или недоступен".into() } });

    // TCP timestamps
    let ts = std::process::Command::new("netsh").args(["interface", "tcp", "show", "global"]).output();
    let ts_ok = ts.as_ref().map(|o| String::from_utf8_lossy(&o.stdout).to_lowercase().contains("timestamps") && String::from_utf8_lossy(&o.stdout).to_lowercase().contains("enabled")).unwrap_or(false);
    out.push(DiagItem { name: "TCP timestamps".into(), ok: ts_ok, detail: if ts_ok { "включены".into() } else { "выключены (нужны для zapret)".into() } });

    // conflicting processes
    let tasklist = std::process::Command::new("tasklist").output().map(|o| String::from_utf8_lossy(&o.stdout).to_lowercase()).unwrap_or_default();
    for (name, label) in [("adguardsvc.exe", "AdGuard"), ("smartbyte", "SmartByte"), ("kns", "Killer")] {
        let present = tasklist.contains(name);
        out.push(DiagItem { name: label.into(), ok: !present, detail: if present { "обнаружен — может мешать".into() } else { "не обнаружен".into() } });
    }

    // cyrillic in path
    let exe = std::env::current_exe().map(|p| p.to_string_lossy().to_string()).unwrap_or_default();
    let cyr = exe.chars().any(|c| (c as u32) >= 0x0400 && (c as u32) <= 0x04FF);
    out.push(DiagItem { name: "Кириллица в пути".into(), ok: !cyr, detail: if cyr { "путь содержит кириллицу — возможны проблемы".into() } else { "нет".into() } });

    out
}

#[cfg(not(windows))]
fn diag_impl() -> Vec<DiagItem> {
    vec![DiagItem { name: "Диагностика".into(), ok: false, detail: "доступна только на Windows".into() }]
}

#[tauri::command]
fn get_strategies() -> Vec<String> {
    #[cfg(windows)]
    {
        let runtime = std::path::PathBuf::from(
            std::env::var("ProgramData").unwrap_or_else(|_| "C:\\ProgramData".into()),
        )
        .join("NODUS")
        .join("zapret");
        let path = runtime.join("strategies.json");
        if let Ok(text) = std::fs::read_to_string(&path) {
            if let Ok(v) = serde_json::from_str::<serde_json::Value>(&text) {
                if let Some(arr) = v.get("strategies").and_then(|x| x.as_array()) {
                    return arr
                        .iter()
                        .filter_map(|s| s.get("id").and_then(|x| x.as_str()).map(|x| x.to_string()))
                        .collect();
                }
            }
        }
    }
    vec!["general".into()]
}

#[tauri::command]
fn get_logs(state: State<'_, AppState>) -> Vec<String> {
    state.logs.lock().unwrap().iter().cloned().collect()
}

// ---------------------------------------------------------------- log sink adapter

struct NullLogSinkAdapter;
impl tg_core::server::LogSink for NullLogSinkAdapter {
    fn log(&self, _level: tg_core::server::LogLevel, _message: String) {}
}

// ---------------------------------------------------------------- tray + запуск

fn open_main_window(app: &tauri::AppHandle) {
    if let Some(w) = app.get_webview_window("main") {
        let _ = w.show();
        let _ = w.set_focus();
        return;
    }
    let _ = tauri::WebviewWindowBuilder::new(app, "main", tauri::WebviewUrl::App("index.html".into()))
        .title("NODUS — Zapret + Telegram")
        .inner_size(920.0, 640.0)
        .min_inner_size(760.0, 520.0)
        .build();
}

#[cfg(windows)]
fn provision_zapret_assets() -> Result<(), String> {
    let runtime = std::path::PathBuf::from(
        std::env::var("ProgramData").unwrap_or_else(|_| "C:\\ProgramData".into()),
    )
    .join("NODUS")
    .join("zapret");
    if runtime.join("strategies.json").exists() {
        return Ok(()); // уже есть
    }
    std::fs::create_dir_all(&runtime).map_err(|e| e.to_string())?;

    // Источник: рядом с exe (prod) или dev-путь.
    let exe_dir = std::env::current_exe().ok().and_then(|p| p.parent().map(|x| x.to_path_buf())).unwrap_or_default();
    let mut src = exe_dir.join("resources").join("zapret");
    if !src.join("strategies.json").exists() {
        let dev = exe_dir.join("..").join("..").join("resources").join("zapret");
        if dev.join("strategies.json").exists() { src = dev; }
    }
    if !src.join("strategies.json").exists() {
        return Err("источник ассетов zapret не найден".into());
    }
    // рекурсивное копирование
    fn copy_dir(src: &std::path::Path, dst: &std::path::Path) -> Result<(), String> {
        std::fs::create_dir_all(dst).map_err(|e| e.to_string())?;
        for entry in std::fs::read_dir(src).map_err(|e| e.to_string())? {
            let entry = entry.map_err(|e| e.to_string())?;
            let ft = entry.file_type().map_err(|e| e.to_string())?;
            let from = entry.path();
            let to = dst.join(entry.file_name());
            if ft.is_dir() {
                copy_dir(&from, &to)?;
            } else {
                std::fs::copy(&from, &to).map_err(|e| e.to_string())?;
            }
        }
        Ok(())
    }
    copy_dir(&src, &runtime)
}

#[tauri::command]
fn set_autostart(state: State<'_, AppState>, enabled: bool) -> Result<(), String> {
    #[cfg(windows)]
    {
        use std::process::Command;
        let exe = std::env::current_exe().map_err(|e| e.to_string())?;
        let key = "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run";
        let name = "NODUS";
        if enabled {
            let val = format!("\"{}\"", exe.display());
            let status = Command::new("reg")
                .args(["add", key, "/v", name, "/t", "REG_SZ", "/d", &val, "/f"])
                .status()
                .map_err(|e| e.to_string())?;
            if !status.success() { return Err("reg add failed".into()); }
        } else {
            let _ = Command::new("reg").args(["delete", key, "/v", name, "/f"]).status();
        }
        state.config.lock().unwrap().autostart = enabled;
        Ok(())
    }
    #[cfg(not(windows))]
    {
        let _ = (state, enabled);
        Err("autostart поддерживается только на Windows (пока)".into())
    }
}

#[cfg(target_os = "macos")]
fn provision_zapret_assets_macos() -> Result<(), String> {
    let home = std::env::var("HOME").map_err(|e| e.to_string())?;
    let runtime = std::path::PathBuf::from(&home)
        .join("Library")
        .join("Application Support")
        .join("NODUS")
        .join("zapret");
    if runtime.join("utunws").exists() {
        return Ok(());
    }
    std::fs::create_dir_all(&runtime).map_err(|e| e.to_string())?;
    // источник: рядом с exe (prod) или dev-путь
    let exe_dir = std::env::current_exe().ok().and_then(|p| p.parent().map(|x| x.to_path_buf())).unwrap_or_default();
    let mut src = exe_dir.join("../Resources/zapret");
    if !src.join("utunws").exists() {
        let dev = exe_dir.join("../../resources/zapret-macos");
        if dev.join("utunws").exists() {
            src = dev;
        }
    }
    if !src.join("utunws").exists() {
        return Err("источник ассетов (utunws) не найден".into());
    }
    // рекурсивное копирование
    fn copy_dir(src: &std::path::Path, dst: &std::path::Path) -> Result<(), String> {
        std::fs::create_dir_all(dst).map_err(|e| e.to_string())?;
        for entry in std::fs::read_dir(src).map_err(|e| e.to_string())? {
            let entry = entry.map_err(|e| e.to_string())?;
            let ft = entry.file_type().map_err(|e| e.to_string())?;
            let from = entry.path();
            let to = dst.join(entry.file_name());
            if ft.is_dir() {
                copy_dir(&from, &to)?;
            } else {
                std::fs::copy(&from, &to).map_err(|e| e.to_string())?;
            }
        }
        Ok(())
    }
    copy_dir(&src, &runtime)
}

pub fn run() {
    #[cfg(windows)]
    {
        #[link(name = "kernel32")]
        extern "system" {
            fn CreateMutexW(
                lpMutexAttributes: *mut std::ffi::c_void,
                bInitialOwner: i32,
                lpName: *const u16,
            ) -> *mut std::ffi::c_void;
            fn GetLastError() -> u32;
        }
        let name: Vec<u16> = "NODUS_SingleInstance\0".encode_utf16().collect();
        let h = unsafe { CreateMutexW(std::ptr::null_mut(), 1, name.as_ptr()) };
        if !h.is_null() && unsafe { GetLastError() } == 183 {
            eprintln!("NODUS уже запущен");
            std::process::exit(0);
        }
    }
    let config = AppConfig::default();
    let state = AppState::new(config);
    state.push_log("[app] NODUS starter: каркас запущен".into());

    tauri::Builder::default()
        .plugin(tauri_plugin_updater::Builder::new().build())
        .manage(state)
        .invoke_handler(tauri::generate_handler![
            get_dashboard,
            tg_get_link,
            tg_set_enabled,
            tg_update_config,
            zapret_status,
            zapret_apply,
            get_diagnostics,
            get_strategies,
            set_autostart,
            get_logs
        ])
        .setup(|app| {
            // --- провижининг ассетов zapret (Windows: %ProgramData%\NODUS\zapret) ---
            #[cfg(windows)]
            {
                let _ = provision_zapret_assets();
            }
            #[cfg(target_os = "macos")]
            {
                let _ = provision_zapret_assets_macos();
            }
            // --- конфиг: загрузка из app_config_dir/config.json ---
            if let Ok(dir) = app.path().app_config_dir() {
                let path = dir.join("config.json");
                let mut cfg = AppConfig::load_from(&path);
                if cfg.platform.is_none() {
                    cfg.platform = Some(current_os().to_string());
                }
                let st = app.state::<AppState>();
                *st.config.lock().unwrap() = cfg.clone();
                let _ = cfg.save_to(&path);
            }
            // --- трей ---
            let open_item = MenuItem::with_id(app, "open", "Открыть NODUS", true, None::<&str>)?;
            let tg_item = MenuItem::with_id(app, "tg_toggle", "Telegram Proxy: вкл/выкл", true, None::<&str>)?;
            let zapret_item = MenuItem::with_id(app, "zapret_toggle", "Zapret: вкл/выкл", true, None::<&str>)?;
            let copy_item = MenuItem::with_id(app, "tg_copy", "Скопировать ссылку Telegram", true, None::<&str>)?;
            let sep = PredefinedMenuItem::separator(app)?;
            let sep2 = PredefinedMenuItem::separator(app)?;
            let quit_item = MenuItem::with_id(app, "quit", "Выход", true, None::<&str>)?;
            let menu = Menu::with_items(
                app,
                &[&open_item, &sep, &tg_item, &zapret_item, &copy_item, &sep2, &quit_item],
            )?;

            let _tray = TrayIconBuilder::new()
                .menu(&menu)
                .show_menu_on_left_click(false)
                .on_menu_event(|app, event| match event.id.as_ref() {
                    "quit" => app.exit(0),
                    "open" => open_main_window(app),
                    "tg_toggle" => {
                        let st = app.state::<AppState>();
                        let cur = *st.tg_running.lock().unwrap();
                        let _ = tg_set_enabled(st, !cur);
                    }
                    "tg_copy" => {
                        // TODO(agent): копирование в буфер (plugin clipboard-manager или WebView clipboard API)
                    }
                    _ => {}
                })
                .on_tray_icon_event(|tray, event| {
                    if let TrayIconEvent::Click {
                        button: MouseButton::Left,
                        button_state: MouseButtonState::Up,
                        ..
                    } = event
                    {
                        open_main_window(tray.app_handle());
                    }
                })
                .build(app)?;
            Ok(())
        })
        .on_window_event(|window, event| {
            if let WindowEvent::CloseRequested { api, .. } = event {
                api.prevent_close();
                let _ = window.destroy();
            }
        })
        .build(tauri::generate_context!())
        .expect("error while building NODUS")
        .run(|app_handle, event| {
            if let tauri::RunEvent::Exit = event {
                let state = app_handle.state::<AppState>();
                let stop = state.config.lock().unwrap().stop_zapret_on_exit;
                if stop {
                    #[cfg(windows)]
                    {
                        let _ = std::process::Command::new("sc").args(["stop", "NodusZapret"]).status();
                    }
                    #[cfg(target_os = "macos")]
                    {
                        let _ = std::process::Command::new("launchctl")
                            .args(["stop", "app.nodus.zapret"])
                            .status();
                    }
                }
                let mut h = state.tg_handle.lock().unwrap();
                if let Some(handle) = h.take() {
                    let mut hh = handle;
                    tg_core::server::stop_handle(&mut hh);
                }
            }
        });
}
