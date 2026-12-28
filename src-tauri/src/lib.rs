//! NODUS — Tauri 2 shell.
//!
//! Состояние: конфиг приложения + хэндл TG-прокси + ring-buffer логов.
//! Команды: дашборд, TG (старт/стоп/конфиг/ссылка/статистика), Zapret
//! (статус/применить/удалить/настройки/диагностика/стратегии), автозапуск, логи.

use std::collections::VecDeque;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

/// Скрыть консольное окно при запуске дочерних процессов (sc, netsh, reg,
/// powershell, tasklist): без этого на каждом вызове всплывает чёрное окно cmd.
#[cfg(windows)]
fn hidden(mut cmd: Command) -> Command {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    cmd.creation_flags(CREATE_NO_WINDOW);
    cmd
}

#[cfg(not(windows))]
fn hidden(cmd: Command) -> Command {
    cmd
}

use serde::{Deserialize, Serialize};
use tauri::{
    menu::{Menu, MenuItem, PredefinedMenuItem},
    tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent},
    AppHandle, Emitter, Manager, State, WindowEvent,
};

pub mod app_update;
pub mod zapret;

const SERVICE_NAME: &str = "NodusZapret";

static QUITTING: AtomicBool = AtomicBool::new(false);

// ---------------------------------------------------------------- config

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppConfig {
    pub schema_version: u32,
    #[serde(default)]
    pub platform: Option<String>,
    #[serde(default)]
    pub zapret_strategy: Option<String>,
    #[serde(default = "default_game_filter")]
    pub game_filter_mode: String,
    #[serde(default = "default_game_range")]
    pub game_filter_tcp_range: String,
    #[serde(default = "default_game_range")]
    pub game_filter_udp_range: String,
    #[serde(default = "default_youtube_ws")]
    pub youtube_ws_mode: String,
    #[serde(default = "default_ipset_mode")]
    pub ipset_filter_mode: String,
    pub tg: ProxyConfigView,
    #[serde(default = "default_true")]
    pub tg_enabled_on_start: bool,
    #[serde(default = "default_true")]
    pub zapret_enabled_on_start: bool,
    #[serde(default)]
    pub stop_zapret_on_exit: bool,
    #[serde(default = "default_true")]
    pub check_updates_on_start: bool,
    #[serde(default)]
    pub autostart: bool,
    /// Режим обновления zapret: notify | download-prompt | auto.
    /// Проверять обновления zapret при старте (не чаще раза в 24 ч).
    #[serde(default = "default_true")]
    pub zapret_check_on_start: bool,
    /// Канал: signed | upstream-direct.
    #[serde(default = "default_update_source")]
    pub zapret_update_source: String,
    #[serde(default)]
    pub zapret_last_checked_at: Option<String>,
}

fn default_update_source() -> String {
    "upstream-direct".into()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProxyConfigView {
    pub host: String,
    pub port: u16,
    pub secret: String,
    pub pool_size: usize,
    #[serde(default = "default_true")]
    pub fallback_cfproxy: bool,
    #[serde(default = "default_true")]
    pub cfproxy_h2_media: bool,
    #[serde(default)]
    pub disable_secure: bool,
    #[serde(default)]
    pub fake_tls_domain: String,
    #[serde(default)]
    pub force_test_dc: bool,
    #[serde(default)]
    pub proxy_protocol: bool,
    #[serde(default)]
    pub cfproxy_user_domains: Vec<String>,
    #[serde(default)]
    pub cfproxy_worker_domains: Vec<String>,
    /// DC:IP строки (пусто = дефолтные редиректы 2/4).
    #[serde(default)]
    pub dc_redirects: Vec<String>,
}

impl Default for ProxyConfigView {
    fn default() -> Self {
        Self {
            host: "127.0.0.1".into(),
            port: 1443,
            secret: tg_core::config::generate_secret_hex(),
            pool_size: 4,
            fallback_cfproxy: true,
            cfproxy_h2_media: true,
            disable_secure: false,
            fake_tls_domain: String::new(),
            force_test_dc: false,
            proxy_protocol: false,
            cfproxy_user_domains: Vec::new(),
            cfproxy_worker_domains: Vec::new(),
            dc_redirects: Vec::new(),
        }
    }
}

fn default_true() -> bool {
    true
}
fn default_game_filter() -> String {
    "disabled".into()
}
fn default_game_range() -> String {
    "1024-65535".into()
}
fn default_youtube_ws() -> String {
    "ws-disorder".into()
}
fn default_ipset_mode() -> String {
    "loaded".into()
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
            game_filter_tcp_range: default_game_range(),
            game_filter_udp_range: default_game_range(),
            youtube_ws_mode: default_youtube_ws(),
            ipset_filter_mode: default_ipset_mode(),
            stop_zapret_on_exit: false,
            check_updates_on_start: true,
            autostart: false,
            zapret_check_on_start: true,
            zapret_update_source: default_update_source(),
            zapret_last_checked_at: None,
        }
    }
}

impl AppConfig {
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
        Self::load_or_backup(path).0
    }

    /// Загрузить конфиг. Битый JSON сохраняется в резервную копию, а флаг
    /// `can_overwrite=false` запрещает setup'у затирать оригинал дефолтами.
    pub fn load_or_backup(path: &PathBuf) -> (Self, bool) {
        match std::fs::read_to_string(path) {
            Ok(text) => match serde_json::from_str::<Self>(&text) {
                Ok(cfg) => (cfg, true),
                Err(_) => {
                    let secs = std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .map(|d| d.as_secs())
                        .unwrap_or(0);
                    let backup = path.with_extension(format!("json.corrupt-{secs}"));
                    let _ = std::fs::copy(path, &backup);
                    (Self::default(), false)
                }
            },
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => (Self::default(), true),
            Err(_) => (Self::default(), false),
        }
    }
}

// ---------------------------------------------------------------- state

pub struct AppState {
    pub config: Mutex<AppConfig>,
    pub config_path: Mutex<Option<PathBuf>>,
    pub tg_running: Mutex<bool>,
    pub tg_handle: Mutex<Option<tg_core::server::ProxyHandle>>,
    /// Сериализует старт/стоп TG-прокси (команды, трей, автозапуск).
    pub tg_op_lock: tokio::sync::Mutex<()>,
    /// Не даёт запустить два UAC-хелпера одновременно.
    pub zapret_op_lock: tokio::sync::Mutex<()>,
    pub logs: Arc<Mutex<VecDeque<String>>>,
}

impl AppState {
    pub fn new(config: AppConfig) -> Self {
        Self {
            config: Mutex::new(config),
            config_path: Mutex::new(None),
            tg_running: Mutex::new(false),
            tg_handle: Mutex::new(None),
            tg_op_lock: tokio::sync::Mutex::new(()),
            zapret_op_lock: tokio::sync::Mutex::new(()),
            logs: Arc::new(Mutex::new(VecDeque::with_capacity(1000))),
        }
    }

    pub fn push_log(&self, line: String) {
        push_log_arc(&self.logs, line);
    }

    pub fn save(&self) {
        let path = self.config_path.lock().unwrap().clone();
        if let Some(p) = path {
            let cfg = self.config.lock().unwrap().clone();
            let _ = cfg.save_to(&p);
        }
    }
}

fn push_log_arc(logs: &Arc<Mutex<VecDeque<String>>>, line: String) {
    append_log_file(&line);
    let mut q = logs.lock().unwrap();
    if q.len() >= 1000 {
        q.pop_front();
    }
    q.push_back(line);
}

static LOG_FILE: Mutex<Option<PathBuf>> = Mutex::new(None);

const LOG_MAX_BYTES: u64 = 5 * 1024 * 1024;

/// Ротация лог-файла при превышении лимита: переименовать в .1 (один бэкап).
pub fn rotate_log_if_needed(path: &std::path::Path, max_bytes: u64) {
    if let Ok(meta) = std::fs::metadata(path) {
        if meta.len() >= max_bytes {
            let rotated = path.with_extension("log.1");
            let _ = std::fs::remove_file(&rotated);
            let _ = std::fs::rename(path, &rotated);
        }
    }
}

fn append_log_file(line: &str) {
    if let Ok(guard) = LOG_FILE.lock() {
        if let Some(path) = guard.as_ref() {
            rotate_log_if_needed(path, LOG_MAX_BYTES);
            if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(path) {
                use std::io::Write;
                let _ = writeln!(f, "{line}");
            }
        }
    }
}

struct UiLogSink {
    logs: Arc<Mutex<VecDeque<String>>>,
}

impl tg_core::server::LogSink for UiLogSink {
    fn log(&self, level: tg_core::server::LogLevel, message: String) {
        let line = format!("[{}] {}", level.as_str(), message);
        push_log_arc(&self.logs, line);
    }
}

// ---------------------------------------------------------------- platform

#[derive(Debug, Clone, Serialize)]
pub struct PlatformFeatures {
    pub os: String,
    pub game_filter: bool,
    pub youtube_ws: bool,
    pub windows_service: bool,
    pub launch_daemon: bool,
}

pub fn current_os() -> &'static str {
    if cfg!(target_os = "windows") {
        "windows"
    } else {
        std::env::consts::OS
    }
}

pub fn platform_features() -> PlatformFeatures {
    let os = current_os().to_string();
    match os.as_str() {
        "windows" => PlatformFeatures {
            os,
            game_filter: true,
            youtube_ws: true,
            windows_service: true,
            launch_daemon: false,
        },
        _ => PlatformFeatures {
            os,
            game_filter: false,
            youtube_ws: false,
            windows_service: false,
            launch_daemon: false,
        },
    }
}

// ---------------------------------------------------------------- DTO

#[derive(Debug, Clone, Serialize)]
pub struct TgStatus {
    pub running: bool,
    pub host: String,
    pub port: u16,
    pub link: String,
    pub stats_summary: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ZapretStatus {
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
    pub app_version: String,
    pub zapret_assets_version: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct StrategyInfo {
    pub id: String,
    pub file: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct DiagItem {
    pub name: String,
    pub ok: bool,
    pub detail: String,
}

// ---------------------------------------------------------------- helpers

#[cfg(windows)]
fn service_binary_path() -> Option<PathBuf> {
    let out = hidden(Command::new("sc"))
        .args(["qc", SERVICE_NAME])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let line = text
        .lines()
        .find(|l| l.to_ascii_uppercase().contains("BINARY_PATH_NAME"))
        .or_else(|| text.lines().find(|l| l.to_lowercase().contains("winws2.exe")))?;
    let val = match line.split_once(':') {
        Some((_, rest)) if line.to_ascii_uppercase().contains("BINARY_PATH_NAME") => rest.trim(),
        _ => line.trim(),
    };
    let raw = if let Some(rest) = val.strip_prefix('"') {
        rest.split('"').next()?
    } else {
        let end = val
            .find(" --")
            .or_else(|| val.to_lowercase().find(".exe").map(|i| i + 4))
            .unwrap_or(val.len());
        val[..end].trim()
    };
    if raw.is_empty() {
        None
    } else {
        Some(PathBuf::from(raw))
    }
}

#[cfg(windows)]
fn health_check_service() -> bool {
    let mut consecutive = 0u8;
    let start = std::time::Instant::now();
    while start.elapsed() < std::time::Duration::from_secs(10) {
        let state = hidden(Command::new("sc")).args(["query", SERVICE_NAME]).output()
            .map(|o| {
                if o.status.success() && String::from_utf8_lossy(&o.stdout).contains("RUNNING") {
                    "running"
                } else if o.status.success() {
                    "stopped"
                } else {
                    "not_installed"
                }
            })
            .unwrap_or("error");
        if state == "running" {
            consecutive += 1;
            if consecutive >= 2 {
                // Служба должна работать именно с бинарником активной версии,
                // иначе «успешный» запуск старого пути не считается здоровьем.
                let expected = zapret::store::current_dir(&runtime_zapret_dir())
                    .join("bin")
                    .join("winws2.exe");
                if let Some(actual) = service_binary_path() {
                    let norm = |p: &std::path::Path| {
                        p.to_string_lossy().replace('/', "\\").to_lowercase()
                    };
                    if norm(&actual) == norm(&expected) {
                        return true;
                    }
                }
                return false;
            }
        } else {
            consecutive = 0;
        }
        std::thread::sleep(std::time::Duration::from_millis(500));
    }
    false
}

#[cfg(not(windows))]
fn health_check_service() -> bool {
    true
}

fn runtime_zapret_dir() -> PathBuf {
    PathBuf::from(std::env::var("ProgramData").unwrap_or_else(|_| "C:\\ProgramData".into()))
        .join("NODUS")
        .join("zapret")
}

fn tg_link_for(cfg: &ProxyConfigView) -> String {
    if cfg.fake_tls_domain.is_empty() {
        format!(
            "tg://proxy?server={}&port={}&secret=dd{}",
            cfg.host, cfg.port, cfg.secret
        )
    } else {
        let domain_hex: String = cfg.fake_tls_domain.bytes().map(|b| format!("{b:02x}")).collect();
        format!(
            "tg://proxy?server={}&port={}&secret=ee{}{}",
            cfg.host, cfg.port, cfg.secret, domain_hex
        )
    }
}

fn build_proxy_config(view: &ProxyConfigView) -> Result<tg_core::ProxyConfig, String> {
    // Защита и от ручной правки config.json: внешние адреса не запускаем.
    tg_core::config::validate_listen_host(&view.host)?;
    let mut pc = tg_core::ProxyConfig::default();
    pc.host = view.host.clone();
    pc.port = view.port;
    pc.secret = view.secret.clone();
    pc.pool_size = view.pool_size;
    pc.fallback_cfproxy = view.fallback_cfproxy;
    pc.cfproxy_h2_media = view.cfproxy_h2_media;
    pc.disable_secure = view.disable_secure;
    pc.fake_tls_domain = view.fake_tls_domain.clone();
    pc.force_test_dc = view.force_test_dc;
    pc.proxy_protocol = view.proxy_protocol;
    pc.cfproxy_user_domains = view.cfproxy_user_domains.clone();
    pc.cfproxy_worker_domains = view.cfproxy_worker_domains.clone();
    if !view.dc_redirects.is_empty() {
        pc.dc_redirects = tg_core::parse_dc_ip_list(&view.dc_redirects)?;
    }
    Ok(pc)
}

fn helper_path() -> Option<PathBuf> {
    let exe_dir = std::env::current_exe().ok()?.parent()?.to_path_buf();
    let candidates = [
        exe_dir.join("nodus-admin-helper.exe"),
        exe_dir.join("helper").join("nodus-admin-helper.exe"),
        exe_dir
            .join("..")
            .join("helper")
            .join("target")
            .join("debug")
            .join("nodus-admin-helper.exe"),
        exe_dir
            .join("..")
            .join("helper")
            .join("target")
            .join("release")
            .join("nodus-admin-helper.exe"),
    ];
    candidates.into_iter().find(|p| p.exists())
}

/// Аргументы `install-service` из текущих настроек приложения.
/// Используются и при установке новой версии, и при откате — одна точка сборки.
fn install_args(cfg: &AppConfig, strategy: &str) -> Vec<String> {
    let (tcp, udp) = match cfg.game_filter_mode.as_str() {
        "all" => (cfg.game_filter_tcp_range.clone(), cfg.game_filter_udp_range.clone()),
        "tcp" => (cfg.game_filter_tcp_range.clone(), "12".to_string()),
        "udp" => ("12".to_string(), cfg.game_filter_udp_range.clone()),
        _ => ("12".to_string(), "12".to_string()),
    };
    vec![
        "install-service".to_string(),
        "--from-current".to_string(),
        "--strategy".to_string(),
        strategy.to_string(),
        "--game-filter-tcp".to_string(),
        tcp,
        "--game-filter-udp".to_string(),
        udp,
        "--youtube-ws-mode".to_string(),
        cfg.youtube_ws_mode.clone(),
        "--ipset-mode".to_string(),
        cfg.ipset_filter_mode.clone(),
    ]
}

/// Запуск elevated-хелпера через PowerShell RunAs (один UAC на действие).
///
/// Путь и аргументы передаются через переменные окружения, а не вшиваются в текст
/// скрипта: содержимое аргументов никогда не разбирается как PowerShell-код.
/// Строка аргументов собирается по правилам Windows (zapret::cmdline), поэтому
/// значения с пробелами, например стратегия `general (ALT)`, доходят целиком.
fn run_helper_blocking(args: &[String]) -> Result<(), String> {
    let helper = helper_path().ok_or_else(|| "nodus-admin-helper.exe не найден".to_string())?;
    const PS: &str = "$p = Start-Process -FilePath $env:NODUS_HELPER_EXE -ArgumentList $env:NODUS_HELPER_ARGS -Verb RunAs -WindowStyle Hidden -Wait -PassThru; exit $p.ExitCode";
    let out = hidden(Command::new("powershell"))
        .args(["-NoProfile", "-NonInteractive", "-Command", PS])
        .env("NODUS_HELPER_EXE", &helper)
        .env("NODUS_HELPER_ARGS", zapret::cmdline::join_args(args))
        .output()
        .map_err(|e| e.to_string())?;
    let code = out.status.code().unwrap_or(-1);
    if code == 0 {
        Ok(())
    } else {
        Err(format!(
            "helper exit code {code}: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ))
    }
}

async fn run_helper(args: &[String]) -> Result<(), String> {
    let owned = args.to_vec();
    tokio::task::spawn_blocking(move || run_helper_blocking(&owned))
        .await
        .map_err(|e| e.to_string())?
}

fn zapret_status_impl() -> ZapretStatus {
    #[cfg(windows)]
    {
        let out = hidden(Command::new("sc")).args(["query", SERVICE_NAME]).output();
        match out {
            Ok(o) => {
                let text = String::from_utf8_lossy(&o.stdout).to_string();
                if o.status.success() && text.contains("RUNNING") {
                    ZapretStatus {
                        service_state: "running".into(),
                        strategy_id: None,
                        detail: "служба NodusZapret запущена".into(),
                    }
                } else if o.status.success() {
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
    #[cfg(not(windows))]
    {
        ZapretStatus {
            service_state: "error".into(),
            strategy_id: None,
            detail: format!("zapret поддерживается только на Windows ({})", current_os()),
        }
    }
}

fn read_strategies_from(dir: &PathBuf) -> Option<Vec<StrategyInfo>> {
    let text = std::fs::read_to_string(dir.join("strategies.json")).ok()?;
    let v: serde_json::Value = serde_json::from_str(&text).ok()?;
    let arr = v.get("strategies")?.as_array()?;
    Some(
        arr.iter()
            .filter_map(|s| {
                Some(StrategyInfo {
                    id: s.get("id")?.as_str()?.to_string(),
                    file: s.get("file")
                        .and_then(|x| x.as_str())
                        .unwrap_or("")
                        .to_string(),
                })
            })
            .collect(),
    )
}

fn strategies_list() -> Vec<StrategyInfo> {
    let runtime = runtime_zapret_dir();
    let current = zapret::store::current_dir(&runtime);
    // сначала current (валидируемый), затем плоский runtime, затем бандл
    if let Some(list) = read_strategies_from(&current) {
        if !list.is_empty() {
            return list;
        }
    }
    if current != runtime {
        if let Some(list) = read_strategies_from(&runtime) {
            if !list.is_empty() {
                return list;
            }
        }
    }
    if let Ok(res) = resource_dir() {
        if let Some(list) = read_strategies_from(&res.join("resources").join("zapret").join("windows")) {
            return list;
        }
    }
    vec![StrategyInfo {
        id: "general".into(),
        file: "general.bat".into(),
    }]
}

fn resource_dir() -> Result<PathBuf, String> {
    let exe_dir = std::env::current_exe()
        .map_err(|e| e.to_string())?
        .parent()
        .map(|p| p.to_path_buf())
        .ok_or_else(|| "no exe dir".to_string())?;
    Ok(exe_dir)
}

fn zapret_assets_version() -> Option<String> {
    let runtime = runtime_zapret_dir();
    let current = zapret::store::current_dir(&runtime);
    for dir in [current, runtime.clone()] {
        let p = dir.join("source-info.json");
        if let Ok(text) = std::fs::read_to_string(&p) {
            if let Ok(v) = serde_json::from_str::<serde_json::Value>(&text) {
                if let Some(s) = v.get("version").and_then(|x| x.as_str()) {
                    return Some(s.to_string());
                }
            }
        }
    }
    zapret::store::current(&runtime)
        .map(|p| p.version)
        .filter(|s| !s.is_empty())
}

fn ensure_zapret_user_list_stubs(dir: &std::path::Path) {
    let lists = dir.join("lists");
    let _ = std::fs::create_dir_all(&lists);
    if !lists.join("ipset-exclude-user.txt").exists() {
        let _ = std::fs::write(lists.join("ipset-exclude-user.txt"), "203.0.113.113/32\n");
    }
    if !lists.join("list-general-user.txt").exists() {
        let _ = std::fs::write(
            lists.join("list-general-user.txt"),
            "# Never leave this file empty\ndomain.example.abc\n",
        );
    }
    if !lists.join("list-exclude-user.txt").exists() {
        let _ = std::fs::write(lists.join("list-exclude-user.txt"), "domain.example.abc\n");
    }
}

fn copy_zapret_dir(src: &std::path::Path, dst: &std::path::Path) -> Result<(), String> {
    std::fs::create_dir_all(dst).map_err(|e| e.to_string())?;
    for entry in std::fs::read_dir(src).map_err(|e| e.to_string())? {
        let entry = entry.map_err(|e| e.to_string())?;
        let ft = entry.file_type().map_err(|e| e.to_string())?;
        let from = entry.path();
        let to = dst.join(entry.file_name());
        if ft.is_dir() {
            copy_zapret_dir(&from, &to)?;
        } else {
            std::fs::copy(&from, &to).map_err(|e| e.to_string())?;
        }
    }
    Ok(())
}

/// Копирование ассетов zapret в %ProgramData%\NODUS\zapret (при первом запуске
/// или при смене версии ассетов). Источник: ресурсы приложения.
/// Новые ассеты собираются в staging и публикуются отдельным versioned-каталогом
/// с атомарным переключением указателя — работающая служба не видит полузаписи.
fn provision_zapret_assets() -> Result<(), String> {
    let runtime = runtime_zapret_dir();
    // downloaded-версия уже установлена — не затираем её плоской раскладкой
    if zapret::store::current(&runtime)
        .map(|p| !p.dir.trim().is_empty() && p.source != "bundled")
        .unwrap_or(false)
    {
        return Ok(());
    }
    let bundled_version = {
        let res = resource_dir()?;
        let candidates = [
            res.join("resources").join("zapret").join("windows"),
            res.join("zapret").join("windows"),
            res.join("..").join("..").join("resources").join("zapret").join("windows"),
            res.join("..").join("resources").join("zapret").join("windows"),
        ];
        candidates
            .into_iter()
            .find(|p| p.join("strategies.json").exists())
            .ok_or_else(|| "источник ассетов zapret не найден".to_string())?
    };

    let src_version = std::fs::read_to_string(bundled_version.join("source-info.json"))
        .ok()
        .and_then(|t| serde_json::from_str::<serde_json::Value>(&t).ok())
        .and_then(|v| v.get("version").and_then(|x| x.as_str()).map(|s| s.to_string()));

    // Бандловая версия уже развёрнута из прошлого запуска — не пересобираем.
    if let Some(p) = zapret::store::current(&runtime) {
        if p.source == "bundled" && src_version.as_deref() == Some(p.version.as_str()) {
            let dir = zapret::store::resolve_pointer_dir(&runtime, &p.dir);
            if dir.join("bin").join("winws2.exe").exists() && dir.join("strategies.json").exists() {
                ensure_zapret_user_list_stubs(&dir);
                return Ok(());
            }
        }
    }

    if runtime.join("bin").join("winws2.exe").exists() && runtime.join("strategies.json").exists() {
        let cur_version = zapret_assets_version();
        if src_version.is_none() || cur_version == src_version {
            // Ассеты уже на месте — но указатель версии мог не записаться
            // (обновление с прежней сборки). Досоздаём, чтобы проверка
            // обновлений знала текущую версию.
            if zapret::store::current(&runtime).is_none() {
                let version = src_version
                    .clone()
                    .or_else(zapret_assets_version)
                    .unwrap_or_else(|| "2.0.0".into());
                let pointer = zapret::store::Pointer {
                    version,
                    dir: String::new(),
                    sha256: String::new(),
                    installed_at: String::new(),
                    source: "bundled".into(),
                };
                let _ = zapret::store::write_pointer(&runtime, "current.json", &pointer);
            }
            ensure_zapret_user_list_stubs(&runtime);
            return Ok(());
        }
    }

    std::fs::create_dir_all(&runtime).map_err(|e| e.to_string())?;
    let version = src_version.unwrap_or_else(|| "2.0.0".into());
    let rel = format!("versions/bundled-{}", zapret::store::sanitize_version(&version));
    let target = runtime.join(&rel);
    let staging_root = runtime.join("staging");
    std::fs::create_dir_all(&staging_root).map_err(|e| e.to_string())?;
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let staging = staging_root.join(format!("bundled-{}-{secs}", std::process::id()));
    let _ = std::fs::remove_dir_all(&staging);
    copy_zapret_dir(&bundled_version, &staging).map_err(|e| {
        let _ = std::fs::remove_dir_all(&staging);
        e
    })?;

    if target.exists()
        && !(target.join("bin").join("winws2.exe").exists()
            && target.join("strategies.json").exists())
    {
        std::fs::remove_dir_all(&target).map_err(|e| e.to_string())?;
    }
    if !target.exists() {
        if let Err(e) = std::fs::rename(&staging, &target) {
            let _ = std::fs::remove_dir_all(&staging);
            return Err(e.to_string());
        }
    } else {
        let _ = std::fs::remove_dir_all(&staging);
    }

    // Сохраняем правки пользовательских списков из прежней активной версии.
    let old_dir = match zapret::store::current(&runtime) {
        Some(p) => zapret::store::resolve_pointer_dir(&runtime, &p.dir),
        None => runtime.clone(),
    };
    if old_dir.exists() && old_dir != target {
        let _ = zapret::store::migrate_user_lists(&runtime, &old_dir, &target);
    }
    ensure_zapret_user_list_stubs(&target);

    let pointer = zapret::store::Pointer {
        version,
        dir: rel,
        sha256: String::new(),
        installed_at: String::new(),
        source: "bundled".into(),
    };
    if let Err(e) = zapret::store::write_pointer(&runtime, "current.json", &pointer) {
        let _ = std::fs::remove_dir_all(&target);
        return Err(e);
    }
    Ok(())
}

// ---------------------------------------------------------------- TG control

async fn tg_start_impl(state: &AppState) -> Result<bool, String> {
    let _op = state.tg_op_lock.lock().await;
    tg_start_locked(state).await
}

async fn tg_start_locked(state: &AppState) -> Result<bool, String> {
    if *state.tg_running.lock().unwrap() {
        return Ok(true);
    }
    let view = state.config.lock().unwrap().tg.clone();
    let pc = build_proxy_config(&view)?;
    let sink: Arc<dyn tg_core::server::LogSink> = Arc::new(UiLogSink {
        logs: state.logs.clone(),
    });
    match tg_core::server::serve(pc, sink).await {
        Ok(handle) => {
            *state.tg_handle.lock().unwrap() = Some(handle);
            *state.tg_running.lock().unwrap() = true;
            state.push_log(format!(
                "[tg] прокси запущен на {}:{}",
                view.host, view.port
            ));
            Ok(true)
        }
        Err(e) => {
            let msg = if e.to_lowercase().contains("address already in use")
                || e.contains("10048")
                || e.to_lowercase().contains("os error 10048")
            {
                format!(
                    "порт {}:{} уже занят другим процессом (возможно, старый TgWsProxy). Смените порт в разделе Telegram Proxy.",
                    view.host, view.port
                )
            } else {
                e
            };
            state.push_log(format!("[tg] ошибка запуска: {msg}"));
            Err(msg)
        }
    }
}

async fn tg_stop_impl(state: &AppState) -> bool {
    let _op = state.tg_op_lock.lock().await;
    tg_stop_locked(state)
}

fn tg_stop_locked(state: &AppState) -> bool {
    let handle = state.tg_handle.lock().unwrap().take();
    if let Some(mut h) = handle {
        tg_core::server::stop_handle(&mut h);
    }
    *state.tg_running.lock().unwrap() = false;
    state.push_log("[tg] прокси остановлен".into());
    false
}

// ---------------------------------------------------------------- commands

#[tauri::command]
async fn get_dashboard(state: State<'_, AppState>) -> Result<Dashboard, String> {
    let cfg = state.config.lock().unwrap().clone();
    let running = *state.tg_running.lock().unwrap();
    let stats_summary = if running {
        state
            .tg_handle
            .lock()
            .unwrap()
            .as_ref()
            .map(|h| h.stats_snapshot().summary())
    } else {
        None
    };
    let mut zapret = tokio::task::spawn_blocking(zapret_status_impl)
        .await
        .unwrap_or_else(|_| ZapretStatus {
            service_state: "error".into(),
            strategy_id: None,
            detail: "не удалось проверить службу".into(),
        });
    zapret.strategy_id = cfg.zapret_strategy.clone();
    let assets_version = tokio::task::spawn_blocking(zapret_assets_version)
        .await
        .unwrap_or(None);
    Ok(Dashboard {
        platform: current_os().to_string(),
        features: platform_features(),
        tg: TgStatus {
            running,
            host: cfg.tg.host.clone(),
            port: cfg.tg.port,
            link: tg_link_for(&cfg.tg),
            stats_summary,
        },
        zapret,
        config: cfg,
        app_version: env!("CARGO_PKG_VERSION").to_string(),
        zapret_assets_version: assets_version,
    })
}

#[tauri::command]
fn tg_get_link(state: State<'_, AppState>) -> String {
    let cfg = state.config.lock().unwrap();
    tg_link_for(&cfg.tg)
}

#[tauri::command]
async fn tg_set_enabled(state: State<'_, AppState>, enabled: bool) -> Result<bool, String> {
    if enabled {
        tg_start_impl(&state).await
    } else {
        Ok(tg_stop_impl(&state).await)
    }
}

#[tauri::command]
fn tg_get_stats(state: State<'_, AppState>) -> Option<String> {
    state
        .tg_handle
        .lock()
        .unwrap()
        .as_ref()
        .map(|h| h.stats_snapshot().summary())
}

#[tauri::command]
fn tg_generate_secret() -> String {
    tg_core::config::generate_secret_hex()
}

#[tauri::command]
async fn tg_update_config(
    state: State<'_, AppState>,
    host: String,
    port: u16,
    secret: String,
    pool_size: Option<usize>,
    fallback_cfproxy: Option<bool>,
    cfproxy_h2_media: Option<bool>,
    disable_secure: Option<bool>,
    fake_tls_domain: Option<String>,
    force_test_dc: Option<bool>,
    proxy_protocol: Option<bool>,
    cfproxy_user_domains: Option<Vec<String>>,
    cfproxy_worker_domains: Option<Vec<String>>,
    dc_redirects: Option<Vec<String>>,
) -> Result<(), String> {
    if secret.len() != 32 || !secret.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err("секрет должен быть 32 hex-символа".into());
    }
    tg_core::config::validate_listen_host(&host)?;
    if port == 0 {
        return Err("порт должен быть 1..65535".into());
    }
    if let Some(list) = &dc_redirects {
        tg_core::parse_dc_ip_list(list)?;
    }
    if let Some(domain) = &fake_tls_domain {
        if !domain.is_empty() && !tg_core::cf_domains::is_valid_domain(domain) {
            return Err(format!("некорректный домен Fake TLS: {domain}"));
        }
    }
    for list in [&cfproxy_user_domains, &cfproxy_worker_domains].into_iter().flatten() {
        for d in list {
            let d = d.trim().to_lowercase();
            if !d.is_empty() && !tg_core::cf_domains::is_valid_domain(&d) {
                return Err(format!("некорректный CF-домен: {d}"));
            }
        }
    }
    let _op = state.tg_op_lock.lock().await;
    let was_running = *state.tg_running.lock().unwrap();
    {
        let mut cfg = state.config.lock().unwrap();
        cfg.tg.host = host;
        cfg.tg.port = port;
        cfg.tg.secret = secret;
        if let Some(v) = pool_size {
            cfg.tg.pool_size = v;
        }
        if let Some(v) = fallback_cfproxy {
            cfg.tg.fallback_cfproxy = v;
        }
        if let Some(v) = cfproxy_h2_media {
            cfg.tg.cfproxy_h2_media = v;
        }
        if let Some(v) = disable_secure {
            cfg.tg.disable_secure = v;
        }
        if let Some(v) = fake_tls_domain {
            cfg.tg.fake_tls_domain = v;
        }
        if let Some(v) = force_test_dc {
            cfg.tg.force_test_dc = v;
        }
        if let Some(v) = proxy_protocol {
            cfg.tg.proxy_protocol = v;
        }
        if let Some(v) = cfproxy_user_domains {
            cfg.tg.cfproxy_user_domains = v;
        }
        if let Some(v) = cfproxy_worker_domains {
            cfg.tg.cfproxy_worker_domains = v;
        }
        if let Some(v) = dc_redirects {
            cfg.tg.dc_redirects = v;
        }
    }
    state.save();
    // Перезапуск при смене настроек, если прокси был запущен.
    if was_running {
        tg_stop_locked(&state);
        let _ = tg_start_locked(&state).await;
    }
    Ok(())
}

// ---------------------------------------------------------------- zapret component update

#[tauri::command]
async fn zapret_check_update(state: State<'_, AppState>) -> Result<zapret::update::UpdateCheck, String> {
    let (mode, app_version) = {
        let c = state.config.lock().unwrap();
        (
            zapret::channel::SourceMode::parse(&c.zapret_update_source),
            env!("CARGO_PKG_VERSION").to_string(),
        )
    };
    let res = zapret::update::check(mode, &app_version).await;
    {
        let mut c = state.config.lock().unwrap();
        c.zapret_last_checked_at = Some(res.checked_at.clone());
    }
    state.save();
    Ok(res)
}

#[cfg(windows)]
fn service_installed() -> bool {
    hidden(Command::new("sc"))
        .args(["query", SERVICE_NAME])
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

#[cfg(not(windows))]
fn service_installed() -> bool {
    false
}

/// Вернуть службу в состояние до обновления: переустановить прежнюю или удалить.
async fn restore_service(was_installed: bool, args: &[String]) {
    if was_installed {
        let _ = run_helper(args).await;
    } else {
        let _ = run_helper(&["remove-service".to_string()]).await;
    }
}

#[tauri::command]
async fn zapret_apply_update(
    app: AppHandle,
    state: State<'_, AppState>,
    dry_run: Option<bool>,
) -> Result<String, String> {
    let _op = state.zapret_op_lock.lock().await;
    let (mode, app_version, ipset_mode) = {
        let c = state.config.lock().unwrap();
        (
            zapret::channel::SourceMode::parse(&c.zapret_update_source),
            env!("CARGO_PKG_VERSION").to_string(),
            c.ipset_filter_mode.clone(),
        )
    };
    let check = zapret::update::check(mode, &app_version).await;
    if let Some(reason) = &check.reason {
        return Err(reason.clone());
    }
    if !check.update_available {
        return Ok("уже актуально".into());
    }
    let entry = match mode {
        zapret::channel::SourceMode::Signed => zapret::channel::fetch_manifest()
            .await
            .and_then(|m| m.pick_windows(&app_version).cloned()),
        zapret::channel::SourceMode::UpstreamDirect => zapret::channel::fetch_upstream_entry().await,
    }?;

    let app2 = app.clone();
    let progress = move |p: zapret::update::Progress| {
        let _ = app2.emit("zapret-update-progress", &p);
    };
    let (staging, extracted) = zapret::update::stage_download(&entry, &progress).await?;
    if dry_run.unwrap_or(false) {
        let _ = std::fs::remove_dir_all(&staging);
        return Ok(format!("dry-run: {} готов к установке", entry.version));
    }

    let sha = zapret::downloader::sha256_file(&staging.join("download.zip")).unwrap_or_default();

    // Снимок указателей и состояния службы до переключения.
    let root = zapret::store::root_dir();
    let snapshot = zapret::store::snapshot_pointers(&root);
    let service_was_installed = service_installed();

    let pointer = match zapret::update::install_staged(&extracted, &staging, &entry, &sha, &ipset_mode) {
        Ok(p) => p,
        Err(e) => {
            let _ = std::fs::remove_dir_all(&staging);
            return Err(e);
        }
    };

    // Аргументы службы: одни и те же для установки новой версии и для отката.
    let strategy = state
        .config
        .lock()
        .unwrap()
        .zapret_strategy
        .clone()
        .unwrap_or_else(|| "general".into());
    let svc_args = install_args(&state.config.lock().unwrap(), &strategy);

    // Пересоздать службу на новой версии (UAC один раз).
    progress(zapret::update::Progress { stage: "service".into(), percent: 0, message: "Установка службы".into() });
    let helper_ok = run_helper(&svc_args).await.is_ok();
    if !helper_ok {
        progress(zapret::update::Progress { stage: "rollback".into(), percent: 0, message: "Откат указателей".into() });
        let _ = zapret::store::restore_pointers(&root, &snapshot);
        restore_service(service_was_installed, &svc_args).await;
        let failed_dir = root
            .join("versions")
            .join(format!("failed-{}", zapret::store::sanitize_version(&pointer.version)));
        let version_dir = root.join(&pointer.dir);
        if version_dir.exists() {
            let _ = std::fs::rename(&version_dir, &failed_dir);
        }
        let _ = std::fs::remove_dir_all(&staging);
        zapret::store::cleanup_versions(&root);
        return Err("служба не переустановлена".into());
    }

    // health-check до 10 секунд
    progress(zapret::update::Progress { stage: "health".into(), percent: 0, message: "Проверка службы".into() });
    let healthy = tokio::task::spawn_blocking(health_check_service)
        .await
        .unwrap_or(false);
    if !healthy {
        progress(zapret::update::Progress { stage: "rollback".into(), percent: 0, message: "Откат на предыдущую версию".into() });
        let _ = zapret::store::restore_pointers(&root, &snapshot);
        restore_service(service_was_installed, &svc_args).await;
        let failed_dir = root
            .join("versions")
            .join(format!("failed-{}", zapret::store::sanitize_version(&pointer.version)));
        let version_dir = root.join(&pointer.dir);
        if version_dir.exists() {
            let _ = std::fs::rename(&version_dir, &failed_dir);
        }
        let _ = std::fs::remove_dir_all(&staging);
        zapret::store::cleanup_versions(&root);
        return Err("новая версия не запустилась, выполнен откат".into());
    }

    let _ = std::fs::remove_dir_all(&staging);
    zapret::store::cleanup_versions(&root);
    state.push_log(format!("[zapret] обновлён до {}", pointer.version));
    Ok(format!("zapret обновлён до {}", pointer.version))
}

#[tauri::command]
async fn zapret_rollback(state: State<'_, AppState>) -> Result<String, String> {
    let _op = state.zapret_op_lock.lock().await;
    let root = zapret::store::root_dir();
    let snapshot = zapret::store::snapshot_pointers(&root);
    let was_installed = service_installed();
    let prev = zapret::update::rollback_pointers()?
        .ok_or_else(|| "нет предыдущей версии для отката".to_string())?;

    let strategy = state
        .config
        .lock()
        .unwrap()
        .zapret_strategy
        .clone()
        .unwrap_or_else(|| "general".into());
    let args = install_args(&state.config.lock().unwrap(), &strategy);
    let helper_ok = run_helper(&args).await.is_ok();
    let healthy = helper_ok
        && tokio::task::spawn_blocking(health_check_service)
            .await
            .unwrap_or(false);
    if !helper_ok || !healthy {
        // восстановить снимок указателей и вернуть службу на прежнюю версию
        let _ = zapret::store::restore_pointers(&root, &snapshot);
        if was_installed {
            let _ = run_helper(&args).await;
        } else {
            let _ = run_helper(&["remove-service".to_string()]).await;
        }
        return Err("откат не удался, указатели восстановлены".into());
    }
    state.push_log(format!("[zapret] откат на {}", prev.version));
    Ok(format!("откат на {}", prev.version))
}

#[tauri::command]
fn zapret_component_info() -> serde_json::Value {
    let root = zapret::store::root_dir();
    let cur = zapret::store::current(&root);
    let prev = zapret::store::previous(&root);
    let current_dir = zapret::store::current_dir(&root);
    let previous_dir = prev
        .as_ref()
        .map(|p| zapret::store::resolve_pointer_dir(&root, &p.dir))
        .unwrap_or_else(|| root.clone());
    serde_json::json!({
        "current": cur,
        "previous": prev,
        "root": root.to_string_lossy(),
        "current_dir": current_dir.to_string_lossy(),
        "previous_dir": previous_dir.to_string_lossy(),
    })
}

#[tauri::command]
fn open_zapret_dir() -> Result<String, String> {
    let root = zapret::store::root_dir();
    let dir = zapret::store::current_dir(&root);
    if !dir.exists() {
        return Err("каталог zapret не найден".into());
    }
    let canon_dir = dir.canonicalize().map_err(|e| e.to_string())?;
    let canon_root = root.canonicalize().unwrap_or_else(|_| root.clone());
    if !canon_dir.starts_with(&canon_root) {
        return Err("путь вне каталога zapret".into());
    }
    #[cfg(windows)]
    {
        std::process::Command::new("explorer")
            .arg(&dir)
            .spawn()
            .map_err(|e| e.to_string())?;
    }
    #[cfg(not(windows))]
    {
        let _ = &dir;
        return Err("открытие папки поддерживается только на Windows".into());
    }
    Ok(dir.to_string_lossy().to_string())
}

#[tauri::command]
async fn zapret_update_ipset(state: State<'_, AppState>) -> Result<usize, String> {
    let mode = state.config.lock().unwrap().ipset_filter_mode.clone();
    zapret::ipset::update_ipset(&mode).await
}

#[tauri::command]
async fn zapret_check_hosts() -> Result<zapret::hosts::HostsCheck, String> {
    zapret::hosts::check_hosts().await
}

#[tauri::command]
fn update_app_settings(
    state: State<'_, AppState>,
    tg_enabled_on_start: Option<bool>,
    zapret_enabled_on_start: Option<bool>,
    stop_zapret_on_exit: Option<bool>,
    check_updates_on_start: Option<bool>,
    zapret_update_source: Option<String>,
) -> Result<(), String> {
    {
        let mut cfg = state.config.lock().unwrap();
        if let Some(v) = tg_enabled_on_start {
            cfg.tg_enabled_on_start = v;
        }
        if let Some(v) = zapret_enabled_on_start {
            cfg.zapret_enabled_on_start = v;
        }
        if let Some(v) = stop_zapret_on_exit {
            cfg.stop_zapret_on_exit = v;
        }
        if let Some(v) = check_updates_on_start {
            cfg.check_updates_on_start = v;
        }
        if let Some(v) = zapret_update_source {
            if v == "signed" || v == "upstream-direct" {
                cfg.zapret_update_source = v;
            }
        }
    }
    state.save();
    Ok(())
}

#[tauri::command]
async fn zapret_status(state: State<'_, AppState>) -> Result<ZapretStatus, String> {
    let mut s = tokio::task::spawn_blocking(zapret_status_impl)
        .await
        .unwrap_or_else(|_| ZapretStatus {
            service_state: "error".into(),
            strategy_id: None,
            detail: "не удалось проверить службу".into(),
        });
    s.strategy_id = state.config.lock().unwrap().zapret_strategy.clone();
    Ok(s)
}

#[tauri::command]
fn get_strategies() -> Vec<StrategyInfo> {
    strategies_list()
}

#[tauri::command]
async fn zapret_apply(state: State<'_, AppState>, strategy_id: String) -> Result<(), String> {
    if current_os() != "windows" {
        return Err("zapret поддерживается только на Windows".into());
    }
    if !zapret::validate::is_valid_strategy_id(&strategy_id) {
        return Err(format!("некорректный идентификатор стратегии: {strategy_id}"));
    }
    let _op = state.zapret_op_lock.lock().await;
    let sid = strategy_id.clone();
    let valid = tokio::task::spawn_blocking(move || {
        strategies_list().iter().any(|s| s.id == sid)
    })
    .await
    .unwrap_or(false);
    if !valid {
        return Err(format!("неизвестная стратегия: {strategy_id}"));
    }
    let args = install_args(&state.config.lock().unwrap(), &strategy_id);
    run_helper(&args).await?;
    {
        let mut cfg = state.config.lock().unwrap();
        cfg.zapret_strategy = Some(strategy_id.clone());
    }
    state.save();
    state.push_log(format!("[zapret] применена стратегия {strategy_id}"));
    Ok(())
}

#[tauri::command]
async fn zapret_remove_service(state: State<'_, AppState>) -> Result<(), String> {
    if current_os() != "windows" {
        return Err("zapret поддерживается только на Windows".into());
    }
    let _op = state.zapret_op_lock.lock().await;
    run_helper(&["remove-service".to_string()]).await?;
    state.push_log("[zapret] служба удалена".into());
    Ok(())
}

async fn sc_service_cmd(action: &'static str, err_msg: &'static str) -> Result<(), String> {
    tokio::task::spawn_blocking(move || {
        let status = hidden(Command::new("sc")).args([action, SERVICE_NAME]).status();
        match status {
            Ok(s) if s.success() => Ok(()),
            Ok(_) => Err(err_msg.to_string()),
            Err(e) => Err(e.to_string()),
        }
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn zapret_start_service(state: State<'_, AppState>) -> Result<(), String> {
    if current_os() != "windows" {
        return Err("только на Windows".into());
    }
    let _op = state.zapret_op_lock.lock().await;
    sc_service_cmd("start", "не удалось запустить службу (возможно, нужны права администратора)").await
}

#[tauri::command]
async fn zapret_stop_service(state: State<'_, AppState>) -> Result<(), String> {
    if current_os() != "windows" {
        return Err("только на Windows".into());
    }
    let _op = state.zapret_op_lock.lock().await;
    sc_service_cmd("stop", "не удалось остановить службу (возможно, нужны права администратора)").await
}

#[tauri::command]
fn zapret_set_options(
    state: State<'_, AppState>,
    game_filter_mode: Option<String>,
    game_filter_tcp_range: Option<String>,
    game_filter_udp_range: Option<String>,
    youtube_ws_mode: Option<String>,
    ipset_filter_mode: Option<String>,
) -> Result<(), String> {
    // Сначала проверяем все значения, и только потом меняем конфиг.
    if let Some(v) = &game_filter_mode {
        if !zapret::validate::is_valid_game_filter_mode(v) {
            return Err(format!("некорректный режим Game Filter: {v}"));
        }
    }
    // Диапазон проверяем только если эффективный режим Game Filter его использует:
    // при выключенном фильтре поле может быть пустым, и это не ошибка.
    let effective_mode = match &game_filter_mode {
        Some(m) => m.clone(),
        None => state.config.lock().unwrap().game_filter_mode.clone(),
    };
    if matches!(effective_mode.as_str(), "all" | "tcp") {
        if let Some(v) = &game_filter_tcp_range {
            if !zapret::validate::is_valid_range(v) {
                return Err(format!("некорректный диапазон TCP: {v}"));
            }
        }
    }
    if matches!(effective_mode.as_str(), "all" | "udp") {
        if let Some(v) = &game_filter_udp_range {
            if !zapret::validate::is_valid_range(v) {
                return Err(format!("некорректный диапазон UDP: {v}"));
            }
        }
    }
    if let Some(v) = &youtube_ws_mode {
        if !zapret::validate::is_valid_youtube_ws_mode(v) {
            return Err(format!("некорректный режим YouTube WS: {v}"));
        }
    }
    if let Some(v) = &ipset_filter_mode {
        if !zapret::validate::is_valid_ipset_mode(v) {
            return Err(format!("некорректный режим IPSet: {v}"));
        }
    }
    {
        let mut cfg = state.config.lock().unwrap();
        if let Some(v) = game_filter_mode {
            cfg.game_filter_mode = v;
        }
        if let Some(v) = game_filter_tcp_range {
            cfg.game_filter_tcp_range = v;
        }
        if let Some(v) = game_filter_udp_range {
            cfg.game_filter_udp_range = v;
        }
        if let Some(v) = youtube_ws_mode {
            cfg.youtube_ws_mode = v;
        }
        if let Some(v) = ipset_filter_mode {
            cfg.ipset_filter_mode = v;
        }
    }
    state.save();
    Ok(())
}

#[tauri::command]
async fn get_diagnostics(state: State<'_, AppState>) -> Result<Vec<DiagItem>, String> {
    let port = state.config.lock().unwrap().tg.port;
    tokio::task::spawn_blocking(move || diag_impl(port))
        .await
        .map_err(|e| e.to_string())
}

#[cfg(windows)]
fn diag_impl(port: u16) -> Vec<DiagItem> {
    let mut out = Vec::new();

    let bfe = hidden(Command::new("sc")).args(["query", "BFE"]).output();
    let bfe_ok = bfe
        .as_ref()
        .map(|o| o.status.success() && String::from_utf8_lossy(&o.stdout).contains("RUNNING"))
        .unwrap_or(false);
    out.push(DiagItem {
        name: "BFE (Base Filtering Engine)".into(),
        ok: bfe_ok,
        detail: if bfe_ok { "запущен".into() } else { "не запущен или недоступен".into() },
    });

    let ts = hidden(Command::new("netsh")).args(["interface", "tcp", "show", "global"]).output();
    let ts_text = ts
        .as_ref()
        .map(|o| String::from_utf8_lossy(&o.stdout).to_lowercase())
        .unwrap_or_default();
    let ts_ok = ts_text.contains("timestamps") && ts_text.contains("enabled");
    out.push(DiagItem {
        name: "TCP timestamps".into(),
        ok: ts_ok,
        detail: if ts_ok { "включены".into() } else { "выключены (нужны для zapret)".into() },
    });

    let tasklist = hidden(Command::new("tasklist"))
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).to_lowercase())
        .unwrap_or_default();
    for (name, label) in [
        ("adguardsvc.exe", "AdGuard"),
        ("smartbyte", "SmartByte"),
        ("kns", "Killer"),
        ("tracsrvwrapper", "Check Point"),
    ] {
        let present = tasklist.contains(name);
        out.push(DiagItem {
            name: label.into(),
            ok: !present,
            detail: if present { "обнаружен — может мешать".into() } else { "не обнаружен".into() },
        });
    }

    // Конфликтующие службы (апстримный zapret, GoodbyeDPI, winws).
    for svc in ["zapret", "GoodbyeDPI", "winws1", "winws2"] {
        let exists = hidden(Command::new("sc"))
            .args(["query", svc])
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false);
        if exists {
            out.push(DiagItem {
                name: format!("Служба {svc}"),
                ok: false,
                detail: "найдена — возможен конфликт с NodusZapret".into(),
            });
        }
    }

    let exe = std::env::current_exe()
        .map(|p| p.to_string_lossy().to_string())
        .unwrap_or_default();
    let cyr = exe.chars().any(|c| ('\u{0400}'..='\u{04FF}').contains(&c));
    out.push(DiagItem {
        name: "Кириллица в пути".into(),
        ok: !cyr,
        detail: if cyr { "путь содержит кириллицу — возможны проблемы".into() } else { "нет".into() },
    });

    let one_drive = exe.to_lowercase().contains("onedrive");
    out.push(DiagItem {
        name: "OneDrive в пути".into(),
        ok: !one_drive,
        detail: if one_drive { "приложение в OneDrive — возможны проблемы".into() } else { "нет".into() },
    });

    // Порт TG-прокси: занят ли другим процессом.
    let port_free = std::net::TcpListener::bind(("127.0.0.1", port)).is_ok();
    out.push(DiagItem {
        name: format!("Порт {port}"),
        ok: port_free,
        detail: if port_free {
            "свободен".into()
        } else {
            "занят другим процессом (возможно, старый TgWsProxy) — смените порт в Telegram Proxy".into()
        },
    });

    out
}

#[cfg(not(windows))]
fn diag_impl(_port: u16) -> Vec<DiagItem> {
    vec![DiagItem {
        name: "Диагностика".into(),
        ok: false,
        detail: "доступна только на Windows".into(),
    }]
}

#[tauri::command]
fn get_logs(state: State<'_, AppState>) -> Vec<String> {
    state.logs.lock().unwrap().iter().cloned().collect()
}

#[tauri::command]
async fn export_logs(app: AppHandle, state: State<'_, AppState>) -> Result<String, String> {
    let logs = state.logs.lock().unwrap().iter().cloned().collect::<Vec<_>>().join("\n");
    // Пишем только в выбранный системой каталог (Документы или лог-папку
    // приложения), а не по произвольному пути из UI/рабочего каталога.
    let dir = app
        .path()
        .document_dir()
        .or_else(|_| app.path().app_log_dir())
        .map_err(|e| e.to_string())?;
    std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let path = dir.join(format!("nodus-logs-{secs}.txt"));
    std::fs::write(&path, logs).map_err(|e| e.to_string())?;
    Ok(path.to_string_lossy().to_string())
}

#[tauri::command]
async fn set_autostart(state: State<'_, AppState>, enabled: bool) -> Result<(), String> {
    tokio::task::spawn_blocking(move || -> Result<(), String> {
        #[cfg(windows)]
        {
            let exe = std::env::current_exe().map_err(|e| e.to_string())?;
            let key = "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run";
            let name = "NODUS";
            if enabled {
                let val = format!("\"{}\"", exe.display());
                let status = hidden(Command::new("reg"))
                    .args(["add", key, "/v", name, "/t", "REG_SZ", "/d", &val, "/f"])
                    .status()
                    .map_err(|e| e.to_string())?;
                if !status.success() {
                    return Err("reg add failed".into());
                }
            } else {
                let _ = hidden(Command::new("reg"))
                    .args(["delete", key, "/v", name, "/f"])
                    .status();
            }
            Ok(())
        }
        #[cfg(not(windows))]
        {
            let _ = enabled;
            Err("autostart поддерживается только на Windows".into())
        }
    })
    .await
    .map_err(|e| e.to_string())??;
    state.config.lock().unwrap().autostart = enabled;
    state.save();
    Ok(())
}

#[tauri::command]
fn restart_app(app: AppHandle) {
    app.restart();
}

#[tauri::command]
async fn app_update_check() -> Result<Option<app_update::AppUpdateInfo>, String> {
    app_update::check().await
}

#[tauri::command]
async fn app_update_install(app: AppHandle) -> Result<(), String> {
    app_update::install().await?;
    QUITTING.store(true, Ordering::Relaxed);
    app.exit(0);
    Ok(())
}

#[tauri::command]
fn open_tg_link(state: State<'_, AppState>) -> Result<(), String> {
    let link = {
        let cfg = state.config.lock().unwrap();
        tg_link_for(&cfg.tg)
    };
    #[cfg(windows)]
    {
        // ShellExecuteW напрямую: `cmd /C start "" <url>` режет ссылку по `&`
        // (Telegram получает обрезанный secret и отвечает «некорректная ссылка»).
        #[link(name = "shell32")]
        extern "system" {
            fn ShellExecuteW(
                hwnd: *mut std::ffi::c_void,
                lpOperation: *const u16,
                lpFile: *const u16,
                lpParameters: *const u16,
                lpDirectory: *const u16,
                nShowCmd: i32,
            ) -> *mut std::ffi::c_void;
        }
        let wide: Vec<u16> = link.encode_utf16().chain(std::iter::once(0)).collect();
        let op: Vec<u16> = "open".encode_utf16().chain(std::iter::once(0)).collect();
        let result = unsafe {
            ShellExecuteW(
                std::ptr::null_mut(),
                op.as_ptr(),
                wide.as_ptr(),
                std::ptr::null(),
                std::ptr::null(),
                1, // SW_SHOWNORMAL
            )
        };
        // ShellExecuteW возвращает значение > 32 при успехе.
        if result as isize > 32 {
            Ok(())
        } else {
            Err(format!(
                "не удалось открыть ссылку в Telegram (ShellExecuteW вернул {})",
                result as isize
            ))
        }
    }
    #[cfg(not(windows))]
    {
        let _ = link;
        Err("открытие ссылки поддерживается только на Windows".into())
    }
}

// ---------------------------------------------------------------- tray + run

fn open_main_window(app: &AppHandle) {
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

fn tray_toggle_tg(app: &AppHandle) {
    let app_owned = app.clone();
    // запуск в фоне: команда async, из sync-контекста трея
    tauri::async_runtime::spawn(async move {
        let st = app_owned.state::<AppState>();
        let enabled = !*st.tg_running.lock().unwrap();
        if enabled {
            if let Err(e) = tg_start_impl(&st).await {
                st.push_log(format!("[tg] трей: ошибка запуска: {e}"));
            }
        } else {
            let _ = tg_stop_impl(&st).await;
        }
    });
}

fn tray_toggle_zapret(app: &AppHandle) {
    let app_owned = app.clone();
    tauri::async_runtime::spawn(async move {
        let st = app_owned.state::<AppState>();
        let _op = st.zapret_op_lock.lock().await;
        let res = tokio::task::spawn_blocking(|| -> Result<(), String> {
            let status = zapret_status_impl();
            let action = if status.service_state == "running" {
                "stop"
            } else {
                "start"
            };
            let ok = hidden(Command::new("sc"))
                .args([action, SERVICE_NAME])
                .status()
                .map(|s| s.success())
                .unwrap_or(false);
            if ok {
                Ok(())
            } else {
                Err(format!("sc {action} failed"))
            }
        })
        .await
        .unwrap_or_else(|e| Err(e.to_string()));
        if let Err(e) = res {
            st.push_log(format!("[zapret] трей: {e}"));
        }
    });
}

fn tray_copy_link(app: &AppHandle) {
    let link = {
        let st = app.state::<AppState>();
        let cfg = st.config.lock().unwrap();
        tg_link_for(&cfg.tg)
    };
    #[cfg(windows)]
    tauri::async_runtime::spawn(async move {
        let _ = tokio::task::spawn_blocking(move || {
            hidden(Command::new("powershell"))
                .args(["-NoProfile", "-Command", "Set-Clipboard -Value $env:NODUS_LINK"])
                .env("NODUS_LINK", link)
                .status()
        })
        .await;
    });
    #[cfg(not(windows))]
    {
        let _ = link;
    }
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
    state.push_log("[app] NODUS запущен".into());

    tauri::Builder::default()
        .manage(state)
        .invoke_handler(tauri::generate_handler![
            get_dashboard,
            tg_get_link,
            tg_set_enabled,
            tg_get_stats,
            tg_generate_secret,
            tg_update_config,
            zapret_status,
            zapret_apply,
            zapret_remove_service,
            zapret_start_service,
            zapret_stop_service,
            zapret_set_options,
            update_app_settings,
            zapret_check_update,
            zapret_apply_update,
            zapret_rollback,
            zapret_component_info,
            zapret_update_ipset,
            zapret_check_hosts,
            get_diagnostics,
            get_strategies,
            set_autostart,
            get_logs,
            export_logs,
            open_tg_link,
            open_zapret_dir,
            restart_app,
            app_update_check,
            app_update_install
        ])
        .setup(|app| {
            #[cfg(windows)]
            {
                zapret::store::cleanup_staging(&zapret::store::root_dir());
                if let Err(e) = provision_zapret_assets() {
                    let st = app.state::<AppState>();
                    st.push_log(format!("[zapret] ассеты не скопированы: {e}"));
                }
            }

            // лог-файл в app_log_dir
            if let Ok(dir) = app.path().app_log_dir() {
                let _ = std::fs::create_dir_all(&dir);
                *LOG_FILE.lock().unwrap() = Some(dir.join("nodus.log"));
            }

            // конфиг
            if let Ok(dir) = app.path().app_config_dir() {
                let path = dir.join("config.json");
                let (mut cfg, can_overwrite) = AppConfig::load_or_backup(&path);
                if cfg.platform.is_none() {
                    cfg.platform = Some(current_os().to_string());
                }
                let st = app.state::<AppState>();
                *st.config_path.lock().unwrap() = Some(path.clone());
                *st.config.lock().unwrap() = cfg.clone();
                if can_overwrite {
                    let _ = cfg.save_to(&path);
                } else {
                    // Битый config.json уже сохранён в резервную копию;
                    // не затираем оригинал дефолтами до действий пользователя.
                    st.push_log("[config] повреждённый config.json сохранён в резервную копию".into());
                }
            }

            // фоновая проверка обновлений zapret (не чаще раза в 24 ч)
            let app_handle = app.handle().clone();
            tauri::async_runtime::spawn(async move {
                let st = app_handle.state::<AppState>();
                let (enabled, last, mode) = {
                    let c = st.config.lock().unwrap();
                    (c.zapret_check_on_start, c.zapret_last_checked_at.clone(), zapret::channel::SourceMode::parse(&c.zapret_update_source))
                };
                if !enabled {
                    return;
                }
                let now = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_secs())
                    .unwrap_or(0);
                let last_secs = last
                    .as_deref()
                    .and_then(|s| s.strip_prefix("unix:"))
                    .and_then(|x| x.parse::<u64>().ok())
                    .unwrap_or(0);
                if now.saturating_sub(last_secs) < 24 * 3600 {
                    return;
                }
                let app_version = env!("CARGO_PKG_VERSION").to_string();
                let res = zapret::update::check(mode, &app_version).await;
                {
                    let mut c = st.config.lock().unwrap();
                    c.zapret_last_checked_at = Some(res.checked_at.clone());
                }
                st.save();
                if res.update_available {
                    if let Some(av) = &res.available_version {
                        st.push_log(format!("[zapret] доступно обновление: {av}"));
                    }
                }
                if let Some(r) = &res.reason {
                    st.push_log(format!("[zapret] проверка обновлений: {r}"));
                }
            });

            // трей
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
                .icon(app.default_window_icon().cloned().unwrap())
                .menu(&menu)
                .show_menu_on_left_click(false)
                .on_menu_event(|app, event| match event.id.as_ref() {
                    "quit" => {
                        QUITTING.store(true, Ordering::Relaxed);
                        app.exit(0);
                    }
                    "open" => open_main_window(app),
                    "tg_toggle" => tray_toggle_tg(app),
                    "zapret_toggle" => tray_toggle_zapret(app),
                    "tg_copy" => tray_copy_link(app),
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

            // автозапуск сервисов при старте
            let st = app.state::<AppState>();
            let (tg_on, zapret_on) = {
                let c = st.config.lock().unwrap();
                (c.tg_enabled_on_start, c.zapret_enabled_on_start)
            };
            if tg_on {
                let app_owned = app.handle().clone();
                tauri::async_runtime::spawn(async move {
                    let st = app_owned.state::<AppState>();
                    if let Err(e) = tg_start_impl(&st).await {
                        st.push_log(format!("[tg] старт: {e}"));
                    }
                });
            }
            if zapret_on {
                let app_owned = app.handle().clone();
                tauri::async_runtime::spawn(async move {
                    let st = app_owned.state::<AppState>();
                    let _op = st.zapret_op_lock.lock().await;
                    let _ = tokio::task::spawn_blocking(|| {
                        if zapret_status_impl().service_state == "stopped" {
                            let _ = hidden(Command::new("sc"))
                                .args(["start", SERVICE_NAME])
                                .status();
                        }
                    })
                    .await;
                });
            }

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
        .run(|app_handle, event| match event {
            tauri::RunEvent::ExitRequested { api, .. } => {
                if !QUITTING.load(Ordering::Relaxed) {
                    api.prevent_exit();
                }
            }
            tauri::RunEvent::Exit => {
                let state = app_handle.state::<AppState>();
                let stop = state.config.lock().unwrap().stop_zapret_on_exit;
                if stop {
                    #[cfg(windows)]
                    {
                        let _ = hidden(Command::new("sc")).args(["stop", SERVICE_NAME]).status();
                    }
                }
                let taken = { state.tg_handle.lock().unwrap().take() };
                if let Some(mut handle) = taken {
                    tg_core::server::stop_handle(&mut handle);
                }
            }
            _ => {}
        });
}

#[cfg(test)]
mod log_rotation_tests {
    use super::rotate_log_if_needed;
    use std::fs;

    #[test]
    fn rotates_when_over_limit() {
        let dir = std::env::temp_dir().join("nodus-logrot-test");
        let _ = fs::create_dir_all(&dir);
        let path = dir.join("nodus.log");
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(dir.join("nodus.log.1"));
        // write > 100 bytes
        fs::write(&path, vec![b'x'; 200]).unwrap();
        rotate_log_if_needed(&path, 100);
        assert!(!path.exists());
        assert!(dir.join("nodus.log.1").exists());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn no_rotate_under_limit() {
        let dir = std::env::temp_dir().join("nodus-logrot-test2");
        let _ = fs::create_dir_all(&dir);
        let path = dir.join("nodus.log");
        let _ = fs::remove_file(&path);
        fs::write(&path, b"small").unwrap();
        rotate_log_if_needed(&path, 100);
        assert!(path.exists());
        assert!(!dir.join("nodus.log.1").exists());
        let _ = fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod config_tests {
    use super::AppConfig;
    use std::fs;

    fn tmp_dir(name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("nodus-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn corrupt_config_is_backed_up_and_not_overwritten() {
        let dir = tmp_dir("cfg-corrupt");
        let path = dir.join("config.json");
        fs::write(&path, "{not valid json").unwrap();
        let (cfg, can_overwrite) = AppConfig::load_or_backup(&path);
        assert!(!can_overwrite);
        assert_eq!(cfg.tg.port, AppConfig::default().tg.port);
        // оригинал не затёрт дефолтами
        assert_eq!(fs::read_to_string(&path).unwrap(), "{not valid json");
        let backup = fs::read_dir(&dir)
            .unwrap()
            .flatten()
            .find(|e| e.file_name().to_string_lossy().contains(".corrupt-"));
        assert!(backup.is_some(), "corrupt config must be backed up");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn missing_config_is_defaults_and_writable() {
        let dir = tmp_dir("cfg-missing");
        let path = dir.join("config.json");
        let (cfg, can_overwrite) = AppConfig::load_or_backup(&path);
        assert!(can_overwrite);
        assert_eq!(cfg.tg.port, AppConfig::default().tg.port);
        assert!(!path.exists());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn valid_config_roundtrips() {
        let dir = tmp_dir("cfg-valid");
        let path = dir.join("config.json");
        let mut cfg = AppConfig::default();
        cfg.tg.port = 12345;
        cfg.save_to(&path).unwrap();
        let (loaded, can_overwrite) = AppConfig::load_or_backup(&path);
        assert!(can_overwrite);
        assert_eq!(loaded.tg.port, 12345);
        let _ = fs::remove_dir_all(&dir);
    }
}
