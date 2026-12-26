//! nodus-admin-helper — маленький elevated-бинарь NODUS (Windows).
//! Только allowlist подкоманд, никаких произвольных команд.

use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus};

const SERVICE_NAME: &str = "NodusZapret";
const SERVICE_DISPLAY: &str = "NODUS Zapret";
const SERVICE_DESC: &str = "Zapret DPI bypass software";
const STRATEGY_REG_VALUE: &str = "nodus-strategy";

/// SDDL: SYSTEM и администраторы — полный доступ; интерактивные пользователи
/// (IU) и службы (SU) — query/start/stop без UAC.
const SERVICE_SDDL: &str = "D:(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)(A;;CCLCSWRPWPLOCRRC;;;IU)(A;;CCLCSWRPWPLOCRRC;;;SU)";

/// Скрыть консольное окно дочернего процесса.
#[cfg(windows)]
fn hidden(cmd: &mut Command) -> &mut Command {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    cmd.creation_flags(CREATE_NO_WINDOW)
}

#[cfg(not(windows))]
fn hidden(cmd: &mut Command) -> &mut Command {
    cmd
}

fn run(cmd: &mut Command) -> ExitStatus {
    match hidden(cmd).status() {
        Ok(s) => s,
        Err(e) => {
            eprintln!("failed to run {:?}: {e}", cmd.get_program());
            std::process::exit(2);
        }
    }
}

fn run_quiet(cmd: &mut Command) -> bool {
    hidden(cmd).status().map(|s| s.success()).unwrap_or(false)
}

fn is_valid_strategy_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 80
        && id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | ' ' | '(' | ')'))
}

fn is_valid_range(range: &str) -> bool {
    if range.is_empty() || range.len() > 200 {
        return false;
    }
    for item in range.split(',') {
        let item = item.trim();
        if item.is_empty() {
            return false;
        }
        let parts: Vec<&str> = item.split('-').collect();
        if parts.len() > 2 {
            return false;
        }
        for p in &parts {
            if p.is_empty() || p.len() > 5 || !p.chars().all(|c| c.is_ascii_digit()) {
                return false;
            }
            match p.parse::<u32>() {
                Ok(v) if v >= 1 && v <= 65535 => {}
                _ => return false,
            }
        }
        if parts.len() == 2 {
            let a: u32 = parts[0].parse().unwrap_or(0);
            let b: u32 = parts[1].parse().unwrap_or(0);
            if a > b {
                return false;
            }
        }
    }
    true
}

fn is_valid_ipset_mode(mode: &str) -> bool {
    matches!(mode, "loaded" | "none" | "any")
}

fn runtime_dir() -> PathBuf {
    if let Ok(pd) = env::var("ProgramData") {
        return PathBuf::from(pd).join("NODUS").join("zapret");
    }
    env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|x| x.to_path_buf()))
        .unwrap_or_else(|| PathBuf::from("."))
}

/// Версионный каталог из `current.json` (доверенный путь внутри runtime_dir).
/// Если указателя нет — сам runtime_dir (плоская установка, как раньше).
fn current_version_dir(runtime: &Path) -> PathBuf {
    let pointer = runtime.join("current.json");
    let text = match fs::read_to_string(&pointer) {
        Ok(t) => t,
        Err(_) => return runtime.to_path_buf(),
    };
    let v: serde_json::Value = match serde_json::from_str(&text) {
        Ok(v) => v,
        Err(_) => return runtime.to_path_buf(),
    };
    let dir = match v.get("dir").and_then(|x| x.as_str()) {
        Some(d) => d,
        None => return runtime.to_path_buf(),
    };
    if dir.trim().is_empty() {
        return runtime.to_path_buf();
    }
    let p = Path::new(dir);
    if p.is_absolute() {
        return runtime.to_path_buf();
    }
    for comp in p.components() {
        match comp {
            std::path::Component::ParentDir => return runtime.to_path_buf(),
            std::path::Component::RootDir => return runtime.to_path_buf(),
            std::path::Component::Prefix(_) => return runtime.to_path_buf(),
            std::path::Component::CurDir => {}
            std::path::Component::Normal(s) => {
                let s = s.to_string_lossy();
                if s.is_empty() || s.contains(':') {
                    return runtime.to_path_buf();
                }
            }
        }
    }
    let candidate = runtime.join(p);
    if !candidate.starts_with(runtime) {
        return runtime.to_path_buf();
    }
    if candidate.join("bin").join("winws2.exe").exists() {
        candidate
    } else {
        runtime.to_path_buf()
    }
}

fn find_strategy(runtime: &Path, id: &str) -> Option<String> {
    let path = runtime.join("strategies.json");
    let text = fs::read_to_string(&path).ok()?;
    let v: serde_json::Value = serde_json::from_str(&text).ok()?;
    let arr = v.get("strategies")?.as_array()?;
    for s in arr {
        if s.get("id").and_then(|x| x.as_str()) == Some(id) {
            return s
                .get("args_template")
                .and_then(|x| x.as_str())
                .map(|x| x.to_string());
        }
    }
    None
}

/// Подстановка плейсхолдеров ровно как `:service_install` в апстриме.
fn substitute(template: &str, game_tcp: &str, game_udp: &str, ytw_mode: &str) -> String {
    let (yt_opts, yt_profile) = match ytw_mode {
        "disabled" => (String::new(), String::new()),
        "ws-fake" => (
            "--wf-tcp-empty=1 --ipcache-hostname=1 --lua-init=@\"..\\lua\\wssize-retry.lua\" --blob=gz:0x00000000".to_string(),
            "--name=GooglevideoWS --filter-tcp=443 --hostlist-domains=googlevideo.com --payload=all --lua-desync=wssize_first_retry --lua-desync=wssize_fixer:wsize=1:scale=1 --payload=tls_client_hello --lua-desync=fake:blob=gz:tcp_seq=-10000:tcp_ack=-66000:ip_id=zero:repeats=5 --lua-desync=multidisorder:pos=1,midsld:ip_id=zero --new".to_string(),
        ),
        "ws-disorder2" => (
            "--wf-tcp-empty=1 --ipcache-hostname=1 --lua-init=@\"..\\lua\\wssize-retry.lua\"".to_string(),
            "--name=GooglevideoWS --filter-tcp=443 --hostlist-domains=googlevideo.com --payload=all --lua-desync=wssize_first_retry --lua-desync=wssize_fixer:wsize=1:scale=1 --payload=tls_client_hello --lua-desync=multidisorder:pos=1,sld+2,midsld+2,endhost-3:ip_id=zero --new".to_string(),
        ),
        _ => (
            "--wf-tcp-empty=1 --ipcache-hostname=1 --lua-init=@\"..\\lua\\wssize-retry.lua\"".to_string(),
            "--name=GooglevideoWS --filter-tcp=443 --hostlist-domains=googlevideo.com --payload=all --lua-desync=wssize_first_retry --lua-desync=wssize_fixer:wsize=1:scale=1 --payload=tls_client_hello --lua-desync=multidisorder:pos=1,midsld-1:ip_id=zero --new".to_string(),
        ),
    };
    template
        .replace("{GameFilterTCP}", game_tcp)
        .replace("{GameFilterUDP}", game_udp)
        .replace("{YoutubeWSOptions}", &yt_opts)
        .replace("{YoutubeWSProfile}", &yt_profile)
}

/// Заглушка, которой подменяется список в режиме `none` (как в апстриме).
/// Должна совпадать с zapret::store::IPSET_PLACEHOLDER в приложении.
const IPSET_PLACEHOLDER: &str = "203.0.113.113/32\n";

/// Переключение ipset-файлов в рантайм-копии.
///
/// Инвариант (тот же, что в приложении): реальный список лежит в `ipset-all.txt`
/// при режиме loaded и в `ipset-all.txt.backup` при none/any. Повторные переключения
/// не затирают backup заглушкой.
fn apply_ipset_mode(runtime: &Path, mode: &str) -> Result<(), String> {
    let lists = runtime.join("lists");
    let live = lists.join("ipset-all.txt");
    let backup = lists.join("ipset-all.txt.backup");
    fs::create_dir_all(&lists).map_err(|e| e.to_string())?;
    match mode {
        "loaded" => {
            if backup.exists() {
                let real = fs::read_to_string(&backup).map_err(|e| e.to_string())?;
                fs::write(&live, real).map_err(|e| e.to_string())?;
                fs::remove_file(&backup).map_err(|e| e.to_string())?;
            } else if !live.exists() {
                return Err("no list: ipset-all.txt и backup отсутствуют".into());
            }
        }
        "none" | "any" => {
            if live.exists() {
                let cur = fs::read_to_string(&live).map_err(|e| e.to_string())?;
                let t = cur.trim();
                let disabled = t.is_empty() || t == IPSET_PLACEHOLDER.trim();
                if !disabled {
                    fs::write(&backup, cur).map_err(|e| e.to_string())?;
                }
            }
            let content = if mode == "none" { IPSET_PLACEHOLDER } else { "" };
            fs::write(&live, content).map_err(|e| e.to_string())?;
        }
        _ => return Err(format!("invalid ipset mode: {mode}")),
    }
    Ok(())
}

/// Создать пользовательские списки-заглушки, если их нет (как `:load_user_lists`).
fn ensure_user_lists(runtime: &Path) {
    let lists = runtime.join("lists");
    let _ = fs::create_dir_all(&lists);
    let ipset_exclude = lists.join("ipset-exclude-user.txt");
    if !ipset_exclude.exists() {
        let _ = fs::write(&ipset_exclude, "203.0.113.113/32\n");
    }
    let general = lists.join("list-general-user.txt");
    if !general.exists() {
        let _ = fs::write(&general, "# Never leave this file empty\ndomain.example.abc\n");
    }
    let exclude = lists.join("list-exclude-user.txt");
    if !exclude.exists() {
        let _ = fs::write(&exclude, "domain.example.abc\n");
    }
}

fn enable_tcp_timestamps() {
    let _ = run_quiet(Command::new("netsh").args([
        "interface",
        "tcp",
        "set",
        "global",
        "timestamps=enabled",
    ]));
}

/// Пересоздать службу на указанном каталоге версии.
fn install_service(
    runtime: &Path,
    strategy: &str,
    game_tcp: &str,
    game_udp: &str,
    ytw_mode: &str,
    ipset_mode: &str,
) -> i32 {
    let bin = runtime.join("bin").join("winws2.exe");
    if !bin.exists() {
        eprintln!("winws2.exe not found at {}", bin.display());
        return 3;
    }
    let template = match find_strategy(runtime, strategy) {
        Some(t) => t,
        None => {
            eprintln!("strategy not found in strategies.json: {strategy}");
            return 4;
        }
    };

    ensure_user_lists(runtime);
    if let Err(e) = apply_ipset_mode(runtime, ipset_mode) {
        eprintln!("ipset: {e}");
        return 5;
    }

    let args_str = substitute(&template, game_tcp, game_udp, ytw_mode);

    // Останавливаем и удаляем прежнюю службу.
    let _ = run_quiet(Command::new("sc").args(["stop", SERVICE_NAME]));
    let _ = run_quiet(Command::new("sc").args(["delete", SERVICE_NAME]));
    // Дожидаемся исчезновения службы (до 5 с), чтобы sc create не падал
    // с «service already exists».
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    while std::time::Instant::now() < deadline {
        let gone = Command::new("sc")
            .args(["query", SERVICE_NAME])
            .output()
            .map(|o| !o.status.success())
            .unwrap_or(true);
        if gone {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(250));
    }

    // binPath: "C:\...\bin\winws2.exe" --chdir <args>
    // ВАЖНО: winws2 принимает `--chdir[=path]` — путь только через `=`, а без
    // значения берёт EXEDIR (как в апстриме: `set "args=--chdir"`). Отдельный
    // аргумент-путь winws2 трактует как файл и падает с «bad file».
    // Кавычки внутри аргументов НЕ экранируем: winws2 разбирает командную
    // строку сам и `\"` понимает как часть пути (проверено: с `\"` — «bad file»,
    // с обычными `"` — работает). sc получает строку одним аргументом, так что
    // кавычки доходят до SCM буквально.
    let bin_path = format!("\"{}\" --chdir {}", bin.display(), args_str);

    let status = run(Command::new("sc").args([
        "create",
        SERVICE_NAME,
        "binPath=",
        &bin_path,
        "DisplayName=",
        SERVICE_DISPLAY,
        "start=",
        "auto",
    ]));
    if !status.success() {
        eprintln!("sc create failed");
        return 1;
    }

    let _ = run_quiet(Command::new("sc").args(["description", SERVICE_NAME, SERVICE_DESC]));
    let _ = run_quiet(Command::new("sc").args(["sdset", SERVICE_NAME, SERVICE_SDDL]));
    let _ = run_quiet(Command::new("reg").args([
        "add",
        &format!("HKLM\\System\\CurrentControlSet\\Services\\{SERVICE_NAME}"),
        "/v",
        STRATEGY_REG_VALUE,
        "/t",
        "REG_SZ",
        "/d",
        strategy,
        "/f",
    ]));

    enable_tcp_timestamps();

    let status = run(Command::new("sc").args(["start", SERVICE_NAME]));
    if status.success() {
        0
    } else {
        1
    }
}

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    let Some(cmd) = args.first().map(|s| s.as_str()) else {
        eprintln!("usage: nodus-admin-helper <install-service|remove-service|start-service|stop-service|enable-tcp-timestamps|set-ipset-mode> [options]");
        std::process::exit(2);
    };

    let arg_value = |name: &str| -> Option<String> {
        args.windows(2).find(|w| w[0] == name).map(|w| w[1].clone())
    };
    let has_flag = |name: &str| -> bool { args.iter().any(|a| a == name) };

    match cmd {
        "enable-tcp-timestamps" => {
            let status = run(Command::new("netsh").args([
                "interface",
                "tcp",
                "set",
                "global",
                "timestamps=enabled",
            ]));
            std::process::exit(if status.success() { 0 } else { 1 });
        }
        "set-ipset-mode" => {
            let mode = arg_value("--mode").unwrap_or_default();
            if !is_valid_ipset_mode(&mode) {
                eprintln!("invalid --mode: {mode}");
                std::process::exit(2);
            }
            let runtime = runtime_dir();
            let target = current_version_dir(&runtime);
            match apply_ipset_mode(&target, &mode) {
                Ok(()) => std::process::exit(0),
                Err(e) => {
                    eprintln!("{e}");
                    std::process::exit(1);
                }
            }
        }
        "start-service" => {
            let status = run(Command::new("sc").args(["start", SERVICE_NAME]));
            std::process::exit(if status.success() { 0 } else { 1 });
        }
        "stop-service" => {
            let status = run(Command::new("sc").args(["stop", SERVICE_NAME]));
            std::process::exit(if status.success() { 0 } else { 1 });
        }
        "remove-service" => {
            let _ = run_quiet(Command::new("sc").args(["stop", SERVICE_NAME]));
            let status = run(Command::new("sc").args(["delete", SERVICE_NAME]));
            let _ = run_quiet(Command::new("sc").args(["stop", "WinDivert"]));
            let _ = run_quiet(Command::new("sc").args(["delete", "WinDivert"]));
            std::process::exit(if status.success() { 0 } else { 1 });
        }
        "install-service" => {
            let Some(strategy) = arg_value("--strategy") else {
                eprintln!("install-service requires --strategy <id>");
                std::process::exit(2);
            };
            if !is_valid_strategy_id(&strategy) {
                eprintln!("invalid strategy id: {strategy}");
                std::process::exit(2);
            }
            let game_tcp = arg_value("--game-filter-tcp").unwrap_or_else(|| "12".into());
            let game_udp = arg_value("--game-filter-udp").unwrap_or_else(|| "12".into());
            let ytw_mode = arg_value("--youtube-ws-mode").unwrap_or_else(|| "ws-disorder".into());
            let ipset_mode = arg_value("--ipset-mode").unwrap_or_else(|| "loaded".into());

            if !is_valid_range(&game_tcp) || !is_valid_range(&game_udp) {
                eprintln!("invalid game filter range");
                std::process::exit(2);
            }
            if !matches!(
                ytw_mode.as_str(),
                "disabled" | "ws-fake" | "ws-disorder" | "ws-disorder2"
            ) {
                eprintln!("invalid youtube ws mode: {ytw_mode}");
                std::process::exit(2);
            }
            if !is_valid_ipset_mode(&ipset_mode) {
                eprintln!("invalid ipset mode: {ipset_mode}");
                std::process::exit(2);
            }

            let runtime = runtime_dir();
            // install-service по умолчанию работает от current-каталога.
            // --from-current оставлен принимаемым флагом для совместимости (no-op).
            let _ = has_flag("--from-current");
            let target = current_version_dir(&runtime);
            let code = install_service(
                &target,
                &strategy,
                &game_tcp,
                &game_udp,
                &ytw_mode,
                &ipset_mode,
            );
            std::process::exit(code);
        }
        _ => {
            eprintln!("unknown subcommand: {cmd}");
            std::process::exit(2);
        }
    }
}
