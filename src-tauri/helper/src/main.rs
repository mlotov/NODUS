//! nodus-admin-helper — маленький elevated-бинарь NODUS. Только Windows:
//! на macOS привилегированные операции идут другим путём (AuthorizationServices
//! из основного процесса, см. бриф v3, раздел 6.5) — хелпер там не используется.
//!
//! Манифест сборки агента: `requireAdministrator` (см. README-STARTER).
//! Вызывается Tauri-бэкендом через ShellExecuteW `runas` — UAC один раз на действие.
//!
//! ТОЛЬКО allowlist подкоманд. Никаких произвольных shell-команд, никакого
//! приёма «сырой строки аргументов» из UI: аргументы строятся здесь из
//! strategies.json + настроек (этап 6 брифа), по семантике :service_install.

use std::process::{Command, ExitStatus};

const SERVICE_NAME: &str = "NodusZapret";

fn run(cmd: &mut Command) -> ExitStatus {
    match cmd.status() {
        Ok(s) => s,
        Err(e) => {
            eprintln!("failed to run {:?}: {e}", cmd.get_program());
            std::process::exit(2);
        }
    }
}

fn is_valid_strategy_id(id: &str) -> bool {
    // Имена файлов стратегий апстрима: "general", "general (ALT10)", "general (SIMPLE FAKE)"...
    !id.is_empty()
        && id.len() <= 80
        && id.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | ' ' | '(' | ')'))
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let Some(cmd) = args.first().map(|s| s.as_str()) else {
        eprintln!("usage: nodus-admin-helper <install-service|remove-service|enable-tcp-timestamps> [--strategy <id>]");
        std::process::exit(2);
    };

    match cmd {
        "enable-tcp-timestamps" => {
            // Как :tcp_enable в service.bat апстрима.
            let status = run(Command::new("netsh").args([
                "interface", "tcp", "set", "global", "timestamps=enabled",
            ]));
            std::process::exit(if status.success() { 0 } else { 1 });
        }
        "remove-service" => {
            let _ = run(Command::new("sc").args(["stop", SERVICE_NAME]));
            let status = run(Command::new("sc").args(["delete", SERVICE_NAME]));
            // TODO(agent): при необходимости чистить осиротевшую службу WinDivert.
            std::process::exit(if status.success() { 0 } else { 1 });
        }
        "install-service" => {
            let strategy = args
                .windows(2)
                .find(|w| w[0] == "--strategy")
                .map(|w| w[1].as_str());
            let Some(strategy) = strategy else {
                eprintln!("install-service requires --strategy <id>");
                std::process::exit(2);
            };
            if !is_valid_strategy_id(strategy) {
                eprintln!("invalid strategy id: {strategy}");
                std::process::exit(2);
            }

            // TODO(agent, этап 6): 
            // 1) Прочитать %ProgramData%\NODUS\zapret\strategies.json, найти стратегию.
            // 2) Подставить GameFilterTCP/UDP, YoutubeWSOptions/Profile из настроек
            //    (передаются бэкендом arguments-allowlist'ом значений, не строкой).
            // 3) Собрать binPath: "\"<...>\bin\winws2.exe\" --chdir .\<args>" с экранированием кавычек.
            // 4) sc stop/delete (если есть), sc create NodusZapret ... start= auto,
            //    sc description, выставить ACL (SDDL: IU=start/stop/query) для работы без UAC,
            //    netsh timestamps=enabled, sc start.
            eprintln!(
                "install-service для стратегии '{strategy}' : этап 6 ещё не реализован (стартер)"
            );
            std::process::exit(3);
        }
        _ => {
            eprintln!("unknown subcommand: {cmd}");
            std::process::exit(2);
        }
    }
}
