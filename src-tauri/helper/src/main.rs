//! nodus-admin-helper — маленький elevated-бинарь NODUS (Windows).
//! Только allowlist подкоманд.

use std::env;
use std::fs;
use std::path::{Path, PathBuf};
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
    !id.is_empty()
        && id.len() <= 80
        && id.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | ' ' | '(' | ')'))
}

fn runtime_dir() -> PathBuf {
    // %ProgramData%\NODUS\zapret\ (Windows). Fallback: next to exe.
    if let Ok(pd) = env::var("ProgramData") {
        return PathBuf::from(pd).join("NODUS").join("zapret");
    }
    env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|x| x.to_path_buf()))
        .unwrap_or_else(|| PathBuf::from("."))
}

fn find_strategy(runtime: &Path, id: &str) -> Option<String> {
    let path = runtime.join("strategies.json");
    let text = fs::read_to_string(&path).ok()?;
    let v: serde_json::Value = serde_json::from_str(&text).ok()?;
    let arr = v.get("strategies")?.as_array()?;
    for s in arr {
        if s.get("id").and_then(|x| x.as_str()) == Some(id) {
            return s.get("args_template").and_then(|x| x.as_str()).map(|x| x.to_string());
        }
    }
    None
}

fn substitute(template: &str) -> String {
    // Дефолты из service.bat апстрима (Game Filter выкл, YouTube WS ws-disorder).
    let game_tcp = "12";
    let game_udp = "12";
    let yt_opts = r#"--wf-tcp-empty=1 --ipcache-hostname=1 --lua-init=@"..\lua\wssize-retry.lua""#;
    let yt_profile = "--name=GooglevideoWS --filter-tcp=443 --hostlist-domains=googlevideo.com --payload=all --lua-desync=wssize_first_retry --lua-desync=wssize_fixer:wsize=1:scale=1 --payload=tls_client_hello --lua-desync=multidisorder:pos=1,midsld-1:ip_id=zero --new";
    template
        .replace("{GameFilterTCP}", game_tcp)
        .replace("{GameFilterUDP}", game_udp)
        .replace("{YoutubeWSOptions}", yt_opts)
        .replace("{YoutubeWSProfile}", yt_profile)
}

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    let Some(cmd) = args.first().map(|s| s.as_str()) else {
        eprintln!("usage: nodus-admin-helper <install-service|remove-service|enable-tcp-timestamps> [--strategy <id>]");
        std::process::exit(2);
    };

    match cmd {
        "enable-tcp-timestamps" => {
            let status = run(Command::new("netsh").args([
                "interface", "tcp", "set", "global", "timestamps=enabled",
            ]));
            std::process::exit(if status.success() { 0 } else { 1 });
        }
        "remove-service" => {
            let _ = run(Command::new("sc").args(["stop", SERVICE_NAME]));
            let status = run(Command::new("sc").args(["delete", SERVICE_NAME]));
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

            let runtime = runtime_dir();
            let bin = runtime.join("bin").join("winws2.exe");
            let template = match find_strategy(&runtime, strategy) {
                Some(t) => t,
                None => {
                    eprintln!("strategy not found in strategies.json: {strategy}");
                    std::process::exit(4);
                }
            };
            let args_str = substitute(&template);

            // stop/delete existing
            let _ = run(Command::new("sc").args(["stop", SERVICE_NAME]));
            let _ = run(Command::new("sc").args(["delete", SERVICE_NAME]));

            // binPath: "winws2.exe" --chdir "<runtime>" <args>
            let bin_path = format!(
                "\"{}\" --chdir \"{}\" {}",
                bin.display(),
                runtime.display(),
                args_str
            );

            let status = run(Command::new("sc").args([
                "create",
                SERVICE_NAME,
                "binPath=",
                &bin_path,
                "DisplayName=",
                "NODUS Zapret",
                "start=",
                "auto",
            ]));
            if !status.success() {
                std::process::exit(1);
            }

            let _ = run(Command::new("sc").args([
                "description",
                SERVICE_NAME,
                "NODUS Zapret (winws2)",
            ]));

            // tcp timestamps
            let _ = run(Command::new("netsh").args([
                "interface", "tcp", "set", "global", "timestamps=enabled",
            ]));

            // start
            let status = run(Command::new("sc").args(["start", SERVICE_NAME]));
            std::process::exit(if status.success() { 0 } else { 1 });
        }
        _ => {
            eprintln!("unknown subcommand: {cmd}");
            std::process::exit(2);
        }
    }
}
