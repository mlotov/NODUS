//! Проверка hosts (раздел 7.2 брифа): только сравнение, без записи.

pub const HOSTS_URL: &str =
    "https://raw.githubusercontent.com/Flowseal/zapret-discord-youtube/refs/heads/main/.service/hosts";

#[derive(Debug, Clone, serde::Serialize)]
pub struct HostsCheck {
    pub up_to_date: bool,
    pub detail: String,
    pub system_hosts_path: String,
}

fn system_hosts_path() -> std::path::PathBuf {
    let root = std::env::var("SystemRoot").unwrap_or_else(|_| "C:\\Windows".into());
    std::path::PathBuf::from(root)
        .join("System32")
        .join("drivers")
        .join("etc")
        .join("hosts")
}

/// Сравнить системный hosts с апстримным по маркерам (первая/последняя строка).
pub async fn check_hosts() -> Result<HostsCheck, String> {
    let client = reqwest::Client::builder()
        .use_rustls_tls()
        .timeout(std::time::Duration::from_secs(20))
        .user_agent(format!("NODUS/{} zapret-updater", env!("CARGO_PKG_VERSION")))
        .build()
        .map_err(|e| e.to_string())?;
    let upstream = client
        .get(HOSTS_URL)
        .send()
        .await
        .map_err(|e| e.to_string())?
        .text()
        .await
        .map_err(|e| e.to_string())?;

    let path = system_hosts_path();
    let system = std::fs::read_to_string(&path).unwrap_or_default();

    let up_lines: Vec<&str> = upstream
        .lines()
        .map(|l| l.trim())
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .collect();
    let sys_lines: Vec<&str> = system
        .lines()
        .map(|l| l.trim())
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .collect();

    let missing = up_lines
        .iter()
        .filter(|l| !sys_lines.contains(l))
        .count();

    Ok(HostsCheck {
        up_to_date: missing == 0,
        detail: if missing == 0 {
            "hosts актуален".into()
        } else {
            format!("в системном hosts не хватает {missing} строк из апстрима")
        },
        system_hosts_path: path.to_string_lossy().to_string(),
    })
}
