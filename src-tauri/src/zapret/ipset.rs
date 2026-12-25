//! Лёгкое обновление IPSet-листа (раздел 7.1 брифа).

use super::store;

pub const IPSET_URL: &str =
    "https://raw.githubusercontent.com/Flowseal/zapret-discord-youtube/refs/heads/main/.service/ipset-service.txt";
pub const MIN_LINES: usize = 1000;

/// Валидация: каждая непустая строка — IPv4 или CIDR.
pub fn validate_ipset(text: &str) -> Result<usize, String> {
    let mut count = 0usize;
    for line in text.lines() {
        let l = line.trim();
        if l.is_empty() || l.starts_with('#') {
            continue;
        }
        let ip_part = l.split('/').next().unwrap_or(l);
        let is_v6 = ip_part.contains(':');
        let ip_ok = if is_v6 {
            ip_part.parse::<std::net::Ipv6Addr>().is_ok()
        } else {
            ip_part.parse::<std::net::Ipv4Addr>().is_ok()
        };
        if !ip_ok {
            return Err(format!("некорректная строка ipset: {l}"));
        }
        let max_mask: u8 = if is_v6 { 128 } else { 32 };
        if let Some(mask) = l.split('/').nth(1) {
            if mask.parse::<u8>().map(|m| m > max_mask).unwrap_or(true) {
                return Err(format!("некорректная маска: {l}"));
            }
        }
        count += 1;
    }
    if count < MIN_LINES {
        return Err(format!(
            "слишком мало строк в ipset: {count} (минимум {MIN_LINES}) — похоже на битый ответ"
        ));
    }
    Ok(count)
}

/// Скачать и применить ipset в текущую версию. Возвращает число строк.
pub async fn update_ipset() -> Result<usize, String> {
    let client = reqwest::Client::builder()
        .use_rustls_tls()
        .timeout(std::time::Duration::from_secs(30))
        .user_agent(format!("NODUS/{} zapret-updater", env!("CARGO_PKG_VERSION")))
        .build()
        .map_err(|e| e.to_string())?;
    let text = client
        .get(IPSET_URL)
        .send()
        .await
        .map_err(|e| e.to_string())?
        .text()
        .await
        .map_err(|e| e.to_string())?;
    let count = validate_ipset(&text)?;

    let root = store::root_dir();
    let dir = store::current_dir(&root);
    let lists = dir.join("lists");
    let list_file = lists.join("ipset-all.txt");
    let backup = lists.join("ipset-all.txt.backup");
    if list_file.exists() {
        let _ = std::fs::copy(&list_file, &backup);
    }
    std::fs::write(&list_file, &text).map_err(|e| e.to_string())?;
    Ok(count)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_garbage() {
        assert!(validate_ipset("not-an-ip\n").is_err());
        assert!(validate_ipset("1.2.3.4\n").is_err()); // мало строк
        assert!(validate_ipset("1.2.3.4/99\n").is_err());
    }

    #[test]
    fn accepts_valid_pool() {
        let mut s = String::new();
        for i in 0..1500 {
            s.push_str(&format!("10.{}.{}.0/24\n", i / 256, i % 256));
        }
        assert_eq!(validate_ipset(&s).unwrap(), 1500);
    }
}
