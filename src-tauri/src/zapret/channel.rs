//! Каналы получения версии zapret: `signed` (манифест NODUS) и
//! `upstream-direct` (version.txt + digest релиза GitHub).

use super::manifest::{ComponentEntry, Manifest};

pub const UPSTREAM_VERSION_URL: &str =
    "https://raw.githubusercontent.com/Flowseal/zapret-discord-youtube/main/.service/version.txt";
pub const UPSTREAM_RELEASE_URL: &str =
    "https://github.com/Flowseal/zapret-discord-youtube/releases/download";
pub const UPSTREAM_API_RELEASE_URL: &str =
    "https://api.github.com/repos/Flowseal/zapret-discord-youtube/releases/latest";

/// URL манифеста NODUS (задаётся при сборке через env NODUS_ZAPRET_MANIFEST_URL).
pub const DEFAULT_MANIFEST_URL: &str = "https://raw.githubusercontent.com/mlotov/nodus/main/zapret-manifest.json";

/// Публичный ключ Ed25519 (hex) для проверки подписи манифеста.
/// Задаётся при сборке: NODUS_ZAPRET_PUBKEY. Пустой — подпись не проверяется
/// (dev-режим, с предупреждением в логе).
pub fn manifest_pubkey() -> String {
    option_env!("NODUS_ZAPRET_PUBKEY").unwrap_or("").to_string()
}

pub fn manifest_url() -> String {
    option_env!("NODUS_ZAPRET_MANIFEST_URL")
        .unwrap_or(DEFAULT_MANIFEST_URL)
        .to_string()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SourceMode {
    Signed,
    UpstreamDirect,
}

impl SourceMode {
    pub fn parse(s: &str) -> Self {
        match s {
            "upstream-direct" => SourceMode::UpstreamDirect,
            _ => SourceMode::Signed,
        }
    }
    pub fn as_str(&self) -> &'static str {
        match self {
            SourceMode::Signed => "signed",
            SourceMode::UpstreamDirect => "upstream-direct",
        }
    }
}

fn http_client() -> Result<reqwest::Client, String> {
    reqwest::Client::builder()
        .use_rustls_tls()
        .timeout(std::time::Duration::from_secs(20))
        .user_agent(format!("NODUS/{} zapret-updater", env!("CARGO_PKG_VERSION")))
        .build()
        .map_err(|e| e.to_string())
}

/// Проверить, что URL ведёт на разрешённый хост (только HTTPS).
pub fn url_allowed(url: &str) -> bool {
    let Ok(u) = reqwest::Url::parse(url) else {
        return false;
    };
    if u.scheme() != "https" {
        return false;
    }
    let Some(host) = u.host_str() else {
        return false;
    };
    let host = host.to_lowercase();
    host == "github.com"
        || host == "raw.githubusercontent.com"
        || host == "objects.githubusercontent.com"
        || host.ends_with(".githubusercontent.com")
        || host == "api.github.com"
}

/// Загрузить манифест NODUS и (в релизе) проверить подпись.
pub async fn fetch_manifest() -> Result<Manifest, String> {
    let url = manifest_url();
    if !url_allowed(&url) {
        return Err(format!("URL манифеста не разрешён: {url}"));
    }
    let client = http_client()?;
    let resp = client.get(&url).send().await.map_err(|e| e.to_string())?;
    if !resp.status().is_success() {
        return Err(format!("манифест: HTTP {}", resp.status().as_u16()));
    }
    let bytes = resp.bytes().await.map_err(|e| e.to_string())?;

    // Подпись: отдельный файл <url>.sig (решение из брифа 4.2).
    let sig_url = format!("{url}.sig");
    let sig_text = client
        .get(&sig_url)
        .send()
        .await
        .ok()
        .and_then(|r| if r.status().is_success() { Some(r) } else { None });
    let sig_b64 = match sig_text {
        Some(r) => r.text().await.unwrap_or_default(),
        None => String::new(),
    };

    let pubkey = manifest_pubkey();
    if pubkey.is_empty() {
        return Err("подпись манифеста не настроена в этой сборке (NODUS_ZAPRET_PUBKEY пуст)".into());
    }
    if sig_b64.trim().is_empty() {
        return Err("файл подписи манифеста (.sig) отсутствует".into());
    }
    if !super::manifest::verify_signature(&bytes, &sig_b64, &pubkey) {
        return Err("подпись манифеста недействительна".into());
    }

    let text = String::from_utf8_lossy(&bytes);
    Manifest::parse(&text)
}

/// upstream-direct: версия из version.txt, SHA-256 из digest релиза GitHub.
pub async fn fetch_upstream_entry() -> Result<ComponentEntry, String> {
    let client = http_client()?;
    let ver_text = client
        .get(UPSTREAM_VERSION_URL)
        .send()
        .await
        .map_err(|e| e.to_string())?
        .text()
        .await
        .map_err(|e| e.to_string())?;
    let version = ver_text.trim().to_string();
    if version.is_empty() {
        return Err("version.txt пуст".into());
    }

    // digest ассета из GitHub API (без токена — лимит 60/час, поэтому канал экспертный).
    let api = client
        .get(UPSTREAM_API_RELEASE_URL)
        .header("Accept", "application/vnd.github+json")
        .send()
        .await
        .map_err(|e| e.to_string())?;
    if !api.status().is_success() {
        return Err(format!("GitHub API: HTTP {}", api.status().as_u16()));
    }
    let body: serde_json::Value = api.json().await.map_err(|e| e.to_string())?;
    let tag = body
        .get("tag_name")
        .and_then(|x| x.as_str())
        .unwrap_or(&version)
        .to_string();
    let assets = body
        .get("assets")
        .and_then(|x| x.as_array())
        .cloned()
        .unwrap_or_default();
    let want_name = format!("zapret-discord-youtube-{tag}.zip");
    let mut sha256 = String::new();
    let mut size = 0u64;
    for a in &assets {
        if a.get("name").and_then(|x| x.as_str()) == Some(want_name.as_str()) {
            sha256 = a
                .get("digest")
                .and_then(|x| x.as_str())
                .unwrap_or("")
                .trim_start_matches("sha256:")
                .to_string();
            size = a.get("size").and_then(|x| x.as_u64()).unwrap_or(0);
            break;
        }
    }
    if sha256.is_empty() {
        return Err("в релизе GitHub нет digest для zip — не качаем вслепую".into());
    }

    Ok(ComponentEntry {
        version: tag.clone(),
        url: format!("{UPSTREAM_RELEASE_URL}/{tag}/{want_name}"),
        sha256,
        size,
        min_nodus_version: "0.0.0".into(),
        strategies_schema: 1,
        release_notes_url: format!(
            "https://github.com/Flowseal/zapret-discord-youtube/releases/tag/{tag}"
        ),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn url_allowlist() {
        assert!(url_allowed("https://github.com/Flowseal/zapret-discord-youtube/releases/download/2.0.0/x.zip"));
        assert!(url_allowed("https://raw.githubusercontent.com/mlotov/nodus/main/zapret-manifest.json"));
        assert!(!url_allowed("http://github.com/x.zip"));
        assert!(!url_allowed("https://evil.example.com/x.zip"));
        assert!(!url_allowed("file:///C:/x.zip"));
    }
}
