//! Скачивание архива zapret с проверкой размера и SHA-256 (раздел 6, шаги 3–4).

use std::path::Path;

use sha2::{Digest, Sha256};

use super::channel::url_allowed;

pub const MAX_ARCHIVE_BYTES: u64 = 50 * 1024 * 1024;
pub const CONNECT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);
pub const TOTAL_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(120);

/// Скачать файл в `dest`, проверить размер и SHA-256.
/// Возвращает фактический sha256 (hex).
pub async fn download_and_verify(
    url: &str,
    dest: &Path,
    expected_sha256: &str,
    expected_size: u64,
    progress: &(dyn Fn(u64, u64) + Send + Sync),
) -> Result<String, String> {
    if !url_allowed(url) {
        return Err(format!("URL не разрешён: {url}"));
    }
    // Без ожидаемого SHA-256 архив не принимаем: проверка целостности обязательна.
    if expected_sha256.trim().is_empty() {
        return Err("в манифесте нет SHA-256 для архива — загрузка отменена".into());
    }
    let client = reqwest::Client::builder()
        .use_rustls_tls()
        .connect_timeout(CONNECT_TIMEOUT)
        .timeout(TOTAL_TIMEOUT)
        .user_agent(format!("NODUS/{} zapret-updater", env!("CARGO_PKG_VERSION")))
        .build()
        .map_err(|e| e.to_string())?;

    let mut resp = client.get(url).send().await.map_err(|e| e.to_string())?;
    if !resp.status().is_success() {
        return Err(format!("скачивание: HTTP {}", resp.status().as_u16()));
    }
    let total = resp
        .content_length()
        .unwrap_or(expected_size)
        .min(MAX_ARCHIVE_BYTES);
    if expected_size > 0 && total > 0 && total != expected_size {
        return Err(format!(
            "размер не совпал: ожидалось {expected_size}, сервер отдаёт {total}"
        ));
    }

    if let Some(parent) = dest.parent() {
        std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    let mut file = std::fs::File::create(dest).map_err(|e| e.to_string())?;
    let mut hasher = Sha256::new();
    let mut got: u64 = 0;

    use std::io::Write;
    while let Some(chunk) = resp.chunk().await.map_err(|e| e.to_string())? {
        got += chunk.len() as u64;
        if got > MAX_ARCHIVE_BYTES {
            let _ = std::fs::remove_file(dest);
            return Err("архив больше лимита 50 МБ".into());
        }
        hasher.update(&chunk);
        file.write_all(&chunk).map_err(|e| e.to_string())?;
        progress(got, total.max(got));
    }
    file.flush().map_err(|e| e.to_string())?;
    drop(file);

    let actual: String = hasher.finalize().iter().map(|b| format!("{b:02x}")).collect();
    if !actual.eq_ignore_ascii_case(expected_sha256.trim()) {
        let _ = std::fs::remove_file(dest);
        return Err(format!(
            "SHA-256 не совпал: ожидалось {}, получено {actual}",
            expected_sha256
        ));
    }
    if expected_size > 0 && got != expected_size {
        let _ = std::fs::remove_file(dest);
        return Err(format!("размер не совпал: ожидалось {expected_size}, получено {got}"));
    }
    Ok(actual)
}

/// SHA-256 файла (hex).
pub fn sha256_file(path: &Path) -> Result<String, String> {
    let data = std::fs::read(path).map_err(|e| e.to_string())?;
    let mut h = Sha256::new();
    h.update(&data);
    Ok(h.finalize().iter().map(|b| format!("{b:02x}")).collect())
}
