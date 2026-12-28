//! Оркестрация пайплайна обновления zapret (раздел 6 брифа).

use std::path::PathBuf;

use serde::Serialize;

use super::channel::{self, SourceMode};
use super::downloader;
use super::extractor;
use super::manifest::ComponentEntry;
use super::semver;
use super::store::{self, Pointer};
use super::strategies_gen;

#[derive(Debug, Clone, Serialize)]
pub struct UpdateCheck {
    pub current_version: Option<String>,
    pub available_version: Option<String>,
    pub update_available: bool,
    pub source: String,
    pub release_notes_url: String,
    pub reason: Option<String>,
    pub checked_at: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct Progress {
    pub stage: String,
    pub percent: u8,
    pub message: String,
}

fn now_iso() -> String {
    // без chrono: unix seconds → ISO-подобная строка
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    format!("unix:{secs}")
}

/// Шаг 1–2: проверить доступную версию и гейты.
pub async fn check(mode: SourceMode, app_version: &str) -> UpdateCheck {
    let current_version = store::current(&store::root_dir()).map(|p| p.version);
    let entry = match mode {
        SourceMode::Signed => match channel::fetch_manifest().await {
            Ok(m) => m.pick_windows(app_version).cloned().map_err(|e| e),
            Err(e) => Err(e),
        },
        SourceMode::UpstreamDirect => channel::fetch_upstream_entry().await,
    };
    match entry {
        Ok(e) => {
            let newer = current_version
                .as_deref()
                .map(|c| semver::is_newer(&e.version, c))
                .unwrap_or(true);
            UpdateCheck {
                current_version,
                available_version: Some(e.version),
                update_available: newer,
                source: mode.as_str().to_string(),
                release_notes_url: e.release_notes_url,
                reason: None,
                checked_at: now_iso(),
            }
        }
        Err(e) => UpdateCheck {
            current_version,
            available_version: None,
            update_available: false,
            source: mode.as_str().to_string(),
            release_notes_url: String::new(),
            reason: Some(e),
            checked_at: now_iso(),
        },
    }
}

/// Шаги 3–7: скачать, проверить, распаковать, сгенерировать стратегии, провалидировать.
/// Возвращает каталог staging с готовой версией (без подмены службы).
pub async fn stage_download(
    entry: &ComponentEntry,
    progress: &(dyn Fn(Progress) + Send + Sync),
) -> Result<(PathBuf, PathBuf), String> {
    let root = store::root_dir();
    let staging = root.join("staging").join(format!(
        "{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    ));
    std::fs::create_dir_all(&staging).map_err(|e| e.to_string())?;
    let zip_path = staging.join("download.zip");

    progress(Progress {
        stage: "download".into(),
        percent: 0,
        message: format!("Скачивание zapret {}", entry.version),
    });
    let sha = downloader::download_and_verify(
        &entry.url,
        &zip_path,
        &entry.sha256,
        entry.size,
        &|got, total| {
            let pct = if total > 0 { (got * 100 / total) as u8 } else { 0 };
            progress(Progress {
                stage: "download".into(),
                percent: pct.min(100),
                message: format!("Скачивание… {pct}%"),
            });
        },
    )
    .await?;

    progress(Progress {
        stage: "extract".into(),
        percent: 0,
        message: "Распаковка".into(),
    });
    let extracted = staging.join("extracted");
    extractor::extract_zip(&zip_path, &extracted)?;

    // Апстрим-архив не содержит *-user.txt, но шаблоны стратегий на них
    // ссылаются. Создаём заглушки до валидации (существующие правки
    // перенесутся из старой версии в install_staged).
    store::ensure_user_lists(&extracted)?;

    progress(Progress {
        stage: "strategies".into(),
        percent: 0,
        message: "Генерация стратегий".into(),
    });
    let strategies = strategies_gen::generate_from_dir(&extracted)?;
    strategies_gen::validate_placeholders(&strategies)?;
    let json = serde_json::to_string_pretty(&strategies).map_err(|e| e.to_string())?;
    std::fs::write(extracted.join("strategies.json"), json).map_err(|e| e.to_string())?;

    progress(Progress {
        stage: "validate".into(),
        percent: 0,
        message: "Проверка комплектности".into(),
    });
    validate_extracted(&extracted, &strategies)?;

    // source-info.json
    let info = serde_json::json!({
        "version": entry.version,
        "sha256": sha,
        "source": "downloaded",
        "installed_at": now_iso(),
    });
    std::fs::write(
        extracted.join("source-info.json"),
        serde_json::to_string_pretty(&info).unwrap_or_default(),
    )
    .map_err(|e| e.to_string())?;

    progress(Progress {
        stage: "done".into(),
        percent: 100,
        message: "Готово".into(),
    });
    Ok((staging, extracted))
}

/// Шаг 7: жёсткие проверки комплектности.
pub fn validate_extracted(
    dir: &std::path::Path,
    strategies: &strategies_gen::StrategiesFile,
) -> Result<(), String> {
    if strategies.strategies.is_empty() {
        return Err("нет ни одной стратегии".into());
    }
    if !strategies.strategies.iter().any(|s| s.id == "general") {
        return Err("в стратегиях нет general".into());
    }
    for f in [
        "bin/winws2.exe",
        "bin/WinDivert64.sys",
        "bin/WinDivert.dll",
        "bin/cygwin1.dll",
    ] {
        let p = dir.join(f);
        let meta = std::fs::metadata(&p).map_err(|_| format!("нет обязательного файла: {f}"))?;
        if meta.len() == 0 {
            return Err(format!("файл пустой: {f}"));
        }
    }
    // файлы, на которые ссылаются шаблоны
    for st in &strategies.strategies {
        for token in st.args_template.split_whitespace() {
            let t = token.trim_matches('"');
            if let Some(rest) = t.strip_prefix("--lua-init=@") {
                let rel = rest.trim_matches('"').trim_start_matches(".\\").replace('\\', "/");
                let rel = rel.trim_start_matches("../");
                if !dir.join(&rel).exists() {
                    return Err(format!("нет lua-файла {rel} (стратегия {})", st.id));
                }
            }
            if let Some(rest) = t.strip_prefix("--hostlist=") {
                let rel = rest.trim_matches('"').trim_start_matches("..\\").replace('\\', "/");
                if !dir.join(&rel).exists() {
                    return Err(format!("нет списка {rel} (стратегия {})", st.id));
                }
            }
            if let Some(rest) = t.strip_prefix("--ipset=") {
                let rel = rest.trim_matches('"').trim_start_matches("..\\").replace('\\', "/");
                if !dir.join(&rel).exists() {
                    return Err(format!("нет ipset {rel} (стратегия {})", st.id));
                }
            }
        }
    }
    Ok(())
}

/// Шаг 9–10: установить подготовленную версию в versions/ и переключить указатели.
pub fn install_staged(
    extracted: &std::path::Path,
    staging: &std::path::Path,
    entry: &ComponentEntry,
    sha256: &str,
    ipset_mode: &str,
) -> Result<Pointer, String> {
    let root = store::root_dir();
    let rel = store::version_dir_name(&entry.version, sha256);
    let versions_root = root.join("versions");
    std::fs::create_dir_all(&versions_root).map_err(|e| e.to_string())?;
    let target = root.join(&rel);
    // Defense-in-depth: версия из сети не должна вывести target за versions/.
    if target.parent() != Some(versions_root.as_path()) || rel.contains("..") {
        return Err(format!("небезопасный каталог версии: {rel}"));
    }
    if target.exists() {
        let _ = std::fs::remove_dir_all(&target);
    }
    // перенос в пределах тома
    if std::fs::rename(extracted, &target).is_err() {
        copy_dir(extracted, &target)?;
    }
    let _ = std::fs::remove_dir_all(staging);

    if let Some(old) = store::current(&root) {
        let old_dir = old.version_dir(&root);
        if old_dir.exists() {
            store::migrate_user_lists(&root, &old_dir, &target)?;
            store::write_pointer(&root, "previous.json", &old)?;
        }
    }
    let _ = store::apply_ipset_mode(&target, ipset_mode);

    let pointer = Pointer {
        version: entry.version.clone(),
        dir: rel,
        sha256: sha256.to_string(),
        installed_at: now_iso(),
        source: "downloaded".into(),
    };
    store::write_pointer(&root, "current.json", &pointer)?;
    Ok(pointer)
}

fn copy_dir(src: &std::path::Path, dst: &std::path::Path) -> Result<(), String> {
    std::fs::create_dir_all(dst).map_err(|e| e.to_string())?;
    for entry in std::fs::read_dir(src).map_err(|e| e.to_string())? {
        let entry = entry.map_err(|e| e.to_string())?;
        let from = entry.path();
        let to = dst.join(entry.file_name());
        if entry.file_type().map_err(|e| e.to_string())?.is_dir() {
            copy_dir(&from, &to)?;
        } else {
            std::fs::copy(&from, &to).map_err(|e| e.to_string())?;
        }
    }
    Ok(())
}

/// Откат указателей на previous.
pub fn rollback_pointers() -> Result<Option<Pointer>, String> {
    let root = store::root_dir();
    let Some(prev) = store::previous(&root) else {
        return Ok(None);
    };
    if let Some(cur) = store::current(&root) {
        store::write_pointer(&root, "previous.json", &cur)?;
    }
    store::write_pointer(&root, "current.json", &prev)?;
    Ok(Some(prev))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validate_accepts_upstream_layout_without_user_lists() {
        let dir = std::env::temp_dir().join(format!("nodus-upd-val-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        for f in [
            "bin/winws2.exe",
            "bin/WinDivert64.sys",
            "bin/WinDivert.dll",
            "bin/cygwin1.dll",
            "lua/blobs.lua",
            "lists/list-general.txt",
            "lists/ipset-all.txt",
        ] {
            let p = dir.join(f);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(&p, "x").unwrap();
        }
        let template = "--lua-init=@\"..\\lua\\blobs.lua\" --hostlist=\"..\\lists\\list-general.txt\" --hostlist=\"..\\lists\\list-general-user.txt\" --ipset=\"..\\lists\\ipset-all.txt\"";
        let strategies = strategies_gen::StrategiesFile {
            strategies: vec![
                strategies_gen::Strategy {
                    id: "general".into(),
                    file: "general.bat".into(),
                    args_template: template.into(),
                },
                strategies_gen::Strategy {
                    id: "general (ALT)".into(),
                    file: "general (ALT).bat".into(),
                    args_template: template.into(),
                },
            ],
        };
        // без user-списка валидация падает — как в ошибке обновления
        assert!(validate_extracted(&dir, &strategies).is_err());
        store::ensure_user_lists(&dir).unwrap();
        assert!(validate_extracted(&dir, &strategies).is_ok());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
