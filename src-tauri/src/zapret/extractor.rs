//! Безопасная распаковка zip-архива zapret (раздел 6, шаг 5).
//!
//! Защиты: снятие единственной верхней папки, allowlist путей, запрет
//! абсолютных путей и `..` (zip-slip), запрет симлинков, капы по числу
//! записей и объёму.

use std::io::Read;
use std::path::{Component, Path, PathBuf};

pub const MAX_ENTRIES: usize = 500;
pub const MAX_TOTAL_BYTES: u64 = 50 * 1024 * 1024;

/// Разрешён ли путь внутри архива (после снятия верхней папки).
pub fn path_allowed(rel: &str) -> bool {
    let rel = rel.replace('\\', "/");
    let rel = rel.trim_start_matches("./");
    if rel.is_empty() || rel.contains("..") || rel.starts_with('/') {
        return false;
    }
    // запрет диска (C:) и двоеточий
    if rel.contains(':') {
        return false;
    }
    let parts: Vec<&str> = rel.split('/').collect();
    if parts.len() < 2 {
        // файлы в корне: только general*.bat
        return parts[0].starts_with("general") && parts[0].ends_with(".bat");
    }
    match parts[0] {
        "bin" => {
            let name = parts.last().unwrap();
            name.ends_with(".exe")
                || name.ends_with(".dll")
                || name.ends_with(".sys")
                || name.ends_with(".bin")
        }
        "lua" => parts.last().unwrap().ends_with(".lua"),
        "lists" => {
            let name = parts.last().unwrap();
            name.ends_with(".txt") || name.ends_with(".backup")
        }
        _ => false,
    }
}

/// Снять верхнюю папку архива (`zapret-discord-youtube-2.0.0/...`).
fn strip_top(rel: &str) -> Option<String> {
    let rel = rel.replace('\\', "/");
    let rel = rel.trim_start_matches("./");
    let mut parts = rel.splitn(2, '/');
    let top = parts.next()?;
    let rest = parts.next()?;
    if top.is_empty() || rest.is_empty() {
        return None;
    }
    Some(rest.to_string())
}

/// Распаковать архив в `dest`. Возвращает число распакованных файлов.
pub fn extract_zip(zip_path: &Path, dest: &Path) -> Result<usize, String> {
    let file = std::fs::File::open(zip_path).map_err(|e| e.to_string())?;
    let mut archive = zip::ZipArchive::new(file).map_err(|e| format!("битый zip: {e}"))?;

    if archive.len() > MAX_ENTRIES {
        return Err(format!("в архиве {} записей (лимит {MAX_ENTRIES})", archive.len()));
    }

    std::fs::create_dir_all(dest).map_err(|e| e.to_string())?;
    let mut total: u64 = 0;
    let mut count = 0usize;

    for i in 0..archive.len() {
        let mut entry = archive.by_index(i).map_err(|e| e.to_string())?;
        let raw_name = entry.name().to_string();
        // симлинки: unix mode 0o120000
        if let Some(mode) = entry.unix_mode() {
            if mode & 0o170000 == 0o120000 {
                return Err(format!("симлинк в архиве запрещён: {raw_name}"));
            }
        }
        if entry.is_dir() {
            continue;
        }
        let Some(rel) = strip_top(&raw_name) else {
            continue;
        };
        if !path_allowed(&rel) {
            // служебные файлы (service.bat, utils/, README) пропускаем молча,
            // но подозрительные пути — ошибка.
            if rel.contains("..") || rel.starts_with('/') || rel.contains(':') {
                return Err(format!("недопустимый путь в архиве: {raw_name}"));
            }
            continue;
        }
        let out_path = dest.join(&rel);
        // финальная проверка: путь остаётся внутри dest
        if !out_path.starts_with(dest) {
            return Err(format!("zip-slip: {raw_name}"));
        }
        // Лимит проверяется ДО аллокации: по заголовку и по реально прочитанным байтам.
        let remaining = MAX_TOTAL_BYTES - total;
        if entry.size() > remaining {
            return Err("распакованный объём больше лимита 50 МБ".into());
        }
        if let Some(parent) = out_path.parent() {
            std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
        let mut buf = Vec::with_capacity(entry.size() as usize);
        // take(remaining + 1): если прочитано больше остатка, лимит нарушен, но не более чем +1 байт
        let read = (&mut entry)
            .take(remaining + 1)
            .read_to_end(&mut buf)
            .map_err(|e| e.to_string())? as u64;
        if read > remaining {
            return Err("распакованный объём больше лимита 50 МБ".into());
        }
        total += read;
        std::fs::write(&out_path, &buf).map_err(|e| e.to_string())?;
        count += 1;
    }
    Ok(count)
}

/// Проверить, что путь не выходит за пределы корня (guard для удаления/перемещения).
pub fn ensure_inside(root: &Path, candidate: &Path) -> Result<PathBuf, String> {
    let root = root.canonicalize().map_err(|e| e.to_string())?;
    let cand = candidate.canonicalize().map_err(|e| e.to_string())?;
    if !cand.starts_with(&root) {
        return Err(format!(
            "путь вне разрешённого каталога: {}",
            candidate.display()
        ));
    }
    Ok(cand)
}

/// Нормализовать относительный путь без обращения к ФС (для новых файлов).
pub fn safe_join(root: &Path, rel: &str) -> Result<PathBuf, String> {
    // проверка до разбора Path: отклоняем drive-паттерны и '..' на любой ОС
    let norm = rel.replace('\\', "/");
    if norm.contains(':') {
        return Err(format!("недопустимый компонент пути: {rel}"));
    }
    for seg in norm.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            // пустые/текущие сегменты допустимы только как часть пути; '..' — нет
            if seg == ".." {
                return Err(format!("недопустимый компонент пути: {rel}"));
            }
        }
    }
    let p = Path::new(rel);
    for c in p.components() {
        match c {
            Component::Normal(_) => {}
            _ => return Err(format!("недопустимый компонент пути: {rel}")),
        }
    }
    Ok(root.join(p))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allowlist_paths() {
        assert!(path_allowed("bin/winws2.exe"));
        assert!(path_allowed("bin/WinDivert64.sys"));
        assert!(path_allowed("lua/blobs.lua"));
        assert!(path_allowed("lists/list-general.txt"));
        assert!(path_allowed("general.bat"));
        assert!(path_allowed("general (ALT).bat"));
        assert!(!path_allowed("service.bat"));
        assert!(!path_allowed("utils/foo.txt"));
        assert!(!path_allowed("bin/evil.txt"));
        assert!(!path_allowed("../evil.txt"));
        assert!(!path_allowed("bin/../../evil.exe"));
        assert!(!path_allowed("C:/Windows/evil.exe"));
        assert!(!path_allowed("bin/evil.exe:stream"));
    }

    #[test]
    fn strip_top_folder() {
        assert_eq!(
            strip_top("zapret-discord-youtube-2.0.0/bin/winws2.exe"),
            Some("bin/winws2.exe".into())
        );
        assert_eq!(strip_top("general.bat"), None);
    }

    #[test]
    fn safe_join_rejects_traversal() {
        let root = Path::new("C:/ProgramData/NODUS/zapret");
        assert!(safe_join(root, "versions/2.0.0-abc/bin").is_ok());
        assert!(safe_join(root, "../evil").is_err());
        assert!(safe_join(root, "C:/Windows").is_err());
    }
}
