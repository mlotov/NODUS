//! Версионное хранилище компонента zapret (раздел 5 брифа).
//!
//! `%ProgramData%\NODUS\zapret\`
//!   current.json / previous.json — указатели
//!   versions\<ver>-<hash8>\       — версионные каталоги
//!   user-lists\                   — vault пользовательских списков
//!   staging\                      — временные загрузки

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Pointer {
    pub version: String,
    pub dir: String,
    #[serde(default)]
    pub sha256: String,
    #[serde(default)]
    pub installed_at: String,
    #[serde(default)]
    pub source: String,
}

impl Pointer {
    pub fn version_dir(&self, root: &Path) -> PathBuf {
        root.join(&self.dir)
    }
}

pub fn root_dir() -> PathBuf {
    PathBuf::from(std::env::var("ProgramData").unwrap_or_else(|_| "C:\\ProgramData".into()))
        .join("NODUS")
        .join("zapret")
}

pub fn read_pointer(root: &Path, name: &str) -> Option<Pointer> {
    let text = std::fs::read_to_string(root.join(name)).ok()?;
    serde_json::from_str(&text).ok()
}

pub fn write_pointer(root: &Path, name: &str, p: &Pointer) -> Result<(), String> {
    let tmp = root.join(format!("{name}.tmp"));
    let text = serde_json::to_string_pretty(p).map_err(|e| e.to_string())?;
    std::fs::write(&tmp, text).map_err(|e| e.to_string())?;
    std::fs::rename(&tmp, root.join(name)).map_err(|e| e.to_string())
}

pub fn current(root: &Path) -> Option<Pointer> {
    read_pointer(root, "current.json")
}

pub fn previous(root: &Path) -> Option<Pointer> {
    read_pointer(root, "previous.json")
}

/// Каталог версии: `versions/<version>-<hash8>`.
pub fn version_dir_name(version: &str, sha256: &str) -> String {
    let hash8: String = sha256.chars().take(8).collect();
    format!("versions/{version}-{hash8}")
}

/// Перенести пользовательские списки из старого каталога в vault, затем в новый.
pub fn migrate_user_lists(root: &Path, old_dir: &Path, new_dir: &Path) -> Result<(), String> {
    let vault = root.join("user-lists");
    std::fs::create_dir_all(&vault).map_err(|e| e.to_string())?;

    for name in [
        "list-general-user.txt",
        "list-exclude-user.txt",
        "ipset-exclude-user.txt",
    ] {
        let old = old_dir.join("lists").join(name);
        let vaulted = vault.join(name);
        if old.exists() && !vaulted.exists() {
            let _ = std::fs::copy(&old, &vaulted);
        }
        let dst = new_dir.join("lists").join(name);
        if vaulted.exists() {
            let _ = std::fs::copy(&vaulted, &dst);
        }
    }
    Ok(())
}

/// Удалить версии сверх current+previous (best-effort).
pub fn cleanup_versions(root: &Path) {
    let keep: Vec<String> = [current(root), previous(root)]
        .into_iter()
        .flatten()
        .map(|p| p.dir)
        .collect();
    let versions = root.join("versions");
    let Ok(rd) = std::fs::read_dir(&versions) else {
        return;
    };
    for entry in rd.flatten() {
        let name = entry.file_name().to_string_lossy().to_string();
        let rel = format!("versions/{name}");
        if !keep.contains(&rel) && !name.starts_with("failed-") {
            let _ = std::fs::remove_dir_all(entry.path());
        }
    }
}

/// Применить режим ipset к каталогу версии (семантика :ipset_switch).
pub fn apply_ipset_mode(version_dir: &Path, mode: &str) -> Result<(), String> {
    let lists = version_dir.join("lists");
    let list_file = lists.join("ipset-all.txt");
    let backup = lists.join("ipset-all.txt.backup");
    match mode {
        "none" => {
            if list_file.exists() && !backup.exists() {
                std::fs::rename(&list_file, &backup).map_err(|e| e.to_string())?;
            }
            std::fs::write(&list_file, "203.0.113.113/32\n").map_err(|e| e.to_string())?;
        }
        "any" => {
            std::fs::write(&list_file, "").map_err(|e| e.to_string())?;
        }
        "loaded" => {
            if backup.exists() {
                let _ = std::fs::remove_file(&list_file);
                std::fs::rename(&backup, &list_file).map_err(|e| e.to_string())?;
            }
        }
        _ => return Err(format!("invalid ipset mode: {mode}")),
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn version_dir_naming() {
        assert_eq!(
            version_dir_name("2.0.0", "d684dd566ff286a4"),
            "versions/2.0.0-d684dd56"
        );
    }

    #[test]
    fn pointer_roundtrip() {
        let tmp = std::env::temp_dir().join(format!("nodus-store-test-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&tmp);
        let p = Pointer {
            version: "2.0.0".into(),
            dir: "versions/2.0.0-d684dd56".into(),
            sha256: "d684dd56".into(),
            installed_at: "2026-12-26T00:00:00Z".into(),
            source: "downloaded".into(),
        };
        write_pointer(&tmp, "current.json", &p).unwrap();
        let back = current(&tmp).unwrap();
        assert_eq!(back.version, "2.0.0");
        assert_eq!(back.dir, p.dir);
        let _ = std::fs::remove_dir_all(&tmp);
    }
}
