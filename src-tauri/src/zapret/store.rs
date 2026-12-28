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

/// Резолвит указатель `current.json` в реальный каталог версии.
/// Пустой/битый/небезопасный указатель → сам `root` (плоская bundled-раскладка).
/// Относительный путь внутри `root` принимается только если там есть `bin\winws2.exe`.
pub fn current_dir(root: &Path) -> PathBuf {
    match current(root) {
        Some(p) => resolve_pointer_dir(root, &p.dir),
        None => root.to_path_buf(),
    }
}

/// Валидация пути из указателя. Возвращает `root` при любом нарушении:
/// абсолютный путь, диск (`C:`), `..`, корневой компонент, ADS (`:` в имени),
/// выход за пределы `root`, отсутствие `bin\winws2.exe`.
pub fn resolve_pointer_dir(root: &Path, dir: &str) -> PathBuf {
    if dir.trim().is_empty() {
        return root.to_path_buf();
    }
    let p = Path::new(dir);
    if p.is_absolute() {
        return root.to_path_buf();
    }
    for comp in p.components() {
        match comp {
            std::path::Component::ParentDir => return root.to_path_buf(),
            std::path::Component::RootDir => return root.to_path_buf(),
            std::path::Component::Prefix(_) => return root.to_path_buf(),
            std::path::Component::CurDir => {}
            std::path::Component::Normal(s) => {
                let s = s.to_string_lossy();
                if s.is_empty() || s.contains(':') {
                    return root.to_path_buf();
                }
            }
        }
    }
    let joined = root.join(p);
    if !joined.starts_with(root) {
        return root.to_path_buf();
    }
    if joined.join("bin").join("winws2.exe").exists() {
        joined
    } else {
        root.to_path_buf()
    }
}

pub fn previous(root: &Path) -> Option<Pointer> {
    read_pointer(root, "previous.json")
}

/// Безопасный компонент имени версии: только `[A-Za-z0-9._-]`, без `..`.
pub fn sanitize_version(version: &str) -> String {
    let mut out = String::new();
    for ch in version.chars() {
        if !(ch.is_ascii_alphanumeric() || matches!(ch, '.' | '_' | '-')) {
            continue;
        }
        if ch == '.' && (out.is_empty() || out.ends_with('.')) {
            continue;
        }
        out.push(ch);
    }
    let out = out.trim_matches('.').to_string();
    if out.is_empty() {
        "0.0.0".into()
    } else {
        out.chars().take(64).collect()
    }
}

/// Каталог версии: `versions/<version>-<hash8>`.
pub fn version_dir_name(version: &str, sha256: &str) -> String {
    let safe = sanitize_version(version);
    let hash8: String = sha256
        .chars()
        .filter(|c| c.is_ascii_hexdigit())
        .take(8)
        .collect();
    if hash8.is_empty() {
        format!("versions/{safe}")
    } else {
        format!("versions/{safe}-{hash8}")
    }
}

/// Файлы пользовательских списков, которые переживают обновление.
pub const USER_LIST_FILES: [&str; 3] = [
    "list-general-user.txt",
    "list-exclude-user.txt",
    "ipset-exclude-user.txt",
];

/// Содержимое-заглушка для отсутствующих пользовательских списков
/// (как `:load_user_lists` в апстриме).
pub const USER_LIST_DEFAULTS: [(&str, &str); 3] = [
    ("ipset-exclude-user.txt", "203.0.113.113/32\n"),
    (
        "list-general-user.txt",
        "# Never leave this file empty\ndomain.example.abc\n",
    ),
    ("list-exclude-user.txt", "domain.example.abc\n"),
];

/// Создать отсутствующие пользовательские списки-заглушки в каталоге версии.
/// В апстрим-архиве этих файлов нет, но шаблоны стратегий на них ссылаются.
pub fn ensure_user_lists(version_dir: &Path) -> Result<(), String> {
    let lists = version_dir.join("lists");
    std::fs::create_dir_all(&lists).map_err(|e| e.to_string())?;
    for (name, content) in USER_LIST_DEFAULTS {
        let p = lists.join(name);
        if !p.exists() {
            std::fs::write(&p, content).map_err(|e| format!("{name}: {e}"))?;
        }
    }
    Ok(())
}

/// Перенести пользовательские списки в новую версию.
///
/// Источник истины — активная (старая) версия: в ней лежат последние правки.
/// Копия в vault обновляется из неё при каждом переносе, а затем кладётся в новую версию.
pub fn migrate_user_lists(root: &Path, old_dir: &Path, new_dir: &Path) -> Result<(), String> {
    let vault = root.join("user-lists");
    std::fs::create_dir_all(&vault).map_err(|e| e.to_string())?;
    let dst_lists = new_dir.join("lists");
    std::fs::create_dir_all(&dst_lists).map_err(|e| e.to_string())?;

    for name in USER_LIST_FILES {
        let old = old_dir.join("lists").join(name);
        let vaulted = vault.join(name);
        if old.exists() {
            std::fs::copy(&old, &vaulted).map_err(|e| format!("{name}: {e}"))?;
        }
        if vaulted.exists() {
            std::fs::copy(&vaulted, dst_lists.join(name)).map_err(|e| format!("{name}: {e}"))?;
        }
    }
    Ok(())
}

/// Удалить версии сверх current+previous (best-effort), включая failed-*.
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
        if !keep.contains(&rel) {
            let _ = std::fs::remove_dir_all(entry.path());
        }
    }
}

/// Снимок указателей current/previous (для транзакционного обновления/отката).
#[derive(Debug, Clone)]
pub struct PointerSnapshot {
    pub current: Option<Pointer>,
    pub previous: Option<Pointer>,
}

pub fn snapshot_pointers(root: &Path) -> PointerSnapshot {
    PointerSnapshot {
        current: current(root),
        previous: previous(root),
    }
}

/// Точное восстановление обоих указателей, включая удаление файла,
/// если в снимке было None. Запись — atomic (tmp + rename).
pub fn restore_pointers(root: &Path, snap: &PointerSnapshot) -> Result<(), String> {
    // current
    match &snap.current {
        Some(p) => write_pointer(root, "current.json", p)?,
        None => {
            let _ = std::fs::remove_file(root.join("current.json"));
        }
    }
    match &snap.previous {
        Some(p) => write_pointer(root, "previous.json", p)?,
        None => {
            let _ = std::fs::remove_file(root.join("previous.json"));
        }
    }
    Ok(())
}

/// Удалить устаревшие staging-каталоги (best-effort).
pub fn cleanup_staging(root: &Path) {
    let staging = root.join("staging");
    let Ok(rd) = std::fs::read_dir(&staging) else {
        return;
    };
    for entry in rd.flatten() {
        let _ = std::fs::remove_dir_all(entry.path());
    }
}

/// Заглушка, которой подменяется список в режиме `none` (как в апстриме).
pub const IPSET_PLACEHOLDER: &str = "203.0.113.113/32\n";

/// true, если содержимое — не реальный список (пусто или заглушка).
pub fn is_ipset_disabled_content(text: &str) -> bool {
    let t = text.trim();
    t.is_empty() || t == IPSET_PLACEHOLDER.trim()
}

/// Применить режим ipset к каталогу версии.
///
/// Инвариант: реальный список всегда лежит либо в `ipset-all.txt` (режим loaded),
/// либо в `ipset-all.txt.backup` (режимы none/any). Повторные переключения
/// не затирают backup заглушкой.
pub fn apply_ipset_mode(version_dir: &Path, mode: &str) -> Result<(), String> {
    let lists = version_dir.join("lists");
    std::fs::create_dir_all(&lists).map_err(|e| e.to_string())?;
    let live = lists.join("ipset-all.txt");
    let backup = lists.join("ipset-all.txt.backup");
    match mode {
        "loaded" => {
            if backup.exists() {
                let real = std::fs::read_to_string(&backup).map_err(|e| e.to_string())?;
                std::fs::write(&live, real).map_err(|e| e.to_string())?;
                std::fs::remove_file(&backup).map_err(|e| e.to_string())?;
            } else if !live.exists() {
                return Err("нет списка ipset: ни ipset-all.txt, ни backup".into());
            }
        }
        "none" | "any" => {
            if live.exists() {
                let cur = std::fs::read_to_string(&live).map_err(|e| e.to_string())?;
                if !is_ipset_disabled_content(&cur) {
                    std::fs::write(&backup, cur).map_err(|e| e.to_string())?;
                }
            }
            let content = if mode == "none" { IPSET_PLACEHOLDER } else { "" };
            std::fs::write(&live, content).map_err(|e| e.to_string())?;
        }
        _ => return Err(format!("invalid ipset mode: {mode}")),
    }
    Ok(())
}

/// Записать новый список ipset с учётом текущего режима (для обновления списка).
///
/// В режиме loaded новый список сразу активен. В none/any он сохраняется в backup,
/// а live-файл остаётся заглушкой/пустым, так что режим не нарушается.
pub fn write_ipset_list(version_dir: &Path, mode: &str, text: &str) -> Result<(), String> {
    let lists = version_dir.join("lists");
    std::fs::create_dir_all(&lists).map_err(|e| e.to_string())?;
    let live = lists.join("ipset-all.txt");
    let backup = lists.join("ipset-all.txt.backup");
    match mode {
        "loaded" => {
            std::fs::write(&live, text).map_err(|e| e.to_string())?;
            if backup.exists() {
                std::fs::remove_file(&backup).map_err(|e| e.to_string())?;
            }
        }
        "none" | "any" => {
            std::fs::write(&backup, text).map_err(|e| e.to_string())?;
            let content = if mode == "none" { IPSET_PLACEHOLDER } else { "" };
            std::fs::write(&live, content).map_err(|e| e.to_string())?;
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
    fn version_dir_name_rejects_traversal() {
        assert_eq!(version_dir_name("../../evil", "abcd"), "versions/evil-abcd");
        assert_eq!(version_dir_name("..\\..\\x:y", "zzzz"), "versions/xy");
        assert_eq!(version_dir_name("..", "1234"), "versions/0.0.0-1234");
        assert_eq!(version_dir_name("2.0.0", "../../bad"), "versions/2.0.0-bad");
    }

    #[test]
    fn current_dir_empty_pointer_returns_root() {
        let tmp = std::env::temp_dir().join(format!("nodus-cd-empty-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&tmp);
        let p = Pointer {
            version: "2.0.0".into(),
            dir: String::new(),
            sha256: String::new(),
            installed_at: String::new(),
            source: "bundled".into(),
        };
        write_pointer(&tmp, "current.json", &p).unwrap();
        assert_eq!(current_dir(&tmp), tmp);
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn current_dir_rejects_traversal() {
        let tmp = std::env::temp_dir().join(format!("nodus-cd-trav-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&tmp);
        for bad in ["../../evil", "C:\\Windows", "/etc", "versions/..", "versions:a"] {
            let p = Pointer {
                version: "x".into(),
                dir: bad.into(),
                sha256: String::new(),
                installed_at: String::new(),
                source: "downloaded".into(),
            };
            write_pointer(&tmp, "current.json", &p).unwrap();
            assert_eq!(current_dir(&tmp), tmp, "bad dir should fall back: {bad}");
        }
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn current_dir_resolves_version_with_bin() {
        let tmp = std::env::temp_dir().join(format!("nodus-cd-ver-{}", std::process::id()));
        let vdir = tmp.join("versions").join("2.1.0-abcd1234");
        let _ = std::fs::create_dir_all(vdir.join("bin"));
        let _ = std::fs::write(vdir.join("bin").join("winws2.exe"), b"");
        let p = Pointer {
            version: "2.1.0".into(),
            dir: "versions/2.1.0-abcd1234".into(),
            sha256: String::new(),
            installed_at: String::new(),
            source: "downloaded".into(),
        };
        write_pointer(&tmp, "current.json", &p).unwrap();
        assert_eq!(current_dir(&tmp), vdir);
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn current_dir_fallback_without_bin() {
        let tmp = std::env::temp_dir().join(format!("nodus-cd-nobin-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&tmp);
        let p = Pointer {
            version: "2.1.0".into(),
            dir: "versions/2.1.0-abcd1234".into(),
            sha256: String::new(),
            installed_at: String::new(),
            source: "downloaded".into(),
        };
        write_pointer(&tmp, "current.json", &p).unwrap();
        assert_eq!(current_dir(&tmp), tmp);
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn snapshot_restore_roundtrip() {
        let tmp = std::env::temp_dir().join(format!("nodus-snap-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&tmp);
        let cur = Pointer {
            version: "2.0.0".into(),
            dir: "versions/2.0.0-aaaa".into(),
            sha256: String::new(),
            installed_at: String::new(),
            source: "downloaded".into(),
        };
        write_pointer(&tmp, "current.json", &cur).unwrap();
        // previous = None
        let snap = snapshot_pointers(&tmp);
        assert!(snap.previous.is_none());
        // create previous
        let prev = Pointer {
            version: "1.9.0".into(),
            dir: "versions/1.9.0-bbbb".into(),
            sha256: String::new(),
            installed_at: String::new(),
            source: "downloaded".into(),
        };
        write_pointer(&tmp, "previous.json", &prev).unwrap();
        // now delete previous file to simulate None in snapshot? instead test restore to None
        let snap2 = snapshot_pointers(&tmp);
        assert!(snap2.previous.is_some());
        // remove previous file
        let _ = std::fs::remove_file(tmp.join("previous.json"));
        // restore snap2 should recreate previous
        restore_pointers(&tmp, &snap2).unwrap();
        assert_eq!(previous(&tmp).unwrap().version, "1.9.0");
        // restore snap (previous=None) should delete previous file
        restore_pointers(&tmp, &snap).unwrap();
        assert!(previous(&tmp).is_none());
        assert_eq!(current(&tmp).unwrap().version, "2.0.0");
        let _ = std::fs::remove_dir_all(&tmp);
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

    fn tmp_root(name: &str) -> std::path::PathBuf {
        let p = std::env::temp_dir().join(format!("nodus-store-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).unwrap();
        p
    }

    fn put(p: &Path, text: &str) {
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, text).unwrap();
    }

    #[test]
    fn ensure_user_lists_creates_missing_only() {
        let root = tmp_root("ensure-user-lists");
        put(&root.join("lists/list-general-user.txt"), "mine.example\n");
        ensure_user_lists(&root).unwrap();
        for (name, _) in USER_LIST_DEFAULTS {
            assert!(root.join("lists").join(name).exists(), "{name}");
        }
        assert_eq!(
            std::fs::read_to_string(root.join("lists/list-general-user.txt")).unwrap(),
            "mine.example\n"
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn user_lists_survive_second_update() {
        let root = tmp_root("userlists");
        let (v1, v2, v3) = (root.join("versions/v1"), root.join("versions/v2"), root.join("versions/v3"));
        for d in [&v2, &v3] {
            std::fs::create_dir_all(d.join("lists")).unwrap();
        }
        put(&v1.join("lists/list-general-user.txt"), "A-first\n");
        migrate_user_lists(&root, &v1, &v2).unwrap();
        // правка в активной версии после первого обновления
        put(&v2.join("lists/list-general-user.txt"), "B-edited-later\n");
        migrate_user_lists(&root, &v2, &v3).unwrap();
        let got = std::fs::read_to_string(v3.join("lists/list-general-user.txt")).unwrap();
        assert_eq!(got, "B-edited-later\n");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn ipset_update_survives_mode_toggle() {
        let root = tmp_root("ipset-toggle");
        let d = root.join("versions/v1");
        put(&d.join("lists/ipset-all.txt"), "L1\n");
        // обновление списка в режиме loaded
        write_ipset_list(&d, "loaded", "L2\n").unwrap();
        apply_ipset_mode(&d, "none").unwrap();
        apply_ipset_mode(&d, "loaded").unwrap();
        let got = std::fs::read_to_string(d.join("lists/ipset-all.txt")).unwrap();
        assert_eq!(got, "L2\n");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn ipset_update_while_disabled_keeps_mode_and_list() {
        let root = tmp_root("ipset-none");
        let d = root.join("versions/v1");
        put(&d.join("lists/ipset-all.txt"), "L1\n");
        apply_ipset_mode(&d, "none").unwrap();
        // обновление в режиме none не должно включить список и не должно затереть backup заглушкой
        write_ipset_list(&d, "none", "L2\n").unwrap();
        let live = std::fs::read_to_string(d.join("lists/ipset-all.txt")).unwrap();
        assert_eq!(live, IPSET_PLACEHOLDER);
        apply_ipset_mode(&d, "none").unwrap(); // повторное «none» — без порчи backup
        apply_ipset_mode(&d, "loaded").unwrap();
        let got = std::fs::read_to_string(d.join("lists/ipset-all.txt")).unwrap();
        assert_eq!(got, "L2\n");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn ipset_any_mode_roundtrip() {
        let root = tmp_root("ipset-any");
        let d = root.join("versions/v1");
        put(&d.join("lists/ipset-all.txt"), "L1\n");
        apply_ipset_mode(&d, "any").unwrap();
        assert_eq!(std::fs::read_to_string(d.join("lists/ipset-all.txt")).unwrap(), "");
        apply_ipset_mode(&d, "loaded").unwrap();
        assert_eq!(std::fs::read_to_string(d.join("lists/ipset-all.txt")).unwrap(), "L1\n");
        let _ = std::fs::remove_dir_all(&root);
    }
}
