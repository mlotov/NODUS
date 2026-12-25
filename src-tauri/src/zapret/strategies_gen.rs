//! Генерация `strategies.json` из `general*.bat` (порт scripts/extract_strategies.py).
//! Тот же алгоритм: захват после `winws2.exe`, снятие кавычки, продолжения `^`,
//! пропуск пустых строк, замены `%BIN%`/`%LISTS%`/`%LUA%` и плейсхолдеры.

use std::path::Path;

pub const KNOWN_PLACEHOLDERS: [&str; 4] = [
    "{GameFilterTCP}",
    "{GameFilterUDP}",
    "{YoutubeWSOptions}",
    "{YoutubeWSProfile}",
];

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct Strategy {
    pub id: String,
    pub file: String,
    pub args_template: String,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct StrategiesFile {
    pub strategies: Vec<Strategy>,
}

/// Разобрать один .bat → шаблон аргументов (или None, если строки winws2 нет).
pub fn parse_bat(text: &str) -> Option<String> {
    let mut args: Option<String> = None;
    let mut capture = 0u8;

    for raw in text.lines() {
        let mut line = raw.trim_end_matches('\r').to_string();
        if capture == 0 {
            let low = line.trim_start().to_lowercase();
            if low.starts_with("start ") && low.contains("winws2.exe") {
                let idx = low.find("winws2.exe")? + "winws2.exe".len();
                line = line[idx..].to_string();
                // в апстриме `start ... "%BIN%winws2.exe" ...` — снимаем закрывающую кавычку
                if line.starts_with('"') {
                    line = line[1..].to_string();
                }
                capture = 1;
            } else {
                continue;
            }
        }
        if capture == 1 {
            if line.trim().is_empty() {
                continue;
            }
            if line.ends_with('^') {
                line.pop();
            } else {
                capture = 2;
            }
            let mut l = line.trim().to_string();
            l = l.replace("%BIN%", ".\\");
            l = l.replace("%LISTS%", "..\\lists\\");
            l = l.replace("%LUA%", "..\\lua\\");
            l = l.replace("%GameFilterTCP%", "{GameFilterTCP}");
            l = l.replace("%GameFilterUDP%", "{GameFilterUDP}");
            l = l.replace("%YoutubeWSOptions%", "{YoutubeWSOptions}");
            l = l.replace("%YoutubeWSProfile%", "{YoutubeWSProfile}");
            args = Some(match args {
                Some(a) => format!("{a} {l}"),
                None => l,
            });
        }
        if capture == 2 {
            break;
        }
    }
    let a = args?;
    let normalized = a.split_whitespace().collect::<Vec<_>>().join(" ");
    Some(normalized)
}

/// Сгенерировать strategies.json по каталогу с general*.bat.
pub fn generate_from_dir(dir: &Path) -> Result<StrategiesFile, String> {
    let mut files: Vec<_> = std::fs::read_dir(dir)
        .map_err(|e| e.to_string())?
        .filter_map(|e| e.ok())
        .map(|e| e.path())
        .filter(|p| {
            p.extension().and_then(|x| x.to_str()) == Some("bat")
                && p.file_name()
                    .and_then(|x| x.to_str())
                    .map(|n| n.starts_with("general"))
                    .unwrap_or(false)
        })
        .collect();
    files.sort();

    let mut strategies = Vec::new();
    for path in files {
        let text = std::fs::read_to_string(&path).map_err(|e| e.to_string())?;
        if let Some(template) = parse_bat(&text) {
            let file = path.file_name().unwrap().to_string_lossy().to_string();
            let id = path.file_stem().unwrap().to_string_lossy().to_string();
            strategies.push(Strategy {
                id,
                file,
                args_template: template,
            });
        }
    }
    if strategies.is_empty() {
        return Err("не найдено ни одной general*.bat стратегии".into());
    }
    Ok(StrategiesFile { strategies })
}

/// Проверить, что все плейсхолдеры в шаблонах — из известного набора.
pub fn validate_placeholders(s: &StrategiesFile) -> Result<(), String> {
    for st in &s.strategies {
        let mut rest = st.args_template.as_str();
        while let Some(start) = rest.find('{') {
            let after = &rest[start..];
            let Some(end) = after.find('}') else {
                return Err(format!("незакрытый плейсхолдер в {}", st.id));
            };
            let token = &after[..=end];
            if !KNOWN_PLACEHOLDERS.contains(&token) {
                return Err(format!("неизвестный плейсхолдер {token} в {}", st.id));
            }
            rest = &after[end + 1..];
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const BAT: &str = r#"@echo off
cd /d "%~dp0"
set "BIN=%~dp0bin\"
set "LISTS=%~dp0lists\"
set "LUA=%~dp0lua\"
cd /d %BIN%

start "zapret: %~n0" /min "%BIN%winws2.exe" --wf-tcp-out=80,443,%GameFilterTCP% %YoutubeWSOptions% ^

--lua-init=@"%LUA%blobs.lua" ^

--hostlist="%LISTS%list-general.txt" ^
--template=i
goto end
"#;

    #[test]
    fn parses_bat_like_python() {
        let t = parse_bat(BAT).unwrap();
        assert!(t.starts_with("--wf-tcp-out=80,443,{GameFilterTCP} {YoutubeWSOptions}"), "{t}");
        assert!(t.contains("--lua-init=@\"..\\lua\\blobs.lua\""), "{t}");
        assert!(t.contains("--hostlist=\"..\\lists\\list-general.txt\""), "{t}");
        assert!(t.contains("--template=i"), "{t}");
        assert!(!t.starts_with('"'), "кавычка после winws2.exe должна быть снята");
    }

    #[test]
    fn placeholders_validation() {
        let ok = StrategiesFile {
            strategies: vec![Strategy {
                id: "general".into(),
                file: "general.bat".into(),
                args_template: "--x={GameFilterTCP}".into(),
            }],
        };
        assert!(validate_placeholders(&ok).is_ok());
        let bad = StrategiesFile {
            strategies: vec![Strategy {
                id: "general".into(),
                file: "general.bat".into(),
                args_template: "--x={UnknownThing}".into(),
            }],
        };
        assert!(validate_placeholders(&bad).is_err());
    }
}
