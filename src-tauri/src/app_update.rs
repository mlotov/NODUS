//! Автообновление NODUS из GitHub Releases без ключа подписи Tauri.

use std::time::Duration;

use serde::Serialize;
use serde_json::Value;

pub const REPO: &str = "mlotov/NODUS";
const RELEASE_API: &str = "https://api.github.com/repos/mlotov/NODUS/releases/latest";
const MAX_INSTALLER_BYTES: u64 = 50 * 1024 * 1024;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub struct Version(pub u32, pub u32, pub u32);

impl Version {
    pub fn parse(s: &str) -> Option<Version> {
        let mut parts = s.trim().trim_start_matches('v').split('.');
        let mut next = || {
            parts
                .next()
                .filter(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
                .and_then(|p| p.parse::<u32>().ok())
        };
        let v = Version(next()?, next()?, next()?);
        parts.next().is_none().then_some(v)
    }
}

impl std::fmt::Display for Version {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}.{}.{}", self.0, self.1, self.2)
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct Release {
    pub version: Version,
    pub notes: String,
    pub url: String,
    pub size: u64,
    pub sum: String,
}

#[derive(Clone, Debug, Serialize)]
pub struct AppUpdateInfo {
    pub version: String,
    pub notes: String,
}

fn parse_release(json: &str) -> Option<Release> {
    let v: Value = serde_json::from_str(json).ok()?;
    let text = |v: &Value, k: &str| v.get(k).and_then(Value::as_str).unwrap_or("").to_string();
    if ["draft", "prerelease"]
        .iter()
        .any(|k| v.get(*k).and_then(Value::as_bool).unwrap_or(false))
    {
        return None;
    }
    let tag = text(&v, "tag_name");
    let version = Version::parse(&tag)?;
    let file_name = format!("NODUS_{version}_x64-setup.exe");
    let file = v
        .get("assets")?
        .as_array()?
        .iter()
        .find(|a| text(a, "name") == file_name)?;
    let digest = text(file, "digest").to_lowercase();
    let sum = digest.strip_prefix("sha256:")?.to_string();
    let size = file.get("size")?.as_u64()?;
    let url = text(file, "browser_download_url");
    let api = text(file, "url");
    let page = text(&v, "html_url");
    let ours = url.starts_with(&format!("https://github.com/{REPO}/releases/download/{tag}/"))
        && api.starts_with(&format!("https://api.github.com/repos/{REPO}/releases/assets/"))
        && page.starts_with(&format!("https://github.com/{REPO}/releases/"));
    let whole = sum.len() == 64
        && sum.bytes().all(|b| b.is_ascii_hexdigit())
        && (1..=MAX_INSTALLER_BYTES).contains(&size);
    (ours && whole).then_some(Release {
        version,
        notes: text(&v, "body"),
        url,
        size,
        sum,
    })
}

fn client() -> Result<reqwest::Client, String> {
    reqwest::Client::builder()
        .use_rustls_tls()
        .connect_timeout(Duration::from_secs(10))
        .timeout(Duration::from_secs(30))
        .user_agent(format!("NODUS/{} updater", env!("CARGO_PKG_VERSION")))
        .build()
        .map_err(|e| e.to_string())
}

async fn latest() -> Result<Option<Release>, String> {
    let resp = client()?
        .get(RELEASE_API)
        .header("Accept", "application/vnd.github+json")
        .send()
        .await
        .map_err(|e| format!("GitHub API: {e}"))?;
    if !resp.status().is_success() {
        return Err(format!("GitHub API: HTTP {}", resp.status().as_u16()));
    }
    let text = resp.text().await.map_err(|e| e.to_string())?;
    let Some(release) = parse_release(&text) else {
        return Ok(None);
    };
    let own = Version::parse(env!("CARGO_PKG_VERSION")).unwrap_or_default();
    Ok((release.version > own).then_some(release))
}

pub async fn check() -> Result<Option<AppUpdateInfo>, String> {
    Ok(latest().await?.map(|r| AppUpdateInfo {
        version: r.version.to_string(),
        notes: r.notes,
    }))
}

pub async fn install() -> Result<(), String> {
    let release = latest()
        .await?
        .ok_or_else(|| "Нет доступного обновления".to_string())?;
    let dir = std::env::temp_dir().join("nodus-update");
    std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    let path = dir.join(format!("NODUS_{}_x64-setup.exe", release.version));
    let _ = std::fs::remove_file(&path);
    crate::zapret::downloader::download_and_verify(
        &release.url,
        &path,
        &release.sum,
        release.size,
        &|_, _| {},
    )
    .await?;
    launch_installer(&path)
}

#[cfg(windows)]
fn launch_installer(path: &std::path::Path) -> Result<(), String> {
    use std::ffi::{c_void, OsStr};
    use std::os::windows::ffi::OsStrExt;

    #[link(name = "shell32")]
    extern "system" {
        fn ShellExecuteW(
            hwnd: *mut c_void,
            lpOperation: *const u16,
            lpFile: *const u16,
            lpParameters: *const u16,
            lpDirectory: *const u16,
            nShowCmd: i32,
        ) -> *mut c_void;
    }

    fn wide(s: &OsStr) -> Vec<u16> {
        s.encode_wide().chain(std::iter::once(0)).collect()
    }

    let op = wide(OsStr::new("open"));
    let file = wide(path.as_os_str());
    let params = wide(OsStr::new("/S /UPDATE /R"));
    let r = unsafe {
        ShellExecuteW(
            std::ptr::null_mut(),
            op.as_ptr(),
            file.as_ptr(),
            params.as_ptr(),
            std::ptr::null(),
            5,
        )
    };
    if (r as isize) <= 32 {
        Err(format!("Не удалось запустить установщик (код {})", r as isize))
    } else {
        Ok(())
    }
}

#[cfg(not(windows))]
fn launch_installer(_path: &std::path::Path) -> Result<(), String> {
    Err("Автообновление поддерживается только в Windows".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn answer(change: impl Fn(&mut Value)) -> Option<Release> {
        let mut v = serde_json::json!({
            "tag_name": "v0.2.0",
            "draft": false,
            "prerelease": false,
            "html_url": "https://github.com/mlotov/NODUS/releases/tag/v0.2.0",
            "body": "## Что нового\n\n- Автообновление",
            "assets": [{
                "name": "NODUS_0.2.0_x64-setup.exe",
                "size": 6_043_964,
                "digest": "sha256:BA7816BF8F01CFEA414140DE5DAE2223B00361A396177A9CB410FF61F20015AD",
                "url": "https://api.github.com/repos/mlotov/NODUS/releases/assets/1",
                "browser_download_url": "https://github.com/mlotov/NODUS/releases/download/v0.2.0/NODUS_0.2.0_x64-setup.exe",
            }],
        });
        change(&mut v);
        parse_release(&v.to_string())
    }

    #[test]
    fn versions_are_strict() {
        assert_eq!(Version::parse("v0.2.10"), Some(Version(0, 2, 10)));
        assert!(Version::parse("1.0.0") > Version::parse("0.99.99"));
        for bad in ["", "v", "1.2", "1.2.3.4", "0.2.0-beta", "1.+2.3", "1.2.99999999999"] {
            assert_eq!(Version::parse(bad), None, "{bad}");
        }
        assert!(Version::parse(env!("CARGO_PKG_VERSION")).is_some());
    }

    #[test]
    fn parses_release_with_installer_digest() {
        let r = answer(|_| {}).expect("valid release");
        assert_eq!(r.version, Version(0, 2, 0));
        assert_eq!(r.size, 6_043_964);
        assert!(r.sum.starts_with("ba7816bf"));
        assert_eq!(r.url, "https://github.com/mlotov/NODUS/releases/download/v0.2.0/NODUS_0.2.0_x64-setup.exe");
        assert_eq!(r.notes, "## Что нового\n\n- Автообновление");
    }

    #[test]
    fn rejects_incomplete_or_foreign_releases() {
        assert_eq!(answer(|v| v["draft"] = true.into()), None);
        assert_eq!(answer(|v| v["prerelease"] = true.into()), None);
        assert_eq!(answer(|v| v["tag_name"] = "v0.2.0-beta".into()), None);
        assert_eq!(answer(|v| v["assets"][0]["name"] = "NODUS_0.2.0_arm64-setup.exe".into()), None);
        assert_eq!(answer(|v| v["assets"][0]["digest"] = Value::Null), None);
        assert_eq!(answer(|v| v["assets"][0]["digest"] = "sha256:12".into()), None);
        assert_eq!(answer(|v| v["assets"][0]["size"] = 0.into()), None);
        assert_eq!(answer(|v| v["assets"][0]["size"] = (1u64 << 40).into()), None);
        assert_eq!(answer(|v| v["assets"][0]["browser_download_url"] = "https://github.com/mlotov/other/releases/download/v0.2.0/NODUS_0.2.0_x64-setup.exe".into()), None);
        assert_eq!(answer(|v| v["assets"][0]["browser_download_url"] = "http://github.com/mlotov/NODUS/releases/download/v0.2.0/NODUS_0.2.0_x64-setup.exe".into()), None);
        assert_eq!(answer(|v| v["assets"][0]["url"] = "https://api.github.com/repos/mlotov/other/releases/assets/1".into()), None);
        assert_eq!(answer(|v| v["html_url"] = "https://github.com/mlotov/other/releases/tag/v0.2.0".into()), None);
        assert_eq!(parse_release(r#"{"message": "Not Found"}"#), None);
    }
}
