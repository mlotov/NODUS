//! Схема манифеста zapret и выбор доступной версии (раздел 4 брифа).

use serde::{Deserialize, Serialize};

use super::semver;

/// Одна запись компонента в манифесте.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ComponentEntry {
    pub version: String,
    pub url: String,
    pub sha256: String,
    #[serde(default)]
    pub size: u64,
    #[serde(default = "default_min_nodus")]
    pub min_nodus_version: String,
    #[serde(default = "default_schema")]
    pub strategies_schema: u32,
    #[serde(default)]
    pub release_notes_url: String,
}

fn default_min_nodus() -> String {
    "0.0.0".into()
}
fn default_schema() -> u32 {
    1
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Components {
    #[serde(default)]
    pub zapret_windows: Vec<ComponentEntry>,
    #[serde(default)]
    pub zapret_macos: Vec<ComponentEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Manifest {
    pub schema: u32,
    #[serde(default)]
    pub generated_at: String,
    #[serde(default)]
    pub components: Components,
}

impl Manifest {
    pub fn parse(text: &str) -> Result<Self, String> {
        serde_json::from_str::<Manifest>(text).map_err(|e| format!("манифест не разобран: {e}"))
    }

    /// Максимальная версия компонента, удовлетворяющая `min_nodus_version`.
    /// Возвращает (entry, причина_отказа_если_нет).
    pub fn pick_windows(&self, app_version: &str) -> Result<&ComponentEntry, String> {
        let mut best: Option<&ComponentEntry> = None;
        let mut blocked: Option<String> = None;
        for e in &self.components.zapret_windows {
            if !semver::at_least(app_version, &e.min_nodus_version) {
                blocked = Some(format!(
                    "для zapret {} нужно приложение NODUS >= {}",
                    e.version, e.min_nodus_version
                ));
                continue;
            }
            if e.strategies_schema > 1 {
                blocked = Some(format!(
                    "zapret {} требует более новый формат стратегий (schema {})",
                    e.version, e.strategies_schema
                ));
                continue;
            }
            match best {
                Some(b) if !semver::is_newer(&e.version, &b.version) => {}
                _ => best = Some(e),
            }
        }
        match best {
            Some(b) => Ok(b),
            None => Err(blocked.unwrap_or_else(|| "в манифесте нет версий zapret".into())),
        }
    }
}

/// Проверка подписи Ed25519 (base64) над байтами манифеста.
/// Публичный ключ вшивается при сборке (32 байта, hex).
pub fn verify_signature(manifest_bytes: &[u8], sig_b64: &str, pubkey_hex: &str) -> bool {
    use base64::Engine;
    use ed25519_dalek::{Signature, Verifier, VerifyingKey};

    let Ok(pk_bytes) = hex::decode(pubkey_hex) else {
        return false;
    };
    let Ok(pk_arr) = <[u8; 32]>::try_from(pk_bytes.as_slice()) else {
        return false;
    };
    let Ok(vk) = VerifyingKey::from_bytes(&pk_arr) else {
        return false;
    };
    let Ok(sig_bytes) = base64::engine::general_purpose::STANDARD.decode(sig_b64.trim()) else {
        return false;
    };
    let Ok(sig_arr) = <[u8; 64]>::try_from(sig_bytes.as_slice()) else {
        return false;
    };
    let sig = Signature::from_bytes(&sig_arr);
    vk.verify(manifest_bytes, &sig).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn manifest_json(entries: &str) -> String {
        format!(
            r#"{{"schema":1,"generated_at":"2026-12-25T20:00:00Z","components":{{"zapret_windows":[{entries}]}}}}"#
        )
    }

    #[test]
    fn picks_highest_allowed() {
        let text = manifest_json(
            r#"{"version":"1.10.4","url":"u1","sha256":"a","min_nodus_version":"0.1.0"},
               {"version":"2.0.0","url":"u2","sha256":"b","min_nodus_version":"0.1.0"}"#,
        );
        let m = Manifest::parse(&text).unwrap();
        let e = m.pick_windows("0.1.0").unwrap();
        assert_eq!(e.version, "2.0.0");
    }

    #[test]
    fn respects_min_nodus_version() {
        let text = manifest_json(
            r#"{"version":"2.0.0","url":"u2","sha256":"b","min_nodus_version":"9.0.0"}"#,
        );
        let m = Manifest::parse(&text).unwrap();
        let err = m.pick_windows("0.1.0").unwrap_err();
        assert!(err.contains("9.0.0"), "{err}");
    }

    #[test]
    fn rejects_unknown_schema() {
        let text = manifest_json(
            r#"{"version":"2.0.0","url":"u2","sha256":"b","min_nodus_version":"0.1.0","strategies_schema":2}"#,
        );
        let m = Manifest::parse(&text).unwrap();
        assert!(m.pick_windows("0.1.0").is_err());
    }

    #[test]
    fn signature_roundtrip() {
        use base64::Engine;
        use ed25519_dalek::{Signer, SigningKey};

        let sk = SigningKey::from_bytes(&[7u8; 32]);
        let pk_hex: String = sk.verifying_key().as_bytes().iter().map(|b| format!("{b:02x}")).collect();
        let msg = b"{\"schema\":1}";
        let sig = sk.sign(msg);
        let sig_b64 = base64::engine::general_purpose::STANDARD.encode(sig.to_bytes());

        assert!(verify_signature(msg, &sig_b64, &pk_hex));
        assert!(!verify_signature(b"other", &sig_b64, &pk_hex));
        assert!(!verify_signature(msg, "not-base64", &pk_hex));
        assert!(!verify_signature(msg, &sig_b64, "00"));
    }
}
