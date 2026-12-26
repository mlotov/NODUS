//! Конфиг прокси. Паритет с `ProxyConfig` в `proxy/config.py`
//! и дефолтами трей-версии апстрима (`utils/default_config.py`).

use rand::RngCore;
use std::collections::HashMap;

#[derive(Debug, Clone)]
pub struct ProxyConfig {
    pub host: String,
    pub port: u16,
    /// 32 hex-символа (16 байт). Генерируется один раз, хранится в конфиге приложения.
    pub secret: String,
    pub dc_redirects: HashMap<i32, String>,
    pub buffer_size: usize,
    pub pool_size: usize,
    pub fallback_cfproxy: bool,
    pub cfproxy_user_domains: Vec<String>,
    pub cfproxy_worker_domains: Vec<String>,
    pub cfproxy_h2_media: bool,
    pub disable_secure: bool,
    pub fake_tls_domain: String,
    pub proxy_protocol: bool,
    pub force_test_dc: bool,
}

impl Default for ProxyConfig {
    fn default() -> Self {
        let mut dc_redirects = HashMap::new();
        dc_redirects.insert(2, "149.154.167.220".to_string());
        dc_redirects.insert(4, "149.154.167.220".to_string());
        Self {
            host: "127.0.0.1".to_string(),
            port: 1443,
            secret: generate_secret_hex(),
            dc_redirects,
            buffer_size: 256 * 1024,
            pool_size: 4,
            fallback_cfproxy: true,
            cfproxy_user_domains: Vec::new(),
            cfproxy_worker_domains: Vec::new(),
            cfproxy_h2_media: true,
            disable_secure: false,
            fake_tls_domain: String::new(),
            proxy_protocol: false,
            force_test_dc: false,
        }
    }
}

impl ProxyConfig {
    /// Паритет с property `h2_enabled` в config.py.
    pub fn h2_enabled(&self) -> bool {
        self.cfproxy_h2_media && self.fallback_cfproxy && !self.disable_secure && !self.force_test_dc
    }

    /// Секрет как байты (из hex). None — невалидный hex/не та длина.
    pub fn secret_bytes(&self) -> Option<Vec<u8>> {
        let s = self.secret.trim();
        if s.len() != 32 {
            return None;
        }
        (0..32)
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok())
            .collect()
    }

    /// Ссылка для Telegram Desktop (как в `_run` апстрима).
    pub fn tg_link(&self) -> String {
        if self.fake_tls_domain.is_empty() {
            format!(
                "tg://proxy?server={}&port={}&secret=dd{}",
                self.host, self.port, self.secret
            )
        } else {
            let domain_hex: String = self.fake_tls_domain.bytes().map(|b| format!("{b:02x}")).collect();
            format!(
                "tg://proxy?server={}&port={}&secret=ee{}{}",
                self.host, self.port, self.secret, domain_hex
            )
        }
    }
}

/// Случайный секрет: 16 байт hex, как `os.urandom(16).hex()` в апстриме.
pub fn generate_secret_hex() -> String {
    let mut buf = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut buf);
    buf.iter().map(|b| format!("{b:02x}")).collect()
}

/// `parse_dc_ip_list`: строки вида `DC:IP`, DC — целое, IP — валидный IPv4.
pub fn parse_dc_ip_list(entries: &[String]) -> Result<HashMap<i32, String>, String> {
    let mut out = HashMap::new();
    for entry in entries {
        let Some((dc_s, ip_s)) = entry.split_once(':') else {
            return Err(format!("Invalid --dc-ip format {entry:?}, expected DC:IP"));
        };
        let dc: i32 = dc_s
            .trim()
            .parse()
            .map_err(|_| format!("Invalid --dc-ip {entry:?}"))?;
        if ip_s.trim().parse::<std::net::Ipv4Addr>().is_err() {
            return Err(format!("Invalid --dc-ip {entry:?}"));
        }
        out.insert(dc, ip_s.trim().to_string());
    }
    Ok(out)
}

/// Проверка адреса, на котором слушает локальный прокси.
///
/// Разрешены только loopback-адреса (`127.0.0.1`, `::1`, `localhost`): прокси не
/// должен быть доступен другим машинам в сети, даже если секрет известен.
pub fn validate_listen_host(host: &str) -> Result<(), String> {
    let h = host.trim();
    if h.eq_ignore_ascii_case("localhost") {
        return Ok(());
    }
    match h.parse::<std::net::IpAddr>() {
        Ok(ip) if ip.is_loopback() => Ok(()),
        Ok(_) => Err(format!(
            "адрес {h} не разрешён: прокси слушает только loopback (127.0.0.1 или ::1)"
        )),
        Err(_) => Err(format!("некорректный хост: {h:?}")),
    }
}

/// `coerce_domain_list`: строка/список → плоский дедуплицированный список доменов.
pub fn coerce_domain_list(values: &[String]) -> Vec<String> {
    let mut seen = std::collections::HashSet::new();
    let mut out = Vec::new();
    for value in values {
        for item in value.replace(',', " ").replace(';', " ").split_whitespace() {
            let item = item.trim();
            if item.is_empty() {
                continue;
            }
            if seen.insert(item.to_lowercase()) {
                out.push(item.to_string());
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn listen_host_is_loopback_only() {
        assert!(validate_listen_host("127.0.0.1").is_ok());
        assert!(validate_listen_host("::1").is_ok());
        assert!(validate_listen_host("localhost").is_ok());
        assert!(validate_listen_host("0.0.0.0").is_err());
        assert!(validate_listen_host("192.168.1.10").is_err());
        assert!(validate_listen_host("::").is_err());
        assert!(validate_listen_host("example.com").is_err());
        assert!(validate_listen_host("").is_err());
    }

    #[test]
    fn defaults_match_tray_config() {
        let c = ProxyConfig::default();
        assert_eq!(c.host, "127.0.0.1");
        assert_eq!(c.port, 1443);
        assert_eq!(c.pool_size, 4);
        assert_eq!(c.buffer_size, 256 * 1024);
        assert!(c.h2_enabled());
        assert_eq!(c.secret.len(), 32);
        assert_eq!(c.dc_redirects.get(&2).unwrap(), "149.154.167.220");
        assert_eq!(c.dc_redirects.get(&4).unwrap(), "149.154.167.220");
    }

    #[test]
    fn dc_ip_list_parsing() {
        let m = parse_dc_ip_list(&["2:149.154.167.220".into(), "4:1.2.3.4".into()]).unwrap();
        assert_eq!(m.len(), 2);
        assert!(parse_dc_ip_list(&["nope".into()]).is_err());
        assert!(parse_dc_ip_list(&["2:not-an-ip".into()]).is_err());
        assert!(parse_dc_ip_list(&["x:1.2.3.4".into()]).is_err());
    }

    #[test]
    fn tg_link_dd_and_ee() {
        let mut c = ProxyConfig::default();
        c.secret = "00112233445566778899aabbccddeeff".into();
        assert_eq!(
            c.tg_link(),
            "tg://proxy?server=127.0.0.1&port=1443&secret=dd00112233445566778899aabbccddeeff"
        );
        c.fake_tls_domain = "example.com".into();
        assert!(c.tg_link().contains(&format!("ee00112233445566778899aabbccddeeff{}", "6578616d706c652e636f6d")));
    }

    #[test]
    fn coerce_domains_dedup() {
        let v = coerce_domain_list(&["a.com, b.com; A.COM".into(), "c.com".into()]);
        assert_eq!(v, vec!["a.com", "b.com", "c.com"]);
    }
}
