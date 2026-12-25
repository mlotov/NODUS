//! Cloudflare-домены из пула апстрима: декодер `_dd` и дефолтный список.
//! Источник: `proxy/config.py::_dd`, `_CFPROXY_ENC`, `_CFPROXY_DEFAULT_DOMAINS`.
//! URL обновления: /.github/cfproxy-domains.txt в репозитории tg-ws-proxy (раз в час, >=3 валидных).

pub const CFPROXY_DOMAINS_URL: &str =
    "https://raw.githubusercontent.com/Flowseal/tg-ws-proxy/main/.github/cfproxy-domains.txt";

/// Декодирование `_dd`: домен вида `xxxx.com` сдвигается назад по Цезарю
/// на число букв в имени, суффикс заменяется на `.co.uk`.
/// Не-`.com` домены возвращаются как есть.
pub fn decode_cf_domain(s: &str) -> String {
    if !s.ends_with(".com") {
        return s.to_string();
    }
    let p = &s[..s.len() - 4];
    let n = p.bytes().filter(|b| b.is_ascii_alphabetic()).count() as i32;
    let decoded: String = p
        .chars()
        .map(|c| {
            if c.is_ascii_alphabetic() {
                let base = if c > '`' { b'a' } else { b'A' } as i32;
                let v = (c as i32 - base - n).rem_euclid(26) + base;
                char::from_u32(v as u32).unwrap_or(c)
            } else {
                c
            }
        })
        .collect();
    format!("{decoded}.co.uk")
}

/// Дефолтный пул (результат decode `_CFPROXY_ENC`, проверено Python-оригиналом).
pub const CFPROXY_DEFAULT_DOMAINS: &[&str] = &[
    "pclead.co.uk",
    "offshor.co.uk",
    "cakeisalie.co.uk",
    "noskomnadzor.co.uk",
    "lovetrue.co.uk",
    "sorokdva.co.uk",
    "pyatdesyatdva.co.uk",
    "kartoshka.co.uk",
    "sorokodin.co.uk",
    "pyatdesyatodin.co.uk",
    "notelega.co.uk",
    "ebally.co.uk",
    "nebally.co.uk",
    "havegreatday.co.uk",
    "pomogite.co.uk",
    "fixtelega.co.uk",
    "sadnews.co.uk",
    "onedaychamp.co.uk",
    "stopblocking.co.uk",
    "nothingthere.co.uk",
];

pub const CFPROXY_MIN_VALID_DOMAINS: usize = 3;

/// `_is_valid_domain` из config.py (упрощённая валидация для пула).
pub fn is_valid_domain(domain: &str) -> bool {
    if domain.is_empty() || domain.len() > 253 {
        return false;
    }
    if domain.starts_with('.') || domain.ends_with('.') {
        return false;
    }
    let labels: Vec<&str> = domain.split('.').collect();
    if labels.len() < 2 {
        return false;
    }
    for label in &labels {
        if label.is_empty() || label.len() > 63 {
            return false;
        }
        if label.starts_with('-') || label.ends_with('-') {
            return false;
        }
        if !label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-') {
            return false;
        }
    }
    let tld = labels[labels.len() - 1];
    tld.len() >= 2 && tld.chars().any(|c| c.is_ascii_alphabetic())
}

/// `_normalize_domain_pool`: lower-case, фильтр валидных, дедуп.
pub fn normalize_domain_pool(domains: &[String]) -> Vec<String> {
    let mut seen = std::collections::HashSet::new();
    let mut out = Vec::new();
    for d in domains {
        let item = d.trim().to_lowercase();
        if is_valid_domain(&item) && seen.insert(item.clone()) {
            out.push(item);
        }
    }
    out
}

/// Загрузить и декодировать список CF-доменов с GitHub (как `_fetch_cfproxy_domain_list`).
/// Возвращает нормализованный пул; пустой — если запрос не удался или доменов мало.
pub async fn fetch_cfproxy_domains() -> Vec<String> {
    let client = match reqwest::Client::builder()
        .use_rustls_tls()
        .timeout(std::time::Duration::from_secs(10))
        .build()
    {
        Ok(c) => c,
        Err(_) => return Vec::new(),
    };
    let resp = match client
        .get(CFPROXY_DOMAINS_URL)
        .header("User-Agent", "tg-ws-proxy")
        .send()
        .await
    {
        Ok(r) => r,
        Err(_) => return Vec::new(),
    };
    let text = match resp.text().await {
        Ok(t) => t,
        Err(_) => return Vec::new(),
    };
    let encoded: Vec<String> = text
        .lines()
        .map(|l| l.trim())
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(|l| l.to_string())
        .collect();
    let decoded: Vec<String> = encoded.iter().map(|d| decode_cf_domain(d)).collect();
    let pool = normalize_domain_pool(&decoded);
    if pool.len() >= CFPROXY_MIN_VALID_DOMAINS {
        pool
    } else {
        Vec::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decode_vectors_match_python() {
        // Сверено с запуском proxy.config._dd на оригинале.
        assert_eq!(decode_cf_domain("virkgj.com"), "pclead.co.uk");
        assert_eq!(decode_cf_domain("vmmzovy.com"), "offshor.co.uk");
        assert_eq!(decode_cf_domain("mkuosckvso.com"), "cakeisalie.co.uk");
        assert_eq!(decode_cf_domain("example.org"), "example.org");
    }

    #[test]
    fn default_pool_is_valid() {
        assert_eq!(CFPROXY_DEFAULT_DOMAINS.len(), 20);
        for d in CFPROXY_DEFAULT_DOMAINS {
            assert!(is_valid_domain(d), "{d}");
        }
        let pool = normalize_domain_pool(&CFPROXY_DEFAULT_DOMAINS.iter().map(|s| s.to_string()).collect::<Vec<_>>());
        assert_eq!(pool.len(), 20);
    }
}
