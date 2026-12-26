//! Проверки входных значений zapret. Те же правила, что в helper (allowlist),
//! но на стороне приложения — чтобы некорректные настройки не попадали в конфиг.

/// Идентификатор стратегии: буквы, цифры, пробел, `-`, `_`, скобки (как в upstream).
pub fn is_valid_strategy_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 80
        && id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | ' ' | '(' | ')'))
}

/// Диапазоны портов для Game Filter: `1024-65535,80,443`.
pub fn is_valid_range(range: &str) -> bool {
    if range.is_empty() || range.len() > 200 {
        return false;
    }
    for item in range.split(',') {
        let item = item.trim();
        if item.is_empty() {
            return false;
        }
        let parts: Vec<&str> = item.split('-').collect();
        if parts.len() > 2 {
            return false;
        }
        let mut nums = Vec::with_capacity(2);
        for p in &parts {
            if p.is_empty() || p.len() > 5 || !p.chars().all(|c| c.is_ascii_digit()) {
                return false;
            }
            match p.parse::<u32>() {
                Ok(v) if (1..=65535).contains(&v) => nums.push(v),
                _ => return false,
            }
        }
        if nums.len() == 2 && nums[0] > nums[1] {
            return false;
        }
    }
    true
}

pub fn is_valid_ipset_mode(mode: &str) -> bool {
    matches!(mode, "loaded" | "none" | "any")
}

pub fn is_valid_youtube_ws_mode(mode: &str) -> bool {
    matches!(mode, "disabled" | "ws-fake" | "ws-disorder" | "ws-disorder2")
}

pub fn is_valid_game_filter_mode(mode: &str) -> bool {
    matches!(mode, "disabled" | "all" | "tcp" | "udp")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strategy_ids_with_spaces_are_valid() {
        assert!(is_valid_strategy_id("general (ALT)"));
        assert!(is_valid_strategy_id("general (FAKE TLS AUTO ALT2)"));
        assert!(!is_valid_strategy_id(""));
        assert!(!is_valid_strategy_id("general\"; rm -rf"));
        assert!(!is_valid_strategy_id("general’ (ALT)"));
    }

    #[test]
    fn port_ranges() {
        assert!(is_valid_range("1024-65535"));
        assert!(is_valid_range("12"));
        assert!(is_valid_range("80,443,1000-2000"));
        assert!(!is_valid_range("0"));
        assert!(!is_valid_range("65536"));
        assert!(!is_valid_range("2000-1000"));
        assert!(!is_valid_range("1-2-3"));
        assert!(!is_valid_range("80,,443"));
        assert!(!is_valid_range("-"));
        assert!(!is_valid_range("1 2"));
    }
}
