//! Константы протокола. Источник правды: `tg-ws-proxy/proxy/utils.py` — не изобретать заново.

pub const HANDSHAKE_LEN: usize = 64;
pub const SKIP_LEN: usize = 8;
pub const PREKEY_LEN: usize = 32;
pub const KEY_LEN: usize = 32;
pub const IV_LEN: usize = 16;
pub const PROTO_TAG_POS: usize = 56;
pub const DC_IDX_POS: usize = 60;
pub const ZERO_64: [u8; 64] = [0; 64];

pub const PROTO_TAG_ABRIDGED: [u8; 4] = [0xEF, 0xEF, 0xEF, 0xEF];
pub const PROTO_TAG_INTERMEDIATE: [u8; 4] = [0xEE, 0xEE, 0xEE, 0xEE];
pub const PROTO_TAG_SECURE: [u8; 4] = [0xDD, 0xDD, 0xDD, 0xDD];

pub const PROTO_ABRIDGED_INT: u32 = 0xEFEF_EFEF;
pub const PROTO_INTERMEDIATE_INT: u32 = 0xEEEE_EEEE;
pub const PROTO_PADDED_INTERMEDIATE_INT: u32 = 0xDDDD_DDDD;

pub const WS_PATH: &str = "/apiws";
pub const WS_PATH_TEST: &str = "/apiws_test";

/// Первый байт не может быть 0xEF (иначе relay-init похож на abridged-заголовок).
pub const RESERVED_FIRST_BYTES: [u8; 1] = [0xEF];

#[rustfmt::skip]
pub const RESERVED_STARTS: [[u8; 4]; 8] = [
    *b"HEAD", *b"POST", *b"GET ",
    [0xEE, 0xEE, 0xEE, 0xEE], [0xDD, 0xDD, 0xDD, 0xDD],
    [0x16, 0x03, 0x01, 0x02], *b"OPTI", [0xEF, 0xEF, 0xEF, 0xEF],
];
pub const RESERVED_CONTINUE: [u8; 4] = [0; 4];

/// Как в Python: случайный блок не годится для relay-init, если он
/// начинается с зарезервированного байта/префикса или у него нулевые байты 4..8.
pub fn is_valid_relay_random(rnd: &[u8; HANDSHAKE_LEN]) -> bool {
    if RESERVED_FIRST_BYTES.contains(&rnd[0]) {
        return false;
    }
    if RESERVED_STARTS.contains(&rnd[0..4].try_into().unwrap()) {
        return false;
    }
    if rnd[4..8] == RESERVED_CONTINUE {
        return false;
    }
    true
}

/// `DC_DEFAULT_IPS` из utils.py.
pub fn dc_default_ip(dc: i32) -> Option<&'static str> {
    Some(match dc {
        1 => "149.154.175.50",
        2 => "149.154.167.51",
        3 => "149.154.175.100",
        4 => "149.154.167.91",
        5 => "149.154.171.5",
        203 => "91.105.192.100",
        _ => return None,
    })
}

/// `DC_TEST_IPS` из utils.py.
pub fn dc_test_ip(dc: i32) -> Option<&'static str> {
    Some(match dc {
        1 => "149.154.175.10",
        2 => "149.154.167.40",
        3 => "149.154.175.117",
        _ => return None,
    })
}

/// `ws_domains(dc, is_media)`: DC203 обслуживается через домен DC2.
pub fn ws_domains(dc: i32, is_media: bool) -> Vec<String> {
    let dc = if dc == 203 { 2 } else { dc };
    if is_media {
        vec![
            format!("kws{dc}-1.web.telegram.org"),
            format!("kws{dc}.web.telegram.org"),
        ]
    } else {
        vec![format!("kws{dc}.web.telegram.org")]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ws_domains_match_python() {
        assert_eq!(ws_domains(2, false), vec!["kws2.web.telegram.org"]);
        assert_eq!(
            ws_domains(4, true),
            vec!["kws4-1.web.telegram.org", "kws4.web.telegram.org"]
        );
        // DC203 маппится в DC2 (как в utils.ws_domains)
        assert_eq!(ws_domains(203, false), vec!["kws2.web.telegram.org"]);
    }

    #[test]
    fn reserved_starts_detected() {
        let mut rnd = [7u8; 64];
        assert!(is_valid_relay_random(&rnd));
        rnd[0..4].copy_from_slice(b"GET ");
        assert!(!is_valid_relay_random(&rnd));
        let mut rnd2 = [7u8; 64];
        rnd2[4..8].copy_from_slice(&[0, 0, 0, 0]);
        assert!(!is_valid_relay_random(&rnd2));
    }
}
