//! Fake TLS: обфускация MTProto под TLS-записи (упрощённый каркас).
//! Константы и утилиты для упаковки/распаковки TLS-записей application data.

pub const TLS_RECORD_HANDSHAKE: u8 = 0x16;
pub const TLS_RECORD_CCS: u8 = 0x14;
pub const TLS_RECORD_APPDATA: u8 = 0x17;

pub const TLS_VERSION_12: [u8; 2] = [0x03, 0x03];
pub const TLS_VERSION_13: [u8; 2] = [0x03, 0x04];

/// Упаковать данные в TLS-запись application data (макс. 16384 байт за запись).
pub fn wrap_app_data(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len() + 5);
    let mut off = 0;
    while off < data.len() {
        let chunk = &data[off..(off + 16384).min(data.len())];
        out.push(TLS_RECORD_APPDATA);
        out.extend_from_slice(&TLS_VERSION_12);
        out.extend_from_slice(&(chunk.len() as u16).to_be_bytes());
        out.extend_from_slice(chunk);
        off += chunk.len();
    }
    if data.is_empty() {
        out.push(TLS_RECORD_APPDATA);
        out.extend_from_slice(&TLS_VERSION_12);
        out.extend_from_slice(&0u16.to_be_bytes());
    }
    out
}

/// Распаковать TLS-записи application data, вернуть payload. Возвращает None при ошибке.
pub fn unwrap_app_data(record: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < record.len() {
        if i + 5 > record.len() {
            return None;
        }
        let rtype = record[i];
        if rtype != TLS_RECORD_APPDATA && rtype != TLS_RECORD_HANDSHAKE && rtype != TLS_RECORD_CCS {
            return None;
        }
        let len = u16::from_be_bytes([record[i + 3], record[i + 4]]) as usize;
        if i + 5 + len > record.len() {
            return None;
        }
        if rtype == TLS_RECORD_APPDATA {
            out.extend_from_slice(&record[i + 5..i + 5 + len]);
        }
        i += 5 + len;
    }
    Some(out)
}

/// Сгенерировать простой ClientHello с SNI для домена (без реального key exchange).
pub fn client_hello(domain: &str) -> Vec<u8> {
    // Минимальный TLS ClientHello (не криптографически полный — заглушка для каркаса).
    let mut hello = Vec::new();
    hello.extend_from_slice(&[0x01]); // handshake type: ClientHello
    // length placeholder (3 bytes) filled later
    let len_pos = hello.len();
    hello.extend_from_slice(&[0, 0, 0]);
    hello.extend_from_slice(&TLS_VERSION_12); // client version
    // random (32 bytes)
    hello.extend_from_slice(&[0u8; 32]);
    // session id (empty)
    hello.push(0);
    // cipher suites: TLS_AES_128_GCM_SHA256
    hello.extend_from_slice(&[0, 2, 0x13, 0x01]);
    // compression methods
    hello.push(1);
    hello.push(0);
    // extensions: SNI
    let sni_ext = build_sni_extension(domain);
    hello.extend_from_slice(&sni_ext);
    // fix length
    let total = hello.len() - 4;
    hello[len_pos] = ((total >> 16) & 0xff) as u8;
    hello[len_pos + 1] = ((total >> 8) & 0xff) as u8;
    hello[len_pos + 2] = (total & 0xff) as u8;

    // wrap in TLS record
    let mut record = Vec::new();
    record.push(TLS_RECORD_HANDSHAKE);
    record.extend_from_slice(&TLS_VERSION_12);
    record.extend_from_slice(&(hello.len() as u16).to_be_bytes());
    record.extend_from_slice(&hello);
    record
}

fn build_sni_extension(domain: &str) -> Vec<u8> {
    let name = domain.as_bytes();
    let name_len = name.len() as u16;
    let list_len = name_len + 3;
    let ext_len = list_len + 2;
    let mut ext = Vec::new();
    ext.extend_from_slice(&0x0000u16.to_be_bytes()); // SNI extension type
    ext.extend_from_slice(&(ext_len + 2).to_be_bytes()); // extension length
    ext.extend_from_slice(&list_len.to_be_bytes()); // server name list length
    ext.push(0); // host name type
    ext.extend_from_slice(&name_len.to_be_bytes());
    ext.extend_from_slice(name);
    ext
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wrap_unwrap_roundtrip() {
        let data = b"hello fake tls";
        let wrapped = wrap_app_data(data);
        let unwrapped = unwrap_app_data(&wrapped).unwrap();
        assert_eq!(unwrapped, data);
    }

    #[test]
    fn wrap_empty() {
        let wrapped = wrap_app_data(b"");
        assert!(!wrapped.is_empty());
        let unwrapped = unwrap_app_data(&wrapped).unwrap();
        assert!(unwrapped.is_empty());
    }

    #[test]
    fn client_hello_has_sni() {
        let ch = client_hello("example.com");
        assert!(ch.len() > 50);
        // contains domain bytes
        assert!(ch.windows(11).any(|w| w == b"example.com"));
    }
}

use hmac::{Hmac, Mac};
use sha2::Sha256;
use x25519_dalek::{EphemeralSecret, PublicKey};

type HmacSha256 = Hmac<Sha256>;

/// Replay cache: хранит увиденные client random (32 байта) с меткой времени.
pub struct ReplayCache {
    seen: std::collections::HashMap<[u8; 32], u64>,
    ttl_secs: u64,
}

impl ReplayCache {
    pub fn new(ttl_secs: u64) -> Self {
        Self { seen: std::collections::HashMap::new(), ttl_secs }
    }

    pub fn check_and_insert(&mut self, random: [u8; 32], now: u64) -> bool {
        // удалить устаревшие
        self.seen.retain(|_, t| now.saturating_sub(*t) <= self.ttl_secs);
        if self.seen.contains_key(&random) {
            return false; // replay
        }
        self.seen.insert(random, now);
        true
    }
}

/// Сгенерировать client random (32 байта) с HMAC от секрета.
pub fn make_client_random(secret: &[u8], timestamp: u64) -> [u8; 32] {
    let mut mac = HmacSha256::new_from_slice(secret).expect("hmac key");
    mac.update(&timestamp.to_be_bytes());
    let result = mac.finalize().into_bytes();
    let mut out = [0u8; 32];
    out.copy_from_slice(&result[..32]);
    out
}

/// X25519: сгенерировать ephemeral keypair, вернуть (secret_bytes, public_bytes).
pub fn x25519_keypair() -> ([u8; 32], [u8; 32]) {
    let mut sk = [0u8; 32];
    rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut sk);
    let secret = x25519_dalek::StaticSecret::from(sk);
    let public = PublicKey::from(&secret);
    (sk, public.to_bytes())
}

/// X25519: вычислить shared secret из нашего secret и публичного ключа пира.
pub fn x25519_shared(secret_bytes: &[u8; 32], peer_public: &[u8; 32]) -> [u8; 32] {
    let secret = x25519_dalek::StaticSecret::from(*secret_bytes);
    let peer = PublicKey::from(*peer_public);
    *secret.diffie_hellman(&peer).as_bytes()
}

#[cfg(test)]
mod fake_tls_extra_tests {
    use super::*;

    #[test]
    fn replay_cache_detects_replay() {
        let mut cache = ReplayCache::new(120);
        let r = [1u8; 32];
        assert!(cache.check_and_insert(r, 100));
        assert!(!cache.check_and_insert(r, 101));
        // после TTL — снова ok
        assert!(cache.check_and_insert(r, 300));
    }

    #[test]
    fn client_random_deterministic() {
        let s = b"secret";
        let r1 = make_client_random(s, 42);
        let r2 = make_client_random(s, 42);
        assert_eq!(r1, r2);
    }

    #[test]
    fn x25519_roundtrip() {
        let (sk1, pk1) = x25519_keypair();
        let (sk2, pk2) = x25519_keypair();
        let ss1 = x25519_shared(&sk1, &pk2);
        let ss2 = x25519_shared(&sk2, &pk1);
        assert_eq!(ss1, ss2);
    }
}
