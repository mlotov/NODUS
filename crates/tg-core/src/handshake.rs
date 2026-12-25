//! Handshake обфускации с секретом (`dd`). Паритет с
//! `_try_handshake` / `_generate_relay_init` в `proxy/tg_ws_proxy.py`.

use rand::RngCore;

use crate::consts::{
    is_valid_relay_random, DC_IDX_POS, HANDSHAKE_LEN, IV_LEN, PREKEY_LEN, PROTO_TAG_ABRIDGED,
    PROTO_TAG_INTERMEDIATE, PROTO_TAG_POS, PROTO_TAG_SECURE, SKIP_LEN,
};
use crate::crypto::{build_crypto_ctx, sha256, AesCtrStream, CryptoCtx};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Proto {
    Abridged,
    Intermediate,
    PaddedIntermediate,
}

impl Proto {
    pub fn tag(self) -> [u8; 4] {
        match self {
            Proto::Abridged => PROTO_TAG_ABRIDGED,
            Proto::Intermediate => PROTO_TAG_INTERMEDIATE,
            Proto::PaddedIntermediate => PROTO_TAG_SECURE,
        }
    }
    pub fn from_tag(tag: &[u8]) -> Option<Self> {
        if tag == PROTO_TAG_ABRIDGED {
            Some(Proto::Abridged)
        } else if tag == PROTO_TAG_INTERMEDIATE {
            Some(Proto::Intermediate)
        } else if tag == PROTO_TAG_SECURE {
            Some(Proto::PaddedIntermediate)
        } else {
            None
        }
    }
    /// int из utils.py (для MsgSplitter)
    pub fn int(self) -> u32 {
        match self {
            Proto::Abridged => crate::consts::PROTO_ABRIDGED_INT,
            Proto::Intermediate => crate::consts::PROTO_INTERMEDIATE_INT,
            Proto::PaddedIntermediate => crate::consts::PROTO_PADDED_INTERMEDIATE_INT,
        }
    }
}

#[derive(Debug, Clone)]
pub struct Handshake {
    pub dc_id: i32,
    /// dc_idx храним отдельно: серверу нужен исходный знак.
    pub dc_idx: i16,
    pub is_media: bool,
    pub proto: Proto,
    /// 48 байт: prekey||iv стороны клиента (для CryptoCtx)
    pub client_dec_prekey_iv: Vec<u8>,
}

/// `_try_handshake(handshake, secret)`: расшифровать 64 байта ключом
/// SHA256(prekey+secret), проверить тег протокола в позиции 56, вынуть dc_idx.
pub fn try_handshake(handshake: &[u8], secret: &[u8]) -> Option<Handshake> {
    if handshake.len() < HANDSHAKE_LEN {
        return None;
    }
    let dec_prekey_iv = &handshake[SKIP_LEN..SKIP_LEN + PREKEY_LEN + IV_LEN];
    let dec_prekey = &dec_prekey_iv[..PREKEY_LEN];
    let dec_iv = &dec_prekey_iv[PREKEY_LEN..];

    let dec_key = sha256(&[dec_prekey, secret].concat());
    let mut decryptor = AesCtrStream::new(&dec_key, dec_iv);
    let decrypted = decryptor.update(&handshake[..HANDSHAKE_LEN]);

    let proto = Proto::from_tag(&decrypted[PROTO_TAG_POS..PROTO_TAG_POS + 4])?;
    let dc_idx = i16::from_le_bytes([
        decrypted[DC_IDX_POS],
        decrypted[DC_IDX_POS + 1],
    ]);
    Some(Handshake {
        dc_id: (dc_idx as i32).abs(),
        dc_idx,
        is_media: dc_idx < 0,
        proto,
        client_dec_prekey_iv: dec_prekey_iv.to_vec(),
    })
}

/// Детерминированная часть `_generate_relay_init`: rnd и tail — вход, чтобы
/// функцию можно было тестировать на фиксированных векторах.
pub fn generate_relay_init_with_random(
    proto_tag: [u8; 4],
    dc_idx: i16,
    rnd: &[u8; HANDSHAKE_LEN],
    tail_random: &[u8; 2],
) -> Vec<u8> {
    let enc_key = &rnd[SKIP_LEN..SKIP_LEN + PREKEY_LEN];
    let enc_iv = &rnd[SKIP_LEN + PREKEY_LEN..SKIP_LEN + PREKEY_LEN + IV_LEN];
    let mut encryptor = AesCtrStream::new(enc_key, enc_iv);
    let encrypted_full = encryptor.update(rnd);

    // keystream хвоста = ct[56..64] XOR rnd[56..64]
    let mut encrypted_tail = [0u8; 8];
    let mut tail_plain = [0u8; 8];
    tail_plain[0..4].copy_from_slice(&proto_tag);
    tail_plain[4..6].copy_from_slice(&dc_idx.to_le_bytes());
    tail_plain[6..8].copy_from_slice(tail_random);
    for i in 0..8 {
        let keystream = encrypted_full[PROTO_TAG_POS + i] ^ rnd[PROTO_TAG_POS + i];
        encrypted_tail[i] = tail_plain[i] ^ keystream;
    }

    let mut result = *rnd;
    result[PROTO_TAG_POS..HANDSHAKE_LEN].copy_from_slice(&encrypted_tail);
    result.to_vec()
}

/// Случайный relay-init как в Python: перебирать rnd, пока не пройдёт reserved-проверки.
pub fn generate_relay_init(proto_tag: [u8; 4], dc_idx: i16) -> Vec<u8> {
    let mut rng = rand::thread_rng();
    loop {
        let mut rnd = [0u8; HANDSHAKE_LEN];
        rng.fill_bytes(&mut rnd);
        if !is_valid_relay_random(&rnd) {
            continue;
        }
        let mut tail = [0u8; 2];
        rng.fill_bytes(&mut tail);
        return generate_relay_init_with_random(proto_tag, dc_idx, &rnd, &tail);
    }
}

pub use crate::crypto::build_crypto_ctx as build_ctx;
/// Удобный алиас под имя из брифа.
pub fn make_crypto_ctx(
    client_dec_prekey_iv: &[u8],
    secret: &[u8],
    relay_init: &[u8],
) -> CryptoCtx {
    build_crypto_ctx(client_dec_prekey_iv, secret, relay_init)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::AesCtrStream;

    /// Клиентская сторона (как в Telegram): prekey/iv на проводе остаются
    /// исходными байтами rnd[8..56], ключ выводится из них же, шифруется
    /// весь блок, но в провод кладётся rnd с заменённым шифрованным хвостом
    /// (та же схема, что generate_relay_init_with_random, только ключ с секретом).
    fn client_handshake(secret: &[u8], proto: Proto, dc_idx: i16, rnd: [u8; 64]) -> Vec<u8> {
        let prekey = &rnd[SKIP_LEN..SKIP_LEN + PREKEY_LEN];
        let iv = &rnd[SKIP_LEN + PREKEY_LEN..SKIP_LEN + PREKEY_LEN + IV_LEN];
        let key = sha256(&[prekey, secret].concat());
        let mut enc = AesCtrStream::new(&key, iv);
        let encrypted_full = enc.update(&rnd);
        let mut result = rnd;
        let mut tail_plain = [0u8; 8];
        tail_plain[0..4].copy_from_slice(&proto.tag());
        tail_plain[4..6].copy_from_slice(&dc_idx.to_le_bytes());
        tail_plain[6..8].copy_from_slice(&[0xAA, 0xBB]);
        for i in 0..8 {
            let keystream = encrypted_full[PROTO_TAG_POS + i] ^ rnd[PROTO_TAG_POS + i];
            result[PROTO_TAG_POS + i] = tail_plain[i] ^ keystream;
        }
        result.to_vec()
    }

    #[test]
    fn handshake_roundtrip_media_and_plain() {
        let secret = [42u8; 16];
        let rnd = [7u8; 64];

        let hs = client_handshake(&secret, Proto::Intermediate, -4, rnd);
        let out = try_handshake(&hs, &secret).expect("handshake must parse");
        assert_eq!(out.dc_id, 4);
        assert!(out.is_media);
        assert_eq!(out.proto, Proto::Intermediate);

        let hs2 = client_handshake(&secret, Proto::Abridged, 2, rnd);
        let out2 = try_handshake(&hs2, &secret).unwrap();
        assert_eq!(out2.dc_id, 2);
        assert!(!out2.is_media);
    }

    #[test]
    fn wrong_secret_rejected() {
        let secret = [42u8; 16];
        let hs = client_handshake(&secret, Proto::PaddedIntermediate, 2, [9u8; 64]);
        assert!(try_handshake(&hs, &[1u8; 16]).is_none());
        assert!(try_handshake(&hs[..32], &secret).is_none());
    }

    #[test]
    fn relay_init_decodes_back() {
        // Relay-init без секрета: ключ — сырой prekey, как в tg_enc/tg_dec апстрима.
        let relay = generate_relay_init(PROTO_TAG_INTERMEDIATE, -2);
        let key = &relay[SKIP_LEN..SKIP_LEN + PREKEY_LEN];
        let iv = &relay[SKIP_LEN + PREKEY_LEN..SKIP_LEN + PREKEY_LEN + IV_LEN];
        let mut dec = AesCtrStream::new(key, iv);
        let plain = dec.update(&relay);
        assert_eq!(&plain[PROTO_TAG_POS..PROTO_TAG_POS + 4], PROTO_TAG_INTERMEDIATE.as_slice());
        let dc_idx = i16::from_le_bytes([plain[DC_IDX_POS], plain[DC_IDX_POS + 1]]);
        assert_eq!(dc_idx, -2);
    }

    #[test]
    fn crypto_ctx_client_to_tg_roundtrip() {
        let secret = [5u8; 16];
        let client_rnd = [11u8; 64];
        let hs = client_handshake(&secret, Proto::Intermediate, 2, client_rnd);
        let parsed = try_handshake(&hs, &secret).unwrap();
        let relay = generate_relay_init(PROTO_TAG_INTERMEDIATE, 2);
        let mut ctx = make_crypto_ctx(&parsed.client_dec_prekey_iv, &secret, &relay);

        // Клиент шифрует payload upstream-потоком: ключ из его же prekey/iv,
        // поток продолжен после 64 байт handshake (fast-forward с обеих сторон).
        let up_key = sha256(&[&parsed.client_dec_prekey_iv[..PREKEY_LEN], &secret].concat());
        let mut client_enc = AesCtrStream::new(&up_key, &parsed.client_dec_prekey_iv[PREKEY_LEN..]);
        let _ = client_enc.update(&crate::consts::ZERO_64);
        let payload = b"hello telegram world";
        let wire = client_enc.update(payload);

        // Прокси: clt_dec -> plain -> tg_enc
        let plain = ctx.clt_dec.update(&wire);
        assert_eq!(plain, payload);
        let to_tg = ctx.tg_enc.update(&plain);

        // Telegram decrypt: сырой enc-ключ из relay-init, fast-forward 64 байта
        let rk = &relay[SKIP_LEN..SKIP_LEN + PREKEY_LEN];
        let riv = &relay[SKIP_LEN + PREKEY_LEN..SKIP_LEN + PREKEY_LEN + IV_LEN];
        let mut tg_side = AesCtrStream::new(rk, riv);
        let _ = tg_side.update(&crate::consts::ZERO_64);
        assert_eq!(tg_side.update(&to_tg), payload);
    }
}
