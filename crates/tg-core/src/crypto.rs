//! AES-256-CTR поток и `CryptoCtx`.
//!
//! Python-оригинал использует `cryptography` Cipher AES-CTR как stateful
//! encryptor (`update()` можно вызывать чанками, позиция счётчика сохраняется).
//! Здесь тот же контракт реализован вручную на блоке AES: счётчик — u128 BE,
//! как IV в CTR. Не заменять на one-shot шифрование chunks — сломаете поток.

use aes::cipher::{BlockEncrypt, KeyInit};
use aes::Aes256;
use sha2::{Digest, Sha256};

use crate::consts::{KEY_LEN, PREKEY_LEN, SKIP_LEN, ZERO_64};

/// Stateful AES-256-CTR. `update(a) -> update(b)` == one-shot `update(a+b)`.
#[derive(Clone)]
pub struct AesCtrStream {
    cipher: Aes256,
    counter: u128,
    keystream: [u8; 16],
    pos: usize,
}

impl AesCtrStream {
    /// key — 32 байта (AES-256), iv — 16 байт (начальное значение счётчика, BE).
    pub fn new(key: &[u8], iv: &[u8]) -> Self {
        assert_eq!(key.len(), 32, "AES-256 key must be 32 bytes");
        assert_eq!(iv.len(), 16, "CTR IV must be 16 bytes");
        let cipher = Aes256::new_from_slice(key).expect("AES-256 key");
        let mut iv_arr = [0u8; 16];
        iv_arr.copy_from_slice(iv);
        Self {
            cipher,
            counter: u128::from_be_bytes(iv_arr),
            keystream: [0; 16],
            pos: 16, // форсим генерацию первого блока при первом update
        }
    }

    fn next_block(&mut self) {
        let mut block = aes::cipher::generic_array::GenericArray::clone_from_slice(
            &self.counter.to_be_bytes(),
        );
        self.cipher.encrypt_block(&mut block);
        self.keystream.copy_from_slice(&block);
        self.counter = self.counter.wrapping_add(1);
        self.pos = 0;
    }

    /// CTR симметричен: один метод и для encrypt, и для decrypt.
    pub fn update(&mut self, data: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(data.len());
        for &byte in data {
            if self.pos >= 16 {
                self.next_block();
            }
            out.push(byte ^ self.keystream[self.pos]);
            self.pos += 1;
        }
        out
    }

    pub fn update_in_place(&mut self, data: &mut [u8]) {
        for byte in data.iter_mut() {
            if self.pos >= 16 {
                self.next_block();
            }
            *byte ^= self.keystream[self.pos];
            self.pos += 1;
        }
    }
}

/// Четыре потока одного соединения: клиент↔прокси и прокси↔Telegram.
/// Паритет с `CryptoCtx` в `bridge.py` + конструктор `_build_crypto_ctx` из `tg_ws_proxy.py`.
pub struct CryptoCtx {
    pub clt_dec: AesCtrStream, // decrypt данные ОТ клиента
    pub clt_enc: AesCtrStream, // encrypt данные КЛИЕНТУ
    pub tg_enc: AesCtrStream,  // encrypt данные К Telegram
    pub tg_dec: AesCtrStream,  // decrypt данные ОТ Telegram
}

pub fn sha256(data: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(data);
    h.finalize().into()
}

fn reversed(data: &[u8]) -> Vec<u8> {
    data.iter().rev().copied().collect()
}

/// `_build_crypto_ctx(client_dec_prekey_iv, secret, relay_init)`.
/// `client_dec_prekey_iv` — 48 байт (prekey 32 + iv 16) из клиентского handshake.
/// `secret` — байты секрета (не hex!).
/// `relay_init` — 64-байтовый relay-init, сгенерированный [`crate::handshake::generate_relay_init`].
pub fn build_crypto_ctx(client_dec_prekey_iv: &[u8], secret: &[u8], relay_init: &[u8]) -> CryptoCtx {
    assert_eq!(client_dec_prekey_iv.len(), PREKEY_LEN + 16);
    assert_eq!(relay_init.len(), 64);

    // Клиент → прокси: ключ = SHA256(prekey + secret)
    let clt_dec_key = sha256(&[&client_dec_prekey_iv[..PREKEY_LEN], secret].concat());
    let clt_dec_iv = &client_dec_prekey_iv[PREKEY_LEN..];
    let mut clt_dec = AesCtrStream::new(&clt_dec_key, clt_dec_iv);

    // Прокси → клиент: prekey_iv разворачивается
    let clt_enc_prekey_iv = reversed(client_dec_prekey_iv);
    let clt_enc_key = sha256(&[&clt_enc_prekey_iv[..PREKEY_LEN], secret].concat());
    let clt_enc_iv = &clt_enc_prekey_iv[PREKEY_LEN..];
    let clt_enc = AesCtrStream::new(&clt_enc_key, clt_enc_iv);

    // fast-forward клиентского decrypt на 64-байтный init
    let _ = clt_dec.update(&ZERO_64);

    // Прокси → Telegram: стандартная обфускация без секрета, сырой ключ из relay-init
    let relay_enc_key = &relay_init[SKIP_LEN..SKIP_LEN + PREKEY_LEN];
    let relay_enc_iv = &relay_init[SKIP_LEN + PREKEY_LEN..SKIP_LEN + PREKEY_LEN + 16];
    let mut tg_enc = AesCtrStream::new(relay_enc_key, relay_enc_iv);

    // Telegram → прокси: развёрнутый prekey_iv
    let relay_dec_prekey_iv = reversed(&relay_init[SKIP_LEN..SKIP_LEN + PREKEY_LEN + 16]);
    let relay_dec_key = &relay_dec_prekey_iv[..KEY_LEN];
    let relay_dec_iv = &relay_dec_prekey_iv[KEY_LEN..];
    let tg_dec = AesCtrStream::new(relay_dec_key, relay_dec_iv);

    let _ = tg_enc.update(&ZERO_64);

    CryptoCtx {
        clt_dec,
        clt_enc,
        tg_enc,
        tg_dec,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn aes256_block_vector() {
        // FIPS-197: первый блок AES-256 для ключа 00..1f и блока 00112233..ff
        let key: Vec<u8> = (0u8..32).collect();
        let iv: [u8; 16] = [
            0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd,
            0xee, 0xff,
        ];
        let expected: [u8; 16] = [
            0x8e, 0xa2, 0xb7, 0xca, 0x51, 0x67, 0x45, 0xbf, 0xea, 0xfc, 0x49, 0x90, 0x4b, 0x49,
            0x60, 0x89,
        ];
        let mut s = AesCtrStream::new(&key, &iv);
        assert_eq!(s.update(&[0u8; 16]), expected);
    }

    #[test]
    fn ctr_streaming_equals_one_shot() {
        let key = [9u8; 32];
        let iv = [3u8; 16];
        let data: Vec<u8> = (0..100u32).map(|i| (i % 256) as u8).collect();
        let mut a = AesCtrStream::new(&key, &iv);
        let one_shot = a.update(&data);
        let mut b = AesCtrStream::new(&key, &iv);
        let mut chunked = Vec::new();
        for c in data.chunks(7) {
            chunked.extend(b.update(c));
        }
        assert_eq!(one_shot, chunked);
        // и обратно тем же ключом/IV
        let mut c = AesCtrStream::new(&key, &iv);
        assert_eq!(c.update(&one_shot), data);
    }
}
