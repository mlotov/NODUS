//! Живой смоук fallback-цепочки: прямой WS отключён (dc_redirects -> недоступный IP),
//! проверяем, что прокси уходит в CF WebSocket и получает resPQ от Telegram.
//! Запуск: cargo run --example smoke_cf --manifest-path crates/tg-core/Cargo.toml

use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};

use tg_core::config::ProxyConfig;
use tg_core::consts::{PROTO_TAG_INTERMEDIATE, PREKEY_LEN, SKIP_LEN};
use tg_core::crypto::{sha256, AesCtrStream};
use tg_core::server::{serve, LogLevel, LogSink};

struct PrintLog;
impl LogSink for PrintLog {
    fn log(&self, level: LogLevel, msg: String) {
        println!("[{}] {}", level.as_str(), msg);
    }
}

fn client_handshake(secret: &[u8], dc_idx: i16) -> [u8; 64] {
    let mut rnd = [0u8; 64];
    for (i, b) in rnd.iter_mut().enumerate() {
        *b = (i as u8).wrapping_mul(13).wrapping_add(7);
    }
    let prekey = &rnd[SKIP_LEN..SKIP_LEN + PREKEY_LEN];
    let iv = &rnd[SKIP_LEN + PREKEY_LEN..SKIP_LEN + PREKEY_LEN + 16];
    let key = sha256(&[prekey, secret].concat());
    let mut enc = AesCtrStream::new(&key, iv);
    let encrypted_full = enc.update(&rnd);
    let mut tail_plain = [0u8; 8];
    tail_plain[0..4].copy_from_slice(&PROTO_TAG_INTERMEDIATE);
    tail_plain[4..6].copy_from_slice(&dc_idx.to_le_bytes());
    tail_plain[6..8].copy_from_slice(&[0x11, 0x22]);
    let mut out = rnd;
    for i in 0..8 {
        let keystream = encrypted_full[56 + i] ^ rnd[56 + i];
        out[56 + i] = tail_plain[i] ^ keystream;
    }
    out
}

#[tokio::main]
async fn main() {
    let secret_hex = "00112233445566778899aabbccddeeff";
    let secret: Vec<u8> = (0..16).map(|i| (i as u8) * 0x11).collect();

    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    drop(l);

    let mut cfg = ProxyConfig::default();
    cfg.host = "127.0.0.1".into();
    cfg.port = port;
    cfg.secret = secret_hex.into();
    cfg.pool_size = 0;
    // Прямой путь намеренно сломан: недоступный IP для DC2.
    cfg.dc_redirects.insert(2, "192.0.2.1".to_string());
    cfg.fallback_cfproxy = true;

    let handle = serve(cfg, Arc::new(PrintLog)).await.expect("serve");
    println!("proxy listening on 127.0.0.1:{port} (direct WS broken, CF fallback expected)");

    let mut c = tokio::net::TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let hs = client_handshake(&secret, 2);
    c.write_all(&hs).await.unwrap();

    let prekey_iv = &hs[SKIP_LEN..SKIP_LEN + PREKEY_LEN + 16];
    let key_up = sha256(&[&prekey_iv[..PREKEY_LEN], &secret[..]].concat());
    let mut clt_enc = AesCtrStream::new(&key_up, &prekey_iv[PREKEY_LEN..]);
    let _ = clt_enc.update(&[0u8; 64]);
    let rev: Vec<u8> = prekey_iv.iter().rev().copied().collect();
    let key_down = sha256(&[&rev[..PREKEY_LEN], &secret[..]].concat());
    let mut clt_dec = AesCtrStream::new(&key_down, &rev[PREKEY_LEN..]);

    let mut body = Vec::new();
    body.extend_from_slice(&0xbe7e8ef1u32.to_le_bytes());
    body.extend_from_slice(&[0x42u8; 16]);
    let mut msg = Vec::new();
    msg.extend_from_slice(&[0u8; 8]);
    msg.extend_from_slice(&[0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08]);
    msg.extend_from_slice(&(body.len() as u32).to_le_bytes());
    msg.extend_from_slice(&body);
    let mut packet = (msg.len() as u32).to_le_bytes().to_vec();
    packet.extend_from_slice(&msg);
    c.write_all(&clt_enc.update(&packet)).await.unwrap();
    println!("sent req_pq_multi");

    let mut buf = vec![0u8; 4096];
    match tokio::time::timeout(Duration::from_secs(40), c.read(&mut buf)).await {
        Ok(Ok(n)) if n > 0 => {
            let plain = clt_dec.update(&buf[..n]);
            if plain.len() >= 28 {
                let ctor = u32::from_le_bytes([plain[24], plain[25], plain[26], plain[27]]);
                println!("reply ctor=0x{ctor:08x}");
                if ctor == 0x05162463 {
                    println!("SUCCESS: resPQ via CF fallback");
                }
            } else {
                println!("short reply: {} bytes", plain.len());
            }
        }
        Ok(Ok(_)) => println!("closed without data"),
        Ok(Err(e)) => println!("read error: {e}"),
        Err(_) => println!("timeout"),
    }

    let snap = handle.stats_snapshot();
    println!("stats: {}", snap.summary());
    let mut h = handle;
    tg_core::server::stop_handle(&mut h);
}
