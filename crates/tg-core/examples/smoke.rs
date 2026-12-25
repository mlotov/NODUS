//! Живой смоук: поднимает прокси и шлёт настоящий MTProto req_pq_multi через него.
//! Запуск: cargo run --example smoke --manifest-path crates/tg-core/Cargo.toml

use std::sync::Arc;
use std::time::Duration;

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
    let secret_hex = std::env::args().nth(1).unwrap_or_else(|| "00112233445566778899aabbccddeeff".into());
    let secret: Vec<u8> = (0..16).map(|i| u8::from_str_radix(&secret_hex[i*2..i*2+2], 16).unwrap()).collect();

    let port: u16 = std::env::args().nth(2).and_then(|s| s.parse().ok()).unwrap_or(0);
    let port = if port == 0 { let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap(); let p = l.local_addr().unwrap().port(); drop(l); p } else { port };

    let mut cfg = ProxyConfig::default();
    cfg.host = "127.0.0.1".into();
    cfg.port = port;
    cfg.secret = secret_hex.into();
    cfg.pool_size = 4;

    let handle = if port == 1443 { None } else { Some(serve(cfg, Arc::new(PrintLog)).await.expect("serve")) };
    println!("proxy listening on 127.0.0.1:{port}");

    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut c = tokio::net::TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let hs = client_handshake(&secret, 2);
    c.write_all(&hs).await.unwrap();

    // Клиентские потоки: clt_enc = encrypt к прокси, clt_dec = decrypt от прокси.
    // Как в Telegram: ключ из prekey/iv handshake, обратный — развёрнутый.
    let prekey_iv = &hs[SKIP_LEN..SKIP_LEN + PREKEY_LEN + 16];
    let key_up = sha256(&[&prekey_iv[..PREKEY_LEN], &secret[..]].concat());
    let mut clt_enc = AesCtrStream::new(&key_up, &prekey_iv[PREKEY_LEN..]);
    let _ = clt_enc.update(&[0u8; 64]); // fast-forward past handshake

    let rev: Vec<u8> = prekey_iv.iter().rev().copied().collect();
    let key_down = sha256(&[&rev[..PREKEY_LEN], &secret[..]].concat());
    let mut clt_dec = AesCtrStream::new(&key_down, &rev[PREKEY_LEN..]);

    // req_pq_multi: unencrypted MTProto message
    let mut body = Vec::new();
    body.extend_from_slice(&0xbe7e8ef1u32.to_le_bytes()); // req_pq_multi
    body.extend_from_slice(&[0x42u8; 16]); // nonce
    let mut msg = Vec::new();
    msg.extend_from_slice(&[0u8; 8]); // auth_key_id = 0 (unencrypted)
    msg.extend_from_slice(&[0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08]); // msg_id
    msg.extend_from_slice(&(body.len() as u32).to_le_bytes());
    msg.extend_from_slice(&body);

    // intermediate framing: 4-byte LE length + body
    let mut packet = (msg.len() as u32).to_le_bytes().to_vec();
    packet.extend_from_slice(&msg);

    let wire = clt_enc.update(&packet);
    c.write_all(&wire).await.unwrap();
    println!("sent req_pq_multi ({} bytes)", packet.len());

    // читаем ответ
    let mut buf = vec![0u8; 4096];
    match tokio::time::timeout(Duration::from_secs(15), c.read(&mut buf)).await {
        Ok(Ok(n)) if n > 0 => {
            let plain = clt_dec.update(&buf[..n]);
            println!("got {n} bytes from proxy, decrypted {} bytes", plain.len());
            if plain.len() >= 24 {
                let len = u32::from_le_bytes([plain[0], plain[1], plain[2], plain[3]]) as usize;
                println!("frame length = {len}");
                if plain.len() >= 4 + 20 {
                    let ctor = u32::from_le_bytes([plain[24], plain[25], plain[26], plain[27]]);
                    println!("reply constructor = 0x{ctor:08x}");
                    if ctor == 0x05162463 {
                        println!("SUCCESS: resPQ from Telegram DC2 through the proxy");
                    } else {
                        println!("got constructor 0x{ctor:08x} (expected resPQ 0x05162463)");
                    }
                }
            }
        }
        Ok(Ok(_)) => println!("proxy closed connection (no data)"),
        Ok(Err(e)) => println!("read error: {e}"),
        Err(_) => println!("timeout waiting for reply"),
    }

    if let Some(h) = handle { let snap = h.stats_snapshot(); println!("stats: {}", snap.summary()); let mut h = h; tg_core::server::stop_handle(&mut h); }
}
