//! Живой смоук Fake TLS: ClientHello с HMAC(secret) → ServerHello → req_pq_multi
//! внутри TLS-записей → resPQ от Telegram DC2.
//! Запуск: cargo run --example smoke_faketls --manifest-path crates/tg-core/Cargo.toml

use std::sync::Arc;
use std::time::Duration;

use hmac::{Hmac, Mac};
use sha2::Sha256;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use tg_core::config::ProxyConfig;
use tg_core::consts::{PROTO_TAG_INTERMEDIATE, PREKEY_LEN, SKIP_LEN};
use tg_core::crypto::{sha256, AesCtrStream};
use tg_core::fake_tls::{
    client_hello, CLIENT_RANDOM_OFFSET, SESSION_ID_OFFSET, TLS_RECORD_HANDSHAKE,
};
use tg_core::server::{serve, LogLevel, LogSink};

type HmacSha256 = Hmac<Sha256>;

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
    cfg.fake_tls_domain = "example.com".into();

    let handle = serve(cfg, Arc::new(PrintLog)).await.expect("serve");
    println!("proxy listening on 127.0.0.1:{port} (fake tls domain=example.com)");

    // 1. ClientHello с HMAC(secret) в client_random.
    let mut hello = client_hello("example.com");
    hello[43] = 0x20;
    hello.splice(SESSION_ID_OFFSET..SESSION_ID_OFFSET, [0xAAu8; 32]);
    let rec_len = (hello.len() - 5) as u16;
    hello[3..5].copy_from_slice(&rec_len.to_be_bytes());
    for b in &mut hello[CLIENT_RANDOM_OFFSET..CLIENT_RANDOM_OFFSET + 32] {
        *b = 0;
    }
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as u32;
    let mut mac = HmacSha256::new_from_slice(&secret).unwrap();
    mac.update(&hello);
    let expected = mac.finalize().into_bytes();
    let ts = now.to_le_bytes();
    for i in 0..28 {
        hello[CLIENT_RANDOM_OFFSET + i] = expected[i];
    }
    for i in 0..4 {
        hello[CLIENT_RANDOM_OFFSET + 28 + i] = ts[i] ^ expected[28 + i];
    }

    let mut c = tokio::net::TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    c.write_all(&hello).await.unwrap();

    // 2. ServerHello + CCS + ApplicationData.
    let mut buf = vec![0u8; 8192];
    let n = match tokio::time::timeout(Duration::from_secs(5), c.read(&mut buf)).await {
        Ok(Ok(n)) if n > 0 => n,
        _ => {
            println!("no server hello");
            return;
        }
    };
    println!("server hello: {n} bytes, first=0x{:02x}", buf[0]);
    if buf[0] != TLS_RECORD_HANDSHAKE {
        println!("FAIL: expected TLS handshake record");
        return;
    }

    // 3. 64-байтный init внутри TLS application data.
    let hs = client_handshake(&secret, 2);
    let mut rec = vec![0x17, 0x03, 0x03];
    rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
    rec.extend_from_slice(&hs);
    c.write_all(&rec).await.unwrap();

    // 4. req_pq_multi внутри TLS application data.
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
    let wire = clt_enc.update(&packet);

    let mut rec2 = vec![0x17, 0x03, 0x03];
    rec2.extend_from_slice(&(wire.len() as u16).to_be_bytes());
    rec2.extend_from_slice(&wire);
    c.write_all(&rec2).await.unwrap();
    println!("sent req_pq_multi inside TLS records");

    // 5. Читаем TLS-записи ответа и расшифровываем.
    let mut plain = Vec::new();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(15);
    loop {
        let mut hdr = [0u8; 5];
        match tokio::time::timeout_at(deadline, c.read_exact(&mut hdr)).await {
            Ok(Ok(_)) => {}
            _ => break,
        }
        let rtype = hdr[0];
        let len = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
        let mut payload = vec![0u8; len];
        if tokio::time::timeout_at(deadline, c.read_exact(&mut payload)).await.is_err() {
            break;
        }
        if rtype == 0x17 {
            plain.extend(clt_dec.update(&payload));
        }
        if plain.len() >= 28 {
            break;
        }
    }

    if plain.len() >= 28 {
        let len = u32::from_le_bytes([plain[0], plain[1], plain[2], plain[3]]);
        let ctor = u32::from_le_bytes([plain[24], plain[25], plain[26], plain[27]]);
        println!("reply frame len={len} ctor=0x{ctor:08x}");
        if ctor == 0x05162463 {
            println!("SUCCESS: Fake TLS + resPQ from Telegram DC2 through the proxy");
        } else {
            println!("unexpected constructor");
        }
    } else {
        println!("no reply payload ({} bytes)", plain.len());
    }

    let snap = handle.stats_snapshot();
    println!("stats: {}", snap.summary());
    let mut h = handle;
    tg_core::server::stop_handle(&mut h);
}
