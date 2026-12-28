//! Fake TLS (режим `ee`): паритет с `proxy/fake_tls.py`.
//!
//! Клиент шлёт TLS ClientHello, в client_random которого спрятаны HMAC(secret)
//! и timestamp. Прокси проверяет, отвечает ServerHello + CCS + ApplicationData
//! (HMAC в server_random), после чего трафик идёт в TLS-записях application data.
//! Невалидный/повторный hello или не-TLS байт — проксирование на маскирующий домен.

use std::time::{SystemTime, UNIX_EPOCH};

use hmac::{Hmac, Mac};
use rand::RngCore;
use sha2::Sha256;

type HmacSha256 = Hmac<Sha256>;

pub const TLS_RECORD_HANDSHAKE: u8 = 0x16;
pub const TLS_RECORD_CCS: u8 = 0x14;
pub const TLS_RECORD_APPDATA: u8 = 0x17;

pub const TLS_VERSION_12: [u8; 2] = [0x03, 0x03];
pub const TLS_VERSION_13: [u8; 2] = [0x03, 0x04];

pub const CLIENT_RANDOM_OFFSET: usize = 11;
pub const CLIENT_RANDOM_LEN: usize = 32;
pub const SESSION_ID_OFFSET: usize = 44;
pub const SESSION_ID_LEN: usize = 32;

pub const TIMESTAMP_TOLERANCE: u64 = 120;
pub const TLS_APPDATA_MAX: usize = 16384;

pub const EXT_SUPPORTED_VERSIONS: u16 = 0x002b;
pub const EXT_KEY_SHARE: u16 = 0x0033;
pub const GROUP_X25519: u16 = 0x001d;
pub const GROUP_X25519MLKEM768: u16 = 0x11ec;
pub const X25519_KEY_LEN: usize = 32;
pub const X25519MLKEM768_CLIENT_SHARE_LEN: usize = 1216;
pub const MLKEM768_CIPHERTEXT_LEN: usize = 1088;

pub const CIPHER_PREFERENCE: [u16; 3] = [0x1301, 0x1303, 0x1302];

pub const APPDATA_MIN: usize = 64;
pub const FALLBACK_APPDATA_RANGE: (usize, usize) = (64, 160);

pub const SERVER_HELLO_DELAY: (u64, u64) = (8, 24); // миллисекунды

const CCS_FRAME: [u8; 6] = [0x14, 0x03, 0x03, 0x00, 0x01, 0x01];
const SH_RANDOM_OFF: usize = 11;

/// Окно replay-кэша: 2 * TIMESTAMP_TOLERANCE + 1 секунда.
pub const REPLAY_WINDOW: u64 = 2 * TIMESTAMP_TOLERANCE + 1;
pub const REPLAY_CACHE_SIZE: usize = 65536;

// ---------------------------------------------------------------- ClientHello

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ClientHelloInfo {
    pub cipher_suites: Vec<u16>,
    pub key_shares: Vec<(u16, usize)>, // group -> key_exchange length
}

impl ClientHelloInfo {
    pub fn has_cipher(&self, suite: u16) -> bool {
        self.cipher_suites.contains(&suite)
    }
    pub fn key_share_len(&self, group: u16) -> Option<usize> {
        self.key_shares
            .iter()
            .find(|(g, _)| *g == group)
            .map(|(_, l)| *l)
    }
}

/// `verify_client_hello(data, secret)`: HMAC по hello с занулённым client_random.
/// Возвращает (client_random, session_id, timestamp).
pub fn verify_client_hello(data: &[u8], secret: &[u8]) -> Option<([u8; 32], Vec<u8>, u64)> {
    let n = data.len();
    if n < 43 {
        return None;
    }
    if data[0] != TLS_RECORD_HANDSHAKE {
        return None;
    }
    if data[5] != 0x01 {
        return None;
    }

    let mut client_random = [0u8; 32];
    client_random.copy_from_slice(&data[CLIENT_RANDOM_OFFSET..CLIENT_RANDOM_OFFSET + 32]);

    let mut zeroed = data.to_vec();
    for b in &mut zeroed[CLIENT_RANDOM_OFFSET..CLIENT_RANDOM_OFFSET + 32] {
        *b = 0;
    }

    let mut mac = HmacSha256::new_from_slice(secret).ok()?;
    mac.update(&zeroed);
    let expected = mac.finalize().into_bytes();

    if !constant_time_eq(&expected[..28], &client_random[..28]) {
        return None;
    }

    let mut ts_bytes = [0u8; 4];
    for i in 0..4 {
        ts_bytes[i] = client_random[28 + i] ^ expected[28 + i];
    }
    let timestamp = u32::from_le_bytes(ts_bytes) as u64;

    let now = unix_now();
    if now.abs_diff(timestamp) > TIMESTAMP_TOLERANCE {
        return None;
    }

    let mut session_id = vec![0u8; SESSION_ID_LEN];
    if n >= SESSION_ID_OFFSET + SESSION_ID_LEN && data[43] == 0x20 {
        session_id.copy_from_slice(&data[SESSION_ID_OFFSET..SESSION_ID_OFFSET + SESSION_ID_LEN]);
    }

    Some((client_random, session_id, timestamp))
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

pub fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// `parse_client_hello(data)`: cipher suites + key_share группы.
/// При мусоре возвращает пустой info (как в апстриме).
pub fn parse_client_hello(data: &[u8]) -> ClientHelloInfo {
    let mut info = ClientHelloInfo::default();
    let n = data.len();
    let mut pos = 5 + 4 + 2 + CLIENT_RANDOM_LEN;
    if pos >= n {
        return info;
    }
    pos += 1 + data[pos] as usize; // session id
    if pos + 2 > n {
        return info;
    }
    let suites_len = u16::from_be_bytes([data[pos], data[pos + 1]]) as usize;
    pos += 2;
    let suites_end = pos + suites_len;
    if suites_end > n {
        return info;
    }
    let mut off = pos;
    while off + 1 < suites_end {
        info.cipher_suites
            .push(u16::from_be_bytes([data[off], data[off + 1]]));
        off += 2;
    }
    pos = suites_end;
    if pos >= n {
        return info;
    }
    pos += 1 + data[pos] as usize; // compression methods
    if pos + 2 > n {
        return info;
    }
    let ext_total = u16::from_be_bytes([data[pos], data[pos + 1]]) as usize;
    pos += 2;
    let ext_end = (pos + ext_total).min(n);
    while pos + 4 <= ext_end {
        let ext_type = u16::from_be_bytes([data[pos], data[pos + 1]]);
        let ext_len = u16::from_be_bytes([data[pos + 2], data[pos + 3]]) as usize;
        pos += 4;
        if ext_type == EXT_KEY_SHARE && pos + 2 <= ext_end {
            let shares_len = u16::from_be_bytes([data[pos], data[pos + 1]]) as usize;
            let shares_end = (pos + 2 + shares_len).min(ext_end);
            let mut o = pos + 2;
            while o + 4 <= shares_end {
                let group = u16::from_be_bytes([data[o], data[o + 1]]);
                let key_len = u16::from_be_bytes([data[o + 2], data[o + 3]]) as usize;
                o += 4 + key_len;
                if o <= shares_end && !info.key_shares.iter().any(|(g, _)| *g == group) {
                    info.key_shares.push((group, key_len));
                }
            }
        }
        pos += ext_len;
    }
    info
}

// ---------------------------------------------------------------- ServerHello

fn select_cipher_suite(info: &ClientHelloInfo) -> u16 {
    for suite in CIPHER_PREFERENCE {
        if info.has_cipher(suite) {
            return suite;
        }
    }
    CIPHER_PREFERENCE[0]
}

fn x25519_public_key() -> [u8; 32] {
    let mut sk = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut sk);
    let secret = x25519_dalek::StaticSecret::from(sk);
    x25519_dalek::PublicKey::from(&secret).to_bytes()
}

fn server_key_share(info: &ClientHelloInfo) -> (u16, Vec<u8>) {
    if info.key_share_len(GROUP_X25519MLKEM768) == Some(X25519MLKEM768_CLIENT_SHARE_LEN) {
        let mut out = vec![0u8; MLKEM768_CIPHERTEXT_LEN];
        rand::thread_rng().fill_bytes(&mut out);
        out.extend_from_slice(&x25519_public_key());
        return (GROUP_X25519MLKEM768, out);
    }
    (GROUP_X25519, x25519_public_key().to_vec())
}

/// Профиль размера первой ApplicationData-записи (из `probe_appdata_len`).
#[derive(Debug, Clone, Copy, Default)]
pub struct AppdataProfile {
    pub len: Option<usize>,
}

impl AppdataProfile {
    pub fn set(&mut self, len: Option<usize>) {
        self.len = len.map(|l| l.clamp(APPDATA_MIN, TLS_APPDATA_MAX));
    }
    fn pick(&self) -> usize {
        match self.len {
            Some(l) => l,
            None => {
                let (lo, hi) = FALLBACK_APPDATA_RANGE;
                let mut b = [0u8; 1];
                rand::thread_rng().fill_bytes(&mut b);
                lo + (b[0] as usize % (hi - lo + 1))
            }
        }
    }
}

/// `build_server_hello(secret, client_random, session_id, info)`.
/// ServerHello + CCS + одна ApplicationData-запись; HMAC(secret, client_random || response)
/// кладётся в server_random.
pub fn build_server_hello(
    secret: &[u8],
    client_random: &[u8; 32],
    session_id: &[u8],
    info: &ClientHelloInfo,
    profile: &AppdataProfile,
) -> Vec<u8> {
    let (group, key_exchange) = server_key_share(info);

    let mut extensions = Vec::new();
    extensions.extend_from_slice(&EXT_SUPPORTED_VERSIONS.to_be_bytes());
    extensions.extend_from_slice(&2u16.to_be_bytes());
    extensions.extend_from_slice(&0x0304u16.to_be_bytes());
    extensions.extend_from_slice(&EXT_KEY_SHARE.to_be_bytes());
    extensions.extend_from_slice(&((4 + key_exchange.len()) as u16).to_be_bytes());
    extensions.extend_from_slice(&group.to_be_bytes());
    extensions.extend_from_slice(&(key_exchange.len() as u16).to_be_bytes());
    extensions.extend_from_slice(&key_exchange);

    let mut body = Vec::new();
    body.extend_from_slice(&TLS_VERSION_12);
    body.extend_from_slice(&[0u8; 32]); // server random placeholder
    body.push(session_id.len() as u8);
    body.extend_from_slice(session_id);
    body.extend_from_slice(&select_cipher_suite(info).to_be_bytes());
    body.push(0); // compression
    body.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
    body.extend_from_slice(&extensions);

    let mut message = Vec::new();
    message.push(0x02); // ServerHello
    let blen = body.len();
    message.push(((blen >> 16) & 0xFF) as u8);
    message.push(((blen >> 8) & 0xFF) as u8);
    message.push((blen & 0xFF) as u8);
    message.extend_from_slice(&body);

    let mut server_hello = Vec::new();
    server_hello.push(TLS_RECORD_HANDSHAKE);
    server_hello.extend_from_slice(&TLS_VERSION_12);
    server_hello.extend_from_slice(&(message.len() as u16).to_be_bytes());
    server_hello.extend_from_slice(&message);

    let appdata_len = profile.pick();
    let mut app_record = Vec::with_capacity(appdata_len + 5);
    app_record.push(TLS_RECORD_APPDATA);
    app_record.extend_from_slice(&TLS_VERSION_12);
    app_record.extend_from_slice(&(appdata_len as u16).to_be_bytes());
    let mut rand_bytes = vec![0u8; appdata_len];
    rand::thread_rng().fill_bytes(&mut rand_bytes);
    app_record.extend_from_slice(&rand_bytes);

    let mut response = Vec::new();
    response.extend_from_slice(&server_hello);
    response.extend_from_slice(&CCS_FRAME);
    response.extend_from_slice(&app_record);

    let mut mac = HmacSha256::new_from_slice(secret).expect("hmac key");
    mac.update(client_random);
    mac.update(&response);
    let server_random = mac.finalize().into_bytes();

    let mut final_out = response;
    final_out[SH_RANDOM_OFF..SH_RANDOM_OFF + 32].copy_from_slice(&server_random);
    final_out
}

// ---------------------------------------------------------------- TLS records

/// `wrap_tls_record`: упаковать данные в записи application data (макс. 16384).
pub fn wrap_app_data(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len() + 5);
    let mut off = 0;
    while off < data.len() {
        let chunk = &data[off..(off + TLS_APPDATA_MAX).min(data.len())];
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

/// Распаковать TLS-записи application data, вернуть payload. None при ошибке.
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

/// Длина первой ApplicationData-записи в первом flight сервера.
/// None — данных мало, 0 — записи нет (alert/TLS1.2/мусор).
pub fn first_appdata_record_len(data: &[u8]) -> Option<usize> {
    let mut pos = 0;
    while pos + 5 <= data.len() {
        let rtype = data[pos];
        let rec_len = u16::from_be_bytes([data[pos + 3], data[pos + 4]]) as usize;
        if rtype == TLS_RECORD_APPDATA {
            return Some(rec_len);
        }
        if rtype != TLS_RECORD_HANDSHAKE && rtype != TLS_RECORD_CCS {
            return Some(0);
        }
        pos += 5 + rec_len;
    }
    None
}

/// Минимальный ClientHello с SNI (для тестов/проб).
pub fn client_hello(domain: &str) -> Vec<u8> {
    let mut hello = Vec::new();
    hello.push(0x01);
    let len_pos = hello.len();
    hello.extend_from_slice(&[0, 0, 0]);
    hello.extend_from_slice(&TLS_VERSION_12);
    hello.extend_from_slice(&[0u8; 32]);
    hello.push(0);
    hello.extend_from_slice(&[0, 2, 0x13, 0x01]);
    hello.push(1);
    hello.push(0);
    hello.extend_from_slice(&build_sni_extension(domain));
    let total = hello.len() - 4;
    hello[len_pos] = ((total >> 16) & 0xFF) as u8;
    hello[len_pos + 1] = ((total >> 8) & 0xFF) as u8;
    hello[len_pos + 2] = (total & 0xFF) as u8;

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
    ext.extend_from_slice(&0x0000u16.to_be_bytes());
    ext.extend_from_slice(&(ext_len + 2).to_be_bytes());
    ext.extend_from_slice(&list_len.to_be_bytes());
    ext.push(0);
    ext.extend_from_slice(&name_len.to_be_bytes());
    ext.extend_from_slice(name);
    ext
}

// ---------------------------------------------------------------- replay cache

/// Replay-кэш client_random: повтор отклоняется (как `_ReplayCache.first_seen`).
pub struct ReplayCache {
    seen: std::collections::HashMap<[u8; 32], u64>,
    order: std::collections::VecDeque<([u8; 32], u64)>,
    window: u64,
    size: usize,
}

impl ReplayCache {
    pub fn new(window: u64, size: usize) -> Self {
        Self {
            seen: std::collections::HashMap::new(),
            order: std::collections::VecDeque::new(),
            window,
            size,
        }
    }

    /// true — hello виден впервые (можно принимать), false — replay.
    pub fn first_seen(&mut self, random: [u8; 32], now: u64) -> bool {
        while let Some((key, expiry)) = self.order.front().copied() {
            if expiry > now {
                break;
            }
            self.order.pop_front();
            if self.seen.get(&key) == Some(&expiry) {
                self.seen.remove(&key);
            }
        }
        if self.seen.contains_key(&random) {
            return false;
        }
        while self.size > 0 && self.seen.len() >= self.size {
            let Some((key, expiry)) = self.order.pop_front() else {
                break;
            };
            if self.seen.get(&key) == Some(&expiry) {
                self.seen.remove(&key);
            }
        }
        if self.size > 0 {
            let expiry = now + self.window;
            self.seen.insert(random, expiry);
            self.order.push_back((random, expiry));
        }
        true
    }

    /// Совместимость со старым API: check_and_insert(random, now) -> bool (true = принят).
    pub fn check_and_insert(&mut self, random: [u8; 32], now: u64) -> bool {
        self.first_seen(random, now)
    }
}

// ---------------------------------------------------------------- FakeTlsStream

/// Поток поверх TLS-записей: читает/пишет application data как обычный AsyncRead/AsyncWrite.
/// Паритет с `FakeTlsStream` из `proxy/fake_tls.py`.
pub struct FakeTlsStream<S> {
    inner: S,
    read_buf: std::collections::VecDeque<u8>,
    read_left: usize,
    write_buf: Vec<u8>,
    closed: bool,
}

impl<S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin> FakeTlsStream<S> {
    pub fn new(inner: S) -> Self {
        Self {
            inner,
            read_buf: std::collections::VecDeque::new(),
            read_left: 0,
            write_buf: Vec::new(),
            closed: false,
        }
    }

    pub fn into_inner(self) -> S {
        self.inner
    }

    pub fn is_empty_buffered(&self) -> bool {
        self.read_buf.is_empty()
    }

    /// Прочитать ровно n байт payload (через TLS-записи).
    pub async fn read_exact(&mut self, n: usize) -> Result<Vec<u8>, String> {
        while self.read_buf.len() < n {
            let payload = self.read_tls_payload().await?;
            if payload.is_empty() {
                return Err("incomplete read".into());
            }
            self.read_buf.extend(payload);
        }
        let out: Vec<u8> = self.read_buf.drain(..n).collect();
        Ok(out)
    }

    async fn read_tls_payload(&mut self) -> Result<Vec<u8>, String> {
        use tokio::io::AsyncReadExt;
        if self.read_left > 0 {
            let mut tmp = vec![0u8; self.read_left.min(65536)];
            let n = self.inner.read(&mut tmp).await.map_err(|e| e.to_string())?;
            if n == 0 {
                return Ok(Vec::new());
            }
            self.read_left -= n;
            tmp.truncate(n);
            return Ok(tmp);
        }
        loop {
            let mut hdr = [0u8; 5];
            self.inner
                .read_exact(&mut hdr)
                .await
                .map_err(|e| e.to_string())?;
            let rtype = hdr[0];
            let rec_len = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
            if rtype == TLS_RECORD_CCS {
                if rec_len > 0 {
                    let mut skip = vec![0u8; rec_len];
                    self.inner
                        .read_exact(&mut skip)
                        .await
                        .map_err(|e| e.to_string())?;
                }
                continue;
            }
            if rtype != TLS_RECORD_APPDATA {
                return Ok(Vec::new());
            }
            let want = rec_len.min(65536);
            let mut data = vec![0u8; want];
            let n = self.inner.read(&mut data).await.map_err(|e| e.to_string())?;
            if n == 0 {
                return Ok(Vec::new());
            }
            data.truncate(n);
            if rec_len > n {
                self.read_left = rec_len - n;
            }
            return Ok(data);
        }
    }

    fn drain_write_buf(
        &mut self,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        use std::task::Poll;
        while !self.write_buf.is_empty() {
            match std::pin::Pin::new(&mut self.inner).poll_write(cx, &self.write_buf) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(std::io::Error::new(
                        std::io::ErrorKind::WriteZero,
                        "write zero",
                    )));
                }
                Poll::Ready(Ok(n)) => {
                    self.write_buf.drain(..n);
                }
            }
        }
        Poll::Ready(Ok(()))
    }
}

impl<S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin> tokio::io::AsyncRead
    for FakeTlsStream<S>
{
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        use std::task::Poll;
        if !self.read_buf.is_empty() {
            let take = buf.remaining().min(self.read_buf.len());
            let bytes: Vec<u8> = self.read_buf.drain(..take).collect();
            buf.put_slice(&bytes);
            return Poll::Ready(Ok(()));
        }
        loop {
            if self.read_left > 0 {
                let want = self.read_left.min(buf.remaining().max(1));
                let mut tmp = vec![0u8; want];
                let mut rb = tokio::io::ReadBuf::new(&mut tmp);
                match std::pin::Pin::new(&mut self.inner).poll_read(cx, &mut rb) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Ready(Ok(())) => {
                        let n = rb.filled().len();
                        if n == 0 {
                            return Poll::Ready(Ok(()));
                        }
                        self.read_left -= n;
                        let take = n.min(buf.remaining());
                        buf.put_slice(&tmp[..take]);
                        if take < n {
                            self.read_buf.extend(&tmp[take..n]);
                        }
                        return Poll::Ready(Ok(()));
                    }
                }
            }
            let mut hdr = [0u8; 5];
            let mut got = 0usize;
            while got < 5 {
                let mut rb = tokio::io::ReadBuf::new(&mut hdr[got..]);
                match std::pin::Pin::new(&mut self.inner).poll_read(cx, &mut rb) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Ready(Ok(())) => {
                        let n = rb.filled().len();
                        if n == 0 {
                            return Poll::Ready(Ok(()));
                        }
                        got += n;
                    }
                }
            }
            let rtype = hdr[0];
            let rec_len = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
            if rtype == TLS_RECORD_CCS {
                let mut skip = vec![0u8; rec_len];
                let mut rb = tokio::io::ReadBuf::new(&mut skip);
                match std::pin::Pin::new(&mut self.inner).poll_read(cx, &mut rb) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Ready(Ok(())) => continue,
                }
            }
            if rtype != TLS_RECORD_APPDATA {
                return Poll::Ready(Ok(()));
            }
            self.read_left = rec_len;
            if rec_len == 0 {
                continue;
            }
        }
    }
}

impl<S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin> tokio::io::AsyncWrite
    for FakeTlsStream<S>
{
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        data: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        use std::task::Poll;
        if self.closed {
            return Poll::Ready(Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "fake tls closed",
            )));
        }
        // Сначала дописываем уже принятые данные: write_all повторит data,
        // если вернуть Pending до её приёма в буфер.
        if !self.write_buf.is_empty() {
            match self.drain_write_buf(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(())) => {}
            }
        }
        for chunk in data.chunks(TLS_APPDATA_MAX) {
            self.write_buf.push(TLS_RECORD_APPDATA);
            self.write_buf.extend_from_slice(&TLS_VERSION_12);
            self.write_buf
                .extend_from_slice(&(chunk.len() as u16).to_be_bytes());
            self.write_buf.extend_from_slice(chunk);
        }
        // Данные приняты в буфер; если сокет сейчас не пишет, их доведут
        // poll_flush/poll_shutdown/следующий poll_write.
        let _ = self.drain_write_buf(cx);
        Poll::Ready(Ok(data.len()))
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        use std::task::Poll;
        match self.drain_write_buf(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) => {}
        }
        std::pin::Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        use std::task::Poll;
        match self.drain_write_buf(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) => {}
        }
        self.closed = true;
        std::pin::Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

// ---------------------------------------------------------------- маскировка

/// Проксирование на маскирующий домен: клиент думает, что говорит с настоящим сайтом.
pub async fn proxy_to_masking_domain(
    mut client: tokio::net::TcpStream,
    initial_data: Vec<u8>,
    domain: &str,
    label: &str,
    log: std::sync::Arc<dyn crate::server::LogSink>,
) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let upstream = match tokio::time::timeout(
        std::time::Duration::from_secs(10),
        tokio::net::TcpStream::connect((domain, 443u16)),
    )
    .await
    {
        Ok(Ok(s)) => s,
        _ => {
            log.log(
                crate::server::LogLevel::Warn,
                format!("[{label}] masking: cannot connect to {domain}:443"),
            );
            return;
        }
    };
    log.log(
        crate::server::LogLevel::Debug,
        format!("[{label}] masking -> {domain}:443"),
    );

    let (mut cr, mut cw) = client.split();
    let (mut ur, mut uw) = upstream.into_split();

    if !initial_data.is_empty() && uw.write_all(&initial_data).await.is_err() {
        return;
    }

    let a = async {
        let mut buf = vec![0u8; 16384];
        loop {
            match cr.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if uw.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
            }
        }
        let _ = uw.shutdown().await;
    };
    let b = async {
        let mut buf = vec![0u8; 16384];
        loop {
            match ur.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if cw.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
            }
        }
        let _ = cw.shutdown().await;
    };
    tokio::join!(a, b);
}

/// HTTP 301 на маскирующий домен для не-TLS байта.
pub fn redirect_response(masking_domain: &str) -> Vec<u8> {
    format!(
        "HTTP/1.1 301 Moved Permanently\r\nLocation: https://{masking_domain}/\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
    )
    .into_bytes()
}

// ---------------------------------------------------------------- крипто-примитивы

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
    let public = x25519_dalek::PublicKey::from(&secret);
    (sk, public.to_bytes())
}

/// X25519: вычислить shared secret из нашего secret и публичного ключа пира.
pub fn x25519_shared(secret_bytes: &[u8; 32], peer_public: &[u8; 32]) -> [u8; 32] {
    let secret = x25519_dalek::StaticSecret::from(*secret_bytes);
    let peer = x25519_dalek::PublicKey::from(*peer_public);
    *secret.diffie_hellman(&peer).as_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_valid_client_hello(secret: &[u8], ts: u64) -> Vec<u8> {
        let mut hello = client_hello("example.com");
        // session id (32 байта) — как у настоящего клиента, до расчёта HMAC
        hello[43] = 0x20;
        hello.splice(SESSION_ID_OFFSET..SESSION_ID_OFFSET, [0xAAu8; 32]);
        for b in &mut hello[CLIENT_RANDOM_OFFSET..CLIENT_RANDOM_OFFSET + 32] {
            *b = 0;
        }
        let mut mac = HmacSha256::new_from_slice(secret).unwrap();
        mac.update(&hello);
        let expected = mac.finalize().into_bytes();
        let ts_bytes = (ts as u32).to_le_bytes();
        for i in 0..28 {
            hello[CLIENT_RANDOM_OFFSET + i] = expected[i];
        }
        for i in 0..4 {
            hello[CLIENT_RANDOM_OFFSET + 28 + i] = ts_bytes[i] ^ expected[28 + i];
        }
        hello
    }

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
        assert!(ch.windows(11).any(|w| w == b"example.com"));
    }

    #[test]
    fn verify_accepts_valid_hello() {
        let secret = [7u8; 16];
        let now = unix_now();
        let hello = build_valid_client_hello(&secret, now);
        let (random, session, ts) = verify_client_hello(&hello, &secret).expect("valid hello");
        assert_eq!(ts, now);
        assert_eq!(session.len(), 32);
        assert_eq!(session[0], 0xAA);
        assert_ne!(random, [0u8; 32]);
    }

    #[test]
    fn verify_rejects_wrong_secret_and_stale_ts() {
        let secret = [7u8; 16];
        let now = unix_now();
        let hello = build_valid_client_hello(&secret, now);
        assert!(verify_client_hello(&hello, &[8u8; 16]).is_none());
        let old = build_valid_client_hello(&secret, now.saturating_sub(1000));
        assert!(verify_client_hello(&old, &secret).is_none());
        assert!(verify_client_hello(&hello[..20], &secret).is_none());
    }

    #[test]
    fn server_hello_has_hmac_in_server_random() {
        let secret = [7u8; 16];
        let now = unix_now();
        let hello = build_valid_client_hello(&secret, now);
        let (random, session, _) = verify_client_hello(&hello, &secret).unwrap();
        let info = parse_client_hello(&hello);
        let profile = AppdataProfile::default();
        let sh = build_server_hello(&secret, &random, &session, &info, &profile);

        assert_eq!(sh[0], TLS_RECORD_HANDSHAKE);
        let rec_len = u16::from_be_bytes([sh[3], sh[4]]) as usize;
        let server_random = &sh[SH_RANDOM_OFF..SH_RANDOM_OFF + 32];

        let mut response = sh.clone();
        for b in &mut response[SH_RANDOM_OFF..SH_RANDOM_OFF + 32] {
            *b = 0;
        }
        let mut mac = HmacSha256::new_from_slice(&secret).unwrap();
        mac.update(&random);
        mac.update(&response);
        let expected = mac.finalize().into_bytes();
        assert_eq!(server_random, &expected[..]);
        assert!(rec_len > 0);
        let after = &sh[5 + rec_len..];
        assert_eq!(after[0], TLS_RECORD_CCS);
        assert_eq!(after[6], TLS_RECORD_APPDATA);
    }

    #[test]
    fn parse_client_hello_extracts_suites_and_key_share() {
        let hello = client_hello("example.com");
        let info = parse_client_hello(&hello);
        assert!(info.has_cipher(0x1301));
        assert!(parse_client_hello(&[0u8; 3]).cipher_suites.is_empty());
    }

    #[test]
    fn first_appdata_len_detection() {
        let mut flight = Vec::new();
        flight.extend_from_slice(&[0x16, 0x03, 0x03, 0x00, 0x02, 0x02, 0x00]);
        flight.extend_from_slice(&[0x14, 0x03, 0x03, 0x00, 0x01, 0x01]);
        flight.extend_from_slice(&[0x17, 0x03, 0x03, 0x00, 0x40]);
        assert_eq!(first_appdata_record_len(&flight), Some(64));
        assert_eq!(first_appdata_record_len(&flight[..3]), None);
    }

    #[test]
    fn redirect_response_has_location() {
        let r = redirect_response("example.com");
        let s = String::from_utf8(r).unwrap();
        assert!(s.starts_with("HTTP/1.1 301"));
        assert!(s.contains("Location: https://example.com/"));
    }

    #[tokio::test]
    async fn write_all_backpressure_does_not_duplicate_records() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let (io, mut peer) = tokio::io::duplex(16);
        let mut tls = FakeTlsStream::new(io);
        let payload: Vec<u8> = (0..4096u32).map(|i| (i % 251) as u8).collect();

        let reader = tokio::spawn(async move {
            let mut got = Vec::new();
            loop {
                let mut hdr = [0u8; 5];
                if peer.read_exact(&mut hdr).await.is_err() {
                    break;
                }
                assert_eq!(hdr[0], TLS_RECORD_APPDATA);
                let len = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
                assert!(len <= TLS_APPDATA_MAX);
                let mut body = vec![0u8; len];
                peer.read_exact(&mut body).await.unwrap();
                got.extend_from_slice(&body);
            }
            got
        });

        let expected = payload.clone();
        let writer = tokio::spawn(async move {
            tls.write_all(&payload).await.unwrap();
            tls.flush().await.unwrap();
            tls.shutdown().await.unwrap();
        });

        let got = tokio::time::timeout(std::time::Duration::from_secs(5), async {
            writer.await.unwrap();
            reader.await.unwrap()
        })
        .await
        .expect("write_all must not deadlock");
        assert_eq!(got, expected);
    }
}

#[cfg(test)]
mod fake_tls_extra_tests {
    use super::*;

    #[test]
    fn replay_cache_detects_replay() {
        let mut cache = ReplayCache::new(120, 100);
        let r = [1u8; 32];
        assert!(cache.check_and_insert(r, 100));
        assert!(!cache.check_and_insert(r, 101));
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
