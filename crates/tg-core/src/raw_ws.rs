//! Сырой WebSocket-клиент: паритет с `proxy/raw_websocket.py`.
//!
//! Свой, а не tungstenite, потому что нужен точный контроль над
//! `Sec-WebSocket-Protocol: binary`, маскированием, фрагментацией до 16 МБ,
//! ping→pong и разбором не-101 ответов (код + Location) для fallback-логики.

use std::time::Duration;

use base64::Engine;
use rand::RngCore;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::rustls::pki_types::ServerName;
use tokio_rustls::rustls::{ClientConfig, RootCertStore};
use tokio_rustls::TlsConnector;
use webpki_roots::TLS_SERVER_ROOTS;

use crate::consts::WS_PATH;

pub const OP_CONT: u8 = 0x0;
pub const OP_TEXT: u8 = 0x1;
pub const OP_BINARY: u8 = 0x2;
pub const OP_CLOSE: u8 = 0x8;
pub const OP_PING: u8 = 0x9;
pub const OP_PONG: u8 = 0xA;

pub const MAX_MESSAGE_LEN: usize = 16 * 1024 * 1024;

pub trait AsyncStream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> AsyncStream for T {}

/// Ошибка WebSocket-хендшейка с кодом и Location (нужна для cooldown CF-воркеров).
#[derive(Debug, Clone)]
pub struct WsHandshakeError {
    pub status_code: u16,
    pub status_line: String,
    pub location: Option<String>,
}

impl std::fmt::Display for WsHandshakeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "HTTP {}: {}", self.status_code, self.status_line)
    }
}
impl std::error::Error for WsHandshakeError {}

impl WsHandshakeError {
    pub fn is_redirect(&self) -> bool {
        matches!(self.status_code, 301 | 302 | 303 | 307 | 308)
    }
}

#[derive(Debug)]
pub enum WsError {
    Handshake(WsHandshakeError),
    Io(String),
    Protocol(String),
    Timeout,
}

impl std::fmt::Display for WsError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            WsError::Handshake(e) => write!(f, "{e}"),
            WsError::Io(e) => write!(f, "io: {e}"),
            WsError::Protocol(e) => write!(f, "protocol: {e}"),
            WsError::Timeout => write!(f, "timeout"),
        }
    }
}
impl std::error::Error for WsError {}

impl From<WsError> for String {
    fn from(e: WsError) -> String {
        e.to_string()
    }
}

fn tls_config() -> std::sync::Arc<ClientConfig> {
    use std::sync::OnceLock;
    static CFG: OnceLock<std::sync::Arc<ClientConfig>> = OnceLock::new();
    CFG.get_or_init(|| {
        // rustls 0.23 требует установленный процессный crypto provider.
        let provider = tokio_rustls::rustls::crypto::aws_lc_rs::default_provider();
        let _ = provider.clone().install_default();
        let mut roots = RootCertStore::empty();
        roots.extend(TLS_SERVER_ROOTS.iter().cloned());
        std::sync::Arc::new(
            ClientConfig::builder_with_provider(std::sync::Arc::new(provider))
                .with_safe_default_protocol_versions()
                .expect("tls protocol versions")
                .with_root_certificates(roots)
                .with_no_client_auth(),
        )
    })
    .clone()
}

/// Маскирование по XOR с 4-байтным ключом (как `_xor_mask` в апстриме).
pub fn xor_mask(data: &[u8], mask: &[u8; 4]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len());
    for (i, b) in data.iter().enumerate() {
        out.push(b ^ mask[i % 4]);
    }
    out
}

/// Собрать WS-фрейм. `mask` — маскировать (клиент обязан маскировать).
pub fn build_frame(opcode: u8, data: &[u8], mask: bool) -> Vec<u8> {
    let len = data.len();
    let mut out = Vec::with_capacity(len + 14);
    out.push(0x80 | opcode);
    if !mask {
        if len < 126 {
            out.push(len as u8);
        } else if len < 65536 {
            out.push(126);
            out.extend_from_slice(&(len as u16).to_be_bytes());
        } else {
            out.push(127);
            out.extend_from_slice(&(len as u64).to_be_bytes());
        }
        out.extend_from_slice(data);
        return out;
    }
    let mut key = [0u8; 4];
    rand::thread_rng().fill_bytes(&mut key);
    if len < 126 {
        out.push(0x80 | len as u8);
    } else if len < 65536 {
        out.push(0x80 | 126);
        out.extend_from_slice(&(len as u16).to_be_bytes());
    } else {
        out.push(0x80 | 127);
        out.extend_from_slice(&(len as u64).to_be_bytes());
    }
    out.extend_from_slice(&key);
    out.extend_from_slice(&xor_mask(data, &key));
    out
}

/// Разобрать один фрейм из буфера. Возвращает (opcode, payload, fin, consumed) или None, если мало данных.
pub fn parse_frame(buf: &[u8]) -> Result<Option<(u8, Vec<u8>, bool, usize)>, WsError> {
    if buf.len() < 2 {
        return Ok(None);
    }
    let fin = buf[0] & 0x80 != 0;
    let opcode = buf[0] & 0x0F;
    let masked = buf[1] & 0x80 != 0;
    let mut len = (buf[1] & 0x7F) as usize;
    let mut off = 2usize;
    if len == 126 {
        if buf.len() < off + 2 {
            return Ok(None);
        }
        len = u16::from_be_bytes([buf[off], buf[off + 1]]) as usize;
        off += 2;
    } else if len == 127 {
        if buf.len() < off + 8 {
            return Ok(None);
        }
        let mut arr = [0u8; 8];
        arr.copy_from_slice(&buf[off..off + 8]);
        len = u64::from_be_bytes(arr) as usize;
        off += 8;
    }
    if len > MAX_MESSAGE_LEN {
        return Err(WsError::Protocol(format!("WS frame too large: {len} bytes")));
    }
    let mask_key = if masked {
        if buf.len() < off + 4 {
            return Ok(None);
        }
        let k = [buf[off], buf[off + 1], buf[off + 2], buf[off + 3]];
        off += 4;
        Some(k)
    } else {
        None
    };
    if buf.len() < off + len {
        return Ok(None);
    }
    let mut payload = buf[off..off + len].to_vec();
    if let Some(k) = mask_key {
        payload = xor_mask(&payload, &k);
    }
    Ok(Some((opcode, payload, fin, off + len)))
}

pub struct RawWebSocket {
    stream: Box<dyn AsyncStream>,
    closed: bool,
    frag: Vec<u8>,
    read_buf: Vec<u8>,
}

impl RawWebSocket {
    /// `RawWebSocket.connect(host, domain, timeout, path, sni, secure)`.
    /// `host` — IP или домен для TCP; `domain` — Host/SNI по умолчанию.
    pub async fn connect(
        host: &str,
        domain: &str,
        timeout: Duration,
        path: &str,
        sni: Option<&str>,
        secure: bool,
    ) -> Result<Self, WsError> {
        let port: u16 = if secure { 443 } else { 80 };
        Self::connect_port(host, port, domain, timeout, path, sni, secure).await
    }

    /// То же, но с явным портом (для тестов и нестандартных портов).
    pub async fn connect_port(
        host: &str,
        port: u16,
        domain: &str,
        timeout: Duration,
        path: &str,
        sni: Option<&str>,
        secure: bool,
    ) -> Result<Self, WsError> {
        let deadline = tokio::time::Instant::now() + timeout;

        let tcp = match tokio::time::timeout_at(deadline, TcpStream::connect((host, port))).await {
            Ok(Ok(t)) => t,
            Ok(Err(e)) => return Err(WsError::Io(e.to_string())),
            Err(_) => return Err(WsError::Timeout),
        };
        let _ = tcp.set_nodelay(true);

        let stream: Box<dyn AsyncStream> = if secure {
            let server_name = ServerName::try_from(sni.unwrap_or(domain).to_string())
                .map_err(|e| WsError::Io(format!("bad sni: {e}")))?;
            let connector = TlsConnector::from(tls_config());
            match tokio::time::timeout_at(deadline, connector.connect(server_name, tcp)).await {
                Ok(Ok(s)) => Box::new(s),
                Ok(Err(e)) => return Err(WsError::Io(e.to_string())),
                Err(_) => return Err(WsError::Timeout),
            }
        } else {
            Box::new(tcp)
        };

        let mut ws = RawWebSocket {
            stream,
            closed: false,
            frag: Vec::new(),
            read_buf: Vec::with_capacity(4096),
        };

        let mut key_bytes = [0u8; 16];
        rand::thread_rng().fill_bytes(&mut key_bytes);
        let ws_key = base64::engine::general_purpose::STANDARD.encode(key_bytes);

        let req = format!(
            "GET {path} HTTP/1.1\r\nHost: {domain}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {ws_key}\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Protocol: binary\r\n\r\n"
        );
        match tokio::time::timeout_at(deadline, ws.stream.write_all(req.as_bytes())).await {
            Ok(Ok(())) => {}
            Ok(Err(e)) => return Err(WsError::Io(e.to_string())),
            Err(_) => return Err(WsError::Timeout),
        }
        let _ = ws.stream.flush().await;

        // Читаем строки ответа до пустой строки.
        let mut lines: Vec<String> = Vec::new();
        loop {
            let line = match tokio::time::timeout_at(deadline, ws.read_line()).await {
                Ok(Ok(l)) => l,
                Ok(Err(e)) => return Err(WsError::Io(e)),
                Err(_) => return Err(WsError::Timeout),
            };
            if line.is_empty() || line == "\r\n" || line == "\n" {
                break;
            }
            lines.push(line.trim().to_string());
            if lines.len() > 200 {
                return Err(WsError::Protocol("too many response headers".into()));
            }
        }

        if lines.is_empty() {
            return Err(WsError::Handshake(WsHandshakeError {
                status_code: 0,
                status_line: "empty response".into(),
                location: None,
            }));
        }

        let first_line = lines[0].clone();
        let parts: Vec<&str> = first_line.splitn(3, ' ').collect();
        let status_code: u16 = parts
            .get(1)
            .and_then(|s| s.parse::<u16>().ok())
            .unwrap_or(0);

        if status_code == 101 {
            return Ok(ws);
        }

        let mut location = None;
        for hl in &lines[1..] {
            if let Some((k, v)) = hl.split_once(':') {
                if k.trim().eq_ignore_ascii_case("location") {
                    location = Some(v.trim().to_string());
                }
            }
        }
        Err(WsError::Handshake(WsHandshakeError {
            status_code,
            status_line: first_line,
            location,
        }))
    }

    async fn read_line(&mut self) -> Result<String, String> {
        let mut out = Vec::new();
        loop {
            if let Some(pos) = self.read_buf.iter().position(|&b| b == b'\n') {
                out.extend_from_slice(&self.read_buf[..=pos]);
                self.read_buf.drain(..=pos);
                break;
            }
            let mut tmp = [0u8; 1024];
            let n = self
                .stream
                .read(&mut tmp)
                .await
                .map_err(|e| e.to_string())?;
            if n == 0 {
                break;
            }
            self.read_buf.extend_from_slice(&tmp[..n]);
            if self.read_buf.len() > 65536 {
                return Err("response header too large".into());
            }
        }
        String::from_utf8(out).map_err(|e| e.to_string())
    }

    pub async fn send(&mut self, data: &[u8]) -> Result<(), String> {
        if self.closed {
            return Err("WebSocket closed".into());
        }
        let frame = build_frame(OP_BINARY, data, true);
        self.stream
            .write_all(&frame)
            .await
            .map_err(|e| e.to_string())?;
        self.stream.flush().await.map_err(|e| e.to_string())
    }

    pub async fn send_batch(&mut self, parts: &[Vec<u8>]) -> Result<(), String> {
        if self.closed {
            return Err("WebSocket closed".into());
        }
        let mut buf = Vec::new();
        for p in parts {
            buf.extend_from_slice(&build_frame(OP_BINARY, p, true));
        }
        self.stream
            .write_all(&buf)
            .await
            .map_err(|e| e.to_string())?;
        self.stream.flush().await.map_err(|e| e.to_string())
    }

    async fn read_frame(&mut self) -> Result<(u8, Vec<u8>, bool), String> {
        loop {
            if let Some((op, payload, fin, used)) =
                parse_frame(&self.read_buf).map_err(|e| e.to_string())?
            {
                self.read_buf.drain(..used);
                return Ok((op, payload, fin));
            }
            let mut tmp = [0u8; 16384];
            let n = self
                .stream
                .read(&mut tmp)
                .await
                .map_err(|e| e.to_string())?;
            if n == 0 {
                return Err("ws eof".into());
            }
            self.read_buf.extend_from_slice(&tmp[..n]);
            if self.read_buf.len() > MAX_MESSAGE_LEN + 14 {
                return Err("WS frame too large".into());
            }
        }
    }

    /// Получить следующее сообщение. None — соединение закрыто.
    pub async fn recv(&mut self) -> Option<Vec<u8>> {
        while !self.closed {
            let (opcode, payload, fin) = match self.read_frame().await {
                Ok(v) => v,
                Err(_) => {
                    self.closed = true;
                    return None;
                }
            };
            match opcode {
                OP_CLOSE => {
                    self.closed = true;
                    let reply = build_frame(OP_CLOSE, &payload[..payload.len().min(2)], true);
                    let _ = self.stream.write_all(&reply).await;
                    let _ = self.stream.flush().await;
                    return None;
                }
                OP_PING => {
                    let pong = build_frame(OP_PONG, &payload, true);
                    if self.stream.write_all(&pong).await.is_err() {
                        self.closed = true;
                        return None;
                    }
                    let _ = self.stream.flush().await;
                    continue;
                }
                OP_PONG => continue,
                OP_CONT | OP_TEXT | OP_BINARY => {
                    if fin && self.frag.is_empty() {
                        return Some(payload);
                    }
                    self.frag.extend_from_slice(&payload);
                    if self.frag.len() > MAX_MESSAGE_LEN {
                        self.closed = true;
                        return None;
                    }
                    if !fin {
                        continue;
                    }
                    let msg = std::mem::take(&mut self.frag);
                    return Some(msg);
                }
                _ => continue,
            }
        }
        None
    }

    pub async fn close(&mut self) {
        if !self.closed {
            self.closed = true;
            let frame = build_frame(OP_CLOSE, &[], true);
            let _ = tokio::time::timeout(Duration::from_secs(2), async {
                let _ = self.stream.write_all(&frame).await;
                let _ = self.stream.flush().await;
            })
            .await;
        }
        let _ = tokio::time::timeout(Duration::from_secs(2), self.stream.shutdown()).await;
    }

    pub fn is_closed(&self) -> bool {
        self.closed
    }
}

/// Удобная обёртка: подключение к домену Telegram через прямой TLS.
pub async fn connect_direct(host: &str, domain: &str, timeout: Duration) -> Result<RawWebSocket, WsError> {
    RawWebSocket::connect(host, domain, timeout, WS_PATH, None, true).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frame_roundtrip_small() {
        let f = build_frame(OP_BINARY, b"hello", true);
        let (op, payload, fin, used) = parse_frame(&f).unwrap().unwrap();
        assert_eq!(op, OP_BINARY);
        assert_eq!(payload, b"hello");
        assert!(fin);
        assert_eq!(used, f.len());
    }

    #[test]
    fn frame_roundtrip_large_64bit_len() {
        let data = vec![7u8; 70000];
        let f = build_frame(OP_BINARY, &data, true);
        assert_eq!(f[1] & 0x7F, 127);
        let (op, payload, fin, used) = parse_frame(&f).unwrap().unwrap();
        assert_eq!(op, OP_BINARY);
        assert_eq!(payload.len(), 70000);
        assert!(fin);
        assert_eq!(used, f.len());
    }

    #[test]
    fn frame_roundtrip_medium_16bit_len() {
        let data = vec![3u8; 300];
        let f = build_frame(OP_BINARY, &data, true);
        assert_eq!(f[1] & 0x7F, 126);
        let (_, payload, _, _) = parse_frame(&f).unwrap().unwrap();
        assert_eq!(payload, data);
    }

    #[test]
    fn unmasked_frame_parses() {
        let f = build_frame(OP_PING, b"ping", false);
        let (op, payload, fin, _) = parse_frame(&f).unwrap().unwrap();
        assert_eq!(op, OP_PING);
        assert_eq!(payload, b"ping");
        assert!(fin);
    }

    #[test]
    fn partial_frame_returns_none() {
        let f = build_frame(OP_BINARY, b"hello world", true);
        assert!(parse_frame(&f[..4]).unwrap().is_none());
    }

    #[test]
    fn xor_mask_is_involution() {
        let mask = [1u8, 2, 3, 4];
        let data = b"abcdefghij";
        let m = xor_mask(data, &mask);
        assert_eq!(xor_mask(&m, &mask), data);
    }
}
