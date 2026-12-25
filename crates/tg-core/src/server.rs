//! Публичный API сетевого сервера прокси.
//!
//! Реализация: TCP listener, handshake (try_handshake), генерация relay-init,
//! CryptoCtx, подключение к Telegram DC через TLS+WebSocket, мост client<->WS
//! с перешифрованием. Поддерживается прямой путь (без CF/FakeTLS/пулов).

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;

use futures_util::{SinkExt, StreamExt};
use tokio_rustls::rustls::{ClientConfig, RootCertStore};
use tokio_rustls::rustls::pki_types::ServerName;
use tokio_rustls::TlsConnector;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::client_async;
use webpki_roots::TLS_SERVER_ROOTS;

use crate::config::ProxyConfig;
use crate::consts::{dc_default_ip, dc_test_ip, ws_domains};
use crate::crypto::{build_crypto_ctx, CryptoCtx};
use crate::handshake::{generate_relay_init, try_handshake};
use crate::msg_splitter::MsgSplitter;
use crate::stats::ProxyStats;

pub trait LogSink: Send + Sync {
    fn log(&self, level: LogLevel, message: String);
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogLevel {
    Debug,
    Info,
    Warn,
    Error,
}

impl LogLevel {
    pub fn as_str(&self) -> &'static str {
        match self {
            LogLevel::Debug => "DEBUG",
            LogLevel::Info => "INFO",
            LogLevel::Warn => "WARN",
            LogLevel::Error => "ERROR",
        }
    }
}

pub struct NullLogSink;
impl LogSink for NullLogSink {
    fn log(&self, _level: LogLevel, _message: String) {}
}

pub struct ProxyHandle {
    pub config: ProxyConfig,
    pub stats: Arc<ProxyStats>,
    stopped: AtomicBool,
    stop_tx: Option<oneshot::Sender<()>>,
}

impl ProxyHandle {
    pub fn is_stopped(&self) -> bool {
        self.stopped.load(Ordering::Relaxed)
    }

    pub fn stop(&self) {
        self.stopped.store(true, Ordering::Relaxed);
        // signal not possible through &self easily; handled by drop of sender? We'll store in mutex externally.
    }

    pub fn stop_with(&mut self) {
        self.stopped.store(true, Ordering::Relaxed);
        if let Some(tx) = self.stop_tx.take() {
            let _ = tx.send(());
        }
    }

    pub fn tg_link(&self) -> String {
        self.config.tg_link()
    }
}

// Helper to stop via Arc? We'll provide a function taking &mut. But Tauri stores in Mutex<Option<ProxyHandle>>, so mutable access available.

pub async fn serve(config: ProxyConfig, log: Arc<dyn LogSink>) -> Result<ProxyHandle, String> {
    let secret = match hex::decode(&config.secret) {
        Ok(b) if b.len() == 16 => b,
        _ => return Err("invalid secret: must be 32 hex chars".to_string()),
    };

    let addr = format!("{}:{}", config.host, config.port);
    let listener = TcpListener::bind(&addr).await.map_err(|e| e.to_string())?;

    let (tx, rx) = oneshot::channel::<()>();
    let cfg = config.clone();
    let sec = secret.clone();
    let log2 = log.clone();
    tokio::spawn(async move {
        run_listener(listener, cfg, sec, log2, rx).await;
    });

    Ok(ProxyHandle {
        config,
        stats: Arc::new(ProxyStats::new()),
        stopped: AtomicBool::new(false),
        stop_tx: Some(tx),
    })
}

// Allow stopping through a free function since handle.stop() only sets flag.
pub fn stop_handle(handle: &mut ProxyHandle) {
    handle.stopped.store(true, Ordering::Relaxed);
    if let Some(tx) = handle.stop_tx.take() {
        let _ = tx.send(());
    }
}

async fn run_listener(
    listener: TcpListener,
    config: ProxyConfig,
    secret: Vec<u8>,
    log: Arc<dyn LogSink>,
    mut stop_rx: oneshot::Receiver<()>,
) {
    loop {
        tokio::select! {
            _ = &mut stop_rx => { break; }
            res = listener.accept() => {
                match res {
                    Ok((stream, peer)) => {
                        let cfg = config.clone();
                        let sec = secret.clone();
                        let log = log.clone();
                        tokio::spawn(async move {
                            let label = format!("{}:{}", peer.ip(), peer.port());
                            if let Err(e) = handle_client(stream, label, cfg, sec, log.clone()).await {
                                log.log(LogLevel::Debug, format!("client error: {}", e));
                            }
                        });
                    }
                    Err(e) => {
                        log.log(LogLevel::Warn, format!("accept error: {}", e));
                    }
                }
            }
        }
    }
}

async fn handle_client(
    stream: TcpStream,
    label: String,
    config: ProxyConfig,
    secret: Vec<u8>,
    log: Arc<dyn LogSink>,
) -> Result<(), String> {
    let _ = stream.set_nodelay(true);
    let (mut rd, mut wr) = stream.into_split();

    // read 64-byte handshake
    let mut hs_buf = [0u8; 64];
    rd.read_exact(&mut hs_buf).await.map_err(|e| e.to_string())?;

    let hs = match try_handshake(&hs_buf, &secret) {
        Some(h) => h,
        None => {
            log.log(LogLevel::Warn, format!("[{}] bad handshake", label));
            return Ok(());
        }
    };

    let is_test_dc = hs.dc_id >= 10000 || config.force_test_dc;
    let dc = if hs.dc_id >= 10000 { hs.dc_id - 10000 } else { hs.dc_id };
    let is_media = hs.is_media;
    let dc_idx: i16 = if is_media { -(dc as i16) } else { dc as i16 };

    let proto_tag = hs.proto.tag();
    let relay_init = generate_relay_init(proto_tag, dc_idx);
    let mut ctx: CryptoCtx = build_crypto_ctx(&hs.client_dec_prekey_iv, &secret, &relay_init);

    // dc ip
    let ip = config
        .dc_redirects
        .get(&(dc as i32))
        .cloned()
        .or_else(|| {
            if is_test_dc {
                dc_test_ip(dc as i32).map(|s| s.to_string())
            } else {
                dc_default_ip(dc as i32).map(|s| s.to_string())
            }
        })
        .unwrap_or_else(|| "149.154.167.220".to_string());

    let domains: Vec<String> = {
        let mut d = ws_domains(dc as i32, is_media);
        if d.is_empty() {
            d.push(format!("kws{}.web.telegram.org", dc));
        }
        d
    };

    let mut roots = RootCertStore::empty();
    roots.extend(TLS_SERVER_ROOTS.iter().cloned());

    let mut chosen_domain: Option<String> = None;
    let mut ws_stream: Option<tokio_tungstenite::WebSocketStream<tokio_rustls::client::TlsStream<TcpStream>>> = None;

    for dom in &domains {
        log.log(LogLevel::Info, format!("[{}] DC{}{} -> {} ({})", label, dc, if is_media { " media" } else { "" }, dom, ip));

        // TCP
        let tcp = match TcpStream::connect((ip.as_str(), 443u16)).await {
            Ok(t) => t,
            Err(e) => { log.log(LogLevel::Warn, format!("[{}] tcp connect failed {}: {}", label, dom, e)); continue; }
        };
        let _ = tcp.set_nodelay(true);

        let tls_cfg = ClientConfig::builder().with_root_certificates(roots.clone()).with_no_client_auth();
        let connector = TlsConnector::from(Arc::new(tls_cfg));
        let server_name = match ServerName::try_from(dom.clone()) {
            Ok(s) => s,
            Err(e) => { log.log(LogLevel::Warn, format!("[{}] bad server name {}: {}", label, dom, e)); continue; }
        };
        let tls_stream = match connector.connect(server_name, tcp).await {
            Ok(s) => s,
            Err(e) => { log.log(LogLevel::Warn, format!("[{}] tls failed {}: {}", label, dom, e)); continue; }
        };

        // WS handshake
        let key = tokio_tungstenite::tungstenite::handshake::client::generate_key();
        let request = match http::Request::builder()
            .uri(format!("wss://{}/apiws", dom))
            .header("Host", dom)
            .header("Connection", "Upgrade")
            .header("Upgrade", "websocket")
            .header("Sec-WebSocket-Version", "13")
            .header("Sec-WebSocket-Key", key)
            .body(()) {
            Ok(r) => r,
            Err(e) => { log.log(LogLevel::Warn, format!("[{}] request build failed {}: {}", label, dom, e)); continue; }
        };

        match client_async(request, tls_stream).await {
            Ok((stream, _resp)) => {
                chosen_domain = Some(dom.clone());
                ws_stream = Some(stream);
                break;
            }
            Err(e) => {
                log.log(LogLevel::Warn, format!("[{}] ws handshake failed {}: {}", label, dom, e));
                continue;
            }
        }
    }

    // CF H2 fallback if all WS domains failed
    if ws_stream.is_none() {
        log.log(LogLevel::Warn, format!("[{}] all WS domains failed, trying CF H2", label));
        return crate::cf_h2::relay_cf_h2(rd, wr, dc as i32, is_media, label, log, &relay_init, ctx).await;
    }
    let ws_stream = ws_stream.unwrap();
    let (mut ws_sink, mut ws_src) = ws_stream.split();

    // send relay_init
    ws_sink
        .send(Message::Binary(relay_init.into()))
        .await
        .map_err(|e| e.to_string())?;

    let mut splitter = MsgSplitter::new(hs.proto.int());
    let mut clt_buf = vec![0u8; 8192];

    loop {
        tokio::select! {
            n = rd.read(&mut clt_buf) => {
                match n {
                    Ok(0) => break,
                    Ok(n) => {
                        let wire = &clt_buf[..n];
                        let plain = ctx.clt_dec.update(wire);
                        let ws_bytes = ctx.tg_enc.update(&plain);
                    
                        let frames = splitter.split(&ws_bytes, &plain);
                        for f in frames {
                            if ws_sink.send(Message::Binary(f.into())).await.is_err() {
                                return Ok(());
                            }
                        }
                    }
                    Err(_) => break,
                }
            }
            msg = ws_src.next() => {
                match msg {
                    Some(Ok(Message::Binary(data))) => {
                        let plain = ctx.tg_dec.update(&data);
                        let to_clt = ctx.clt_enc.update(&plain);
                        if wr.write_all(&to_clt).await.is_err() { break; }
                        let _ = wr.flush().await;
                    }
                    Some(Ok(Message::Close(_))) | None => break,
                    Some(Err(_)) => break,
                    _ => {}
                }
            }
        }
    }

    // flush remaining
    let tail_frames = splitter.flush();
    for f in tail_frames {
        let _ = ws_sink.send(Message::Binary(f.into())).await;
    }

    let _ = ws_sink.close().await;
    let _ = wr.shutdown().await;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn handle_lifecycle_stub() {
        let handle = ProxyHandle {
            config: ProxyConfig::default(),
            stats: Arc::new(ProxyStats::new()),
            stopped: AtomicBool::new(false),
            stop_tx: None,
        };
        assert!(!handle.is_stopped());
        // stop via flag
        handle.stopped.store(true, Ordering::Relaxed);
        assert!(handle.is_stopped());
        assert!(handle.tg_link().starts_with("tg://proxy?"));
    }
}
