//! Публичный API сетевого сервера прокси.
//!
//! Реализация: TCP listener, handshake (try_handshake), генерация relay-init,
//! CryptoCtx, пул WS к DC Telegram, прямой TLS+WS, CF WebSocket, CF H2,
//! TCP fallback, Fake TLS (режим `ee`), мост client<->WS с перешифрованием.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};


use crate::config::ProxyConfig;
use crate::consts::{dc_default_ip, dc_test_ip, ws_domains, WS_PATH, WS_PATH_TEST};
use crate::crypto::{build_crypto_ctx, CryptoCtx};
use crate::fake_tls::{
    build_server_hello, parse_client_hello, proxy_to_masking_domain, redirect_response,
    verify_client_hello, AppdataProfile, FakeTlsStream, ReplayCache, TLS_RECORD_HANDSHAKE,
    REPLAY_CACHE_SIZE, REPLAY_WINDOW, SERVER_HELLO_DELAY,
};
use crate::handshake::{generate_relay_init, try_handshake, Proto};
use crate::msg_splitter::MsgSplitter;
use crate::pool::{Balancer, WsPool};
use crate::raw_ws::{AsyncStream, RawWebSocket, WsError};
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
    /// Сигнал остановки: true — остановить listener и закрыть все активные сессии.
    stop_tx: Option<tokio::sync::watch::Sender<bool>>,
    stop_flag_tx: Option<tokio::sync::watch::Sender<bool>>,
}

impl ProxyHandle {
    pub fn is_stopped(&self) -> bool {
        self.stopped.load(Ordering::Relaxed)
    }

    pub fn stop(&self) {
        self.stopped.store(true, Ordering::Relaxed);
    }

    pub fn stop_with(&mut self) {
        self.stopped.store(true, Ordering::Relaxed);
        if let Some(tx) = self.stop_tx.take() {
            let _ = tx.send(true);
        }
        if let Some(tx) = self.stop_flag_tx.take() {
            let _ = tx.send(true);
        }
    }

    pub fn tg_link(&self) -> String {
        self.config.tg_link()
    }

    pub fn stats_snapshot(&self) -> crate::stats::StatsSnapshot {
        self.stats.snapshot()
    }
}

/// Остановить прокси (сигнал в listener).
pub fn stop_handle(handle: &mut ProxyHandle) {
    handle.stop_with();
}

/// Состояние CF WebSocket: cooldown по (host, tls) и предпочтение TLS.
struct CfWsState {
    timeout_until: StdMutex<HashMap<(String, bool), Instant>>,
    tls_ok: AtomicU64,
    no_tls_ok: AtomicU64,
}

impl CfWsState {
    fn new() -> Self {
        Self {
            timeout_until: StdMutex::new(HashMap::new()),
            tls_ok: AtomicU64::new(0),
            no_tls_ok: AtomicU64::new(0),
        }
    }
    fn prefers_tls(&self) -> bool {
        self.tls_ok.load(Ordering::Relaxed) >= self.no_tls_ok.load(Ordering::Relaxed)
    }
}

pub struct ServerCtx {
    pub config: ProxyConfig,
    pub secret: Vec<u8>,
    pub log: Arc<dyn LogSink>,
    pub stats: Arc<ProxyStats>,
    pub pool: Arc<WsPool>,
    pub balancer: Arc<Balancer>,
    cf_ws: CfWsState,
    replay: StdMutex<ReplayCache>,
    appdata_profile: StdMutex<AppdataProfile>,
    /// Общий HTTP/2-клиент для CF /api (соединения переиспользуются между запросами).
    cf_h2_http: Option<reqwest::Client>,
    /// Кэш выбранного H2-хоста на DC: host → (когда протухает).
    cf_h2_hosts: StdMutex<HashMap<i32, (String, Instant)>>,
    /// TCP fallback: backoff по (ip, port) после неудач (30 c ×2 до 3600 c).
    tcp_failures: StdMutex<HashMap<(String, u16), (u32, Instant)>>,
    /// CF-воркеры: домены на cooldown (429 — до конца суток, 5xx/сеть — 60 c).
    worker_exhausted: StdMutex<HashMap<String, Instant>>,
    /// Время последнего залогированного bad handshake (rate-limit шума).
    last_bad_handshake: StdMutex<Option<Instant>>,
}

impl ServerCtx {
    /// Можно ли пробовать TCP fallback на этот адрес (backoff).
    fn tcp_allowed(&self, ip: &str, port: u16) -> bool {
        let guard = self.tcp_failures.lock().unwrap();
        match guard.get(&(ip.to_string(), port)) {
            Some((_, until)) => Instant::now() >= *until,
            None => true,
        }
    }

    fn tcp_report_failure(&self, ip: &str, port: u16) {
        let mut guard = self.tcp_failures.lock().unwrap();
        let entry = guard.entry((ip.to_string(), port)).or_insert((0, Instant::now()));
        entry.0 = entry.0.saturating_add(1);
        let shift = (entry.0 - 1).min(7);
        let delay = Duration::from_secs(30).saturating_mul(1u32 << shift).min(Duration::from_secs(3600));
        entry.1 = Instant::now() + delay;
    }

    fn tcp_report_success(&self, ip: &str, port: u16) {
        self.tcp_failures.lock().unwrap().remove(&(ip.to_string(), port));
    }

    fn worker_available(&self, domain: &str) -> bool {
        let guard = self.worker_exhausted.lock().unwrap();
        match guard.get(domain) {
            Some(until) => Instant::now() >= *until,
            None => true,
        }
    }

    fn worker_report_failure(&self, domain: &str, status: Option<u16>) {
        let until = match status {
            Some(429) => {
                // лимит бесплатного воркера — до конца суток UTC
                let now = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_secs())
                    .unwrap_or(0);
                let left = 86400 - (now % 86400);
                Instant::now() + Duration::from_secs(left)
            }
            Some(code) if code >= 500 => Instant::now() + Duration::from_secs(60),
            _ => Instant::now() + Duration::from_secs(60),
        };
        self.worker_exhausted
            .lock()
            .unwrap()
            .insert(domain.to_string(), until);
    }
}

const CF_CONNECT_TIMEOUTS: [u64; 5] = [3, 3, 5, 5, 10];
const CF_CONNECT_BUDGET: Duration = Duration::from_secs(15);
const CF_TIMEOUT_COOLDOWN: Duration = Duration::from_secs(30);
const CF_H2_HOST_TTL: Duration = Duration::from_secs(300);
const BRIDGE_WRITE_TIMEOUT: Duration = Duration::from_secs(10);

pub async fn serve(config: ProxyConfig, log: Arc<dyn LogSink>) -> Result<ProxyHandle, String> {
    let secret = match hex::decode(&config.secret) {
        Ok(b) if b.len() == 16 => b,
        _ => return Err("invalid secret: must be 32 hex chars".to_string()),
    };

    // IPv6-адреса нужно заключать в скобки: `[::1]:1443`.
    let addr = if config.host.contains(':') {
        format!("[{}]:{}", config.host, config.port)
    } else {
        format!("{}:{}", config.host, config.port)
    };
    let listener = TcpListener::bind(&addr).await.map_err(|e| e.to_string())?;

    let stats = Arc::new(ProxyStats::new());
    let ctx = Arc::new(ServerCtx {
        config: config.clone(),
        secret,
        log: log.clone(),
        stats: stats.clone(),
        pool: Arc::new(WsPool::new()),
        balancer: Arc::new(Balancer::with_domains(&config.cfproxy_user_domains)),
        cf_ws: CfWsState::new(),
        replay: StdMutex::new(ReplayCache::new(REPLAY_WINDOW, REPLAY_CACHE_SIZE)),
        appdata_profile: StdMutex::new(AppdataProfile::default()),
        cf_h2_http: crate::cf_h2::build_http_client().ok(),
        cf_h2_hosts: StdMutex::new(HashMap::new()),
        tcp_failures: StdMutex::new(HashMap::new()),
        worker_exhausted: StdMutex::new(HashMap::new()),
        last_bad_handshake: StdMutex::new(None),
    });

    let (tx, rx) = tokio::sync::watch::channel(false);
    let ctx2 = ctx.clone();
    tokio::spawn(async move {
        run_listener(listener, ctx2, rx).await;
    });

    // Обновление пула CF-доменов раз в час (как start_cfproxy_domain_refresh).
    // Пользовательские домены отменяют автообновление.
    let flag_tx = if config.cfproxy_user_domains.is_empty() {
        let (flag_tx, mut flag_rx) = tokio::sync::watch::channel(false);
        let ctx3 = ctx.clone();
        tokio::spawn(async move {
            // первый refresh сразу при старте
            let pool = crate::cf_domains::fetch_cfproxy_domains().await;
            if !pool.is_empty() {
                ctx3.balancer.update_domains_list(pool.clone());
                ctx3.log.log(
                    LogLevel::Info,
                    format!("CF proxy domain pool updated from GitHub ({} domains)", pool.len()),
                );
            }
            loop {
                tokio::select! {
                    changed = flag_rx.changed() => {
                        if changed.is_err() || *flag_rx.borrow() {
                            break;
                        }
                    }
                    _ = tokio::time::sleep(Duration::from_secs(3600)) => {}
                }
                let pool = crate::cf_domains::fetch_cfproxy_domains().await;
                if !pool.is_empty() {
                    ctx3.balancer.update_domains_list(pool.clone());
                    ctx3.log.log(
                        LogLevel::Info,
                        format!("CF proxy domain pool updated from GitHub ({} domains)", pool.len()),
                    );
                }
            }
        });
        Some(flag_tx)
    } else {
        None
    };

    // warmup WS-пула: заполнить для DC из dc_redirects в фоне, без блокировки старта.
    if config.pool_size > 0 && !config.dc_redirects.is_empty() {
        let ctx_w = ctx.clone();
        tokio::spawn(async move {
            for (dc, ip) in ctx_w.config.dc_redirects.clone() {
                for is_media in [false, true] {
                    ctx_w.pool.schedule_refill(
                        crate::pool::PoolKey { dc, is_media, is_test_dc: false },
                        ip.clone(),
                        ctx_w.config.clone(),
                        ctx_w.stats.clone(),
                        ctx_w.log.clone(),
                    );
                }
            }
        });
    }

    Ok(ProxyHandle {
        config,
        stats,
        stopped: AtomicBool::new(false),
        stop_tx: Some(tx),
        stop_flag_tx: flag_tx,
    })
}

/// Ожидание сигнала остановки. Возвращается и при закрытии отправителя.
async fn wait_stop(rx: &mut tokio::sync::watch::Receiver<bool>) {
    loop {
        if *rx.borrow() {
            return;
        }
        if rx.changed().await.is_err() {
            return;
        }
    }
}

async fn run_listener(
    listener: TcpListener,
    ctx: Arc<ServerCtx>,
    mut stop_rx: tokio::sync::watch::Receiver<bool>,
) {
    let mut sweep = tokio::time::interval(Duration::from_secs(30));
    let mut last_accept_log: Option<Instant> = None;
    loop {
        tokio::select! {
            _ = wait_stop(&mut stop_rx) => { break; }
            _ = sweep.tick() => { ctx.pool.sweep(); }
            res = listener.accept() => {
                match res {
                    Ok((stream, peer)) => {
                        let ctx = ctx.clone();
                        let label = format!("{}:{}", peer.ip(), peer.port());
                        let mut session_stop = stop_rx.clone();
                        // Сессия отменяется при остановке прокси: её сокеты закрываются,
                        // а не живут до собственного таймаута клиента.
                        tokio::spawn(async move {
                            tokio::select! {
                                _ = handle_client(stream, label, ctx) => {}
                                _ = wait_stop(&mut session_stop) => {}
                            }
                        });
                    }
                    Err(e) => {
                        // Ошибка accept (например, нехватка дескрипторов) не должна
                        // крутить цикл на 100% CPU и заливать лог.
                        if last_accept_log.map_or(true, |t| t.elapsed() >= Duration::from_secs(10)) {
                            ctx.log.log(LogLevel::Warn, format!("accept error: {e}"));
                            last_accept_log = Some(Instant::now());
                        }
                        tokio::time::sleep(Duration::from_millis(250)).await;
                    }
                }
            }
        }
    }
    // После остановки освобождаем простаивающие WS-соединения пула.
    ctx.pool.reset();
}

/// Прочитать handshake: обычные 64 байта или Fake TLS ClientHello + init внутри TLS.
/// Возвращает (handshake-байты, поток клиента). Пустые байты — клиент отвален/замаскирован.
async fn read_handshake(
    mut stream: TcpStream,
    ctx: &Arc<ServerCtx>,
    label: &str,
) -> (Vec<u8>, Option<Box<dyn AsyncStream>>) {
    // PROXY protocol v1: строка "PROXY TCP4 ...\r\n" перед handshake (если включён).
    if ctx.config.proxy_protocol {
        let mut line = Vec::new();
        let mut byte = [0u8; 1];
        loop {
            match tokio::time::timeout(Duration::from_secs(10), stream.read_exact(&mut byte)).await {
                Ok(Ok(_)) => {
                    line.push(byte[0]);
                    if line.ends_with(b"\r\n") || line.len() > 107 {
                        break;
                    }
                }
                _ => return (Vec::new(), None),
            }
        }
        if line.starts_with(b"PROXY ") {
            ctx.log.log(
                LogLevel::Debug,
                format!("[{label}] PROXY protocol: {}", String::from_utf8_lossy(&line).trim()),
            );
        } else {
            ctx.log.log(
                LogLevel::Debug,
                format!("[{label}] expected PROXY header, got: {:?}", String::from_utf8_lossy(&line)),
            );
        }
    }

    let mut first = [0u8; 1];
    match tokio::time::timeout(Duration::from_secs(10), stream.read_exact(&mut first)).await {
        Ok(Ok(_)) => {}
        _ => return (Vec::new(), None),
    }

    let masking = ctx.config.fake_tls_domain.clone();

    if first[0] == TLS_RECORD_HANDSHAKE && !masking.is_empty() {
        let mut hdr_rest = [0u8; 4];
        if tokio::time::timeout(Duration::from_secs(10), stream.read_exact(&mut hdr_rest))
            .await
            .is_err()
        {
            return (Vec::new(), None);
        }
        let record_len = u16::from_be_bytes([hdr_rest[2], hdr_rest[3]]) as usize;
        let mut body = vec![0u8; record_len];
        if tokio::time::timeout(Duration::from_secs(10), stream.read_exact(&mut body))
            .await
            .is_err()
        {
            return (Vec::new(), None);
        }
        let mut client_hello = Vec::with_capacity(5 + record_len);
        client_hello.push(first[0]);
        client_hello.extend_from_slice(&hdr_rest);
        client_hello.extend_from_slice(&body);

        let verified = verify_client_hello(&client_hello, &ctx.secret);
        let replayed = match &verified {
            Some((random, _, _)) => {
                let now = crate::fake_tls::unix_now();
                !ctx.replay.lock().unwrap().first_seen(*random, now)
            }
            None => false,
        };

        if verified.is_none() || replayed {
            ctx.log.log(
                LogLevel::Debug,
                format!(
                    "[{label}] Fake TLS {} -> masking",
                    if replayed { "hello replayed" } else { "verify failed" }
                ),
            );
            ctx.stats.inc_connections_masked();
            proxy_to_masking_domain(stream, client_hello, &masking, label, ctx.log.clone()).await;
            return (Vec::new(), None);
        }

        let (client_random, session_id, _ts) = verified.unwrap();
        let info = parse_client_hello(&client_hello);
        let profile = *ctx.appdata_profile.lock().unwrap();
        let server_hello =
            build_server_hello(&ctx.secret, &client_random, &session_id, &info, &profile);
        let delay_ms = {
            let (lo, hi) = SERVER_HELLO_DELAY;
            let mut b = [0u8; 1];
            rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut b);
            lo + (b[0] as u64 % (hi - lo + 1))
        };
        tokio::time::sleep(Duration::from_millis(delay_ms)).await;
        if stream.write_all(&server_hello).await.is_err() {
            return (Vec::new(), None);
        }
        let _ = stream.flush().await;

        let mut tls = FakeTlsStream::new(stream);
        let hs = match tokio::time::timeout(Duration::from_secs(10), tls.read_exact(64)).await {
            Ok(Ok(h)) => h,
            _ => return (Vec::new(), None),
        };
        return (hs, Some(Box::new(tls)));
    }

    if !masking.is_empty() {
        let _ = stream.write_all(&redirect_response(&masking)).await;
        let _ = stream.flush().await;
        return (Vec::new(), None);
    }

    let mut hs = vec![0u8; 64];
    hs[0] = first[0];
    if tokio::time::timeout(Duration::from_secs(10), stream.read_exact(&mut hs[1..]))
        .await
        .is_err()
    {
        return (Vec::new(), None);
    }
    (hs, Some(Box::new(stream)))
}

async fn handle_client(stream: TcpStream, label: String, ctx: Arc<ServerCtx>) -> Result<(), String> {
    let _ = stream.set_nodelay(true);
    ctx.stats.inc_connections_total();
    ctx.stats.inc_active();
    let _guard = ActiveGuard(ctx.stats.clone());

    let (hs_buf, client) = read_handshake(stream, &ctx, &label).await;
    let client = match client {
        Some(c) => c,
        None => return Ok(()),
    };
    if hs_buf.is_empty() {
        return Ok(());
    }

    let hs = match try_handshake(&hs_buf, &ctx.secret) {
        Some(h) => h,
        None => {
            ctx.stats.inc_connections_bad();
            // Чужой/устаревший секрет (например, старый прокси в Telegram Desktop)
            // стучится постоянно — не забиваем этим лог, пишем не чаще раза в 10 c.
            let mut last = ctx.last_bad_handshake.lock().unwrap();
            let now = Instant::now();
            let should_log = match *last {
                Some(t) => now.duration_since(t) >= Duration::from_secs(10),
                None => true,
            };
            if should_log {
                *last = Some(now);
                ctx.log.log(
                    LogLevel::Debug,
                    format!("[{label}] bad handshake (чужой секрет?)"),
                );
            }
            return Ok(());
        }
    };

    let is_test_dc = hs.dc_id >= 10000 || ctx.config.force_test_dc;
    let dc = if hs.dc_id >= 10000 { hs.dc_id - 10000 } else { hs.dc_id };
    let is_media = hs.is_media;
    let dc_idx: i16 = if is_media { -(dc as i16) } else { dc as i16 };

    let relay_init = generate_relay_init(hs.proto.tag(), dc_idx);
    let crypto = build_crypto_ctx(&hs.client_dec_prekey_iv, &ctx.secret, &relay_init);

    // 1. Пул готовых WS (только для DC из dc_redirects).
    if !is_test_dc {
        if let Some(ws) = ctx.pool.get(
            dc,
            is_media,
            is_test_dc,
            &ctx.config,
            &ctx.stats,
            ctx.log.clone(),
        ) {
            ctx.log.log(LogLevel::Debug, format!("[{label}] DC{dc} -> WS pool hit"));
            ctx.stats.inc_connections_ws();
            return bridge_ws(ws, client, crypto, hs.proto, &label, &ctx, &relay_init).await;
        }
    }

    // 2. Прямой WS к DC.
    let direct_ip = if is_test_dc {
        dc_test_ip(dc).map(|s| s.to_string())
    } else {
        ctx.config
            .dc_redirects
            .get(&dc)
            .cloned()
            .or_else(|| dc_default_ip(dc).map(|s| s.to_string()))
    };

    if let Some(ip) = direct_ip.clone() {
        let domains = ws_domains(dc, is_media);
        let path = if is_test_dc { WS_PATH_TEST } else { WS_PATH };
        for dom in &domains {
            ctx.log.log(
                LogLevel::Info,
                format!(
                    "[{label}] DC{dc}{} -> {dom} ({ip})",
                    if is_media { " media" } else { "" }
                ),
            );
            match RawWebSocket::connect(&ip, dom, Duration::from_secs(8), path, None, true).await {
                Ok(ws) => {
                    ctx.stats.inc_connections_ws();
                    return bridge_ws(ws, client, crypto, hs.proto, &label, &ctx, &relay_init)
                        .await;
                }
                Err(e) => {
                    ctx.stats.inc_ws_errors();
                    ctx.log.log(LogLevel::Warn, format!("[{label}] WS {dom} failed: {e}"));
                }
            }
        }
    }

    // 2.5. CF Worker (только если пользователь задал воркер-домены) — как в апстриме,
    // идёт первым в fallback-цепочке.
    if !is_test_dc && !ctx.config.cfproxy_worker_domains.is_empty() {
        if let Some(ip) = direct_ip.clone() {
            if let Some((ws, worker)) = connect_cf_worker(&ctx, dc, &ip, &label).await {
                ctx.log.log(
                    LogLevel::Info,
                    format!("[{label}] DC{dc} -> CF worker {worker} for {ip}"),
                );
                ctx.stats.inc_connections_cfproxy();
                return bridge_ws(ws, client, crypto, hs.proto, &label, &ctx, &relay_init).await;
            }
        }
    }

    // 3. CF H2 для медиа (как в апстриме: H2 раньше CF WS, если h2_enabled).
    // Хост выбираем ДО того, как забирать клиентский поток: если H2 не поднялся,
    // клиент остаётся целым и уходит в CF WS / TCP fallback.
    if is_media && ctx.config.h2_enabled() && !is_test_dc {
        if let Some((http, host)) = pick_h2_host(&ctx, dc).await {
            let res = crate::cf_h2::relay_cf_h2(
                client,
                dc,
                host.clone(),
                hs.proto,
                label.clone(),
                ctx.log.clone(),
                crypto,
                ctx.stats.clone(),
                http,
            )
            .await;
            if let Err(e) = res {
                ctx.log.log(LogLevel::Warn, format!("[{label}] CF H2 failed: {e}"));
                ctx.cf_h2_hosts
                    .lock()
                    .unwrap()
                    .remove(&dc);
            }
            return Ok(());
        }
        ctx.log.log(
            LogLevel::Debug,
            format!("[{label}] DC{dc} media: H2 host unavailable, trying CF WS"),
        );
    }

    // 4. CF WebSocket (fallback_cfproxy, не тестовый DC).
    if ctx.config.fallback_cfproxy && !is_test_dc {
        if let Some((ws, chosen)) = connect_cf_ws(&ctx, dc, &label).await {
            ctx.log.log(LogLevel::Info, format!("[{label}] DC{dc} -> CF WS {chosen}"));
            ctx.stats.inc_connections_cfproxy();
            return bridge_ws(ws, client, crypto, hs.proto, &label, &ctx, &relay_init).await;
        }
    }

    // 5. TCP fallback на IP дата-центра (с backoff 30 c ×2 до 3600 c).
    if let Some(ip) = direct_ip {
        if !ctx.tcp_allowed(&ip, 443) {
            ctx.log.log(
                LogLevel::Debug,
                format!("[{label}] TCP fallback {ip}:443 skipped (backoff)"),
            );
        } else {
            ctx.log.log(
                LogLevel::Info,
                format!("[{label}] DC{dc} -> TCP fallback {ip}:443"),
            );
            let connected = tokio::time::timeout(
                Duration::from_secs(10),
                TcpStream::connect((ip.as_str(), 443u16)),
            )
            .await;
            match connected {
                Ok(Ok(mut tcp)) => {
                    let _ = tcp.set_nodelay(true);
                    if tcp.write_all(&relay_init).await.is_ok() {
                        ctx.tcp_report_success(&ip, 443);
                        ctx.stats.inc_connections_tcp_fallback();
                        return bridge_tcp(tcp, client, crypto, &label, &ctx).await;
                    }
                    ctx.tcp_report_failure(&ip, 443);
                }
                _ => {
                    ctx.tcp_report_failure(&ip, 443);
                    ctx.log.log(
                        LogLevel::Warn,
                        format!("[{label}] TCP fallback {ip}:443 failed"),
                    );
                }
            }
        }
    }

    ctx.log
        .log(LogLevel::Warn, format!("[{label}] DC{dc}: all transports failed"));
    Ok(())
}

struct ActiveGuard(Arc<ProxyStats>);
impl Drop for ActiveGuard {
    fn drop(&mut self) {
        self.0.dec_active();
    }
}

/// Выбрать H2-хост для DC с кэшем на 5 минут; preflight идёт только при промахе.
async fn pick_h2_host(ctx: &Arc<ServerCtx>, dc: i32) -> Option<(reqwest::Client, String)> {
    let http = ctx.cf_h2_http.clone()?;
    if let Some((host, until)) = ctx.cf_h2_hosts.lock().unwrap().get(&dc).cloned() {
        if Instant::now() < until {
            return Some((http, host));
        }
    }
    let host = crate::cf_h2::pick_host(dc, &http, &ctx.balancer, &ctx.log).await?;
    ctx.cf_h2_hosts
        .lock()
        .unwrap()
        .insert(dc, (host.clone(), Instant::now() + CF_H2_HOST_TTL));
    Some((http, host))
}

/// CF Worker: `/apiws?dst=<IP>&dc=<dc>` на пользовательском воркер-домене.
/// Домены на cooldown пропускаются (429 — до конца суток, 5xx/сеть — 60 c).
async fn connect_cf_worker(
    ctx: &Arc<ServerCtx>,
    dc: i32,
    fallback_dst: &str,
    label: &str,
) -> Option<(RawWebSocket, String)> {
    let mut domains: Vec<String> = ctx
        .config
        .cfproxy_worker_domains
        .iter()
        .filter(|d| crate::cf_domains::is_valid_domain(d))
        .filter(|d| ctx.worker_available(d))
        .cloned()
        .collect();
    if domains.is_empty() {
        return None;
    }
    {
        use rand::seq::SliceRandom;
        domains.shuffle(&mut rand::thread_rng());
    }
    let path = format!("/apiws?dst={fallback_dst}&dc={dc}");
    let secure = !ctx.config.disable_secure;
    let deadline = tokio::time::Instant::now() + CF_CONNECT_BUDGET;

    for domain in domains {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            break;
        }
        match RawWebSocket::connect(
            &domain,
            &domain,
            Duration::from_secs(10).min(remaining),
            &path,
            None,
            secure,
        )
        .await
        {
            Ok(ws) => return Some((ws, domain)),
            Err(WsError::Handshake(h)) => {
                if h.status_code == 429 || h.status_code >= 500 {
                    ctx.worker_report_failure(&domain, Some(h.status_code));
                    ctx.log.log(
                        LogLevel::Warn,
                        format!("[{label}] CF worker {domain} disabled: HTTP {}", h.status_code),
                    );
                } else {
                    ctx.log.log(
                        LogLevel::Debug,
                        format!("[{label}] CF worker {domain} failed: {h}"),
                    );
                }
            }
            Err(e) => {
                ctx.worker_report_failure(&domain, None);
                ctx.log.log(
                    LogLevel::Debug,
                    format!("[{label}] CF worker {domain} failed: {e}"),
                );
            }
        }
    }
    None
}

/// CF WebSocket: перебор доменов балансировщика с таймаутами и cooldown.
async fn connect_cf_ws(ctx: &Arc<ServerCtx>, dc: i32, label: &str) -> Option<(RawWebSocket, String)> {
    let secure = !ctx.config.disable_secure;
    let domains = ctx.balancer.get_domains_for_dc(dc);
    let mut timeouts = 0usize;
    let tls_first = ctx.cf_ws.prefers_tls();
    let deadline = tokio::time::Instant::now() + CF_CONNECT_BUDGET;

    for base in domains {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            break;
        }
        let host = format!("kws{dc}.{base}");
        let use_tls = secure && (tls_first != (timeouts % 2 == 1));
        let key = (host.clone(), use_tls);
        {
            let mut guard = ctx.cf_ws.timeout_until.lock().unwrap();
            if let Some(until) = guard.get(&key) {
                if Instant::now() < *until {
                    continue;
                }
                guard.remove(&key);
            }
        }
        let attempt_timeout = Duration::from_secs(CF_CONNECT_TIMEOUTS[timeouts.min(4)]).min(remaining);
        match RawWebSocket::connect(&host, &host, attempt_timeout, WS_PATH, None, use_tls).await {
            Ok(ws) => {
                if use_tls {
                    ctx.cf_ws.tls_ok.fetch_add(1, Ordering::Relaxed);
                } else {
                    ctx.cf_ws.no_tls_ok.fetch_add(1, Ordering::Relaxed);
                }
                ctx.cf_ws.timeout_until.lock().unwrap().remove(&key);
                return Some((ws, host));
            }
            Err(WsError::Timeout) => {
                ctx.cf_ws
                    .timeout_until
                    .lock()
                    .unwrap()
                    .insert(key, Instant::now() + CF_TIMEOUT_COOLDOWN);
                timeouts += 1;
                if timeouts >= CF_CONNECT_TIMEOUTS.len() {
                    break;
                }
            }
            Err(e) => {
                ctx.log.log(
                    LogLevel::Debug,
                    format!("[{label}] CF WS {host} tls={use_tls} failed: {e}"),
                );
            }
        }
    }
    None
}

/// Мост client ↔ WS с перешифрованием (как `bridge_ws_reencrypt`).
async fn bridge_ws(
    mut ws: RawWebSocket,
    mut client: Box<dyn AsyncStream>,
    mut ctx_crypto: CryptoCtx,
    proto: Proto,
    label: &str,
    ctx: &Arc<ServerCtx>,
    relay_init: &[u8],
) -> Result<(), String> {
    if ws.send(relay_init).await.is_err() {
        ctx.log
            .log(LogLevel::Warn, format!("[{label}] WS send relay_init failed"));
        return Ok(());
    }

    let mut splitter = MsgSplitter::new(proto.int());
    let mut buf = vec![0u8; 65536];

    loop {
        tokio::select! {
            n = client.read(&mut buf) => {
                match n {
                    Ok(0) | Err(_) => {
                        let tail = splitter.flush();
                        if !tail.is_empty() {
                            let _ = tokio::time::timeout(BRIDGE_WRITE_TIMEOUT, ws.send_batch(&tail)).await;
                        }
                        break;
                    }
                    Ok(n) => {
                        ctx.stats.add_bytes_up(n as u64);
                        let plain = ctx_crypto.clt_dec.update(&buf[..n]);
                        let ws_bytes = ctx_crypto.tg_enc.update(&plain);
                        let parts = splitter.split(&ws_bytes, &plain);
                        if parts.is_empty() { continue; }
                        let send = async {
                            if parts.len() > 1 {
                                ws.send_batch(&parts).await
                            } else {
                                ws.send(&parts[0]).await
                            }
                        };
                        if !matches!(tokio::time::timeout(BRIDGE_WRITE_TIMEOUT, send).await, Ok(Ok(()))) {
                            break;
                        }
                    }
                }
            }
            msg = ws.recv() => {
                match msg {
                    Some(data) => {
                        ctx.stats.add_bytes_down(data.len() as u64);
                        let plain = ctx_crypto.tg_dec.update(&data);
                        let to_clt = ctx_crypto.clt_enc.update(&plain);
                        let write = async {
                            client.write_all(&to_clt).await?;
                            client.flush().await
                        };
                        if !matches!(tokio::time::timeout(BRIDGE_WRITE_TIMEOUT, write).await, Ok(Ok(()))) {
                            break;
                        }
                    }
                    None => break,
                }
            }
        }
    }

    ws.close().await;
    let _ = client.shutdown().await;
    ctx.log
        .log(LogLevel::Debug, format!("[{label}] WS session closed"));
    Ok(())
}

/// Мост client ↔ TCP (fallback) с перешифрованием.
async fn bridge_tcp(
    remote: TcpStream,
    client: Box<dyn AsyncStream>,
    ctx_crypto: CryptoCtx,
    label: &str,
    ctx: &Arc<ServerCtx>,
) -> Result<(), String> {
    bridge_tcp_with_timeout(remote, client, ctx_crypto, label, ctx, BRIDGE_WRITE_TIMEOUT).await
}

async fn bridge_tcp_with_timeout(
    remote: TcpStream,
    mut client: Box<dyn AsyncStream>,
    mut ctx_crypto: CryptoCtx,
    label: &str,
    ctx: &Arc<ServerCtx>,
    write_timeout: Duration,
) -> Result<(), String> {
    let (mut rr, mut rw) = remote.into_split();
    let mut cbuf = vec![0u8; 65536];
    let mut rbuf = vec![0u8; 65536];
    loop {
        tokio::select! {
            n = client.read(&mut cbuf) => {
                match n {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        ctx.stats.add_bytes_up(n as u64);
                        let plain = ctx_crypto.clt_dec.update(&cbuf[..n]);
                        let out = ctx_crypto.tg_enc.update(&plain);
                        let write = async {
                            rw.write_all(&out).await?;
                            rw.flush().await
                        };
                        if !matches!(tokio::time::timeout(write_timeout, write).await, Ok(Ok(()))) {
                            break;
                        }
                    }
                }
            }
            n = rr.read(&mut rbuf) => {
                match n {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        ctx.stats.add_bytes_down(n as u64);
                        let plain = ctx_crypto.tg_dec.update(&rbuf[..n]);
                        let out = ctx_crypto.clt_enc.update(&plain);
                        let write = async {
                            client.write_all(&out).await?;
                            client.flush().await
                        };
                        if !matches!(tokio::time::timeout(write_timeout, write).await, Ok(Ok(()))) {
                            break;
                        }
                    }
                }
            }
        }
    }
    let _ = rw.shutdown().await;
    let _ = client.shutdown().await;
    ctx.log
        .log(LogLevel::Debug, format!("[{label}] TCP session closed"));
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
            stop_flag_tx: None,
        };
        assert!(!handle.is_stopped());
        handle.stopped.store(true, Ordering::Relaxed);
        assert!(handle.is_stopped());
        assert!(handle.tg_link().starts_with("tg://proxy?"));
    }

    #[tokio::test]
    async fn bridge_tcp_exits_when_peer_stops_reading() {
        use tokio::io::AsyncWriteExt;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let accept = tokio::spawn(async move { listener.accept().await.unwrap().0 });
        let remote = tokio::net::TcpStream::connect(addr).await.unwrap();
        let _peer = accept.await.unwrap(); // не читает из сокета

        let (mut client_io, client_stream) = tokio::io::duplex(64 * 1024);
        let ctx = Arc::new(ServerCtx {
            config: ProxyConfig::default(),
            secret: vec![0u8; 16],
            log: Arc::new(NullLogSink),
            stats: Arc::new(ProxyStats::new()),
            pool: Arc::new(WsPool::new()),
            balancer: Arc::new(Balancer::new()),
            cf_ws: CfWsState::new(),
            replay: StdMutex::new(ReplayCache::new(REPLAY_WINDOW, REPLAY_CACHE_SIZE)),
            appdata_profile: StdMutex::new(AppdataProfile::default()),
            cf_h2_http: None,
            cf_h2_hosts: StdMutex::new(HashMap::new()),
            tcp_failures: StdMutex::new(HashMap::new()),
            worker_exhausted: StdMutex::new(HashMap::new()),
            last_bad_handshake: StdMutex::new(None),
        });
        let crypto = build_crypto_ctx(&[0u8; 48], &[0u8; 16], &[0u8; 64]);
        let bridge = tokio::spawn(async move {
            bridge_tcp_with_timeout(
                remote,
                Box::new(client_stream),
                crypto,
                "test",
                &ctx,
                Duration::from_millis(100),
            )
            .await
        });
        let writer = tokio::spawn(async move {
            let _ = client_io.write_all(&vec![0u8; 8 * 1024 * 1024]).await;
        });
        tokio::time::sleep(Duration::from_millis(200)).await;
        writer.abort();

        let res = tokio::time::timeout(Duration::from_secs(2), bridge)
            .await
            .expect("bridge must not deadlock when remote stops reading");
        assert!(res.is_ok());
    }
}
