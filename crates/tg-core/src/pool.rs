//! Пул готовых WS-соединений к DC Telegram и балансировщик CF-доменов.
//! Паритет с `proxy/pool.py::_WsPool` и `proxy/balancer.py`.

use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use rand::seq::SliceRandom;

use crate::config::ProxyConfig;
use crate::consts::{ws_domains, WS_PATH, WS_PATH_TEST};
use crate::raw_ws::RawWebSocket;
use crate::server::LogSink;
use crate::stats::ProxyStats;

pub const WS_POOL_MAX_AGE: Duration = Duration::from_secs(120);
pub const WS_POOL_CHECK_INTERVAL: Duration = Duration::from_secs(5);
pub const REFILL_BACKOFF_INITIAL: Duration = Duration::from_secs(1);
pub const REFILL_BACKOFF_MAX: Duration = Duration::from_secs(3600);
pub const FRONTING_SNI: &str = "sprinthost.ru";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct PoolKey {
    pub dc: i32,
    pub is_media: bool,
    pub is_test_dc: bool,
}

type Bucket = VecDeque<(RawWebSocket, Instant)>;

/// Пул свободных WS-соединений к DC Telegram.
pub struct WsPool {
    idle: Mutex<HashMap<PoolKey, Bucket>>,
    refilling: Mutex<std::collections::HashSet<PoolKey>>,
    refill_failures: Mutex<HashMap<PoolKey, u32>>,
    refill_after: Mutex<HashMap<PoolKey, Instant>>,
    try_fronting_first: AtomicBool,
}

impl Default for WsPool {
    fn default() -> Self {
        Self::new()
    }
}

impl WsPool {
    pub fn new() -> Self {
        Self {
            idle: Mutex::new(HashMap::new()),
            refilling: Mutex::new(std::collections::HashSet::new()),
            refill_failures: Mutex::new(HashMap::new()),
            refill_after: Mutex::new(HashMap::new()),
            try_fronting_first: AtomicBool::new(false),
        }
    }

    /// Взять готовое соединение. None — пул пуст (или пул выключен), вызывающий идёт своим путём.
    pub fn get(
        self: &Arc<Self>,
        dc: i32,
        is_media: bool,
        is_test_dc: bool,
        cfg: &ProxyConfig,
        stats: &Arc<ProxyStats>,
        log: Arc<dyn LogSink>,
    ) -> Option<RawWebSocket> {
        let target_ip = cfg.dc_redirects.get(&dc)?.clone();
        if cfg.pool_size == 0 {
            return None;
        }
        let key = PoolKey { dc, is_media, is_test_dc };
        let now = Instant::now();

        let mut guard = self.idle.lock().unwrap();
        let bucket = guard.entry(key).or_default();
        while let Some((ws, created)) = bucket.pop_front() {
            if now.duration_since(created) >= WS_POOL_MAX_AGE || ws.is_closed() {
                drop(ws);
                continue;
            }
            stats.inc_pool_hits();
            drop(guard);
            self.schedule_refill(key, target_ip, cfg.clone(), stats.clone(), log);
            return Some(ws);
        }
        drop(guard);

        stats.inc_pool_misses();
        self.schedule_refill(key, target_ip, cfg.clone(), stats.clone(), log);
        None
    }

    pub fn schedule_refill(
        self: &Arc<Self>,
        key: PoolKey,
        target_ip: String,
        cfg: ProxyConfig,
        stats: Arc<ProxyStats>,
        log: Arc<dyn LogSink>,
    ) {
        if cfg.pool_size == 0 {
            return;
        }
        {
            let mut r = self.refilling.lock().unwrap();
            if r.contains(&key) {
                return;
            }
            if let Some(after) = self.refill_after.lock().unwrap().get(&key) {
                if Instant::now() < *after {
                    return;
                }
            }
            r.insert(key);
        }
        let pool = self.clone();
        tokio::spawn(async move {
            pool.refill(key, target_ip, cfg, stats, log).await;
        });
    }

    /// Заполнить пул (вызывается из задачи с Arc<WsPool>).
    pub async fn refill(self: &Arc<Self>, key: PoolKey, target_ip: String, cfg: ProxyConfig, stats: Arc<ProxyStats>, log: Arc<dyn LogSink>) {
        let path = if key.is_test_dc { WS_PATH_TEST } else { WS_PATH };
        let domains = ws_domains(key.dc, key.is_media);

        let needed = {
            let mut guard = self.idle.lock().unwrap();
            let bucket = guard.entry(key).or_default();
            // чистим протухшее
            let now = Instant::now();
            bucket.retain(|(ws, created)| now.duration_since(*created) < WS_POOL_MAX_AGE && !ws.is_closed());
            cfg.pool_size.saturating_sub(bucket.len())
        };
        if needed == 0 {
            self.refilling.lock().unwrap().remove(&key);
            return;
        }

        let mut connected = 0usize;
        let mut results: Vec<RawWebSocket> = Vec::new();
        for _ in 0..needed {
            if let Some(ws) = self.connect_one(&target_ip, &domains, path, &stats, log.clone()).await {
                results.push(ws);
                connected += 1;
            }
        }

        {
            let mut guard = self.idle.lock().unwrap();
            let bucket = guard.entry(key).or_default();
            for ws in results {
                bucket.push_back((ws, Instant::now()));
            }
        }

        if connected > 0 {
            self.refill_failures.lock().unwrap().remove(&key);
            self.refill_after.lock().unwrap().remove(&key);
        } else {
            let failures = {
                let mut f = self.refill_failures.lock().unwrap();
                let e = f.entry(key).or_insert(0);
                *e += 1;
                *e
            };
            let delay = REFILL_BACKOFF_INITIAL
                .saturating_mul(1u32 << (failures - 1).min(12))
                .min(REFILL_BACKOFF_MAX);
            self.refill_after.lock().unwrap().insert(key, Instant::now() + delay);
            log.log(
                crate::server::LogLevel::Debug,
                format!("WS pool refill failed DC{}{}{}, retry in {}s", key.dc, if key.is_test_dc { "t" } else { "" }, if key.is_media { "m" } else { "" }, delay.as_secs()),
            );
        }
        self.refilling.lock().unwrap().remove(&key);
    }

    async fn connect_one(&self, target_ip: &str, domains: &[String], path: &str, stats: &Arc<ProxyStats>, log: Arc<dyn LogSink>) -> Option<RawWebSocket> {
        let front_first = self.try_fronting_first.load(Ordering::Relaxed);
        let modes = if front_first { [true, false] } else { [false, true] };
        for domain in domains {
            for fronted in modes {
                let timeout = if fronted { Duration::from_secs(7) } else { Duration::from_secs(8) };
                let sni = if fronted { Some(FRONTING_SNI) } else { None };
                match RawWebSocket::connect(target_ip, domain, timeout, path, sni, true).await {
                    Ok(ws) => {
                        self.try_fronting_first.store(fronted, Ordering::Relaxed);
                        if fronted {
                            stats.inc_connections_fronting();
                        }
                        log.log(
                            crate::server::LogLevel::Debug,
                            format!("WS pool connected {domain}{path} via {target_ip} (fronting={fronted})"),
                        );
                        return Some(ws);
                    }
                    Err(e) => {
                        stats.inc_ws_errors();
                        log.log(
                            crate::server::LogLevel::Debug,
                            format!("WS pool connect {domain}{path} via {target_ip} (fronting={fronted}): {e}"),
                        );
                    }
                }
            }
        }
        None
    }

    /// Убрать протухшие соединения (периодическая чистка).
    pub fn sweep(&self) {
        let now = Instant::now();
        let mut guard = self.idle.lock().unwrap();
        for bucket in guard.values_mut() {
            bucket.retain(|(ws, created)| now.duration_since(*created) < WS_POOL_MAX_AGE && !ws.is_closed());
        }
    }

    pub fn reset(&self) {
        self.idle.lock().unwrap().clear();
        self.refilling.lock().unwrap().clear();
        self.refill_failures.lock().unwrap().clear();
        self.refill_after.lock().unwrap().clear();
        self.try_fronting_first.store(false, Ordering::Relaxed);
    }

    pub fn idle_count(&self) -> usize {
        self.idle.lock().unwrap().values().map(|b| b.len()).sum()
    }
}

/// Балансировщик CF-доменов: на каждый DC закреплён один домен.
pub struct Balancer {
    domains: Mutex<Vec<String>>,
    dc_to_domain: Mutex<HashMap<i32, String>>,
}

impl Default for Balancer {
    fn default() -> Self {
        Self::new()
    }
}

impl Balancer {
    pub fn new() -> Self {
        Self::with_domains(&[])
    }

    /// Создать балансировщик с пользовательским пулом доменов.
    /// Пустой список → дефолтный пул. Нормализация через normalize_domain_pool.
    pub fn with_domains(domains: &[String]) -> Self {
        let normalized = crate::cf_domains::normalize_domain_pool(domains);
        let pool = if normalized.is_empty() {
            crate::cf_domains::CFPROXY_DEFAULT_DOMAINS
                .iter()
                .map(|s| s.to_string())
                .collect::<Vec<_>>()
        } else {
            normalized
        };
        let b = Self {
            domains: Mutex::new(Vec::new()),
            dc_to_domain: Mutex::new(HashMap::new()),
        };
        b.update_domains_list(pool);
        b
    }

    pub fn update_domains_list(&self, domains: Vec<String>) {
        let mut d = self.domains.lock().unwrap();
        if *d == domains {
            return;
        }
        *d = domains.clone();
        let mut map = self.dc_to_domain.lock().unwrap();
        map.clear();
        let mut rng = rand::thread_rng();
        for dc in [1, 2, 3, 4, 5, 203] {
            if let Some(pick) = domains.choose(&mut rng) {
                map.insert(dc, pick.clone());
            }
        }
    }

    pub fn update_domain_for_dc(&self, dc: i32, domain: &str) -> bool {
        let mut map = self.dc_to_domain.lock().unwrap();
        if map.get(&dc).map(|s| s.as_str()) == Some(domain) {
            return false;
        }
        map.insert(dc, domain.to_string());
        true
    }

    /// Порядок доменов для DC: закреплённый, затем остальные в случайном порядке.
    pub fn get_domains_for_dc(&self, dc: i32) -> Vec<String> {
        let current = self.dc_to_domain.lock().unwrap().get(&dc).cloned();
        let mut rest: Vec<String> = self
            .domains
            .lock()
            .unwrap()
            .iter()
            .filter(|d| Some(*d) != current.as_ref())
            .cloned()
            .collect();
        rest.shuffle(&mut rand::thread_rng());
        let mut out = Vec::new();
        if let Some(c) = current {
            out.push(c);
        }
        out.extend(rest);
        out
    }

    pub fn domains(&self) -> Vec<String> {
        self.domains.lock().unwrap().clone()
    }
}

#[cfg(test)]
mod balancer_tests {
    use super::Balancer;

    #[test]
    fn with_user_domains() {
        let b = Balancer::with_domains(&["a.example.com".into(), "b.example.com".into()]);
        let mut d = b.domains();
        d.sort();
        assert_eq!(d, vec!["a.example.com", "b.example.com"]);
    }

    #[test]
    fn empty_falls_back_to_default() {
        let b = Balancer::with_domains(&[]);
        assert!(!b.domains().is_empty());
        // default pool is non-empty
        let def = Balancer::new();
        assert_eq!(b.domains().len(), def.domains().len());
    }
}
