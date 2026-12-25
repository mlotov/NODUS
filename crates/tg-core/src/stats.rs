//! Счётчики прокси. Паритет с `proxy/stats.py`, но на атомиках:
//! в Rust мост крутится в нескольких tokio-тасках, Python-вариант с обычными полями не переносится.

use std::sync::atomic::{AtomicU64, Ordering};

macro_rules! counters {
    ($($name:ident),+ $(,)?) => {
        pub struct ProxyStats {
            $(pub $name: AtomicU64),+
        }
        impl Default for ProxyStats {
            fn default() -> Self {
                Self { $($name: AtomicU64::new(0)),+ }
            }
        }
        impl ProxyStats {
            pub fn new() -> Self { Self::default() }
            $(
                pub fn $name(&self) -> u64 { self.$name.load(Ordering::Relaxed) }
            )+
            pub fn snapshot(&self) -> StatsSnapshot {
                StatsSnapshot { $($name: self.$name()),+ }
            }
        }
    };
}

counters! {
    connections_total,
    connections_active,
    connections_ws,
    connections_h2,
    h2_tcp_connections,
    h2_requests,
    h2_errors,
    connections_tcp_fallback,
    connections_cfproxy,
    connections_fronting,
    connections_bad,
    connections_masked,
    ws_errors,
    bytes_up,
    bytes_down,
    pool_hits,
    pool_misses,
    cf_pool_hits,
    cf_pool_misses
}

impl ProxyStats {
    // inc-методы расписаны явно: concat-идентификаторов в macro_rules на стабильном Rust нет.
    pub fn inc_connections_total(&self) { self.connections_total.fetch_add(1, Ordering::Relaxed); }
    pub fn inc_connections_ws(&self) { self.connections_ws.fetch_add(1, Ordering::Relaxed); }
    pub fn inc_connections_h2(&self) { self.connections_h2.fetch_add(1, Ordering::Relaxed); }
    pub fn inc_h2_tcp_connections(&self) { self.h2_tcp_connections.fetch_add(1, Ordering::Relaxed); }
    pub fn inc_h2_requests(&self) { self.h2_requests.fetch_add(1, Ordering::Relaxed); }
    pub fn inc_h2_errors(&self) { self.h2_errors.fetch_add(1, Ordering::Relaxed); }
    pub fn inc_connections_tcp_fallback(&self) { self.connections_tcp_fallback.fetch_add(1, Ordering::Relaxed); }
    pub fn inc_connections_cfproxy(&self) { self.connections_cfproxy.fetch_add(1, Ordering::Relaxed); }
    pub fn inc_connections_fronting(&self) { self.connections_fronting.fetch_add(1, Ordering::Relaxed); }
    pub fn inc_connections_bad(&self) { self.connections_bad.fetch_add(1, Ordering::Relaxed); }
    pub fn inc_connections_masked(&self) { self.connections_masked.fetch_add(1, Ordering::Relaxed); }
    pub fn inc_ws_errors(&self) { self.ws_errors.fetch_add(1, Ordering::Relaxed); }
    pub fn inc_pool_hits(&self) { self.pool_hits.fetch_add(1, Ordering::Relaxed); }
    pub fn inc_pool_misses(&self) { self.pool_misses.fetch_add(1, Ordering::Relaxed); }
    pub fn inc_cf_pool_hits(&self) { self.cf_pool_hits.fetch_add(1, Ordering::Relaxed); }
    pub fn inc_cf_pool_misses(&self) { self.cf_pool_misses.fetch_add(1, Ordering::Relaxed); }

    pub fn add_bytes_up(&self, n: u64) {
        self.bytes_up.fetch_add(n, Ordering::Relaxed);
    }
    pub fn add_bytes_down(&self, n: u64) {
        self.bytes_down.fetch_add(n, Ordering::Relaxed);
    }
    pub fn inc_active(&self) {
        self.connections_active.fetch_add(1, Ordering::Relaxed);
    }
    pub fn dec_active(&self) {
        self.connections_active.fetch_sub(1, Ordering::Relaxed);
    }
}

#[derive(Debug, Clone, Copy, Default)]
pub struct StatsSnapshot {
    pub connections_total: u64,
    pub connections_active: u64,
    pub connections_ws: u64,
    pub connections_h2: u64,
    pub h2_tcp_connections: u64,
    pub h2_requests: u64,
    pub h2_errors: u64,
    pub connections_tcp_fallback: u64,
    pub connections_cfproxy: u64,
    pub connections_fronting: u64,
    pub connections_bad: u64,
    pub connections_masked: u64,
    pub ws_errors: u64,
    pub bytes_up: u64,
    pub bytes_down: u64,
    pub pool_hits: u64,
    pub pool_misses: u64,
    pub cf_pool_hits: u64,
    pub cf_pool_misses: u64,
}

impl StatsSnapshot {
    /// Однострочная сводка как `stats.summary()` в Python (для логов и UI).
    pub fn summary(&self) -> String {
        let pool_total = self.pool_hits + self.pool_misses;
        let pool_s = if pool_total > 0 {
            format!("{}/{}", self.pool_hits, pool_total)
        } else {
            "n/a".into()
        };
        let cf_total = self.cf_pool_hits + self.cf_pool_misses;
        let cf_s = if cf_total > 0 {
            format!("{}/{}", self.cf_pool_hits, cf_total)
        } else {
            "n/a".into()
        };
        format!(
            "total={} active={} ws={} h2={} h2_tcp={} h2_req={} h2_err={} tcp_fb={} cf={} front={} bad={} masked={} err={} pool={} cf_pool={} up={} down={}",
            self.connections_total,
            self.connections_active,
            self.connections_ws,
            self.connections_h2,
            self.h2_tcp_connections,
            self.h2_requests,
            self.h2_errors,
            self.connections_tcp_fallback,
            self.connections_cfproxy,
            self.connections_fronting,
            self.connections_bad,
            self.connections_masked,
            self.ws_errors,
            pool_s,
            cf_s,
            human_bytes(self.bytes_up),
            human_bytes(self.bytes_down),
        )
    }
}

/// `human_bytes` из utils.py.
pub fn human_bytes(n: u64) -> String {
    let mut value = n as f64;
    for unit in ["B", "KB", "MB", "GB"] {
        if value.abs() < 1024.0 {
            return format!("{value:.1}{unit}");
        }
        value /= 1024.0;
    }
    format!("{value:.1}TB")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counters_and_summary() {
        let s = ProxyStats::new();
        s.inc_connections_total();
        s.inc_active();
        s.add_bytes_up(2048);
        s.add_bytes_down(512);
        s.dec_active();
        let snap = s.snapshot();
        assert_eq!(snap.connections_total, 1);
        assert_eq!(snap.connections_active, 0);
        assert_eq!(snap.bytes_up, 2048);
        let text = snap.summary();
        assert!(text.contains("total=1"), "{text}");
        assert!(text.contains("up=2.0KB"), "{text}");
        assert!(text.contains("down=512.0B"), "{text}");
        assert!(text.contains("pool=n/a"), "{text}");
    }
}
