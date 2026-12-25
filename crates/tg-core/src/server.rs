//! Публичный API сетевого сервера прокси.
//!
//! В стартере `serve` — заглушка: реализация сервера (listener, пулы, мост,
//! fallback) — этап 2–3 по брифу (разделы 5 и 11). Структура API при этом
//! финальная: Tauri-бэкенд вызывает `serve(config, log_sink)`, получает
//! `ProxyHandle`, дёргает `stop()` при выключении тумблера.
//!
//! Когда агент реализует сервер, сюда добавляются (в этом порядке):
//! 1. listener на config.host:port + watchdog перезапуска (как `_run` в Python);
//! 2. `_handle_client`: init -> try_handshake -> relay_init -> build_crypto_ctx
//!    -> ws_pool.get() либо do_fallback;
//! 3. пулы/мост/fallback по модулям брифа (см. Приложение A в BRIEF-NODUS).

use std::sync::Arc;

use crate::config::ProxyConfig;
use crate::stats::ProxyStats;

/// Куда ядро пишет логи: приложение подставляет свой sink в ring-buffer.
/// Секрет в сообщения не класть (в Python его логируют — мы так не делаем).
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

/// Пустой sink для тестов и dev-запуска.
pub struct NullLogSink;
impl LogSink for NullLogSink {
    fn log(&self, _level: LogLevel, _message: String) {}
}

pub struct ProxyHandle {
    pub config: ProxyConfig,
    pub stats: Arc<ProxyStats>,
    stopped: std::sync::atomic::AtomicBool,
}

impl ProxyHandle {
    pub fn is_stopped(&self) -> bool {
        self.stopped.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Остановить сервер (закрыть listener и все клиентские задачи).
    /// В стартере только помечает состояние; реальная остановка — с сервером.
    pub fn stop(&self) {
        self.stopped.store(true, std::sync::atomic::Ordering::Relaxed);
    }

    pub fn tg_link(&self) -> String {
        self.config.tg_link()
    }
}

/// Запуск прокси. Ошибка с текстом — осознанная часть стартера:
/// UI покажет её пользователю вместо молчаливого «всё работает».
pub async fn serve(
    config: ProxyConfig,
    _log: Arc<dyn LogSink>,
) -> Result<ProxyHandle, String> {
    let _ = &config;
    Err(
        "tg-core: сетевой сервер ещё не реализован (стартер). См. BRIEF-NODUS, этап 2: \
         listener + handle_client + пулы + мост по proxy/*.py"
            .to_string(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn handle_lifecycle_stub() {
        // tokio появится в зависимостях при реализации сервера (агент добавит для serve).
        let handle = ProxyHandle {
            config: ProxyConfig::default(),
            stats: Arc::new(ProxyStats::new()),
            stopped: std::sync::atomic::AtomicBool::new(false),
        };
        assert!(!handle.is_stopped());
        handle.stop();
        assert!(handle.is_stopped());
        assert!(handle.tg_link().starts_with("tg://proxy?"));
    }
}
