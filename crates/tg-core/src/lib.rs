//! tg-core — стартовое ядро NODUS: локальный MTProto-прокси для Telegram Desktop.
//!
//! Что уже реализовано и покрыто тестами (опорные модули, агент расширяет, а не переписывает):
//! - [`consts`] — константы протокола, IP дата-центров, `ws_domains()`;
//! - [`config`] — `ProxyConfig` с дефолтами апстрима, парсинг `DC:IP`;
//! - [`crypto`] — собственная реализация AES-256-CTR стрима + `CryptoCtx`;
//! - [`handshake`] — `_try_handshake`, `_generate_relay_init`, `_build_crypto_ctx` (паритет с Python);
//! - [`msg_splitter`] — разбиение потока на MTProto-пакеты;
//! - [`cf_domains`] — декодер CF-доменов (`_dd`) и дефолтный пул;
//! - [`stats`] — атомарные счётчики.
//!
//! Реализовано: `server::serve` (TCP listener + handshake + TLS/WS мост к DC Telegram).
//! Пулы соединений, CF H2 и Fake TLS — следующие этапы (разделы 5 и 11 брифа).

pub mod cf_domains;
pub mod cf_h2;
pub mod fake_tls;
pub mod config;
pub mod consts;
pub mod crypto;
pub mod handshake;
pub mod msg_splitter;
pub mod server;
pub mod stats;

pub use config::{coerce_domain_list, parse_dc_ip_list, ProxyConfig};
pub use consts::{dc_default_ip, dc_test_ip, ws_domains};
pub use crypto::{AesCtrStream, CryptoCtx};
pub use crypto::build_crypto_ctx;
pub use handshake::{generate_relay_init, try_handshake, Handshake, Proto};
pub use msg_splitter::MsgSplitter;
pub use stats::{ProxyStats, StatsSnapshot};
