//! tg-core — ядро NODUS: локальный MTProto-прокси для Telegram Desktop.
//!
//! Модули:
//! - [`consts`] — константы протокола, IP дата-центров, `ws_domains()`;
//! - [`config`] — `ProxyConfig` с дефолтами апстрима, парсинг `DC:IP`;
//! - [`crypto`] — AES-256-CTR стрим + `CryptoCtx`;
//! - [`handshake`] — `_try_handshake`, `_generate_relay_init`, `_build_crypto_ctx`;
//! - [`msg_splitter`] — разбиение потока на MTProto-пакеты;
//! - [`raw_ws`] — сырой WebSocket-клиент (маскирование, фрагментация, ping/pong);
//! - [`pool`] — пул WS к DC и балансировщик CF-доменов;
//! - [`cf_domains`] — декодер CF-доменов (`_dd`) и дефолтный пул;
//! - [`cf_h2`] — MTProto поверх CF HTTP/2;
//! - [`fake_tls`] — Fake TLS (режим `ee`): ClientHello/ServerHello, маскировка;
//! - [`server`] — TCP listener, fallback-цепочка, мост client↔WS/TCP/H2;
//! - [`stats`] — атомарные счётчики.

pub mod cf_domains;
pub mod cf_h2;
pub mod config;
pub mod consts;
pub mod crypto;
pub mod fake_tls;
pub mod handshake;
pub mod msg_splitter;
pub mod pool;
pub mod raw_ws;
pub mod server;
pub mod stats;

pub use config::{coerce_domain_list, parse_dc_ip_list, ProxyConfig};
pub use consts::{dc_default_ip, dc_test_ip, ws_domains};
pub use crypto::build_crypto_ctx;
pub use crypto::{AesCtrStream, CryptoCtx};
pub use handshake::{generate_relay_init, try_handshake, Handshake, Proto};
pub use msg_splitter::MsgSplitter;
pub use stats::{ProxyStats, StatsSnapshot};
