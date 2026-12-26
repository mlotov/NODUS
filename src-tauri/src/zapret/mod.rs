//! Подсистема автообновления компонента zapret (BRIEF-NODUS-ZapretAutoUpdate).
//!
//! Модули:
//! - [`semver`] — сравнение версий `x.y.z`;
//! - [`manifest`] — схема манифеста, выбор версии по `min_nodus_version`;
//! - [`channel`] — каналы `signed` / `upstream-direct`;
//! - [`downloader`] — скачивание с проверкой SHA-256;
//! - [`extractor`] — безопасная распаковка zip;
//! - [`strategies_gen`] — генерация `strategies.json` из `general*.bat`;
//! - [`store`] — версионное хранилище (`versions/`, `current.json`, vault);
//! - [`update`] — оркестрация пайплайна, health-check, rollback;
//! - [`ipset`] — обновление IPSet-листа;
//! - [`hosts`] — проверка hosts;
//! - [`validate`] — проверки входных значений;
//! - [`cmdline`] — экранирование аргументов для elevated-helper.

pub mod channel;
pub mod cmdline;
pub mod downloader;
pub mod extractor;
pub mod hosts;
pub mod ipset;
pub mod manifest;
pub mod semver;
pub mod store;
pub mod strategies_gen;
pub mod update;
pub mod validate;
