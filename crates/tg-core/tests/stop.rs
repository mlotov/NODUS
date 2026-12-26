//! Остановка прокси закрывает активные сессии, а не ждёт таймаута клиента.
use std::sync::Arc;
use std::time::Duration;

use tg_core::config::ProxyConfig;
use tg_core::server::{serve, stop_handle, LogLevel, LogSink};
use tokio::io::AsyncReadExt;
use tokio::net::TcpStream;

struct Quiet;
impl LogSink for Quiet {
    fn log(&self, _l: LogLevel, _m: String) {}
}

#[tokio::test(flavor = "multi_thread")]
async fn stop_closes_pending_client_sessions() {
    // свободный порт
    let port = {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        l.local_addr().unwrap().port()
    };
    let cfg = ProxyConfig {
        host: "127.0.0.1".into(),
        port,
        secret: "00".repeat(16),
        ..ProxyConfig::default()
    };
    let mut handle = serve(cfg, Arc::new(Quiet)).await.unwrap();

    // клиент подключился и молчит: сессия ждёт handshake (таймаут 10 с)
    let mut client = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;

    stop_handle(&mut handle);

    // после остановки сокет клиента должен закрыться сразу (EOF)
    let mut buf = [0u8; 1];
    let res = tokio::time::timeout(Duration::from_secs(3), client.read(&mut buf)).await;
    assert!(matches!(res, Ok(Ok(0))), "сессия не закрыта после остановки: {res:?}");

    // порт освобождён
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(tokio::net::TcpListener::bind(("127.0.0.1", port)).await.is_ok());
}
