//! CF H2 fallback transport: MTProto over HTTP/2 to Cloudflare-fronted domains.
//! Реализация: поиск рабочего CF-хоста, отправка relay_init, затем
//! параллельный upload (чтение клиента -> POST) и download (ответы -> клиент).

use std::sync::Arc;
use tokio::sync::Mutex as TokioMutex;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use crate::crypto::CryptoCtx;
use crate::server::LogSink;

pub async fn relay_cf_h2(
    mut rd: tokio::net::tcp::OwnedReadHalf,
    mut wr: tokio::net::tcp::OwnedWriteHalf,
    dc: i32,
    _is_media: bool,
    label: String,
    log: Arc<dyn LogSink>,
    relay_init: &[u8],
    ctx: CryptoCtx,
) -> Result<(), String> {
    let client = reqwest::Client::builder()
        .use_rustls_tls()
        .build()
        .map_err(|e| e.to_string())?;

    // найти рабочий CF-хост
    let mut host: Option<String> = None;
    for domain in crate::cf_domains::CFPROXY_DEFAULT_DOMAINS {
        let h = format!("kws{}.{}", dc, domain);
        let url = format!("https://{}/api", h);
        if let Ok(resp) = client.head(&url).send().await {
            let ok = resp.version() == reqwest::Version::HTTP_2
                || resp.status().is_success()
                || resp.status().as_u16() == 405
                || resp.status().as_u16() == 501;
            if ok {
                host = Some(h);
                break;
            }
        }
    }
    let host = host.ok_or_else(|| "no cf h2 host available".to_string())?;
    let url = format!("https://{}/api", host);
    log.log(crate::server::LogLevel::Info, format!("[{}] CF H2 -> {}", label, host));

    let ctx = Arc::new(TokioMutex::new(ctx));

    // отправить relay_init
    {
        let mut c = ctx.lock().await;
        let body = relay_init.to_vec();
        let resp = client
            .post(&url)
            .body(body)
            .header("content-type", "application/octet-stream")
            .send()
            .await
            .map_err(|e| e.to_string())?;
        let data = resp.bytes().await.map_err(|e| e.to_string())?;
        if !data.is_empty() {
            let plain = c.tg_dec.update(&data);
            let to_clt = c.clt_enc.update(&plain);
            if wr.write_all(&to_clt).await.is_err() {
                return Ok(());
            }
            let _ = wr.flush().await;
        }
    }

    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<Vec<u8>>();

    // upload task
    let url_up = url.clone();
    let client_up = client.clone();
    let label_up = label.clone();
    let log_up = log.clone();
    let ctx_up = ctx.clone();
    let mut rd = rd;
    let upload = tokio::spawn(async move {
        let mut buf = vec![0u8; 8192];
        loop {
            match rd.read(&mut buf).await {
                Ok(0) => break,
                Ok(n) => {
                    let wire = &buf[..n];
                    let mut c = ctx_up.lock().await;
                    let plain = c.clt_dec.update(wire);
                    let ws_bytes = c.tg_enc.update(&plain);
                    drop(c);
                    // send as one POST body
                    match client_up.post(&url_up).body(ws_bytes).header("content-type", "application/octet-stream").send().await {
                        Ok(resp) => {
                            if let Ok(data) = resp.bytes().await {
                                if !data.is_empty() {
                                    let _ = tx.send(data.to_vec());
                                }
                            }
                        }
                        Err(e) => {
                            log_up.log(crate::server::LogLevel::Warn, format!("[{}] cf upload err: {}", label_up, e));
                            break;
                        }
                    }
                }
                Err(_) => break,
            }
        }
    });

    // download task
    let mut wr = wr;
    let ctx_down = ctx.clone();
    let download = tokio::spawn(async move {
        while let Some(data) = rx.recv().await {
            let mut c = ctx_down.lock().await;
            let plain = c.tg_dec.update(&data);
            let to_clt = c.clt_enc.update(&plain);
            drop(c);
            if wr.write_all(&to_clt).await.is_err() {
                break;
            }
            let _ = wr.flush().await;
        }
    });

    let _ = upload.await;
    let _ = download.await;
    Ok(())
}
