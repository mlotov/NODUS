//! CF HTTP/2 транспорт: MTProto-пакеты поверх POST https://kws{dc}.{base}/api.
//! Паритет с `proxy/cf_h2.py` (`_read_packet`, `_encode_reply`, `bridge_h2`).
//!
//! Клиент Telegram шлёт MTProto-пакеты (после расшифровки `clt_dec`); каждый
//! пакет уходит отдельным POST-запросом, ответ — один MTProto-пакет, который
//! кодируется обратно в транспортный фрейм и шифруется `clt_enc`.

use std::sync::Arc;
use std::time::Duration;

use futures_util::stream::{FuturesOrdered, StreamExt};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::mpsc;

use crate::consts::{PROTO_TAG_ABRIDGED, PROTO_TAG_INTERMEDIATE, PROTO_TAG_SECURE};
use crate::crypto::{AesCtrStream, CryptoCtx};
use crate::handshake::Proto;
use crate::pool::Balancer;
use crate::server::{LogLevel, LogSink};
use crate::stats::ProxyStats;

pub const MAX_PACKET: usize = 4 * 1024 * 1024;
pub const MAX_PLAIN_PADDING: usize = 256;
pub const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
pub const PREFLIGHT_TIMEOUT: Duration = Duration::from_secs(5);
pub const PREFLIGHT_BUDGET: Duration = Duration::from_secs(8);
const MAX_IN_FLIGHT: usize = 8;

fn proto_tag(proto: Proto) -> [u8; 4] {
    match proto {
        Proto::Abridged => PROTO_TAG_ABRIDGED,
        Proto::Intermediate => PROTO_TAG_INTERMEDIATE,
        Proto::PaddedIntermediate => PROTO_TAG_SECURE,
    }
}

/// Прочитать один MTProto-пакет из клиентского потока (расшифровывая `clt_dec`).
/// Возвращает (тело пакета, quick_ack).
pub async fn read_packet<R: AsyncReadExt + Unpin>(
    reader: &mut R,
    clt_dec: &mut AesCtrStream,
    proto: Proto,
) -> Result<(Vec<u8>, bool), String> {
    let tag = proto_tag(proto);

    async fn plain<R: AsyncReadExt + Unpin>(
        reader: &mut R,
        clt_dec: &mut AesCtrStream,
        count: usize,
    ) -> Result<Vec<u8>, String> {
        let mut buf = vec![0u8; count];
        reader
            .read_exact(&mut buf)
            .await
            .map_err(|e| format!("read: {e}"))?;
        Ok(clt_dec.update(&buf))
    }

    let (quick, length) = if tag == PROTO_TAG_ABRIDGED {
        let first = plain(reader, clt_dec, 1).await?[0];
        let quick = first & 0x80 != 0;
        let mut words = (first & 0x7F) as usize;
        if words == 0x7F {
            let b = plain(reader, clt_dec, 3).await?;
            words = (b[0] as usize) | ((b[1] as usize) << 8) | ((b[2] as usize) << 16);
        }
        (quick, words * 4)
    } else {
        let b = plain(reader, clt_dec, 4).await?;
        let value = u32::from_le_bytes([b[0], b[1], b[2], b[3]]);
        (value & 0x8000_0000 != 0, (value & 0x7FFF_FFFF) as usize)
    };

    let max_len = MAX_PACKET + if tag == PROTO_TAG_SECURE { MAX_PLAIN_PADDING } else { 0 };
    if !(24..=max_len).contains(&length) {
        return Err(format!("native packet length outside supported range: {length}"));
    }

    let mut body = plain(reader, clt_dec, length).await?;

    if tag == PROTO_TAG_SECURE {
        let (packet_length, max_padding) = if body.len() >= 20 && body[..8] == [0u8; 8] {
            let extra = u32::from_le_bytes([body[16], body[17], body[18], body[19]]) as usize;
            (20 + extra, MAX_PLAIN_PADDING)
        } else {
            (24 + ((length - 24) / 16) * 16, 15)
        };
        let padding = length.saturating_sub(packet_length);
        if packet_length < 24 || packet_length > length || padding > max_padding {
            return Err(format!(
                "invalid padded native packet: frame={length} packet={packet_length} padding={padding}"
            ));
        }
        body.truncate(packet_length);
    }

    if body.len() % 4 != 0 || body.len() > MAX_PACKET {
        return Err("invalid native packet alignment or size".into());
    }
    Ok((body, quick))
}

/// Закодировать ответ MTProto в транспортный фрейм (как `_encode_reply`).
pub fn encode_reply(body: &[u8], proto: Proto) -> Result<Vec<u8>, String> {
    if body.is_empty() || body.len() % 4 != 0 || body.len() > MAX_PACKET {
        return Err(format!("invalid HTTP MTProto response length: {}", body.len()));
    }
    let tag = proto_tag(proto);
    if tag == PROTO_TAG_ABRIDGED {
        let words = body.len() / 4;
        let mut out = Vec::with_capacity(body.len() + 4);
        if words < 0x7F {
            out.push(words as u8);
        } else {
            out.push(0x7F);
            out.push((words & 0xFF) as u8);
            out.push(((words >> 8) & 0xFF) as u8);
            out.push(((words >> 16) & 0xFF) as u8);
        }
        out.extend_from_slice(body);
        return Ok(out);
    }
    let mut out = Vec::with_capacity(body.len() + 4);
    if tag == PROTO_TAG_SECURE {
        let mut r = [0u8; 1];
        rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut r);
        let pad = (r[0] as usize) % 4;
        out.extend_from_slice(&((body.len() + pad) as u32).to_le_bytes());
        out.extend_from_slice(body);
        out.extend_from_slice(&vec![0u8; pad]);
    } else {
        out.extend_from_slice(&(body.len() as u32).to_le_bytes());
        out.extend_from_slice(body);
    }
    Ok(out)
}

/// Один POST к CF /api. Возвращает тело ответа (MTProto-пакет).
async fn post_packet(client: &reqwest::Client, url: &str, body: Vec<u8>) -> Result<Vec<u8>, String> {
    let resp = client
        .post(url)
        .header("content-type", "application/octet-stream")
        .header("accept-encoding", "identity")
        .body(body)
        .send()
        .await
        .map_err(|e| e.to_string())?;

    let status = resp.status();
    let version = resp.version();
    if version != reqwest::Version::HTTP_2 {
        return Err(format!("CF /api downgraded to {:?}", version));
    }
    if matches!(status.as_u16(), 403 | 404 | 429 | 444) {
        return Err(format!("HTTP {}", status.as_u16()));
    }
    if status != reqwest::StatusCode::OK {
        return Err(format!("CF /api HTTP {}", status.as_u16()));
    }
    if let Some(ct) = resp.headers().get("content-type") {
        if ct.to_str().unwrap_or("").to_lowercase().contains("text/html") {
            return Err("CF /api returned HTML instead of MTProto".into());
        }
    }
    let content = resp.bytes().await.map_err(|e| e.to_string())?;
    if content.len() > MAX_PACKET {
        return Err("H2 response exceeds native packet bound".into());
    }
    if content.len() % 4 != 0 {
        return Err("CF /api response is not an aligned MTProto packet".into());
    }
    if content.len() == 4 {
        let code = i32::from_le_bytes([content[0], content[1], content[2], content[3]]);
        if code < 0 {
            return Err(format!("MTProto transport error {code}"));
        }
    }
    Ok(content.to_vec())
}

/// Клиент HTTP/2 для CF /api.
pub fn build_http_client() -> Result<reqwest::Client, String> {
    reqwest::Client::builder()
        .use_rustls_tls()
        .http2_prior_knowledge()
        .timeout(REQUEST_TIMEOUT)
        .build()
        .map_err(|e| e.to_string())
}

/// Найти рабочий H2-хост для DC: параллельный preflight HEAD /api → HTTP/2
/// с общим дедлайном, чтобы перебор доменов не растягивался на минуты.
pub async fn pick_host(
    dc: i32,
    http: &reqwest::Client,
    balancer: &Arc<Balancer>,
    log: &Arc<dyn LogSink>,
) -> Option<String> {
    let deadline = tokio::time::Instant::now() + PREFLIGHT_BUDGET;
    let mut probes = FuturesOrdered::new();
    for base in balancer.get_domains_for_dc(dc) {
        let host = format!("kws{dc}.{base}");
        let url = format!("https://{host}/api");
        let http = http.clone();
        let log = log.clone();
        probes.push_back(async move {
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                return None;
            }
            match tokio::time::timeout(PREFLIGHT_TIMEOUT.min(remaining), http.head(&url).send()).await
            {
                Ok(Ok(resp)) => {
                    let ok_status = resp.status().is_success()
                        || matches!(resp.status().as_u16(), 405 | 501);
                    if resp.version() == reqwest::Version::HTTP_2 && ok_status {
                        log.log(LogLevel::Info, format!("H2 lane ready host={host}"));
                        return Some((host, base));
                    }
                    log.log(
                        LogLevel::Debug,
                        format!(
                            "H2 preflight {host}: version={:?} status={}",
                            resp.version(),
                            resp.status()
                        ),
                    );
                }
                Ok(Err(e)) => {
                    log.log(LogLevel::Debug, format!("H2 preflight {host} failed: {e}"));
                }
                Err(_) => {
                    log.log(LogLevel::Debug, format!("H2 preflight {host} timed out"));
                }
            }
            None
        });
    }
    while let Some(result) = probes.next().await {
        if let Some((host, base)) = result {
            balancer.update_domain_for_dc(dc, &base);
            return Some(host);
        }
    }
    None
}

async fn deliver_h2_reply<W: tokio::io::AsyncWrite + Unpin>(
    writer: &mut W,
    result: Result<Vec<u8>, String>,
    proto: Proto,
    label: &str,
    log: &Arc<dyn LogSink>,
    clt_enc: &mut AesCtrStream,
    stats: &Arc<ProxyStats>,
) -> bool {
    let reply = match result {
        Ok(r) => r,
        Err(e) => {
            stats.inc_h2_errors();
            log.log(LogLevel::Warn, format!("[{label}] H2 request failed: {e}"));
            return false;
        }
    };
    let framed = match encode_reply(&reply, proto) {
        Ok(f) => f,
        Err(e) => {
            log.log(LogLevel::Warn, format!("[{label}] H2 encode reply: {e}"));
            return false;
        }
    };
    let to_client = clt_enc.update(&framed);
    stats.add_bytes_down(reply.len() as u64);
    if writer.write_all(&to_client).await.is_err() {
        return false;
    }
    let _ = writer.flush().await;
    true
}

/// Мост клиент ↔ CF H2: читает MTProto-пакеты, шлёт POST-запросы с ограниченным
/// параллелизмом и отдаёт ответы клиенту строго в порядке запросов (потоковый
/// AES-CTR чувствителен к порядку). Чтение и запись разнесены по задачам, чтобы
/// ожидание ответа не блокировало отправку новых пакетов и наоборот.
pub async fn relay_cf_h2(
    client: Box<dyn crate::raw_ws::AsyncStream>,
    dc: i32,
    host: String,
    proto: Proto,
    label: String,
    log: Arc<dyn LogSink>,
    ctx: CryptoCtx,
    stats: Arc<ProxyStats>,
    http: reqwest::Client,
) -> Result<(), String> {
    let url = format!("https://{host}/api");
    log.log(LogLevel::Info, format!("[{label}] DC{dc} -> CF H2 {host}"));
    stats.inc_connections_h2();
    stats.inc_connections_cfproxy();

    let CryptoCtx {
        mut clt_dec,
        mut clt_enc,
        ..
    } = ctx;
    let (mut reader, mut writer) = tokio::io::split(client);
    let (tx, mut rx) = mpsc::channel::<Vec<u8>>(MAX_IN_FLIGHT);

    let reader_log = log.clone();
    let reader_label = label.clone();
    let reader_fut = async move {
        loop {
            match read_packet(&mut reader, &mut clt_dec, proto).await {
                Ok((body, _quick)) => {
                    if tx.send(body).await.is_err() {
                        break;
                    }
                }
                Err(e) => {
                    reader_log.log(LogLevel::Debug, format!("[{reader_label}] H2 native EOF: {e}"));
                    break;
                }
            }
        }
    };

    let writer_fut = async move {
        let mut in_flight: FuturesOrdered<_> = FuturesOrdered::new();
        let mut eof = false;
        loop {
            if eof || in_flight.len() >= MAX_IN_FLIGHT {
                let Some(res) = in_flight.next().await else {
                    break;
                };
                if !deliver_h2_reply(&mut writer, res, proto, &label, &log, &mut clt_enc, &stats)
                    .await
                {
                    break;
                }
                continue;
            }
            tokio::select! {
                maybe_body = rx.recv() => match maybe_body {
                    Some(body) => {
                        stats.inc_h2_requests();
                        let http = http.clone();
                        let url = url.clone();
                        in_flight.push_back(async move { post_packet(&http, &url, body).await });
                    }
                    None => { eof = true; }
                },
                res = in_flight.next(), if !in_flight.is_empty() => {
                    let Some(res) = res else { break; };
                    if !deliver_h2_reply(&mut writer, res, proto, &label, &log, &mut clt_enc, &stats)
                        .await
                    {
                        break;
                    }
                }
            }
        }
        let _ = writer.shutdown().await;
    };

    tokio::join!(reader_fut, writer_fut);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encode_reply_intermediate() {
        let body = vec![1u8, 2, 3, 4, 5, 6, 7, 8];
        let framed = encode_reply(&body, Proto::Intermediate).unwrap();
        assert_eq!(&framed[..4], &(8u32).to_le_bytes());
        assert_eq!(&framed[4..], &body[..]);
    }

    #[test]
    fn encode_reply_abridged() {
        let body = vec![9u8; 8];
        let framed = encode_reply(&body, Proto::Abridged).unwrap();
        assert_eq!(framed[0], 2);
        assert_eq!(framed.len(), 9);
    }

    #[test]
    fn encode_reply_rejects_unaligned() {
        assert!(encode_reply(&[1, 2, 3], Proto::Intermediate).is_err());
        assert!(encode_reply(&[], Proto::Intermediate).is_err());
    }
}
