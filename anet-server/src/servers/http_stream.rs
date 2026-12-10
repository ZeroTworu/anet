use crate::auth_handler::ServerAuthHandler;
use crate::client_registry::ClientRegistry;
use crate::config::Config;
use anet_common::consts::{CHANNEL_BUFFER_SIZE, CLIENT_SEQUENCE_START};
use anet_common::reassembly::ReassemblyQueue;
use anet_common::stream_framing::{frame_packet_into, read_next_packet};
use anet_common::transport::{unwrap_packet_with_seq, wrap_packet_padded};
use anyhow::{Context, Result};
use bytes::{Bytes, BytesMut};
use dashmap::mapref::entry::Entry;
use dashmap::DashMap;
use httparse::{Request, Status};
use log::{debug, info, warn};
use std::collections::VecDeque;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, watch, Notify};
use tokio::task::AbortHandle;
use url::Url;

fn get_real_ip(req: &httparse::Request, fallback: SocketAddr) -> SocketAddr {
    anet_common::http_help::extract_real_ip_from_raw(
        req.headers.iter().map(|h| (h.name, h.value)),
        fallback,
    )
}

/// Отправка базового ответа HTTP/1.1 с фиксированным Content-Length и таймаутом записи
async fn send_http_response(
    stream: &mut TcpStream,
    status_code: u16,
    status_text: &str,
    content_type: &str,
    body: &[u8],
    keep_alive: bool,
    write_timeout: Duration,
) -> Result<()> {
    let conn_hdr = if keep_alive { "keep-alive" } else { "close" };
    let response = format!(
        "HTTP/1.1 {} {}\r\n\
         Content-Type: {}\r\n\
         Content-Length: {}\r\n\
         Cache-Control: no-cache, no-store\r\n\
         X-Accel-Buffering: no\r\n\
         Connection: {}\r\n\r\n",
        status_code,
        status_text,
        content_type,
        body.len(),
        conn_hdr
    );
    tokio::time::timeout(write_timeout, async {
        stream.write_all(response.as_bytes()).await?;
        if !body.is_empty() {
            stream.write_all(body).await?;
        }
        stream.flush().await?;
        Ok::<(), std::io::Error>(())
    })
    .await
    .context("HTTP response write timed out")??;
    Ok(())
}

fn extract_query_param(path: &str, param: &str) -> Option<String> {
    let base_url = Url::parse("http://localhost").ok()?;
    let url = base_url.join(path).ok()?;

    url.query_pairs()
        .find(|(k, _)| k == param)
        .map(|(_, v)| v.into_owned())
}

fn query_flag_is_truthy(path: &str, param: &str) -> Option<bool> {
    let raw = extract_query_param(path, param)?;
    let norm = raw.trim().to_ascii_lowercase();
    Some(!matches!(norm.as_str(), "0" | "false" | "no" | "off"))
}

/// Определяет, запросил ли клиент буферизованный long-poll вместо потокового `Transfer-Encoding: chunked`.
/// По умолчанию (включая Cloudflare) используется потоковый `GET /traffic`;
/// `?poll=1`, `?stream=0` или `?cdn=1` (если не переопределено `?stream=1`) переводят downlink в конечные ответы.
fn is_buffered_poll_request(path: &str) -> bool {
    if let Some(poll) = query_flag_is_truthy(path, "poll") {
        return poll;
    }
    if let Some(stream) = query_flag_is_truthy(path, "stream") {
        return !stream;
    }
    query_flag_is_truthy(path, "cdn") == Some(true)
}

#[derive(Debug, PartialEq, Eq)]
enum ChunkedParseError {
    InvalidFormat,
    PayloadTooLarge,
}

/// Инкрементальный парсер `Transfer-Encoding: chunked` (RFC 9112 §7.1).
/// Возвращает `Ok(None)`, если в буфере пока недостаточно байт для полного тела,
/// либо `Ok(Some((decoded_body, total_consumed_bytes)))`.
fn try_parse_chunked_body(
    slice: &[u8],
    max_body_bytes: usize,
    max_trailer_bytes: usize,
) -> std::result::Result<Option<(Bytes, usize)>, ChunkedParseError> {
    let mut pos = 0usize;
    let mut out = BytesMut::new();

    loop {
        let Some(rel_crlf) = slice[pos..].windows(2).position(|w| w == b"\r\n") else {
            if slice.len() - pos > 4096 {
                return Err(ChunkedParseError::InvalidFormat);
            }
            return Ok(None);
        };
        if rel_crlf > 4096 {
            return Err(ChunkedParseError::InvalidFormat);
        }

        let line_bytes = &slice[pos..pos + rel_crlf];
        let line_str = std::str::from_utf8(line_bytes).map_err(|_| ChunkedParseError::InvalidFormat)?;
        let size_hex = line_str.split(';').next().unwrap_or("").trim();
        if size_hex.is_empty() {
            return Err(ChunkedParseError::InvalidFormat);
        }
        let chunk_size =
            usize::from_str_radix(size_hex, 16).map_err(|_| ChunkedParseError::InvalidFormat)?;
        pos += rel_crlf + 2;

        if chunk_size == 0 {
            // Завершающая пустая строка либо секция трейлеров до `\r\n\r\n`
            if slice.len() - pos < 2 {
                return Ok(None);
            }
            if &slice[pos..pos + 2] == b"\r\n" {
                return Ok(Some((out.freeze(), pos + 2)));
            }
            let trailer_start = pos;
            loop {
                let Some(trailer_crlf) = slice[pos..].windows(2).position(|w| w == b"\r\n") else {
                    if slice.len() - trailer_start > max_trailer_bytes {
                        return Err(ChunkedParseError::InvalidFormat);
                    }
                    return Ok(None);
                };
                if trailer_crlf == 0 {
                    return Ok(Some((out.freeze(), pos + 2)));
                }
                pos += trailer_crlf + 2;
                if pos - trailer_start > max_trailer_bytes {
                    return Err(ChunkedParseError::InvalidFormat);
                }
            }
        }

        let new_total = out
            .len()
            .checked_add(chunk_size)
            .ok_or(ChunkedParseError::PayloadTooLarge)?;
        if new_total > max_body_bytes {
            return Err(ChunkedParseError::PayloadTooLarge);
        }

        let Some(needed_end) = pos.checked_add(chunk_size).and_then(|v| v.checked_add(2)) else {
            return Err(ChunkedParseError::PayloadTooLarge);
        };
        if slice.len() < needed_end {
            return Ok(None);
        }
        if &slice[pos + chunk_size..pos + chunk_size + 2] != b"\r\n" {
            return Err(ChunkedParseError::InvalidFormat);
        }

        out.extend_from_slice(&slice[pos..pos + chunk_size]);
        pos += chunk_size + 2;
    }
}

/// Форматирует заголовки конечного HTTP/1.1 ответа с `Content-Length` (для POST-квитанций и `?cdn=1`/`?poll=1`).
fn format_response_headers(template: &str, body_len: usize, close_connection: bool) -> String {
    let normalized = template.replace("\r\n", "\n");
    let mut lines: Vec<String> = Vec::new();
    let mut has_connection = false;

    for raw in normalized.split('\n') {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        let lower = trimmed.to_ascii_lowercase();
        if lower.starts_with("transfer-encoding:") {
            continue;
        }
        if lower.starts_with("connection:") {
            has_connection = true;
            lines.push(if close_connection {
                "Connection: close".to_string()
            } else {
                trimmed.to_string()
            });
            continue;
        }
        lines.push(trimmed.replace("{}", &body_len.to_string()));
    }

    if !has_connection {
        lines.push(if close_connection {
            "Connection: close".to_string()
        } else {
            "Connection: keep-alive".to_string()
        });
    }

    let mut out = lines.join("\r\n");
    out.push_str("\r\n\r\n");
    out
}

/// Форматирует заголовки потокового HTTP/1.1 ответа (`Transfer-Encoding: chunked`).
/// Удаляет `Content-Length` из шаблона (по RFC 9112 смешивание Content-Length и chunked запрещено),
/// сохраняя пользовательские заголовки мимикрии (`Content-Type`, `Cache-Control`, cookies и т.д.).
fn format_streaming_response_headers(template: &str, close_connection: bool) -> String {
    let normalized = template.replace("\r\n", "\n");
    let mut lines: Vec<String> = Vec::new();
    let mut has_connection = false;

    for raw in normalized.split('\n') {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        let lower = trimmed.to_ascii_lowercase();
        if lower.starts_with("content-length:") || lower.starts_with("transfer-encoding:") {
            continue;
        }
        if lower.starts_with("connection:") {
            has_connection = true;
            lines.push(if close_connection {
                "Connection: close".to_string()
            } else {
                trimmed.to_string()
            });
            continue;
        }
        lines.push(trimmed.to_string());
    }

    lines.push("Transfer-Encoding: chunked".to_string());
    if !has_connection {
        lines.push(if close_connection {
            "Connection: close".to_string()
        } else {
            "Connection: keep-alive".to_string()
        });
    }

    let mut out = lines.join("\r\n");
    out.push_str("\r\n\r\n");
    out
}

struct DownlinkInner {
    queue: VecDeque<Bytes>,
    closed: bool,
    active_epoch: u64,
    next_epoch: u64,
}

enum DownlinkPop {
    Batch {
        base_seq: u64,
        packets: Vec<Bytes>,
        raw_bytes_accum: usize,
    },
    Empty,
    ClosedOrPreempted,
}

/// Неблокирующий маршрутизатор Downlink-пакетов для одной HTTP-сессии.
///
/// ПОЧЕМУ ЗДЕСЬ `std::sync::Mutex`, А НЕ `tokio::sync::Mutex<mpsc::Receiver>`:
/// `mpsc::Receiver` из `ClientRegistry::finalize_client` не клонируется. Раньше все HTTP/2 потоки
/// захватывали `tokio::sync::Mutex<mpsc::Receiver>` и держали его поверх `.await`-ожиданий
/// (до 1500 мс), выстраивая весь трафик в очередь.
///
/// Теперь одна лёгкая задача `run_downlink_pump` перекладывает пакеты из `rx_router` в `VecDeque`,
/// а синхронный `std::sync::Mutex` берётся строго на наносекунды (push/pop указателей `Bytes` +
/// резервирование `sequence`) без единого `.await` внутри лока. Ожидание данных и смена активного
/// `GET /traffic` потока идут снаружи через `Notify` и `watch`.
struct DownlinkHub {
    state: StdMutex<DownlinkInner>,
    capacity: usize,
    data_notify: Notify,
    space_notify: Notify,
    epoch_tx: watch::Sender<u64>,
    close_tx: watch::Sender<bool>,
}

impl DownlinkHub {
    fn new(capacity: usize) -> Self {
        let (epoch_tx, _) = watch::channel(0u64);
        let (close_tx, _) = watch::channel(false);
        Self {
            state: StdMutex::new(DownlinkInner {
                queue: VecDeque::with_capacity(capacity.min(512)),
                closed: false,
                active_epoch: 0,
                next_epoch: 0,
            }),
            capacity,
            data_notify: Notify::new(),
            space_notify: Notify::new(),
            epoch_tx,
            close_tx,
        }
    }

    /// Регистрирует новый активный `GET /traffic` поток (streaming или poll) и
    /// мгновенно вытесняет предыдущий `GET` через `epoch_tx` без потери пакетов в очереди.
    fn claim_epoch(&self) -> (u64, watch::Receiver<u64>, watch::Receiver<bool>) {
        let my_epoch = {
            let mut inner = self.state.lock().unwrap();
            inner.next_epoch = inner.next_epoch.wrapping_add(1).max(1);
            let ep = inner.next_epoch;
            inner.active_epoch = ep;
            ep
        };
        let _ = self.epoch_tx.send(my_epoch);
        let mut epoch_rx = self.epoch_tx.subscribe();
        let _ = epoch_rx.borrow_and_update();
        let close_rx = self.close_tx.subscribe();
        (my_epoch, epoch_rx, close_rx)
    }

    /// Передаёт сигнал о доступных данных следующему потребителю при выходе текущего `GET`.
    fn wake_consumer(&self) {
        self.data_notify.notify_one();
    }

    fn close(&self) {
        {
            let mut inner = self.state.lock().unwrap();
            if inner.closed {
                return;
            }
            inner.closed = true;
        }
        let _ = self.close_tx.send(true);
        self.data_notify.notify_waiters();
        self.space_notify.notify_waiters();
    }

    /// Синхронно забирает пачку готовых пакетов и атомарно резервирует `base_seq`
    /// строго внутри того же короткого лока, гарантируя монотонный порядок `sequence`.
    fn pop_batch_for_epoch(
        &self,
        expected_epoch: u64,
        coalesce_budget: usize,
        sequence: &AtomicU64,
    ) -> DownlinkPop {
        let mut packets = Vec::with_capacity(64);
        let mut raw_bytes_accum = 0usize;
        let base_seq: u64;

        {
            let mut inner = self.state.lock().unwrap();
            if inner.closed || inner.active_epoch != expected_epoch {
                return DownlinkPop::ClosedOrPreempted;
            }
            if inner.queue.is_empty() {
                return DownlinkPop::Empty;
            }

            while raw_bytes_accum < coalesce_budget {
                let Some(pkt) = inner.queue.pop_front() else {
                    break;
                };
                raw_bytes_accum += pkt.len() + 40;
                packets.push(pkt);
            }

            // Резервируем sequence строго до выхода из лока, чтобы следующий GET не обогнал по seq.
            base_seq = sequence.fetch_add(packets.len() as u64, Ordering::Relaxed);
        }

        self.space_notify.notify_one();
        DownlinkPop::Batch {
            base_seq,
            packets,
            raw_bytes_accum,
        }
    }
}

/// Выделенная задача-насос: единолично читает `rx_router` и складывает пакеты в `DownlinkHub`.
/// Как только `ClientRegistry` выселяет клиента (дропает `tx_router`), насос закрывает `DownlinkHub`.
async fn run_downlink_pump(mut rx_router: mpsc::Receiver<Bytes>, hub: Arc<DownlinkHub>) {
    let mut close_rx = hub.close_tx.subscribe();
    loop {
        if *close_rx.borrow() {
            break;
        }

        let first = tokio::select! {
            biased;
            res = close_rx.changed() => {
                if res.is_err() || *close_rx.borrow() {
                    break;
                }
                continue;
            }
            pkt = rx_router.recv() => match pkt {
                Some(p) => p,
                None => break,
            }
        };

        if first.len() < 20 {
            continue;
        }

        let mut pending = Some(first);
        while let Some(pkt) = pending.take() {
            // Создаём Future до взятия лока, чтобы notify_one() от потребителя не потерялся.
            let space_fut = hub.space_notify.notified();
            let wait_needed = {
                let mut inner = hub.state.lock().unwrap();
                if inner.closed {
                    return;
                }
                if inner.queue.len() < hub.capacity {
                    inner.queue.push_back(pkt);
                    // Дренируем все уже готовые в канале пакеты без лишних переключений контекста.
                    while inner.queue.len() < hub.capacity {
                        match rx_router.try_recv() {
                            Ok(next_pkt) => {
                                if next_pkt.len() >= 20 {
                                    inner.queue.push_back(next_pkt);
                                }
                            }
                            Err(_) => break,
                        }
                    }
                    false
                } else {
                    pending = Some(pkt);
                    true
                }
            };

            if !wait_needed {
                hub.data_notify.notify_one();
                break;
            }

            tokio::select! {
                biased;
                res = close_rx.changed() => {
                    if res.is_err() || *close_rx.borrow() {
                        return;
                    }
                }
                _ = space_fut => {}
            }
        }
    }

    hub.close();
}

/// Контекст сессии на сервере: независимые тракты Downlink (`DownlinkHub`) и Uplink (`reassembler`)
struct ServerSession {
    nonce_prefix: [u8; 4],
    downlink: Arc<DownlinkHub>,
    pump_abort: AbortHandle,
    // Синхронный Mutex только на вставку в ReassemblyQueue (без .await внутри)
    reassembler: Arc<StdMutex<ReassemblyQueue>>,
}

impl Drop for ServerSession {
    fn drop(&mut self) {
        self.downlink.close();
        self.pump_abort.abort();
    }
}

fn spawn_session_instance(
    registry: &ClientRegistry,
    assigned_ip: &str,
    nonce_prefix: [u8; 4],
    reassembly_max_size: usize,
    reassembly_gap_timeout: Duration,
    downlink_capacity: usize,
) -> Arc<ServerSession> {
    let (tx_router, rx_router) = mpsc::channel::<Bytes>(CHANNEL_BUFFER_SIZE);
    let downlink = Arc::new(DownlinkHub::new(downlink_capacity));
    let pump_handle = tokio::spawn(run_downlink_pump(rx_router, downlink.clone()));
    registry.finalize_client(assigned_ip, tx_router);

    Arc::new(ServerSession {
        nonce_prefix,
        downlink,
        pump_abort: pump_handle.abort_handle(),
        reassembler: Arc::new(StdMutex::new(ReassemblyQueue::with_config(
            reassembly_max_size.max(1),
            CLIENT_SEQUENCE_START,
            reassembly_gap_timeout,
        ))),
    })
}

/// Атомарно возвращает существующую `ServerSession` или создаёт новую под шардовым локом `DashMap::entry`.
/// Исключает гонку на стартовом бурсте, когда параллельные Uplink `POST` и Downlink `GET` приходят одновременно.
fn get_or_create_session(
    sessions: &DashMap<String, Arc<ServerSession>>,
    registry: &ClientRegistry,
    session_id: &str,
    assigned_ip: &str,
    nonce_prefix: [u8; 4],
    reassembly_max_size: usize,
    reassembly_gap_timeout: Duration,
    downlink_capacity: usize,
) -> Arc<ServerSession> {
    match sessions.entry(session_id.to_string()) {
        Entry::Occupied(mut occ) => {
            if occ.get().nonce_prefix == nonce_prefix {
                return occ.get().clone();
            }
            // После resume_session_id сменился nonce_prefix — закрываем старый тракт и пересоздаём.
            occ.get().downlink.close();
            let replacement = spawn_session_instance(
                registry,
                assigned_ip,
                nonce_prefix,
                reassembly_max_size,
                reassembly_gap_timeout,
                downlink_capacity,
            );
            *occ.get_mut() = replacement.clone();
            replacement
        }
        Entry::Vacant(vac) => {
            let created = spawn_session_instance(
                registry,
                assigned_ip,
                nonce_prefix,
                reassembly_max_size,
                reassembly_gap_timeout,
                downlink_capacity,
            );
            vac.insert(created.clone());
            created
        }
    }
}

pub async fn run_http_stream_server(
    config: Arc<Config>,
    registry: Arc<ClientRegistry>,
    tun_tx: mpsc::Sender<Bytes>,
    auth_handler: ServerAuthHandler,
) -> Result<()> {
    let bind_to = &config.server.ahttp_bind_to;
    info!(
        "[AHTTP-Stream] Initializing Split UP/DOWN XHTTP pipeline on {}",
        bind_to
    );

    // Глобальная карта активных сессионных контекстов
    let active_sessions: Arc<DashMap<String, Arc<ServerSession>>> = Arc::new(DashMap::new());

    // Фоновый сборщик мусора удаляет ServerSession для уже выселенных клиентов
    let gc_interval = Duration::from_secs(config.ahttp.session_gc_interval_secs.max(1));
    let gc_sessions = active_sessions.clone();
    let gc_registry = registry.clone();
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(gc_interval);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            ticker.tick().await;
            gc_sessions.retain(|sid, session| {
                if gc_registry.get_by_session(sid).is_some() {
                    true
                } else {
                    session.downlink.close();
                    false
                }
            });
        }
    });

    let listener = TcpListener::bind(bind_to).await?;
    loop {
        let (stream, remote_addr) = match listener.accept().await {
            Ok(conn) => conn,
            Err(e) => {
                let e = anyhow::Error::from(e);
                warn!("[AHTTP-Stream] Accept error: {e:#}");
                tokio::time::sleep(Duration::from_millis(50)).await;
                continue;
            }
        };
        if let Err(e) = stream.set_nodelay(true) {
            debug!("[AHTTP-Stream] Failed to set TCP_NODELAY: {}", e);
        }

        let (cfg, rg, tx, auth, sessions) = (
            config.clone(),
            registry.clone(),
            tun_tx.clone(),
            auth_handler.clone(),
            active_sessions.clone(),
        );

        tokio::spawn(async move {
            if let Err(e) =
                handle_http_connection(stream, remote_addr, rg, cfg, tx, auth, sessions).await
            {
                debug!("[AHTTP-Stream] Connection {} closed: {e:#}", remote_addr);
            }
        });
    }
}

/// Записывает непустой HTTP/1.1 chunk (`<hex>\r\n<payload>\r\n`) в сокет за одну системную запись.
/// ВАЖНО: пустой chunk (`0\r\n\r\n`) в HTTP/1.1 означает конец ответа, поэтому пустые данные не пишутся.
async fn write_http_chunk(
    stream: &mut TcpStream,
    wire_buf: &mut BytesMut,
    payload: &[u8],
    write_timeout: Duration,
) -> Result<()> {
    if payload.is_empty() {
        return Ok(());
    }
    let chunk_hdr = format!("{:x}\r\n", payload.len());
    wire_buf.clear();
    wire_buf.reserve(chunk_hdr.len() + payload.len() + 2);
    wire_buf.extend_from_slice(chunk_hdr.as_bytes());
    wire_buf.extend_from_slice(payload);
    wire_buf.extend_from_slice(b"\r\n");

    tokio::time::timeout(write_timeout, async {
        stream.write_all(wire_buf).await?;
        stream.flush().await?;
        Ok::<(), std::io::Error>(())
    })
    .await
    .context("Timed out writing HTTP chunked downlink frame")??;
    Ok(())
}

/// Шифрует пачку сырых IP-пакетов в ASTP-конверты с фреймингом `[u16 len][encrypted]`.
fn encode_downlink_batch(
    packets: Vec<Bytes>,
    base_seq: u64,
    raw_bytes_accum: usize,
    cipher: &anet_common::encryption::Cipher,
    nonce_prefix: &[u8; 4],
    padding_step: anet_common::padding_utils::PaddingSpec,
    out_buf: &mut BytesMut,
) {
    out_buf.clear();
    out_buf.reserve(raw_bytes_accum + packets.len() * (padding_step.max_padding() + 32));
    for (idx, packet) in packets.into_iter().enumerate() {
        let seq = base_seq + idx as u64;
        if let Ok(encrypted) = wrap_packet_padded(cipher, nonce_prefix, seq, packet, padding_step) {
            frame_packet_into(out_buf, &encrypted);
        }
    }
}

/// Потоковый Downlink (`GET /traffic`, `Transfer-Encoding: chunked`).
/// Не держит никаких мьютексов через `.await` и немедленно отдаёт каждый пакет из `DownlinkHub`.
/// Планово завершается (`0\r\n\r\n`) по `stream_max_duration_secs` (до 100s таймаута Cloudflare)
/// либо при появлении нового `GET /traffic` (вытеснение по epoch), оставляя keep-alive сокет к Nginx живым.
async fn serve_streaming_downlink(
    stream: &mut TcpStream,
    registry: &ClientRegistry,
    client_info: &Arc<crate::client_registry::ClientTransportInfo>,
    session: &Arc<ServerSession>,
    config: &Config,
    close_requested: bool,
) -> Result<bool> {
    let write_timeout = config.ahttp.write_timeout();
    let padding_step = config.stealth.padding_spec();
    let coalesce_budget = config.ahttp.coalesce_budget_bytes.max(4096);
    let max_duration = config.ahttp.effective_stream_max_duration();
    let keepalive_opt = config.ahttp.effective_stream_keepalive();

    // Регистрируем себя как актуальный GET-поток и вытесняем старый, если он ещё висел.
    let (my_epoch, mut epoch_rx, mut close_rx) = session.downlink.claim_epoch();
    if *close_rx.borrow() {
        session.downlink.wake_consumer();
        return Ok(false);
    }

    // Немедленно отдаём HTTP-заголовки `200 OK` + `Transfer-Encoding: chunked`, чтобы Nginx/CF открыли поток.
    let headers = format_streaming_response_headers(&config.ahttp.response_headers, close_requested);
    tokio::time::timeout(write_timeout, async {
        stream.write_all(headers.as_bytes()).await?;
        stream.flush().await?;
        Ok::<(), std::io::Error>(())
    })
    .await
    .context("Timed out writing streaming response headers")??;

    let max_age_deadline = tokio::time::Instant::now() + max_duration;

    let keepalive_sleep = tokio::time::sleep(keepalive_opt.unwrap_or(Duration::from_secs(3600)));
    tokio::pin!(keepalive_sleep);

    let mut payload_buf = BytesMut::with_capacity(coalesce_budget + 2048);
    let mut wire_buf = BytesMut::with_capacity(coalesce_budget + 2048);

    loop {
        if tokio::time::Instant::now() >= max_age_deadline {
            break;
        }

        // Регистрируем future уведомления ДО pop_batch, чтобы не пропустить сигнал от pump между шагами.
        let data_notified = session.downlink.data_notify.notified();
        match session.downlink.pop_batch_for_epoch(
            my_epoch,
            coalesce_budget,
            &client_info.sequence,
        ) {
            DownlinkPop::Batch {
                base_seq,
                packets,
                raw_bytes_accum,
            } => {
                encode_downlink_batch(
                    packets,
                    base_seq,
                    raw_bytes_accum,
                    &client_info.cipher,
                    &client_info.nonce_prefix,
                    padding_step,
                    &mut payload_buf,
                );
                if !payload_buf.is_empty() {
                    write_http_chunk(stream, &mut wire_buf, &payload_buf, write_timeout).await?;
                    registry.touch_client(client_info);
                    if let Some(ka_dur) = keepalive_opt {
                        keepalive_sleep
                            .as_mut()
                            .reset(tokio::time::Instant::now() + ka_dur);
                    }
                }
            }
            DownlinkPop::ClosedOrPreempted => {
                break;
            }
            DownlinkPop::Empty => {
                tokio::select! {
                    biased;
                    res = close_rx.changed() => {
                        if res.is_err() || *close_rx.borrow() {
                            break;
                        }
                    }
                    res = epoch_rx.changed() => {
                        if res.is_err() || *epoch_rx.borrow_and_update() != my_epoch {
                            break;
                        }
                    }
                    _ = tokio::time::sleep_until(max_age_deadline) => {
                        break;
                    }
                    _ = &mut keepalive_sleep, if keepalive_opt.is_some() => {
                        // Отправляем лёгкий зашифрованный keepalive-кадр (0 Б полезной нагрузки),
                        // чтобы прокси/CDN и NAT видели живой chunk-поток при полном простое туннеля.
                        let ka_seq = client_info.sequence.fetch_add(1, Ordering::Relaxed);
                        if let Ok(encrypted) = wrap_packet_padded(
                            &client_info.cipher,
                            &client_info.nonce_prefix,
                            ka_seq,
                            Bytes::new(),
                            padding_step,
                        ) {
                            payload_buf.clear();
                            frame_packet_into(&mut payload_buf, &encrypted);
                            write_http_chunk(stream, &mut wire_buf, &payload_buf, write_timeout).await?;
                            registry.touch_client(client_info);
                        }
                        if let Some(ka_dur) = keepalive_opt {
                            keepalive_sleep
                                .as_mut()
                                .reset(tokio::time::Instant::now() + ka_dur);
                        }
                    }
                    _ = data_notified => {}
                }
            }
        }
    }

    // При штатном выходе передаём эстафету уведомлений (если появился новый GET) и закрываем chunked-поток `0\r\n\r\n`.
    session.downlink.wake_consumer();
    tokio::time::timeout(write_timeout, async {
        stream.write_all(b"0\r\n\r\n").await?;
        stream.flush().await?;
        Ok::<(), std::io::Error>(())
    })
    .await
    .context("Timed out writing HTTP chunked EOF terminator")??;
    Ok(!close_requested)
}

/// Буферизованный Long-Poll Downlink (`GET /traffic?cdn=1` или `?poll=1`, `Content-Length: N`).
/// Используется как fallback для жёстких CDN, которые буферизуют chunked-ответы до конца транзакции.
/// Также работает полностью без блокировки мьютекса на `.await`.
async fn serve_poll_downlink(
    stream: &mut TcpStream,
    registry: &ClientRegistry,
    client_info: &Arc<crate::client_registry::ClientTransportInfo>,
    session: &Arc<ServerSession>,
    config: &Config,
    close_requested: bool,
) -> Result<bool> {
    let write_timeout = config.ahttp.write_timeout();
    let padding_step = config.stealth.padding_spec();
    let coalesce_budget = config.ahttp.coalesce_budget_bytes.max(4096);
    let poll_timeout = config.ahttp.effective_idle_poll_timeout();

    let (my_epoch, mut epoch_rx, mut close_rx) = session.downlink.claim_epoch();
    let deadline = tokio::time::Instant::now() + poll_timeout;
    let mut body_buf = BytesMut::new();

    if !*close_rx.borrow() {
        loop {
            let data_notified = session.downlink.data_notify.notified();
            match session.downlink.pop_batch_for_epoch(
                my_epoch,
                coalesce_budget,
                &client_info.sequence,
            ) {
                DownlinkPop::Batch {
                    base_seq,
                    packets,
                    raw_bytes_accum,
                } => {
                    encode_downlink_batch(
                        packets,
                        base_seq,
                        raw_bytes_accum,
                        &client_info.cipher,
                        &client_info.nonce_prefix,
                        padding_step,
                        &mut body_buf,
                    );
                    registry.touch_client(client_info);
                    break;
                }
                DownlinkPop::ClosedOrPreempted => break,
                DownlinkPop::Empty => {
                    let now = tokio::time::Instant::now();
                    if now >= deadline {
                        break;
                    }
                    tokio::select! {
                        biased;
                        res = close_rx.changed() => {
                            if res.is_err() || *close_rx.borrow() {
                                break;
                            }
                        }
                        res = epoch_rx.changed() => {
                            if res.is_err() || *epoch_rx.borrow_and_update() != my_epoch {
                                break;
                            }
                        }
                        _ = tokio::time::sleep_until(deadline) => break,
                        _ = data_notified => {}
                    }
                }
            }
        }
    }

    session.downlink.wake_consumer();
    let response_header =
        format_response_headers(&config.ahttp.response_headers, body_buf.len(), close_requested);
    tokio::time::timeout(write_timeout, async {
        stream.write_all(response_header.as_bytes()).await?;
        if !body_buf.is_empty() {
            stream.write_all(&body_buf).await?;
        }
        stream.flush().await?;
        Ok::<(), std::io::Error>(())
    })
    .await
    .context("Timed out writing HTTP poll response")??;

    Ok(!close_requested)
}

async fn handle_http_connection(
    mut stream: TcpStream,
    remote_addr: SocketAddr,
    registry: Arc<ClientRegistry>,
    config: Arc<Config>,
    tun_tx: mpsc::Sender<Bytes>,
    auth_handler: ServerAuthHandler,
    sessions: Arc<DashMap<String, Arc<ServerSession>>>,
) -> Result<()> {
    let mut buffer = BytesMut::with_capacity(65536);

    // Чтение путей из конфигурационного файла [ahttp]
    let path_handshake = format!("{}{}", config.server.ahttp_path, config.ahttp.handshake_path);
    let path_auth = format!("{}{}", config.server.ahttp_path, config.ahttp.auth_path);
    let path_traffic = format!("{}{}", config.server.ahttp_path, config.ahttp.traffic_path);

    let read_timeout = config.ahttp.read_timeout();
    let write_timeout = config.ahttp.write_timeout();
    let idle_keepalive_timeout = config.ahttp.idle_keepalive_timeout();
    let max_body_bytes = config.ahttp.effective_max_body_bytes();
    let session_id_header = config.ahttp.session_id_header.trim();
    let session_id_query_param = config.ahttp.effective_session_id_query_param();
    let downlink_capacity = config.ahttp.effective_downlink_queue_capacity();

    loop {
        if buffer.is_empty() {
            buffer.reserve(65536);
            let n = match tokio::time::timeout(idle_keepalive_timeout, stream.read_buf(&mut buffer))
                .await
            {
                Ok(Ok(n)) => n,
                Ok(Err(e)) => return Err(e.into()),
                Err(_) => return Ok(()),
            };
            if n == 0 {
                return Ok(());
            }
        }

        let mut headers = [httparse::EMPTY_HEADER; 128];
        let mut req = Request::new(&mut headers);

        enum ParsedHead {
            Complete {
                header_len: usize,
                method: String,
                path: String,
                real_addr: SocketAddr,
                header_session_id: Option<String>,
                is_chunked: bool,
                content_length: Option<usize>,
                close_requested: bool,
                invalid: bool,
            },
            Partial,
        }

        let parsed = match req.parse(&buffer) {
            Ok(Status::Complete(header_len)) => {
                let method = req.method.unwrap_or("GET").to_string();
                let path = req.path.unwrap_or_default().to_string();
                let real_addr = get_real_ip(&req, remote_addr);
                let mut is_chunked = false;
                let mut content_length: Option<usize> = None;
                let mut close_requested = false;
                let mut invalid = false;
                let mut header_session_id: Option<String> = None;

                for header in req.headers.iter() {
                    if header.name.eq_ignore_ascii_case("transfer-encoding") {
                        if let Ok(val) = std::str::from_utf8(header.value) {
                            if val
                                .split(',')
                                .any(|tok| tok.trim().eq_ignore_ascii_case("chunked"))
                            {
                                is_chunked = true;
                            }
                        } else {
                            invalid = true;
                        }
                    } else if header.name.eq_ignore_ascii_case("content-length") {
                        match std::str::from_utf8(header.value)
                            .ok()
                            .and_then(|s| s.trim().parse::<usize>().ok())
                        {
                            Some(v) => {
                                if let Some(prev) = content_length {
                                    if prev != v {
                                        invalid = true;
                                    }
                                } else {
                                    content_length = Some(v);
                                }
                            }
                            None => {
                                invalid = true;
                            }
                        }
                    } else if header.name.eq_ignore_ascii_case("connection") {
                        if let Ok(val) = std::str::from_utf8(header.value) {
                            if val
                                .split(',')
                                .any(|tok| tok.trim().eq_ignore_ascii_case("close"))
                            {
                                close_requested = true;
                            }
                        }
                    } else if !session_id_header.is_empty()
                        && header.name.eq_ignore_ascii_case(session_id_header)
                    {
                        if let Ok(val) = std::str::from_utf8(header.value) {
                            let trimmed = val.trim();
                            if !trimmed.is_empty() {
                                header_session_id = Some(trimmed.to_string());
                            }
                        }
                    }
                }

                ParsedHead::Complete {
                    header_len,
                    method,
                    path,
                    real_addr,
                    header_session_id,
                    is_chunked,
                    content_length,
                    close_requested,
                    invalid,
                }
            }
            Ok(Status::Partial) => ParsedHead::Partial,
            Err(_) => {
                let _ = send_http_response(
                    &mut stream,
                    400,
                    "Bad Request",
                    "text/plain",
                    b"Bad Request",
                    false,
                    write_timeout,
                )
                .await;
                return Ok(());
            }
        };

        let (
            header_len,
            method,
            path,
            real_addr,
            header_session_id,
            is_chunked,
            content_length,
            close_requested,
            invalid,
        ) = match parsed {
            ParsedHead::Complete {
                header_len,
                method,
                path,
                real_addr,
                header_session_id,
                is_chunked,
                content_length,
                close_requested,
                invalid,
            } => (
                header_len,
                method,
                path,
                real_addr,
                header_session_id,
                is_chunked,
                content_length,
                close_requested,
                invalid,
            ),
            ParsedHead::Partial => {
                if buffer.len() > config.ahttp.max_header_bytes {
                    let _ = send_http_response(
                        &mut stream,
                        431,
                        "Request Header Fields Too Large",
                        "text/plain",
                        b"Header Too Large",
                        false,
                        write_timeout,
                    )
                    .await;
                    return Ok(());
                }
                buffer.reserve(8192);
                let n = tokio::time::timeout(read_timeout, stream.read_buf(&mut buffer))
                    .await
                    .context("Timed out reading HTTP headers")??;
                if n == 0 {
                    return Ok(());
                }
                continue;
            }
        };

        let _ = buffer.split_to(header_len);

        if invalid {
            let _ = send_http_response(
                &mut stream,
                400,
                "Bad Request",
                "text/plain",
                b"Invalid Headers",
                false,
                write_timeout,
            )
            .await;
            return Ok(());
        }

        // Чтение тела запроса (поддерживает и Content-Length, и Transfer-Encoding: chunked от Cloudflare)
        let body: Bytes = if is_chunked {
            loop {
                match try_parse_chunked_body(&buffer, max_body_bytes, config.ahttp.max_header_bytes) {
                    Ok(Some((decoded, consumed))) => {
                        let _ = buffer.split_to(consumed);
                        break decoded;
                    }
                    Ok(None) => {
                        let max_wire_chunked = max_body_bytes
                            .saturating_mul(2)
                            .saturating_add(config.ahttp.max_header_bytes);
                        if buffer.len() > max_wire_chunked {
                            let _ = send_http_response(
                                &mut stream,
                                413,
                                "Payload Too Large",
                                "text/plain",
                                b"Payload Too Large",
                                false,
                                write_timeout,
                            )
                            .await;
                            return Ok(());
                        }
                        buffer.reserve(16384);
                        let n = tokio::time::timeout(read_timeout, stream.read_buf(&mut buffer))
                            .await
                            .context("Timed out reading chunked HTTP body")??;
                        if n == 0 {
                            return Err(anyhow::anyhow!(
                                "Connection closed while reading chunked body"
                            ));
                        }
                    }
                    Err(ChunkedParseError::PayloadTooLarge) => {
                        let _ = send_http_response(
                            &mut stream,
                            413,
                            "Payload Too Large",
                            "text/plain",
                            b"Payload Too Large",
                            false,
                            write_timeout,
                        )
                        .await;
                        return Ok(());
                    }
                    Err(ChunkedParseError::InvalidFormat) => {
                        let _ = send_http_response(
                            &mut stream,
                            400,
                            "Bad Request",
                            "text/plain",
                            b"Malformed Chunked Body",
                            false,
                            write_timeout,
                        )
                        .await;
                        return Ok(());
                    }
                }
            }
        } else {
            let expected_len = content_length.unwrap_or(0);
            if expected_len > max_body_bytes {
                let _ = send_http_response(
                    &mut stream,
                    413,
                    "Payload Too Large",
                    "text/plain",
                    b"Payload Too Large",
                    false,
                    write_timeout,
                )
                .await;
                return Ok(());
            }
            if buffer.len() < expected_len {
                buffer.reserve(expected_len - buffer.len());
                while buffer.len() < expected_len {
                    let n = tokio::time::timeout(read_timeout, stream.read_buf(&mut buffer))
                        .await
                        .context("Timed out reading HTTP body")??;
                    if n == 0 {
                        return Err(anyhow::anyhow!("Connection closed while reading body"));
                    }
                }
            }
            buffer.split_to(expected_len).freeze()
        };

        let base_path = path.split('?').next().unwrap_or(&path);

        match base_path {
            p if p == path_handshake || p == path_auth => {
                match auth_handler
                    .process_handshake_packet(body, real_addr, "ahttp")
                    .await
                {
                    Ok((Some(resp), _)) => {
                        send_http_response(
                            &mut stream,
                            200,
                            "OK",
                            "application/octet-stream",
                            &resp,
                            !close_requested,
                            write_timeout,
                        )
                        .await?;
                        if close_requested {
                            return Ok(());
                        }
                    }
                    Ok((None, _)) => {
                        send_http_response(
                            &mut stream,
                            204,
                            "No Content",
                            "application/octet-stream",
                            &[],
                            !close_requested,
                            write_timeout,
                        )
                        .await?;
                        if close_requested {
                            return Ok(());
                        }
                    }
                    Err(e) => {
                        debug!(
                            "[AHTTP-Stream] Invalid handshake packet from {}: {e:#}",
                            real_addr
                        );
                        let _ = send_http_response(
                            &mut stream,
                            404,
                            "Not Found",
                            "text/plain",
                            b"Not Found",
                            false,
                            write_timeout,
                        )
                        .await;
                        return Ok(());
                    }
                }
            }
            // РАЗДЕЛЬНЫЙ ДУПЛЕКС НА ОДНОМ МАРШРУТЕ /traffic:
            //   - GET без тела -> независимый тракт Downlink (потоковый chunked либо ?poll=1 / ?cdn=1)
            //   - POST (или любой запрос с телом) -> независимый fire-and-forget Uplink с мгновенным 200 OK
            p if p == path_traffic => {
                let Some(session_id) = header_session_id
                    .or_else(|| extract_query_param(&path, session_id_query_param))
                else {
                    let _ = send_http_response(
                        &mut stream,
                        401,
                        "Unauthorized",
                        "text/plain",
                        b"Missing session_id",
                        false,
                        write_timeout,
                    )
                    .await;
                    return Ok(());
                };

                let Some(client_info) = registry.get_by_session(&session_id) else {
                    sessions.remove(&session_id);
                    let _ = send_http_response(
                        &mut stream,
                        401,
                        "Unauthorized",
                        "text/plain",
                        b"Unauthorized",
                        false,
                        write_timeout,
                    )
                    .await;
                    return Ok(());
                };

                registry.touch_client(&client_info);

                // Атомарно получаем или инициализируем сессию (защита от гонки на стартовом бурсте)
                let session = get_or_create_session(
                    &sessions,
                    &registry,
                    &session_id,
                    &client_info.assigned_ip,
                    client_info.nonce_prefix,
                    config.ahttp.reassembly_queue_max_size,
                    config.ahttp.effective_reassembly_gap_timeout(),
                    downlink_capacity,
                );

                // Ветка 1: Downlink (GET без тела запроса) — НИКОГДА не блокируется приёмом Uplink.
                if method.eq_ignore_ascii_case("GET") && body.is_empty() {
                    let keep_open = if is_buffered_poll_request(&path) {
                        serve_poll_downlink(
                            &mut stream,
                            &registry,
                            &client_info,
                            &session,
                            &config,
                            close_requested,
                        )
                        .await?
                    } else {
                        serve_streaming_downlink(
                            &mut stream,
                            &registry,
                            &client_info,
                            &session,
                            &config,
                            close_requested,
                        )
                        .await?
                    };
                    if !keep_open {
                        return Ok(());
                    }
                    continue;
                }

                // Ветка 2: Uplink (POST / PUT / любой непустой запрос) — распаковка и мгновенный 200 OK.
                // Никакой привязки к Downlink-очереди и никаких ожиданий poll_timeout здесь больше нет.
                let uplink_len = body.len();
                if uplink_len > 0 {
                    let mut unpacked_batch = Vec::with_capacity(64);
                    let mut cursor = std::io::Cursor::new(&body[..]);
                    let mut framing_err: Option<anyhow::Error> = None;
                    let mut bad_packets: usize = 0;
                    let mut first_unwrap_err: Option<anyhow::Error> = None;

                    loop {
                        match read_next_packet(&mut cursor).await {
                            Ok(Some(encrypted_packet)) => {
                                match unwrap_packet_with_seq(&client_info.cipher, &encrypted_packet) {
                                    Ok((seq, decrypted)) => {
                                        unpacked_batch.push((seq, decrypted));
                                    }
                                    Err(e) => {
                                        bad_packets += 1;
                                        if first_unwrap_err.is_none() {
                                            first_unwrap_err = Some(e);
                                        }
                                    }
                                }
                            }
                            Ok(None) => break,
                            Err(e) => {
                                framing_err = Some(anyhow::Error::from(e));
                                break;
                            }
                        }
                    }

                    if let Some(ref e) = framing_err {
                        warn!(
                            "[AHTTP-Stream] Uplink frame decode error from {} ({} B): {e:#}",
                            real_addr, uplink_len
                        );
                    }
                    if let Some(ref e) = first_unwrap_err {
                        warn!(
                            "[AHTTP-Stream] Failed to decrypt/unwrap {} uplink packet(s) from {} ({} B): {e:#}",
                            bad_packets, real_addr, uplink_len
                        );
                    }

                    let to_forward = {
                        let mut reassembler = session.reassembler.lock().unwrap();
                        if !unpacked_batch.is_empty() {
                            reassembler.insert_batch(unpacked_batch)
                        } else if reassembler.gap_remaining().is_some_and(|d| d.is_zero()) {
                            reassembler.flush_expired()
                        } else {
                            Vec::new()
                        }
                    };

                    for packet in to_forward {
                        let packet_len = packet.len();
                        match tun_tx.try_send(packet) {
                            Ok(()) => {
                                registry.record_rx(&client_info, packet_len, "ahttp");
                            }
                            Err(tokio::sync::mpsc::error::TrySendError::Full(_)) => {
                                debug!(
                                    "[AHTTP-Stream] TUN queue full, dropping uplink packet from {}",
                                    client_info.assigned_ip
                                );
                            }
                            Err(tokio::sync::mpsc::error::TrySendError::Closed(_)) => {
                                return Err(anyhow::anyhow!("Server TUN channel closed"));
                            }
                        }
                    }
                } else {
                    // Пустой POST при простое: дофлашим истёкшие пакеты ресемблера, если были дыры.
                    let expired = {
                        let mut reassembler = session.reassembler.lock().unwrap();
                        if reassembler.gap_remaining().is_some_and(|d| d.is_zero()) {
                            reassembler.flush_expired()
                        } else {
                            Vec::new()
                        }
                    };
                    for packet in expired {
                        let packet_len = packet.len();
                        match tun_tx.try_send(packet) {
                            Ok(()) => {
                                registry.record_rx(&client_info, packet_len, "ahttp");
                            }
                            Err(tokio::sync::mpsc::error::TrySendError::Full(_)) => {
                                debug!(
                                    "[AHTTP-Stream] TUN queue full, dropping expired uplink packet from {}",
                                    client_info.assigned_ip
                                );
                            }
                            Err(tokio::sync::mpsc::error::TrySendError::Closed(_)) => {
                                return Err(anyhow::anyhow!("Server TUN channel closed"));
                            }
                        }
                    }
                }

                // Мгновенный пустой `200 OK` (0 байт): H2-поток аплинка освобождается сразу после записи в TUN.
                let response_header =
                    format_response_headers(&config.ahttp.response_headers, 0, close_requested);
                tokio::time::timeout(write_timeout, async {
                    stream.write_all(response_header.as_bytes()).await?;
                    stream.flush().await?;
                    Ok::<(), std::io::Error>(())
                })
                .await
                .context("Timed out writing HTTP uplink ack")??;

                if close_requested {
                    return Ok(());
                }
            }
            _ => {
                let _ = send_http_response(
                    &mut stream,
                    404,
                    "Not Found",
                    "text/plain",
                    b"Not Found",
                    false,
                    write_timeout,
                )
                .await;
                return Ok(());
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chunked_parser_handles_single_and_multi_chunks_and_trailers() {
        let single = b"5\r\nhello\r\n0\r\n\r\n";
        let (body, consumed) = try_parse_chunked_body(single, 1024, 1024).unwrap().unwrap();
        assert_eq!(body.as_ref(), b"hello");
        assert_eq!(consumed, single.len());

        let multi_with_ext_and_trailers =
            b"4;foo=bar\r\nRust\r\n6\r\n+AHTTP\r\n0\r\nX-Check: 1\r\n\r\n";
        let (body2, consumed2) =
            try_parse_chunked_body(multi_with_ext_and_trailers, 1024, 1024)
                .unwrap()
                .unwrap();
        assert_eq!(body2.as_ref(), b"Rust+AHTTP");
        assert_eq!(consumed2, multi_with_ext_and_trailers.len());

        let empty_chunked = b"0\r\n\r\nEXTRA";
        let (body3, consumed3) = try_parse_chunked_body(empty_chunked, 1024, 1024)
            .unwrap()
            .unwrap();
        assert!(body3.is_empty());
        assert_eq!(consumed3, 5);
    }

    #[test]
    fn chunked_parser_returns_none_on_partial_and_errors_on_oversize_or_corrupt() {
        assert_eq!(try_parse_chunked_body(b"5\r\nhel", 1024, 1024), Ok(None));
        assert_eq!(try_parse_chunked_body(b"0\r\n", 1024, 1024), Ok(None));

        assert_eq!(
            try_parse_chunked_body(b"a\r\n0123456789\r\n0\r\n\r\n", 5, 1024),
            Err(ChunkedParseError::PayloadTooLarge)
        );
        assert_eq!(
            try_parse_chunked_body(b"zzzz\r\n", 1024, 1024),
            Err(ChunkedParseError::InvalidFormat)
        );
        assert_eq!(
            try_parse_chunked_body(b"3\r\nabcXX0\r\n\r\n", 1024, 1024),
            Err(ChunkedParseError::InvalidFormat)
        );
    }

    #[test]
    fn format_response_headers_normalizes_crlf_and_terminator() {
        let out = format_response_headers(
            "HTTP/1.1 200 OK\nContent-Length: {}\nConnection: keep-alive",
            42,
            false,
        );
        assert_eq!(
            out,
            "HTTP/1.1 200 OK\r\nContent-Length: 42\r\nConnection: keep-alive\r\n\r\n"
        );
    }

    #[test]
    fn format_streaming_response_headers_strips_content_length_and_adds_chunked() {
        let tpl = "HTTP/1.1 200 OK\nContent-Type: video/mp4\nContent-Length: {}\nConnection: keep-alive\n\n";
        let out = format_streaming_response_headers(tpl, false);
        assert_eq!(
            out,
            "HTTP/1.1 200 OK\r\nContent-Type: video/mp4\r\nConnection: keep-alive\r\nTransfer-Encoding: chunked\r\n\r\n"
        );
    }

    #[test]
    fn buffered_poll_flag_detection_respects_query_params() {
        assert!(!is_buffered_poll_request("/api/v2/telemetry/traffic"));
        assert!(is_buffered_poll_request("/api/v2/telemetry/traffic?cdn=1"));
        assert!(is_buffered_poll_request("/api/v2/telemetry/traffic?poll=1"));
        assert!(is_buffered_poll_request("/api/v2/telemetry/traffic?stream=0"));
        assert!(!is_buffered_poll_request(
            "/api/v2/telemetry/traffic?cdn=1&stream=1"
        ));
    }
}
