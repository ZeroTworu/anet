use super::{ClientTransport, ConnectionResult};
use crate::auth::{AuthChannel, AuthDenyError, AuthHandler};
use crate::config::{CoreConfig, ServerConfig};
use anet_common::consts::{CLIENT_SEQUENCE_START, MAX_PACKET_SIZE, SERVER_SEQUENCE_START};
use anet_common::encryption::Cipher;
use anet_common::handshake_fragmentation::FragmentConfig;
use anet_common::http_help::BrowserProfile;
use anet_common::reassembly::ReassemblyQueue;
use anet_common::stream_framing::{frame_packet_into, read_next_packet, FrameReader};
use anet_common::transport::{unwrap_packet_with_seq, wrap_packet_padded};
use anyhow::{bail, Context, Result};
use async_trait::async_trait;
use bytes::{Buf, Bytes, BytesMut};
use log::{debug, info, warn};
use rand::RngExt;
use reqwest::{Client, Method, StatusCode, Url};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::AsyncWriteExt;
use tokio::sync::{mpsc, watch, Mutex, Semaphore};

struct AHttpAuthChannel {
    client: Client,
    base_url: String,
    origin: String,
    referer: String,
    profile: BrowserProfile,
    is_auth_phase: Mutex<bool>,
    pending_response: Mutex<Option<Bytes>>,
    handshake_path: String,
    auth_path: String,
}

#[async_trait]
impl AuthChannel for AHttpAuthChannel {
    async fn send(&self, data: Bytes, _frag: &FragmentConfig) -> Result<()> {
        let mut is_auth = self.is_auth_phase.lock().await;
        let req_path = if !*is_auth {
            *is_auth = true;
            format!("{}{}", self.base_url, self.handshake_path)
        } else {
            format!("{}{}", self.base_url, self.auth_path)
        };
        drop(is_auth);

        let req = self.client.post(&req_path).header("Accept", "*/*");
        let req = self
            .profile
            .apply_to_reqwest(req, Some(&self.origin), Some(&self.referer));

        let resp = req.body(reqwest::Body::from(data)).send().await?;

        if !resp.status().is_success() {
            bail!("Server returned HTTP {}", resp.status());
        }

        let body = resp.bytes().await?;
        *self.pending_response.lock().await = Some(body);
        Ok(())
    }

    async fn recv(&self, _timeout: Duration) -> Result<Bytes> {
        let mut pending = self.pending_response.lock().await;
        if let Some(body) = pending.take() {
            Ok(body)
        } else {
            bail!("No pending response from server");
        }
    }
}

pub struct AHttpTransport {
    config: CoreConfig,
    server: ServerConfig,
}

impl AHttpTransport {
    pub fn new(config: CoreConfig, server: ServerConfig) -> Self {
        Self { config, server }
    }

    async fn resolve_host(&self, host: &str, port: u16) -> Result<SocketAddr> {
        let clean_host = host.trim_matches(|c| c == '[' || c == ']');
        if let Ok(ip) = clean_host.parse::<std::net::IpAddr>() {
            return Ok(SocketAddr::new(ip, port));
        }

        let addrs = tokio::net::lookup_host(format!("{}:{}", clean_host, port))
            .await
            .context(format!("Failed to resolve DNS for {}:{}", clean_host, port))?;

        let addr = addrs.into_iter().next().context("No IP addresses found")?;
        Ok(addr)
    }
}

struct AhttpSessionState {
    gen_id: u64,
    session_id: String,
    cipher: Arc<Cipher>,
    nonce_prefix: [u8; 4],
    tx_sequence: Arc<AtomicU64>,
}

struct AhttpClientFactory {
    ahttp_cfg: crate::config::AhttpConfig,
    profile: BrowserProfile,
    cookie_jar: Arc<reqwest::cookie::Jar>,
    target_host: String,
    resolved_addr: std::net::SocketAddr,
    dsn_cdn_mode: bool,
}

impl AhttpClientFactory {
    fn build(&self, total_timeout: Option<Duration>) -> Result<(Client, Arc<AtomicBool>)> {
        let suppress_close_notify = Arc::new(AtomicBool::new(false));
        let mut builder = self.profile.build_reqwest_builder(self.cookie_jar.clone())?;
        builder = builder
            .resolve(&self.target_host, self.resolved_addr)
            .connect_timeout(Duration::from_secs(self.ahttp_cfg.connect_timeout_secs.max(1)))
            .pool_max_idle_per_host(self.ahttp_cfg.pool_max_idle_per_host.max(2))
            .pool_idle_timeout(Some(Duration::from_secs(
                self.ahttp_cfg.pool_idle_timeout_secs,
            )))
            .tcp_nodelay(self.ahttp_cfg.tcp_nodelay)
            .http2_adaptive_window(self.ahttp_cfg.http2_adaptive_window)
            .tls_suppress_close_notify_flag(suppress_close_notify.clone());

        if let Some(t) = total_timeout {
            builder = builder.timeout(t);
        }

        if !self.ahttp_cfg.http2_adaptive_window {
            let stream_win = self
                .ahttp_cfg
                .http2_initial_stream_window_size
                .unwrap_or(if self.dsn_cdn_mode {
                    49152
                } else {
                    self.profile.h2_initial_stream_window_size
                });
            builder = builder.http2_initial_stream_window_size(stream_win);

            let conn_win = self
                .ahttp_cfg
                .http2_initial_connection_window_size
                .unwrap_or(if self.dsn_cdn_mode {
                    49152
                } else {
                    self.profile.h2_initial_connection_window_size
                });
            builder = builder.http2_initial_connection_window_size(conn_win);
        }

        let header_table = match self.ahttp_cfg.http2_header_table_size {
            Some(0) => None,
            Some(v) => Some(v),
            None => self.profile.h2_header_table_size,
        };
        builder = builder.http2_header_table_size(header_table);

        let max_frame = match self.ahttp_cfg.http2_max_frame_size {
            Some(0) => None,
            Some(v) => Some(v.clamp(16_384, 16_777_215)),
            None => self.profile.h2_max_frame_size,
        };
        builder = builder.http2_max_frame_size(max_frame);

        let max_streams = match self.ahttp_cfg.http2_max_concurrent_streams {
            Some(0) => None,
            Some(v) => Some(v),
            None => self.profile.h2_max_concurrent_streams,
        };
        builder = builder.http2_max_concurrent_streams(max_streams);

        let max_header = match self.ahttp_cfg.http2_max_header_list_size {
            Some(0) => None,
            Some(v) => Some(v),
            None => self.profile.h2_max_header_list_size,
        };
        builder = builder.http2_max_header_list_size(max_header);

        if let Some(ka_interval) = self.ahttp_cfg.http2_keep_alive_interval_secs {
            builder = builder.http2_keep_alive_interval(Some(Duration::from_secs(ka_interval)));

            if let Some(ka_timeout) = self.ahttp_cfg.http2_keep_alive_timeout_secs {
                builder = builder.http2_keep_alive_timeout(Duration::from_secs(ka_timeout));
            }

            builder = builder.http2_keep_alive_while_idle(self.ahttp_cfg.http2_keep_alive_while_idle);
        }

        let client = builder
            .build()
            .map_err(|e| anyhow::anyhow!("Cannot build HTTP client: {}", e))?;
        Ok((client, suppress_close_notify))
    }
}

struct AhttpClientSlot {
    inner: std::sync::RwLock<(Client, Arc<AtomicBool>)>,
    total_timeout: Option<Duration>,
}

impl AhttpClientSlot {
    fn new(entry: (Client, Arc<AtomicBool>), total_timeout: Option<Duration>) -> Self {
        Self {
            inner: std::sync::RwLock::new(entry),
            total_timeout,
        }
    }

    fn client(&self) -> Client {
        self.inner.read().unwrap().0.clone()
    }

    fn suppress_only(&self) {
        self.inner.read().unwrap().1.store(true, Ordering::Release);
    }

    /// Помечает старый `reqwest::Client` (уровень пула, т.к. reqwest не даёт per-socket hook)
    /// на подавление `close_notify` и пересобирает свежий `Client` со сброшенным флагом.
    fn suppress_and_rebuild(&self, factory: &AhttpClientFactory) -> bool {
        let mut guard = self.inner.write().unwrap();
        guard.1.store(true, Ordering::Release);
        if let Ok(fresh) = factory.build(self.total_timeout) {
            *guard = fresh;
            true
        } else {
            false
        }
    }
}

struct AhttpReauthContext {
    config: CoreConfig,
    server: ServerConfig,
    profile: BrowserProfile,
    client_pool: Arc<Vec<AhttpClientSlot>>,
    slot_warmed: Arc<Vec<(AtomicBool, Mutex<()>)>>,
    factory: Arc<AhttpClientFactory>,
    base_url: String,
    origin: String,
    referer: String,
    expected_ip: String,
    expected_gateway: String,
}

fn current_rel_ms(origin: Instant) -> u64 {
    origin.elapsed().as_millis().min(u64::MAX as u128) as u64
}

fn schedule_pool_backoff(origin: Instant, gate: &AtomicU64, delay: Duration) {
    let target = current_rel_ms(origin).saturating_add(delay.as_millis() as u64);
    gate.fetch_max(target, Ordering::AcqRel);
}

async fn wait_pool_backoff(
    origin: Instant,
    gate: &AtomicU64,
    stop_rx: &mut watch::Receiver<bool>,
) -> bool {
    loop {
        if *stop_rx.borrow() {
            return false;
        }
        let now = current_rel_ms(origin);
        let until = gate.load(Ordering::Acquire);
        if until <= now {
            return true;
        }
        let wait = Duration::from_millis(until - now);
        tokio::select! {
            biased;
            _ = stop_rx.changed() => return false,
            _ = tokio::time::sleep(wait) => {}
        }
    }
}

fn parse_retry_after(headers: &reqwest::header::HeaderMap, max_ms: u64) -> Option<Duration> {
    let val = headers.get(reqwest::header::RETRY_AFTER)?.to_str().ok()?.trim();
    if let Ok(secs) = val.parse::<u64>() {
        let ceiling = max_ms.max(100);
        let ms = secs.saturating_mul(1000).clamp(100, ceiling);
        return Some(Duration::from_millis(ms));
    }
    None
}

fn compute_retry_delay(attempt: u32, base_ms: u64, max_ms: u64) -> Duration {
    let shift = attempt.min(10);
    let exp = base_ms.saturating_mul(1u64 << shift).min(max_ms.max(base_ms));
    let min = (exp / 2).max(10);
    let jitter_ms = rand::rng().random_range(min..=exp.max(min));
    Duration::from_millis(jitter_ms)
}

/// Собирает URL запроса к `/traffic` с `session_id` (если он идёт в query) и опциональным `poll=1`.
fn build_traffic_url(
    base_traffic_url: &str,
    session_id: &str,
    send_in_header: bool,
    query_param: &str,
    buffered_poll: bool,
) -> String {
    let mut query_parts: Vec<String> = Vec::with_capacity(2);
    if !send_in_header {
        query_parts.push(format!("{query_param}={session_id}"));
    }
    if buffered_poll {
        query_parts.push("poll=1".to_string());
    }
    if query_parts.is_empty() {
        base_traffic_url.to_string()
    } else {
        format!("{base_traffic_url}?{}", query_parts.join("&"))
    }
}

/// Синхронно извлекает все полностью дошедшие ASTP-фреймы `[u16 len][encrypted]` из потокового буфера.
/// Неполный хвост остаётся в `buf` до следующего чанка `resp.chunk().await`.
fn decode_ready_stream_frames(
    buf: &mut BytesMut,
    cipher: &Cipher,
) -> (
    Vec<(u64, Bytes)>,
    usize,
    Option<anyhow::Error>,
    Option<anyhow::Error>,
) {
    let mut unpacked = Vec::new();
    let mut bad_packets = 0usize;
    let mut first_unwrap_err: Option<anyhow::Error> = None;
    let mut framing_err: Option<anyhow::Error> = None;

    loop {
        if buf.len() < 2 {
            break;
        }
        let frame_len = u16::from_be_bytes([buf[0], buf[1]]) as usize;
        if frame_len == 0 {
            buf.advance(2);
            continue;
        }
        if frame_len > MAX_PACKET_SIZE {
            framing_err = Some(anyhow::anyhow!(
                "Oversized downlink frame length {} > MAX_PACKET_SIZE ({})",
                frame_len,
                MAX_PACKET_SIZE
            ));
            buf.clear();
            break;
        }
        if buf.len() < 2 + frame_len {
            break;
        }

        buf.advance(2);
        let encrypted = buf.split_to(frame_len);
        match unwrap_packet_with_seq(cipher, &encrypted) {
            Ok((seq, decrypted)) => unpacked.push((seq, decrypted)),
            Err(e) => {
                bad_packets += 1;
                if first_unwrap_err.is_none() {
                    first_unwrap_err = Some(e);
                }
            }
        }
    }

    (unpacked, bad_packets, first_unwrap_err, framing_err)
}

async fn authenticate_http_session(
    client: &Client,
    base_url: &str,
    origin: &str,
    referer: &str,
    profile: &BrowserProfile,
    config: &CoreConfig,
    server: &ServerConfig,
    resume_session_id: Option<String>,
) -> Result<(anet_common::protocol::AuthResponse, [u8; 32])> {
    let auth_channel = AHttpAuthChannel {
        client: client.clone(),
        base_url: base_url.to_string(),
        origin: origin.to_string(),
        referer: referer.to_string(),
        profile: profile.clone(),
        is_auth_phase: Mutex::new(false),
        pending_response: Mutex::new(None),
        handshake_path: config.ahttp.handshake_path.clone(),
        auth_path: config.ahttp.auth_path.clone(),
    };
    let auth = AuthHandler::new_with_resume(
        config,
        server.server_pub_key.as_deref(),
        resume_session_id,
    )?;
    auth.authenticate_once(&auth_channel).await
}

#[allow(clippy::too_many_arguments)]
async fn try_reconnect_ahttp(
    expected_failed_gen: u64,
    state_tx: &watch::Sender<Arc<AhttpSessionState>>,
    reauth_lock: &Mutex<()>,
    reauth_ctx: &AhttpReauthContext,
    health_pause: &AtomicBool,
    global_stop_tx: &watch::Sender<bool>,
    global_stop_rx: &mut watch::Receiver<bool>,
    downlink_tx: &mpsc::Sender<(u64, Vec<(u64, Bytes)>)>,
    consecutive_failures: &AtomicU32,
) -> bool {
    let _guard = tokio::select! {
        biased;
        _ = global_stop_rx.changed() => return false,
        g = reauth_lock.lock() => g,
    };

    if *global_stop_rx.borrow() {
        return false;
    }

    let current = state_tx.borrow().clone();
    if current.gen_id != expected_failed_gen {
        // Другой воркер уже обновил сессию
        return true;
    }

    health_pause.store(true, Ordering::Release);
    let ahttp_cfg = &reauth_ctx.config.ahttp;
    let deadline = Instant::now() + ahttp_cfg.effective_reconnect_timeout(reauth_ctx.server.timeout_secs);
    let attempt_timeout = Duration::from_secs((ahttp_cfg.timeout_secs.max(5) * 2).min(30));
    let mut attempt: usize = 0;

    while Instant::now() < deadline {
        if *global_stop_rx.borrow() {
            health_pause.store(false, Ordering::Release);
            return false;
        }

        let slot_idx = attempt % reauth_ctx.client_pool.len();
        let slot = &reauth_ctx.client_pool[slot_idx];
        let client = slot.client();
        attempt = attempt.wrapping_add(1);

        let res = tokio::select! {
            biased;
            _ = global_stop_rx.changed() => {
                if !ahttp_cfg.close_notify_on_forced_close {
                    slot.suppress_only();
                }
                health_pause.store(false, Ordering::Release);
                return false;
            }
            r = tokio::time::timeout(
                attempt_timeout,
                authenticate_http_session(
                    &client,
                    &reauth_ctx.base_url,
                    &reauth_ctx.origin,
                    &reauth_ctx.referer,
                    &reauth_ctx.profile,
                    &reauth_ctx.config,
                    &reauth_ctx.server,
                    Some(current.session_id.clone()),
                ),
            ) => r,
        };

        match res {
            Ok(Ok((new_resp, new_key))) => {
                if ahttp_cfg.abort_on_ip_change
                    && (new_resp.ip != reauth_ctx.expected_ip
                        || new_resp.gateway != reauth_ctx.expected_gateway)
                {
                    warn!(
                        "[AHTTP] Reconnected session received new tunnel address ({} != {} / {} != {}); stopping transport so core reconfigures TUN",
                        new_resp.ip,
                        reauth_ctx.expected_ip,
                        new_resp.gateway,
                        reauth_ctx.expected_gateway
                    );
                    health_pause.store(false, Ordering::Release);
                    let _ = global_stop_tx.send(true);
                    return false;
                }

                let new_nonce: [u8; 4] = match new_resp.nonce_prefix.as_slice().try_into() {
                    Ok(p) => p,
                    Err(_) => {
                        warn!("[AHTTP] Invalid nonce_prefix length during session reconnect");
                        health_pause.store(false, Ordering::Release);
                        let _ = global_stop_tx.send(true);
                        return false;
                    }
                };

                let next_gen = current.gen_id + 1;
                let next_state = Arc::new(AhttpSessionState {
                    gen_id: next_gen,
                    session_id: new_resp.session_id,
                    cipher: Arc::new(Cipher::new(&new_key)),
                    nonce_prefix: new_nonce,
                    tx_sequence: Arc::new(AtomicU64::new(CLIENT_SEQUENCE_START)),
                });
                info!(
                    "[AHTTP] Session resumed/reconnected cleanly (gen {} -> {}, session {})",
                    current.gen_id, next_gen, next_state.session_id
                );
                reauth_ctx.slot_warmed[slot_idx].0.store(true, Ordering::Release);
                consecutive_failures.store(0, Ordering::Release);
                let _ = state_tx.send(next_state);
                let _ = downlink_tx.send((next_gen, Vec::new())).await;
                health_pause.store(false, Ordering::Release);
                return true;
            }
            Ok(Err(e)) => {
                if !ahttp_cfg.close_notify_on_forced_close
                    && slot.suppress_and_rebuild(&reauth_ctx.factory)
                {
                    reauth_ctx.slot_warmed[slot_idx].0.store(false, Ordering::Release);
                }
                if e.downcast_ref::<AuthDenyError>().is_some() {
                    warn!("[AHTTP] Server denied session reconnect: {e:#}");
                    health_pause.store(false, Ordering::Release);
                    let _ = global_stop_tx.send(true);
                    return false;
                }
                warn!("[AHTTP] Session reconnect attempt failed: {e:#}");
            }
            Err(_) => {
                if !ahttp_cfg.close_notify_on_forced_close
                    && slot.suppress_and_rebuild(&reauth_ctx.factory)
                {
                    reauth_ctx.slot_warmed[slot_idx].0.store(false, Ordering::Release);
                }
                warn!("[AHTTP] Session reconnect attempt timed out");
            }
        }

        let delay = ahttp_cfg.random_reconnect_retry_delay();
        tokio::select! {
            biased;
            _ = global_stop_rx.changed() => {
                health_pause.store(false, Ordering::Release);
                return false;
            }
            _ = tokio::time::sleep(delay) => {}
        }
    }

    warn!("[AHTTP] Session reconnect exhausted timeout; closing transport");
    health_pause.store(false, Ordering::Release);
    let _ = global_stop_tx.send(true);
    false
}

fn apply_downlink_batch(
    gid: u64,
    batch: Vec<(u64, Bytes)>,
    current_gen_id: &mut u64,
    reassembler: &mut ReassemblyQueue,
    downlink_buf: &mut BytesMut,
) {
    if gid < *current_gen_id {
        return;
    }
    if gid > *current_gen_id {
        reassembler.reset(SERVER_SEQUENCE_START);
        *current_gen_id = gid;
    }
    if batch.is_empty() {
        return;
    }
    for pkt in reassembler.insert_batch(batch) {
        // Пустые кадры (0 байт) — служебные keepalive потокового GET; в TUN их не отдаём.
        if !pkt.is_empty() {
            frame_packet_into(downlink_buf, &pkt);
        }
    }
}

async fn run_downlink_sink(
    mut tunnel_write: tokio::io::WriteHalf<tokio::io::DuplexStream>,
    mut downlink_rx: mpsc::Receiver<(u64, Vec<(u64, Bytes)>)>,
    global_stop_tx: watch::Sender<bool>,
    mut global_stop_rx: watch::Receiver<bool>,
    ahttp_cfg: crate::config::AhttpConfig,
) {
    let mut reassembler = ReassemblyQueue::with_config(
        ahttp_cfg.reassembly_queue_max_size.max(1),
        SERVER_SEQUENCE_START,
        ahttp_cfg.effective_reassembly_gap_timeout(),
    );
    let coalesce_budget = ahttp_cfg.coalesce_budget_bytes.max(4096);
    let mut current_gen_id: u64 = 1;
    let mut downlink_buf = BytesMut::with_capacity(coalesce_budget + 2048);

    loop {
        if *global_stop_rx.borrow() {
            break;
        }

        let gap_wait = reassembler.gap_remaining();
        let sleep_fut = async {
            match gap_wait {
                Some(dur) => tokio::time::sleep(dur).await,
                None => std::future::pending::<()>().await,
            }
        };

        tokio::select! {
            biased;
            _ = global_stop_rx.changed() => break,
            _ = sleep_fut, if gap_wait.is_some() => {
                for pkt in reassembler.flush_expired() {
                    if !pkt.is_empty() {
                        frame_packet_into(&mut downlink_buf, &pkt);
                    }
                }
            }
            maybe_item = downlink_rx.recv() => {
                let Some((gid, batch)) = maybe_item else {
                    break;
                };
                apply_downlink_batch(
                    gid,
                    batch,
                    &mut current_gen_id,
                    &mut reassembler,
                    &mut downlink_buf,
                );
                while downlink_buf.len() < coalesce_budget {
                    match downlink_rx.try_recv() {
                        Ok((next_gid, next_batch)) => {
                            apply_downlink_batch(
                                next_gid,
                                next_batch,
                                &mut current_gen_id,
                                &mut reassembler,
                                &mut downlink_buf,
                            );
                        }
                        Err(_) => break,
                    }
                }
            }
        }

        if !downlink_buf.is_empty() {
            let to_write = downlink_buf.split().freeze();
            downlink_buf.reserve(coalesce_budget + 2048);
            if let Err(e) = tunnel_write.write_all(&to_write).await {
                if !*global_stop_rx.borrow() {
                    let e = anyhow::Error::from(e);
                    warn!(
                        "[AHTTP Client] Tunnel stream closed ({e:#}), discarding remaining packets."
                    );
                }
                let _ = global_stop_tx.send(true);
                break;
            }
        }
    }

    let _ = tunnel_write.shutdown().await;
}

#[async_trait]
impl ClientTransport for AHttpTransport {
    async fn connect(&self) -> Result<ConnectionResult> {
        let tls_cfg = self.server.effective_tls_config(&self.config.stealth);
        let profile = BrowserProfile::with_tls_config(tls_cfg);

        let dsn_url = Url::parse(&self.server.dsn)?;
        let scheme = dsn_url.scheme();
        let target_host = dsn_url.host_str().context("No host in DSN")?.to_string();
        let port = dsn_url
            .port_or_known_default()
            .unwrap_or(if scheme == "https" { 443 } else { 80 });
        let authority = match dsn_url.port() {
            Some(p) => format!("{target_host}:{p}"),
            None => target_host.clone(),
        };
        let mut base_url = format!("{}://{}{}", scheme, authority, dsn_url.path());

        if base_url.ends_with('/') {
            base_url.pop();
        }

        // Разбор query-флагов из DSN узла:
        //   ?method=POST|PUT  — HTTP-метод для Uplink-запросов
        //   ?cdn=1            — режим жёстких CDN (48 КБ батч, окна 48 КБ, poll вместо chunked stream)
        //   ?stream=0|1       — принудительное вкл/выкл потокового GET /traffic
        //   ?poll=1|0         — алиас для ?stream=0|1 (буферизованный long-poll)
        //   ?budget=BYTES     — переопределение coalesce-бюджета аплинка
        //   ?pool=N           — число TCP/TLS соединений для Uplink-пула
        let mut uplink_method_str = "POST".to_string();
        let mut dsn_cdn_mode = false;
        let mut dsn_stream_override: Option<bool> = None;
        let mut dsn_budget_override: Option<usize> = None;
        let mut dsn_pool_override: Option<usize> = None;
        for (k, v) in dsn_url.query_pairs() {
            let val_lower = v.trim().to_ascii_lowercase();
            let truthy = !matches!(val_lower.as_str(), "0" | "false" | "no" | "off");
            match k.as_ref() {
                "method" => uplink_method_str = v.into_owned(),
                "cdn" => dsn_cdn_mode = truthy,
                "stream" => dsn_stream_override = Some(truthy),
                "poll" => dsn_stream_override = Some(!truthy),
                "budget" => dsn_budget_override = v.parse::<usize>().ok(),
                "pool" => dsn_pool_override = v.parse::<usize>().ok(),
                _ => {}
            }
        }
        let uplink_method =
            Method::from_bytes(uplink_method_str.as_bytes()).unwrap_or(Method::POST);
        let use_streaming_downlink = dsn_stream_override.unwrap_or_else(|| {
            if dsn_cdn_mode {
                false
            } else {
                self.config.ahttp.stream_downlink
            }
        });

        let resolved_addr = self.resolve_host(&target_host, port).await?;
        info!(
            "[AHTTP] Initializing Split UP/DOWN XHTTP engine to {} (Pinned IP: {}, Mode: {})",
            base_url,
            resolved_addr,
            if use_streaming_downlink {
                "Chunked-Stream"
            } else {
                "Buffered-Poll"
            }
        );

        let cookie_jar = Arc::new(reqwest::cookie::Jar::default());
        let client_factory = Arc::new(AhttpClientFactory {
            ahttp_cfg: self.config.ahttp.clone(),
            profile: profile.clone(),
            cookie_jar,
            target_host: target_host.clone(),
            resolved_addr,
            dsn_cdn_mode,
        });

        let configured_pool = dsn_pool_override
            .or(self.config.ahttp.tcp_pool_size)
            .unwrap_or(1);
        let max_concurrency = self.config.ahttp.concurrency.max(1);
        let pool_size = if configured_pool == 0 {
            max_concurrency.clamp(1, 4)
        } else {
            configured_pool.clamp(1, max_concurrency)
        };

        // 1. Пул HTTP-клиентов для Uplink POST + Auth (с коротким общим total timeout на запрос).
        let uplink_req_timeout = Duration::from_secs(self.config.ahttp.timeout_secs.max(1));
        let mut client_pool_vec = Vec::with_capacity(pool_size);
        for _ in 0..pool_size {
            client_pool_vec.push(AhttpClientSlot::new(
                client_factory.build(Some(uplink_req_timeout))?,
                Some(uplink_req_timeout),
            ));
        }
        let primary_http_client = client_pool_vec[0].client();
        let client_pool = Arc::new(client_pool_vec);
        // Слот 0 прогревается аутентификацией (`authenticate_http_session`),
        // а дополнительные слоты пула сериализуют свой первый запрос через per-slot lock,
        // чтобы параллельные задачи на холодном старте не открывали лишние TLS-сокеты с GOAWAY/RST.
        let slot_warmed: Arc<Vec<(AtomicBool, Mutex<()>)>> = Arc::new(
            (0..pool_size)
                .map(|idx| (AtomicBool::new(idx == 0), Mutex::new(())))
                .collect(),
        );

        // 2. Выделенный HTTP-клиент для Downlink GET БЕЗ ClientBuilder::timeout(),
        //    поскольку reqwest::TotalTimeoutBody прибивает долгий потоковый ответ через timeout_secs!
        //    Таймауты заголовков и каждого чанка задаются отдельно через tokio::time::timeout.
        let downlink_slot = Arc::new(AhttpClientSlot::new(client_factory.build(None)?, None));

        let origin = format!("{}://{}", scheme, authority);
        let referer = format!("{}/", base_url);

        let (auth_response, shared_key) = match authenticate_http_session(
            &primary_http_client,
            &base_url,
            &origin,
            &referer,
            &profile,
            &self.config,
            &self.server,
            None,
        )
        .await
        {
            Ok(v) => v,
            Err(e) => {
                if !self.config.ahttp.close_notify_on_forced_close {
                    client_pool[0].suppress_only();
                }
                return Err(e);
            }
        };

        let nonce_prefix: [u8; 4] = auth_response
            .nonce_prefix
            .as_slice()
            .try_into()
            .context("Invalid nonce_prefix length in AHTTP AuthResponse")?;
        let initial_state = Arc::new(AhttpSessionState {
            gen_id: 1,
            session_id: auth_response.session_id.clone(),
            cipher: Arc::new(Cipher::new(&shared_key)),
            nonce_prefix,
            tx_sequence: Arc::new(AtomicU64::new(CLIENT_SEQUENCE_START)),
        });

        let expected_ip = auth_response.ip.clone();
        let expected_gateway = auth_response.gateway.clone();
        let health_pause = Arc::new(AtomicBool::new(false));
        let (global_stop_tx, global_stop_rx) = watch::channel(false);
        let (state_tx_raw, _state_rx_unused) = watch::channel(initial_state);
        let state_tx = Arc::new(state_tx_raw);

        // Умеренный размер буферов (512 КБ duplex + конфигурируемый канал) защищает от Bufferbloat
        let (client_stream, internal_router) = tokio::io::duplex(512 * 1024);
        let (mut tunnel_read, tunnel_write) = tokio::io::split(internal_router);
        let (tunnel_packet_tx, mut tunnel_packet_rx) =
            mpsc::channel::<Bytes>(self.config.ahttp.effective_tx_queue_capacity());
        let (downlink_tx, downlink_rx) =
            mpsc::channel::<(u64, Vec<(u64, Bytes)>)>(self.config.ahttp.effective_downlink_queue_capacity());

        let reader_stop_tx = global_stop_tx.clone();
        let tunnel_reader_task = tokio::spawn(async move {
            let mut frame_reader = FrameReader::new();
            loop {
                match frame_reader.read_next_packet(&mut tunnel_read).await {
                    Ok(Some(packet)) => {
                        if tunnel_packet_tx.send(packet).await.is_err() {
                            break;
                        }
                    }
                    Ok(None) => break,
                    Err(e) => {
                        let e = anyhow::Error::from(e);
                        warn!("[AHTTP Client] Tunnel reader error: {e:#}");
                        break;
                    }
                }
            }
            let _ = reader_stop_tx.send(true);
        });
        let tunnel_reader_abort = tunnel_reader_task.abort_handle();

        let downlink_sink_task = tokio::spawn(run_downlink_sink(
            tunnel_write,
            downlink_rx,
            global_stop_tx.clone(),
            global_stop_rx.clone(),
            self.config.ahttp.clone(),
        ));
        let downlink_sink_abort = downlink_sink_task.abort_handle();

        let padding_step = self.config.stealth.padding_spec();
        let config_ahttp = self.config.ahttp.clone();

        let reauth_ctx = Arc::new(AhttpReauthContext {
            config: self.config.clone(),
            server: self.server.clone(),
            profile: profile.clone(),
            client_pool: client_pool.clone(),
            slot_warmed: slot_warmed.clone(),
            factory: client_factory.clone(),
            base_url: base_url.clone(),
            origin: origin.clone(),
            referer: referer.clone(),
            expected_ip,
            expected_gateway,
        });
        let reauth_lock = Arc::new(Mutex::new(()));

        let concurrency_semaphore = Arc::new(Semaphore::new(max_concurrency));
        let concurrency_sem_shutdown = concurrency_semaphore.clone();
        let consecutive_failures = Arc::new(AtomicU32::new(0));
        let pool_start = Instant::now();
        let pool_backoff_ms = Arc::new(AtomicU64::new(0));

        let inflight_aborts: Arc<std::sync::Mutex<Vec<tokio::task::AbortHandle>>> =
            Arc::new(std::sync::Mutex::new(Vec::new()));
        let traffic_base_url = format!("{}{}", base_url, config_ahttp.traffic_path);

        let uplink_budget_bytes = dsn_budget_override
            .or(if dsn_cdn_mode { Some(49152) } else { None })
            .or(config_ahttp.uplink_coalesce_budget_bytes)
            .unwrap_or(config_ahttp.coalesce_budget_bytes)
            .max(2048);

        info!(
            "[AHTTP Client] Started Split UP/DOWN Tasks (Uplink Method: {}, Downlink: {}, TCP Pool: {}, Concurrency: {}, Uplink Budget: {} B)",
            uplink_method_str,
            if use_streaming_downlink { "GET Chunked Stream" } else { "GET Buffered Poll" },
            pool_size,
            max_concurrency,
            uplink_budget_bytes,
        );

        // =====================================================================
        // ЗАДАЧА 1 (UPLINK): TUN -> Батчер -> fire-and-forget POST /traffic
        // Независима от приёма Downlink, никогда не ждёт idle/poll таймаутов.
        // =====================================================================
        let ul_stop_tx = global_stop_tx.clone();
        let mut ul_stop_rx = global_stop_rx.clone();
        let mut ul_state_rx = state_tx.subscribe();
        let ul_state_tx = state_tx.clone();
        let ul_health_pause = health_pause.clone();
        let ul_pool_backoff = pool_backoff_ms.clone();
        let ul_sem = concurrency_semaphore.clone();
        let ul_client_pool = client_pool.clone();
        let ul_factory = client_factory.clone();
        let ul_slot_warmed = slot_warmed.clone();
        let ul_profile = profile.clone();
        let ul_origin = origin.clone();
        let ul_referer = referer.clone();
        let ul_reauth_lock = reauth_lock.clone();
        let ul_reauth_ctx = reauth_ctx.clone();
        let ul_downlink_tx = downlink_tx.clone();
        let ul_failures = consecutive_failures.clone();
        let ul_inflight = inflight_aborts.clone();
        let ul_cfg = config_ahttp.clone();
        let ul_base_url = traffic_base_url.clone();

        let uplink_task = tokio::spawn(async move {
            let mut batch_buf = BytesMut::with_capacity(uplink_budget_bytes + 2048);
            let micro_coalesce = ul_cfg.effective_micro_coalesce();
            let micro_coalesce_min = ul_cfg.micro_coalesce_min_bytes;
            let body_read_timeout = Duration::from_secs(ul_cfg.timeout_secs.max(1));
            let mut rr_counter: usize = 0;

            loop {
                if *ul_stop_rx.borrow() {
                    break;
                }

                if ul_health_pause.load(Ordering::Acquire) {
                    tokio::select! {
                        biased;
                        _ = ul_stop_rx.changed() => break,
                        res = ul_state_rx.changed() => {
                            if res.is_err() {
                                break;
                            }
                        }
                        _ = tokio::time::sleep(Duration::from_millis(50)) => {}
                    }
                    continue;
                }

                if !wait_pool_backoff(pool_start, &ul_pool_backoff, &mut ul_stop_rx).await {
                    break;
                }

                // Ждём первый пакет из TUN (никаких таймеров idle-опроса в Uplink!)
                let first_packet = tokio::select! {
                    biased;
                    _ = ul_stop_rx.changed() => break,
                    pkt = tunnel_packet_rx.recv() => match pkt {
                        Some(p) => p,
                        None => break,
                    }
                };

                // Ограничиваем параллельность Uplink через семафор до шифрования/выдачи seq,
                // чтобы не растить разрыв sequence во время перегрузки.
                let permit = match ul_sem.clone().acquire_owned().await {
                    Ok(p) => p,
                    Err(_) => break,
                };

                let cur_state = ul_state_tx.borrow().clone();
                let mut tx_pkts_count = 0usize;

                let seq = cur_state.tx_sequence.fetch_add(1, Ordering::Relaxed);
                if let Ok(encrypted) = wrap_packet_padded(
                    &cur_state.cipher,
                    &cur_state.nonce_prefix,
                    seq,
                    first_packet,
                    padding_step,
                ) {
                    frame_packet_into(&mut batch_buf, &encrypted);
                    tx_pkts_count += 1;
                }

                while batch_buf.len() + 1600 <= uplink_budget_bytes {
                    match tunnel_packet_rx.try_recv() {
                        Ok(p) => {
                            let seq = cur_state.tx_sequence.fetch_add(1, Ordering::Relaxed);
                            if let Ok(enc) = wrap_packet_padded(
                                &cur_state.cipher,
                                &cur_state.nonce_prefix,
                                seq,
                                p,
                                padding_step,
                            ) {
                                frame_packet_into(&mut batch_buf, &enc);
                                tx_pkts_count += 1;
                            }
                        }
                        Err(_) => break,
                    }
                }

                // Опциональная микро-коалесценция для средних пачек (поднимает плотность HTTP/2 DATA фреймов)
                if !micro_coalesce.is_zero()
                    && batch_buf.len() >= micro_coalesce_min
                    && batch_buf.len() < uplink_budget_bytes / 2
                {
                    let deadline = tokio::time::Instant::now() + micro_coalesce;
                    while batch_buf.len() + 1600 <= uplink_budget_bytes {
                        match tokio::time::timeout_at(deadline, tunnel_packet_rx.recv()).await {
                            Ok(Some(p)) => {
                                let seq = cur_state.tx_sequence.fetch_add(1, Ordering::Relaxed);
                                if let Ok(enc) = wrap_packet_padded(
                                    &cur_state.cipher,
                                    &cur_state.nonce_prefix,
                                    seq,
                                    p,
                                    padding_step,
                                ) {
                                    frame_packet_into(&mut batch_buf, &enc);
                                    tx_pkts_count += 1;
                                }
                                while batch_buf.len() + 1600 <= uplink_budget_bytes {
                                    match tunnel_packet_rx.try_recv() {
                                        Ok(next_p) => {
                                            let seq = cur_state
                                                .tx_sequence
                                                .fetch_add(1, Ordering::Relaxed);
                                            if let Ok(enc) = wrap_packet_padded(
                                                &cur_state.cipher,
                                                &cur_state.nonce_prefix,
                                                seq,
                                                next_p,
                                                padding_step,
                                            ) {
                                                frame_packet_into(&mut batch_buf, &enc);
                                                tx_pkts_count += 1;
                                            }
                                        }
                                        Err(_) => break,
                                    }
                                }
                            }
                            _ => break,
                        }
                    }
                }

                let payload = batch_buf.split().freeze();
                batch_buf.reserve(uplink_budget_bytes + 2048);
                if payload.is_empty() {
                    drop(permit);
                    continue;
                }

                let slot_idx = rr_counter % pool_size;
                let ul_pool_clone = ul_client_pool.clone();
                let ul_factory_clone = ul_factory.clone();
                let slot_warmed_clone = ul_slot_warmed.clone();
                rr_counter = rr_counter.wrapping_add(1);
                let uplink_method_clone = uplink_method.clone();
                let traffic_url_base = ul_base_url.clone();
                let profile_clone = ul_profile.clone();
                let origin_clone = ul_origin.clone();
                let referer_clone = ul_referer.clone();
                let state_tx_clone = ul_state_tx.clone();
                let reauth_lock_clone = ul_reauth_lock.clone();
                let reauth_ctx_clone = ul_reauth_ctx.clone();
                let health_pause_clone = ul_health_pause.clone();
                let global_stop_tx_clone = ul_stop_tx.clone();
                let mut worker_stop_rx = ul_stop_rx.clone();
                let downlink_tx_clone = ul_downlink_tx.clone();
                let failures_clone = ul_failures.clone();
                let pool_backoff_clone = ul_pool_backoff.clone();
                let cfg_clone = ul_cfg.clone();

                let req_task = tokio::spawn(async move {
                    let maybe_reconnect_gen = {
                        let _permit = permit;
                        let mut success = false;
                        let mut needs_reconnect = false;
                        let mut attempt: u32 = 0;
                        let mut last_error: Option<String> = None;
                        let max_attempts = cfg_clone.max_retries.saturating_add(1).max(1);
                        let retry_base_ms = cfg_clone.effective_retry_base_ms();
                        let retry_max_ms = cfg_clone.effective_retry_max_ms();

                        debug!(
                            "[AHTTP Client/TX] >>> Sending {} bytes ({} packets)",
                            payload.len(),
                            tx_pkts_count
                        );

                        while attempt < max_attempts {
                            if *worker_stop_rx.borrow() {
                                break;
                            }
                            if state_tx_clone.borrow().gen_id != cur_state.gen_id {
                                break;
                            }
                            if !wait_pool_backoff(
                                pool_start,
                                &pool_backoff_clone,
                                &mut worker_stop_rx,
                            )
                            .await
                            {
                                break;
                            }

                            let send_in_hdr = cfg_clone.send_session_in_header
                                && !cfg_clone.session_id_header.trim().is_empty();
                            let req_url = build_traffic_url(
                                &traffic_url_base,
                                &cur_state.session_id,
                                send_in_hdr,
                                cfg_clone.effective_session_id_query_param(),
                                false,
                            );

                            let worker_client = ul_pool_clone[slot_idx].client();
                            let mut req = worker_client
                                .request(uplink_method_clone.clone(), &req_url)
                                .header("Accept", "*/*");
                            if send_in_hdr {
                                req = req.header(
                                    cfg_clone.session_id_header.trim(),
                                    &cur_state.session_id,
                                );
                            }
                            let req = profile_clone
                                .apply_to_reqwest(req, Some(&origin_clone), Some(&referer_clone))
                                .body(reqwest::Body::from(payload.clone()));

                            let _warmup_guard =
                                if !slot_warmed_clone[slot_idx].0.load(Ordering::Acquire) {
                                    Some(slot_warmed_clone[slot_idx].1.lock().await)
                                } else {
                                    None
                                };
                            let send_res = req.send().await;
                            if send_res.is_ok() {
                                slot_warmed_clone[slot_idx].0.store(true, Ordering::Release);
                            }
                            drop(_warmup_guard);

                            match send_res {
                                Ok(resp) if resp.status().is_success() => {
                                    // Вычитываем тело ответа (обычно 0 байт `200 OK`), чтобы hyper чисто вернул H2-стрим в пул.
                                    match tokio::time::timeout(body_read_timeout, resp.bytes()).await
                                    {
                                        Ok(Ok(body)) => {
                                            if !body.is_empty() {
                                                let mut tmp = BytesMut::from(&body[..]);
                                                let (unpacked, _, _, _) =
                                                    decode_ready_stream_frames(
                                                        &mut tmp,
                                                        &cur_state.cipher,
                                                    );
                                                if !unpacked.is_empty() {
                                                    let _ = downlink_tx_clone
                                                        .send((cur_state.gen_id, unpacked))
                                                        .await;
                                                }
                                            }
                                            success = true;
                                            break;
                                        }
                                        Ok(Err(e)) => {
                                            if !cfg_clone.close_notify_on_forced_close
                                                && ul_pool_clone[slot_idx].suppress_and_rebuild(&ul_factory_clone)
                                            {
                                                slot_warmed_clone[slot_idx].0.store(false, Ordering::Release);
                                            }
                                            let e = anyhow::Error::from(e);
                                            let msg = format!("Uplink ack read error: {e:#}");
                                            if !*worker_stop_rx.borrow() {
                                                warn!(
                                                    "[AHTTP Client/TX] {} (attempt {}/{})",
                                                    msg,
                                                    attempt + 1,
                                                    max_attempts
                                                );
                                            }
                                            last_error = Some(msg);
                                        }
                                        Err(_) => {
                                            if !cfg_clone.close_notify_on_forced_close
                                                && ul_pool_clone[slot_idx].suppress_and_rebuild(&ul_factory_clone)
                                            {
                                                slot_warmed_clone[slot_idx].0.store(false, Ordering::Release);
                                            }
                                            let msg = format!(
                                                "Uplink ack read timed out after {}s",
                                                body_read_timeout.as_secs()
                                            );
                                            if !*worker_stop_rx.borrow() {
                                                warn!(
                                                    "[AHTTP Client/TX] {} (attempt {}/{})",
                                                    msg,
                                                    attempt + 1,
                                                    max_attempts
                                                );
                                            }
                                            last_error = Some(msg);
                                        }
                                    }
                                }
                                Ok(resp) => {
                                    let status = resp.status();
                                    let retry_after = parse_retry_after(
                                        resp.headers(),
                                        retry_max_ms.max(15_000),
                                    );
                                    warn!(
                                        "[AHTTP Client/TX] CDN/Server returned HTTP {} (attempt {}/{})",
                                        status,
                                        attempt + 1,
                                        max_attempts
                                    );
                                    last_error = Some(format!("HTTP {status}"));
                                    if status == StatusCode::UNAUTHORIZED
                                        || status == StatusCode::NOT_FOUND
                                    {
                                        needs_reconnect = true;
                                        break;
                                    }
                                    if status == StatusCode::TOO_MANY_REQUESTS
                                        || status == StatusCode::SERVICE_UNAVAILABLE
                                    {
                                        let delay = retry_after.unwrap_or_else(|| {
                                            compute_retry_delay(attempt, retry_base_ms, retry_max_ms)
                                        });
                                        schedule_pool_backoff(pool_start, &pool_backoff_clone, delay);
                                    }
                                }
                                Err(e) => {
                                    if !cfg_clone.close_notify_on_forced_close
                                        && ul_pool_clone[slot_idx].suppress_and_rebuild(&ul_factory_clone)
                                    {
                                        slot_warmed_clone[slot_idx].0.store(false, Ordering::Release);
                                    }
                                    let e = anyhow::Error::from(e);
                                    let msg = format!("Uplink request failed: {e:#}");
                                    if !*worker_stop_rx.borrow() {
                                        warn!(
                                            "[AHTTP Client/TX] {} (attempt {}/{})",
                                            msg,
                                            attempt + 1,
                                            max_attempts
                                        );
                                    }
                                    last_error = Some(msg);
                                }
                            }

                            attempt += 1;
                            if attempt < max_attempts {
                                let delay =
                                    compute_retry_delay(attempt - 1, retry_base_ms, retry_max_ms);
                                tokio::select! {
                                    biased;
                                    _ = worker_stop_rx.changed() => break,
                                    _ = tokio::time::sleep(delay) => {}
                                }
                            }
                        }

                        if success {
                            failures_clone.store(0, Ordering::Release);
                            None
                        } else if !*worker_stop_rx.borrow()
                            && state_tx_clone.borrow().gen_id == cur_state.gen_id
                        {
                            let err_detail = last_error.as_deref().unwrap_or("unknown error");
                            warn!(
                                "[AHTTP Client/TX] Uplink batch failed after {max_attempts} attempt(s) ({err_detail}). Payload ({} B) dropped.",
                                payload.len()
                            );
                            let fails = failures_clone.fetch_add(1, Ordering::AcqRel) + 1;
                            if needs_reconnect
                                || (cfg_clone.max_consecutive_failures > 0
                                    && fails >= cfg_clone.max_consecutive_failures)
                            {
                                Some(cur_state.gen_id)
                            } else {
                                None
                            }
                        } else {
                            None
                        }
                    };

                    if let Some(failed_gen) = maybe_reconnect_gen {
                        let _ = try_reconnect_ahttp(
                            failed_gen,
                            &state_tx_clone,
                            &reauth_lock_clone,
                            &reauth_ctx_clone,
                            &health_pause_clone,
                            &global_stop_tx_clone,
                            &mut worker_stop_rx,
                            &downlink_tx_clone,
                            &failures_clone,
                        )
                        .await;
                    }
                });

                {
                    let mut guard = ul_inflight.lock().unwrap();
                    guard.retain(|h| !h.is_finished());
                    guard.push(req_task.abort_handle());
                }

                if tunnel_packet_rx.is_closed() {
                    break;
                }
            }

            let _ = ul_stop_tx.send(true);
            info!("[AHTTP] Uplink task exited cleanly.");
        });
        let uplink_abort = uplink_task.abort_handle();

        // =====================================================================
        // ЗАДАЧА 2 (DOWNLINK): Постоянный GET /traffic (Chunked Stream или ?poll=1)
        // Независим от Uplink, доставляет входящие пакеты с 0 мс задержкой.
        // =====================================================================
        let dl_stop_tx = global_stop_tx.clone();
        let mut dl_stop_rx = global_stop_rx.clone();
        let mut dl_state_rx = state_tx.subscribe();
        let dl_state_tx = state_tx.clone();
        let dl_health_pause = health_pause.clone();
        let dl_pool_backoff = pool_backoff_ms.clone();
        let dl_reauth_lock = reauth_lock.clone();
        let dl_reauth_ctx = reauth_ctx.clone();
        let dl_downlink_tx = downlink_tx.clone();
        let dl_failures = consecutive_failures.clone();
        let dl_cfg = config_ahttp.clone();
        let dl_base_url = traffic_base_url;
        let dl_profile = profile;
        let dl_origin = origin;
        let dl_referer = referer;
        let dl_slot = downlink_slot.clone();
        let dl_factory = client_factory.clone();
        let shutdown_client_pool = client_pool.clone();
        let shutdown_dl_slot = downlink_slot.clone();
        let close_notify_on_forced = self.config.ahttp.close_notify_on_forced_close;

        let downlink_task = tokio::spawn(async move {
            let headers_timeout = Duration::from_secs(dl_cfg.timeout_secs.max(5));
            let chunk_read_timeout = dl_cfg.effective_stream_read_timeout();
            let poll_body_timeout = Duration::from_secs(dl_cfg.timeout_secs.max(10));
            let retry_base_ms = dl_cfg.effective_retry_base_ms();
            let retry_max_ms = dl_cfg.effective_retry_max_ms();
            let mut stream_buf = BytesMut::with_capacity(dl_cfg.coalesce_budget_bytes.max(65536));
            let mut local_fail_streak: u32 = 0;

            loop {
                if *dl_stop_rx.borrow() {
                    break;
                }

                if dl_health_pause.load(Ordering::Acquire) {
                    tokio::select! {
                        biased;
                        _ = dl_stop_rx.changed() => break,
                        res = dl_state_rx.changed() => {
                            if res.is_err() {
                                break;
                            }
                        }
                        _ = tokio::time::sleep(Duration::from_millis(50)) => {}
                    }
                    continue;
                }

                if !wait_pool_backoff(pool_start, &dl_pool_backoff, &mut dl_stop_rx).await {
                    break;
                }

                let cur_state = dl_state_tx.borrow().clone();
                let _ = dl_state_rx.borrow_and_update();

                let send_in_hdr = dl_cfg.send_session_in_header
                    && !dl_cfg.session_id_header.trim().is_empty();
                let req_url = build_traffic_url(
                    &dl_base_url,
                    &cur_state.session_id,
                    send_in_hdr,
                    dl_cfg.effective_session_id_query_param(),
                    !use_streaming_downlink,
                );

                let mut req = dl_slot
                    .client()
                    .request(Method::GET, &req_url)
                    .header("Accept", "*/*");
                if send_in_hdr {
                    req = req.header(dl_cfg.session_id_header.trim(), &cur_state.session_id);
                }
                let req = dl_profile.apply_to_reqwest(req, Some(&dl_origin), Some(&dl_referer));
                let req_started = Instant::now();

                let send_outcome = tokio::select! {
                    biased;
                    _ = dl_stop_rx.changed() => break,
                    res = dl_state_rx.changed() => {
                        if res.is_err() {
                            break;
                        }
                        continue;
                    }
                    r = tokio::time::timeout(headers_timeout, req.send()) => r,
                };

                let mut needs_reconnect = false;
                let mut had_error = false;
                let mut wait_after_iter: Option<Duration> = None;

                match send_outcome {
                    Ok(Ok(mut resp)) if resp.status().is_success() => {
                        local_fail_streak = 0;
                        dl_failures.store(0, Ordering::Release);

                        if use_streaming_downlink {
                            // --- Потоковый режим: читаем инкрементальные чанки resp.chunk() ---
                            stream_buf.clear();
                            loop {
                                if *dl_stop_rx.borrow() {
                                    break;
                                }
                                if dl_state_tx.borrow().gen_id != cur_state.gen_id {
                                    break;
                                }

                                let chunk_outcome = tokio::select! {
                                    biased;
                                    _ = dl_stop_rx.changed() => break,
                                    res = dl_state_rx.changed() => {
                                        if res.is_err() {
                                            break;
                                        }
                                        if dl_state_tx.borrow().gen_id != cur_state.gen_id {
                                            break;
                                        }
                                        continue;
                                    }
                                    r = tokio::time::timeout(chunk_read_timeout, resp.chunk()) => r,
                                };

                                match chunk_outcome {
                                    Ok(Ok(Some(chunk))) => {
                                        local_fail_streak = 0;
                                        dl_failures.store(0, Ordering::Release);
                                        if chunk.is_empty() {
                                            continue;
                                        }

                                        let chunk_len = chunk.len();
                                        stream_buf.extend_from_slice(&chunk);
                                        let (unpacked_batch, bad_packets, first_unwrap_err, framing_err) =
                                            decode_ready_stream_frames(
                                                &mut stream_buf,
                                                &cur_state.cipher,
                                            );

                                        if let Some(ref e) = first_unwrap_err {
                                            warn!(
                                                "[AHTTP Client/RX] Failed to decrypt/unwrap {bad_packets} packet(s) in {chunk_len} B stream chunk: {e:#}"
                                            );
                                        }
                                        if let Some(ref e) = framing_err {
                                            warn!(
                                                "[AHTTP Client/RX] Stream framing decode error ({chunk_len} B chunk): {e:#}"
                                            );
                                            had_error = true;
                                            break;
                                        }

                                        if !unpacked_batch.is_empty() {
                                            debug!(
                                                "[AHTTP Client/RX] <<< Streamed {} bytes ({} packets)",
                                                chunk_len,
                                                unpacked_batch.len()
                                            );
                                            if dl_downlink_tx
                                                .send((cur_state.gen_id, unpacked_batch))
                                                .await
                                                .is_err()
                                            {
                                                let _ = dl_stop_tx.send(true);
                                                break;
                                            }
                                        }
                                    }
                                    Ok(Ok(None)) => {
                                        // Штатный EOF (`0\r\n\r\n`) — сервер планово ротирует поток до 100s лимита CF.
                                        if !stream_buf.is_empty() {
                                            warn!(
                                                "[AHTTP Client/RX] Streaming downlink EOF with {} incomplete trailing bytes",
                                                stream_buf.len()
                                            );
                                        } else {
                                            debug!(
                                                "[AHTTP Client/RX] Downlink stream rotated cleanly (EOF); reopening immediately"
                                            );
                                        }
                                        break;
                                    }
                                    Ok(Err(e)) => {
                                        if !*dl_stop_rx.borrow()
                                            && dl_state_tx.borrow().gen_id == cur_state.gen_id
                                        {
                                            let e = anyhow::Error::from(e);
                                            warn!("[AHTTP Client/RX] Downlink stream chunk error: {e:#}");
                                            had_error = true;
                                        }
                                        break;
                                    }
                                    Err(_) => {
                                        if !*dl_stop_rx.borrow()
                                            && dl_state_tx.borrow().gen_id == cur_state.gen_id
                                        {
                                            warn!(
                                                "[AHTTP Client/RX] Downlink stream chunk read timed out after {}s",
                                                chunk_read_timeout.as_secs()
                                            );
                                            had_error = true;
                                        }
                                        break;
                                    }
                                }
                            }
                        } else {
                            // --- Буферизованный режим (?cdn=1 / ?poll=1): конечный ответ с Content-Length ---
                            let body_outcome = tokio::select! {
                                biased;
                                _ = dl_stop_rx.changed() => break,
                                res = dl_state_rx.changed() => {
                                    if res.is_err() {
                                        break;
                                    }
                                    continue;
                                }
                                r = tokio::time::timeout(poll_body_timeout, resp.bytes()) => r,
                            };

                            match body_outcome {
                                Ok(Ok(body)) if !body.is_empty() => {
                                    let rx_bytes_total = body.len();
                                    debug!("[AHTTP Client/RX] <<< Polled {} bytes", rx_bytes_total);

                                    let mut cursor = std::io::Cursor::new(body);
                                    let mut unpacked_batch = Vec::with_capacity(64);
                                    let mut framing_err: Option<anyhow::Error> = None;
                                    let mut bad_packets = 0usize;
                                    let mut first_unwrap_err: Option<anyhow::Error> = None;

                                    loop {
                                        match read_next_packet(&mut cursor).await {
                                            Ok(Some(encrypted_packet)) => {
                                                match unwrap_packet_with_seq(
                                                    &cur_state.cipher,
                                                    &encrypted_packet,
                                                ) {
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
                                            "[AHTTP Client/RX] Poll response frame decode error ({rx_bytes_total} B): {e:#}"
                                        );
                                    }
                                    if let Some(ref e) = first_unwrap_err {
                                        warn!(
                                            "[AHTTP Client/RX] Failed to decrypt/unwrap {bad_packets} packet(s) from {rx_bytes_total} B poll response: {e:#}"
                                        );
                                    }

                                    if unpacked_batch.is_empty() {
                                        warn!(
                                            "[AHTTP Client/RX] Non-empty poll response ({rx_bytes_total} B) yielded 0 packets"
                                        );
                                        had_error = true;
                                    } else {
                                        local_fail_streak = 0;
                                        dl_failures.store(0, Ordering::Release);
                                        debug!(
                                            "[AHTTP Client/RX] <<< Unpacked {} valid packets",
                                            unpacked_batch.len()
                                        );
                                        if dl_downlink_tx
                                            .send((cur_state.gen_id, unpacked_batch))
                                            .await
                                            .is_err()
                                        {
                                            let _ = dl_stop_tx.send(true);
                                            break;
                                        }
                                    }
                                }
                                Ok(Ok(_empty_body)) => {
                                    // Сервер уже держал long-poll (idle_poll_timeout_ms); если вернулся мгновенно (< 50мс),
                                    // ставим короткую паузу от busy-spin, иначе переоткрываем poll без задержки.
                                    local_fail_streak = 0;
                                    dl_failures.store(0, Ordering::Release);
                                    if req_started.elapsed() < Duration::from_millis(50)
                                        && dl_cfg.idle_poll_interval_ms > 0
                                    {
                                        wait_after_iter = Some(Duration::from_millis(
                                            dl_cfg.idle_poll_interval_ms,
                                        ));
                                    }
                                }
                                Ok(Err(e)) => {
                                    if !*dl_stop_rx.borrow() {
                                        let e = anyhow::Error::from(e);
                                        warn!("[AHTTP Client/RX] Poll body read error: {e:#}");
                                    }
                                    had_error = true;
                                }
                                Err(_) => {
                                    if !*dl_stop_rx.borrow() {
                                        warn!(
                                            "[AHTTP Client/RX] Poll body read timed out after {}s",
                                            poll_body_timeout.as_secs()
                                        );
                                    }
                                    had_error = true;
                                }
                            }
                        }
                    }
                    Ok(Ok(resp)) => {
                        let status = resp.status();
                        let retry_after =
                            parse_retry_after(resp.headers(), retry_max_ms.max(15_000));
                        warn!("[AHTTP Client/RX] CDN/Server returned HTTP {}", status);
                        if status == StatusCode::UNAUTHORIZED || status == StatusCode::NOT_FOUND {
                            needs_reconnect = true;
                        } else if status == StatusCode::TOO_MANY_REQUESTS
                            || status == StatusCode::SERVICE_UNAVAILABLE
                        {
                            let delay = retry_after.unwrap_or_else(|| {
                                compute_retry_delay(local_fail_streak, retry_base_ms, retry_max_ms)
                            });
                            schedule_pool_backoff(pool_start, &dl_pool_backoff, delay);
                        }
                        had_error = true;
                    }
                    Ok(Err(e)) => {
                        if !*dl_stop_rx.borrow() {
                            let e = anyhow::Error::from(e);
                            warn!("[AHTTP Client/RX] Downlink request failed: {e:#}");
                        }
                        had_error = true;
                    }
                    Err(_) => {
                        if !*dl_stop_rx.borrow() {
                            warn!(
                                "[AHTTP Client/RX] Downlink headers timed out after {}s",
                                headers_timeout.as_secs()
                            );
                        }
                        had_error = true;
                    }
                }

                if *dl_stop_rx.borrow() {
                    break;
                }

                if (had_error || needs_reconnect) && !dl_cfg.close_notify_on_forced_close {
                    dl_slot.suppress_and_rebuild(&dl_factory);
                }

                if (had_error || needs_reconnect)
                    && dl_state_tx.borrow().gen_id == cur_state.gen_id
                {
                    local_fail_streak = local_fail_streak.saturating_add(1);
                    let global_fails = dl_failures.fetch_add(1, Ordering::AcqRel) + 1;

                    if needs_reconnect
                        || (dl_cfg.max_consecutive_failures > 0
                            && global_fails >= dl_cfg.max_consecutive_failures)
                    {
                        let _ = try_reconnect_ahttp(
                            cur_state.gen_id,
                            &dl_state_tx,
                            &dl_reauth_lock,
                            &dl_reauth_ctx,
                            &dl_health_pause,
                            &dl_stop_tx,
                            &mut dl_stop_rx,
                            &dl_downlink_tx,
                            &dl_failures,
                        )
                        .await;
                        local_fail_streak = 0;
                    } else if wait_after_iter.is_none() {
                        wait_after_iter = Some(compute_retry_delay(
                            local_fail_streak.saturating_sub(1),
                            retry_base_ms,
                            retry_max_ms,
                        ));
                    }
                }

                if let Some(delay) = wait_after_iter {
                    tokio::select! {
                        biased;
                        _ = dl_stop_rx.changed() => break,
                        _ = tokio::time::sleep(delay) => {}
                    }
                }
            }

            let _ = dl_stop_tx.send(true);
            info!("[AHTTP] Downlink task exited cleanly.");
        });
        let downlink_abort = downlink_task.abort_handle();

        info!("[AHTTP] Transport session initialized.");

        let shutdown_hook: super::ShutdownHook = Box::pin(async move {
            if !close_notify_on_forced {
                for slot in shutdown_client_pool.iter() {
                    slot.suppress_only();
                }
                shutdown_dl_slot.suppress_only();
            }
            let _ = global_stop_tx.send(true);
            concurrency_sem_shutdown.close();
            uplink_abort.abort();
            downlink_abort.abort();
            tunnel_reader_abort.abort();
            downlink_sink_abort.abort();
            let mut guard = inflight_aborts.lock().unwrap();
            for h in guard.drain(..) {
                h.abort();
            }
        });

        Ok(ConnectionResult {
            auth_response,
            vpn_stream: Box::new(client_stream),
            endpoint: None,
            connection: None,
            health_pause: Some(health_pause),
            remote_ip: Some(resolved_addr.ip()),
            bypass_ips: Vec::new(),
            effective_mode: None,
            shutdown_hook: Some(shutdown_hook),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use reqwest::header::{HeaderMap, HeaderValue, RETRY_AFTER};

    #[test]
    fn retry_after_parser_handles_numeric_seconds_and_clamping() {
        let mut headers = HeaderMap::new();
        assert!(parse_retry_after(&headers, 15_000).is_none());

        headers.insert(RETRY_AFTER, HeaderValue::from_static("3"));
        assert_eq!(
            parse_retry_after(&headers, 15_000),
            Some(Duration::from_secs(3))
        );

        headers.insert(RETRY_AFTER, HeaderValue::from_static("120"));
        assert_eq!(
            parse_retry_after(&headers, 15_000),
            Some(Duration::from_millis(15_000))
        );

        headers.insert(RETRY_AFTER, HeaderValue::from_static("0"));
        assert_eq!(
            parse_retry_after(&headers, 15_000),
            Some(Duration::from_millis(100))
        );
    }

    #[test]
    fn build_traffic_url_handles_header_and_poll_combinations() {
        assert_eq!(
            build_traffic_url("https://ex.com/api/traffic", "abc", true, "session_id", false),
            "https://ex.com/api/traffic"
        );
        assert_eq!(
            build_traffic_url("https://ex.com/api/traffic", "abc", true, "session_id", true),
            "https://ex.com/api/traffic?poll=1"
        );
        assert_eq!(
            build_traffic_url("https://ex.com/api/traffic", "abc", false, "sid", false),
            "https://ex.com/api/traffic?sid=abc"
        );
        assert_eq!(
            build_traffic_url("https://ex.com/api/traffic", "abc", false, "sid", true),
            "https://ex.com/api/traffic?sid=abc&poll=1"
        );
    }

    #[test]
    fn decode_ready_stream_frames_handles_partial_and_multi_frames() {
        let key = [0x42u8; 32];
        let cipher = Cipher::new(&key);
        let prefix = [1u8, 2, 3, 4];

        let p1 = wrap_packet_padded(&cipher, &prefix, 10, Bytes::from_static(b"hello-world"), 0)
            .unwrap();
        let p2 = wrap_packet_padded(&cipher, &prefix, 11, Bytes::new(), 0).unwrap();

        let mut wire = BytesMut::new();
        frame_packet_into(&mut wire, &p1);
        frame_packet_into(&mut wire, &p2);

        // Режем поток посреди второго фрейма, проверяя склейку между чанками HTTP
        let split_at = wire.len() - 5;
        let first_half = wire.split_to(split_at);
        let second_half = wire;

        let mut stream_buf = BytesMut::from(&first_half[..]);
        let (out1, bad1, err1, frame_err1) = decode_ready_stream_frames(&mut stream_buf, &cipher);
        assert_eq!(bad1, 0);
        assert!(err1.is_none());
        assert!(frame_err1.is_none());
        assert_eq!(out1.len(), 1);
        assert_eq!(out1[0].0, 10);
        assert_eq!(out1[0].1.as_ref(), b"hello-world");
        assert!(!stream_buf.is_empty());

        stream_buf.extend_from_slice(&second_half);
        let (out2, bad2, err2, frame_err2) = decode_ready_stream_frames(&mut stream_buf, &cipher);
        assert_eq!(bad2, 0);
        assert!(err2.is_none());
        assert!(frame_err2.is_none());
        assert_eq!(out2.len(), 1);
        assert_eq!(out2[0].0, 11);
        assert!(out2[0].1.is_empty());
        assert!(stream_buf.is_empty());
    }
}
