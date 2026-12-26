use super::{ClientTransport, ConnectionResult};
use crate::auth::{AuthChannel, AuthHandler};
use crate::config::{CoreConfig, MaildConfig, ServerConfig};
use anet_common::batcher::{is_priority_ip_packet, unpack_batch, PacketBatcher};
use anet_common::consts::{CLIENT_SEQUENCE_START, NONCE_LEN};
use anet_common::encryption::Cipher;
use anet_common::handshake_fragmentation::FragmentConfig;
use anet_common::maild::{
    derive_handshake_eph_secret, derive_hs_filename, derive_ring_dir_name, format_slot_filename,
    parse_dsn_query_pairs, parse_maild_accounts_from_dsn, parse_padding_buckets,
    percent_decode_str, random_hs_filename,
    MaildAccount, MaildApiError, MaildCloudClient, MaildDnsResolver, MaildMetaLimiter, MaildPathNaming,
    RingEnvelope, RxRingWindow,
    TxRingWindow, RING_FLAG_ACK_ONLY, RING_FLAG_BIND_ONLY,
};
use anet_common::stream_framing::{frame_packet_into, FrameReader};
use anet_common::transport::{unwrap_packet, wrap_packet_slice};
use anyhow::{anyhow, Context, Result};
use async_trait::async_trait;
use bytes::{Bytes, BytesMut};
use futures::stream::{self, StreamExt};
use log::{error, info, warn};
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::io::AsyncWriteExt;
use tokio::sync::{mpsc, Mutex, Notify, OwnedSemaphorePermit, Semaphore};

#[inline]
fn now_epoch_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

struct MaildAuthState {
    phase: u8,
    p2_name: String,
    p3_name: String,
    p4_name: String,
}

struct MaildAuthChannel {
    client: MaildCloudClient,
    naming: MaildPathNaming,
    root_dir: String,
    client_dh_pub: [u8; 32],
    command_timeout: Duration,
    state: Mutex<MaildAuthState>,
}

impl MaildAuthChannel {
    fn new(
        client: MaildCloudClient,
        naming: MaildPathNaming,
        root_dir: String,
        client_dh_pub: [u8; 32],
        command_timeout: Duration,
    ) -> Self {
        Self {
            client,
            naming,
            root_dir,
            client_dh_pub,
            command_timeout,
            state: Mutex::new(MaildAuthState {
                phase: 0,
                p2_name: String::new(),
                p3_name: String::new(),
                p4_name: String::new(),
            }),
        }
    }
}

#[async_trait]
impl AuthChannel for MaildAuthChannel {
    async fn send(&self, data: Bytes, _frag: &FragmentConfig) -> Result<()> {
        let mut st = self.state.lock().await;
        if st.phase == 0 {
            anyhow::ensure!(
                data.len() >= NONCE_LEN,
                "Mail.ru Phase 1 payload shorter than nonce"
            );
            let eph_secret = derive_handshake_eph_secret(&self.client_dh_pub, &data[..NONCE_LEN]);
            st.p2_name = derive_hs_filename(&eph_secret, &self.naming, b"p2");
            st.p3_name = derive_hs_filename(&eph_secret, &self.naming, b"p3");
            st.p4_name = derive_hs_filename(&eph_secret, &self.naming, b"p4");
            let p1_name = random_hs_filename(&self.naming);
            let p1_path = self.naming.join_root(&p1_name);
            st.phase = 1;
            drop(st);

            self.client
                .upload_chunk(&p1_path, data)
                .await
                .map_err(|e| anyhow!("Mail.ru Phase 1 upload failed: {e:#}"))?;
            info!("[MaildAuth] Uploaded Phase 1 ({}) -> waiting for server reply", p1_name);
            return Ok(());
        }

        let p3_path = self.naming.join_root(&st.p3_name);
        drop(st);
        self.client
            .upload_chunk(&p3_path, data)
            .await
            .map_err(|e| anyhow!("Mail.ru Phase 3 upload failed: {e:#}"))?;
        info!("[MaildAuth] Uploaded Phase 3 chunk -> waiting for Phase 4");
        Ok(())
    }

    async fn recv(&self, timeout: Duration) -> Result<Bytes> {
        let (target_name, next_phase) = {
            let mut st = self.state.lock().await;
            if st.phase == 1 {
                st.phase = 2;
                (st.p2_name.clone(), 2u8)
            } else {
                (st.p4_name.clone(), 3u8)
            }
        };
        if target_name.is_empty() {
            anyhow::bail!("Mail.ru AuthChannel recv called before send");
        }
        let target_path = self.naming.join_root(&target_name);
        let wait_dur = timeout.max(self.command_timeout.min(Duration::from_secs(12)));
        let deadline = Instant::now() + wait_dur;

        loop {
            match self.client.list_folder(&self.root_dir).await {
                Ok(entries) => {
                    if let Some(found) = entries
                        .into_iter()
                        .find(|e| !e.is_dir && e.name == target_name)
                    {
                        let raw = self
                            .client
                            .download_chunk(&found.home)
                            .await
                            .map_err(|e| anyhow!("Mail.ru Auth phase {next_phase} download error: {e:#}"))?;
                        let _ = self.client.remove_path(&target_path).await;
                        return Ok(raw);
                    }
                }
                Err(e) if e.is_rate_limit_or_captcha() => {
                    warn!("[MaildAuth] Rate limit/captcha while polling handshake: {e:#}");
                    tokio::time::sleep(Duration::from_millis(800)).await;
                }
                Err(e) => {
                    warn!("[MaildAuth] Poll list error while waiting for handshake reply: {e:#}");
                }
            }
            if Instant::now() >= deadline {
                anyhow::bail!("Mail.ru handshake phase {next_phase} timed out waiting for server reply");
            }
            tokio::time::sleep(Duration::from_millis(120)).await;
        }
    }
}

#[derive(Clone)]
struct ClientAccountSlot {
    index: usize,
    account: MaildAccount,
    client: MaildCloudClient,
    up_dir: String,
    dn_dir: String,
    tx_window: Arc<Mutex<TxRingWindow>>,
    rx_window: Arc<Mutex<RxRingWindow>>,
    last_acked_rx: Arc<AtomicU64>,
    last_ack_sent_ms: Arc<AtomicU64>,
    ack_inflight: Arc<AtomicBool>,
    upload_sem: Arc<Semaphore>,
    healthy: Arc<AtomicBool>,
    server_poll_hint_ms: Arc<AtomicU64>,
}

pub struct MaildCloudTransport {
    config: CoreConfig,
    server: ServerConfig,
}

impl MaildCloudTransport {
    pub fn new(config: CoreConfig, server: ServerConfig) -> Self {
        Self { config, server }
    }

    fn effective_maild_config(&self) -> MaildConfig {
        let mut cfg = self.config.maild.clone();
        for (k, v) in parse_dsn_query_pairs(&self.server.dsn) {
                let val = v.trim();
                match k.trim().to_ascii_lowercase().as_str() {
                    "root_dir" | "dir" => {
                        if !val.is_empty() {
                            cfg.root_dir = percent_decode_str(val);
                        }
                    }
                    "path_domain_sep" | "domain_sep" => {
                        if !val.is_empty() {
                            cfg.path_domain_sep = val.to_string();
                        }
                    }
                    "slot_name_template" | "slot_tpl" => {
                        if !val.is_empty() {
                            cfg.slot_name_template = val.to_string();
                        }
                    }
                    "hs_name_template" | "hs_tpl" => {
                        if !val.is_empty() {
                            cfg.hs_name_template = val.to_string();
                        }
                    }
                    "dir_name_template" | "dir_tpl" => {
                        if !val.is_empty() {
                            cfg.dir_name_template = val.to_string();
                        }
                    }
                    "ring_slots" | "slots" => {
                        if let Ok(n) = val.parse::<usize>() {
                            cfg.ring_slots = n;
                        }
                    }
                    "max_batch_kb" | "batch_kb" => {
                        if let Ok(n) = val.parse::<usize>() {
                            cfg.max_batch_kb = n;
                        }
                    }
                    "batch_coalesce_ms" | "coalesce_ms" => {
                        if let Ok(n) = val.parse::<u64>() {
                            cfg.batch_coalesce_ms = n;
                        }
                    }
                    "workers_per_dir" | "workers" => {
                        if let Ok(n) = val.parse::<usize>() {
                            cfg.workers_per_dir = n;
                        }
                    }
                    "max_inflight" | "inflight" => {
                        if let Ok(n) = val.parse::<usize>() {
                            cfg.max_inflight = n;
                        }
                    }
                    "meta_rps_budget" | "meta_rps" => {
                        if let Ok(n) = val.parse::<usize>() {
                            cfg.meta_rps_budget = n;
                        }
                    }
                    "poll_active_ms" => {
                        if let Ok(n) = val.parse::<u64>() {
                            cfg.poll_active_ms = n;
                        }
                    }
                    "poll_quiet_ms" => {
                        if let Ok(n) = val.parse::<u64>() {
                            cfg.poll_quiet_ms = n;
                        }
                    }
                    "poll_active_window_ms" => {
                        if let Ok(n) = val.parse::<u64>() {
                            cfg.poll_active_window_ms = n;
                        }
                    }
                    "command_timeout_ms" => {
                        if let Ok(n) = val.parse::<u64>() {
                            cfg.command_timeout_ms = n;
                        }
                    }
                    "throttle_backoff_ms" => {
                        if let Ok(n) = val.parse::<u64>() {
                            cfg.throttle_backoff_ms = n;
                        }
                    }
                    "tx_queue_capacity" => {
                        if let Ok(n) = val.parse::<usize>() {
                            cfg.tx_queue_capacity = n;
                        }
                    }
                    "padding_buckets" => {
                        cfg.padding_buckets = val.to_string();
                    }
                    _ => {}
            }
        }
        cfg
    }
}

async fn upload_with_retries(
    client: &MaildCloudClient,
    slot_path: &str,
    payload: Bytes,
    healthy: &AtomicBool,
    throttle_backoff: Duration,
    stop_flag: &AtomicBool,
) -> bool {
    let mut delay = Duration::from_millis(250);
    let mut attempts = 0u32;
    while !stop_flag.load(Ordering::Relaxed) {
        attempts += 1;
        match client.upload_chunk(slot_path, payload.clone()).await {
            Ok(_) => {
                if attempts > 1 {
                    info!(
                        "[Maild Uplink][{}] Upload recovered on attempt {} for {}",
                        client.email(),
                        attempts,
                        slot_path
                    );
                }
                healthy.store(true, Ordering::Release);
                return true;
            }
            Err(MaildApiError::RateLimited {
                is_captcha,
                message,
                ..
            }) => {
                warn!(
                    "[Maild Client][{}] Rate limit/captcha on upload {} (attempt {}, captcha={}): {message}",
                    client.email(),
                    slot_path,
                    attempts,
                    is_captcha
                );
                if attempts >= 3 {
                    healthy.store(false, Ordering::Release);
                }
                let wait = client
                    .meta_limiter()
                    .remaining_cooldown()
                    .await
                    .max(delay.min(Duration::from_secs(2)))
                    .min(throttle_backoff.max(Duration::from_secs(15)));
                let deadline = Instant::now() + wait;
                while !stop_flag.load(Ordering::Relaxed) {
                    let rem = deadline.saturating_duration_since(Instant::now());
                    if rem.is_zero() {
                        break;
                    }
                    tokio::time::sleep(rem.min(Duration::from_millis(500))).await;
                }
                if attempts >= 3 {
                    healthy.store(true, Ordering::Release);
                }
            }
            Err(e) => {
                if attempts >= 3 {
                    error!(
                        "[Maild Client][{}] Upload attempt {} failed for {} (marking unhealthy): {e:#}",
                        client.email(),
                        attempts,
                        slot_path
                    );
                    healthy.store(false, Ordering::Release);
                } else {
                    warn!(
                        "[Maild Client][{}] Upload attempt {} failed for {}: {e:#}",
                        client.email(),
                        attempts,
                        slot_path
                    );
                }
                tokio::time::sleep(delay).await;
            }
        }
        delay = (delay * 2).min(Duration::from_secs(5));
    }
    false
}

#[allow(clippy::too_many_arguments)]
async fn run_client_uplink_dispatcher(
    mut prio_rx: mpsc::Receiver<Bytes>,
    mut bulk_rx: mpsc::Receiver<Bytes>,
    slots: Vec<ClientAccountSlot>,
    cipher: Arc<Cipher>,
    nonce_prefix: [u8; 4],
    sequence: Arc<AtomicU64>,
    naming: MaildPathNaming,
    max_batch_bytes: usize,
    coalesce_ms: u64,
    padding_buckets: Vec<usize>,
    throttle_backoff: Duration,
    stop_flag: Arc<AtomicBool>,
    pool_wake_notify: Arc<Notify>,
    tunnel_last_activity_ms: Arc<AtomicU64>,
    tunnel_reader_wake_notify: Arc<Notify>,
) {
    let mut batcher = PacketBatcher::new(max_batch_bytes, coalesce_ms);
    let mut rr_cursor = 0usize;
    let mut sent_batches = 0u64;
    info!(
        "[Maild Uplink] Started Self-Clocking Ring Dispatcher (Accounts: {}, MaxBatch: {} KiB, Coalesce: {} ms)",
        slots.len(),
        max_batch_bytes / 1024,
        coalesce_ms
    );

    while !stop_flag.load(Ordering::Relaxed) {
        if batcher.is_empty() {
            tokio::select! {
                biased;
                Some(pkt) = prio_rx.recv() => {
                    batcher.push_priority(pkt);
                }
                Some(pkt) = bulk_rx.recv() => {
                    batcher.push_bulk(pkt);
                }
                else => break,
            }
        }

        // Drain queued packets immediately
        while let Ok(pkt) = prio_rx.try_recv() {
            batcher.push_priority(pkt);
        }
        while batcher.current_bytes() < max_batch_bytes {
            match bulk_rx.try_recv() {
                Ok(pkt) => batcher.push_bulk(pkt),
                Err(_) => break,
            }
        }

        // Adaptive coalesce: bound priority micro-batches to <=25ms so small interactive packets coalesce cleanly
        if batcher.current_bytes() < max_batch_bytes && coalesce_ms > 0 {
            let wait_start = tokio::time::Instant::now();
            while batcher.current_bytes() < max_batch_bytes {
                let cap_ms = if batcher.has_priority() {
                    coalesce_ms.min(25)
                } else {
                    coalesce_ms
                };
                let deadline = wait_start + Duration::from_millis(cap_ms);
                let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
                if rem.is_zero() {
                    break;
                }
                tokio::select! {
                    biased;
                    Some(pkt) = prio_rx.recv() => {
                        batcher.push_priority(pkt);
                    }
                    Some(pkt) = bulk_rx.recv() => {
                        batcher.push_bulk(pkt);
                    }
                    _ = tokio::time::sleep(rem) => break,
                }
            }
            while let Ok(pkt) = prio_rx.try_recv() {
                batcher.push_priority(pkt);
            }
            while batcher.current_bytes() < max_batch_bytes {
                match bulk_rx.try_recv() {
                    Ok(pkt) => batcher.push_bulk(pkt),
                    Err(_) => break,
                }
            }
        }

        // Acquire an account slot with available upload concurrency AND free ring window slot
        let mut chosen: Option<(usize, OwnedSemaphorePermit, u64, usize)> = None;
        let wait_started = Instant::now();
        let mut last_stall_log = Instant::now();
        while !stop_flag.load(Ordering::Relaxed) {
            let any_healthy = slots.iter().any(|s| s.healthy.load(Ordering::Acquire));
            for offset in 0..slots.len() {
                let idx = (rr_cursor + offset) % slots.len();
                let slot = &slots[idx];
                if any_healthy && !slot.healthy.load(Ordering::Acquire) {
                    continue;
                }
                let Ok(permit) = slot.upload_sem.clone().try_acquire_owned() else {
                    continue;
                };
                let mut tx_w = slot.tx_window.lock().await;
                if let Some((ring_seq, ring_slot)) = tx_w.allocate_slot() {
                    rr_cursor = (idx + 1) % slots.len();
                    chosen = Some((idx, permit, ring_seq, ring_slot));
                    break;
                }
                drop(tx_w);
                drop(permit);
            }
            if chosen.is_some() {
                break;
            }
            if wait_started.elapsed() >= Duration::from_secs(2)
                && last_stall_log.elapsed() >= Duration::from_secs(2)
            {
                last_stall_log = Instant::now();
                let mut state_summary = Vec::with_capacity(slots.len());
                for s in &slots {
                    let tx_w = s.tx_window.lock().await;
                    state_summary.push(format!(
                        "Acc#{}[healthy={},permits={},tx_next={},tx_ack={},inflight={}]",
                        s.index,
                        s.healthy.load(Ordering::Acquire),
                        s.upload_sem.available_permits(),
                        tx_w.next_seq,
                        tx_w.ack_seq,
                        tx_w.inflight_count()
                    ));
                }
                warn!(
                    "[Maild Uplink] Stalled waiting {:.1}s for free slot/window (queued={}B): {}",
                    wait_started.elapsed().as_secs_f32(),
                    batcher.current_bytes(),
                    state_summary.join(", ")
                );
            }
            tokio::select! {
                biased;
                Some(pkt) = prio_rx.recv() => {
                    batcher.push_priority(pkt);
                    while let Ok(more) = prio_rx.try_recv() {
                        batcher.push_priority(more);
                    }
                }
                _ = pool_wake_notify.notified() => {}
                _ = tokio::time::sleep(Duration::from_millis(20)) => {}
            }
        }

        let Some((slot_idx, permit, ring_seq, ring_slot)) = chosen else {
            break;
        };

        let Some(raw_batch) = batcher.flush() else {
            drop(permit);
            continue;
        };

        let slot = slots[slot_idx].clone();
        let ring_ack = slot.rx_window.lock().await.contiguous_seq;
        slot.last_acked_rx.fetch_max(ring_ack, Ordering::Release);
        let now_ms = now_epoch_ms();
        slot.last_ack_sent_ms.store(now_ms, Ordering::Release);
        let prev_act_ms = tunnel_last_activity_ms.swap(now_ms, Ordering::Relaxed);
        if now_ms.saturating_sub(prev_act_ms) > 1_000 {
            tunnel_reader_wake_notify.notify_waiters();
        }

        let raw_len = raw_batch.len();
        let env = RingEnvelope {
            flags: 0,
            poll_hint_ms: 0,
            ring_seq,
            ring_ack,
            batch_payload: Bytes::from(raw_batch),
        };
        let encoded = env.encode_padded(&padding_buckets);
        let wire_len = encoded.len();
        let astp_seq = sequence.fetch_add(1, Ordering::Relaxed);
        let encrypted = match wrap_packet_slice(&cipher, &nonce_prefix, astp_seq, &encoded, 0) {
            Ok(b) => b,
            Err(e) => {
                error!("[Maild Uplink] wrap_packet_slice failed: {e:#}");
                drop(permit);
                continue;
            }
        };

        sent_batches += 1;
        if sent_batches <= 5 || sent_batches % 50 == 0 {
            info!(
                "[Maild Uplink][Acc #{}] Batch #{}: ring_seq={}, slot={}, ring_ack={}, batch={}B, wire={}B",
                slot.index, sent_batches, ring_seq, ring_slot, ring_ack, raw_len, wire_len
            );
        }

        let slot_path = format!("{}/{}", slot.up_dir, format_slot_filename(&naming, ring_slot));
        let stop_c = stop_flag.clone();
        let wake_c = pool_wake_notify.clone();
        tokio::spawn(async move {
            let _held = permit;
            let _ = upload_with_retries(
                &slot.client,
                &slot_path,
                encrypted,
                &slot.healthy,
                throttle_backoff,
                &stop_c,
            )
            .await;
            wake_c.notify_waiters();
        });
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_client_account_poller(
    slot: ClientAccountSlot,
    cipher: Arc<Cipher>,
    nonce_prefix: [u8; 4],
    sequence: Arc<AtomicU64>,
    naming: MaildPathNaming,
    ring_slots: usize,
    max_inflight: usize,
    workers_per_dir: usize,
    poll_active_ms: u64,
    poll_quiet_ms: u64,
    poll_active_window_ms: u64,
    padding_buckets: Vec<usize>,
    throttle_backoff: Duration,
    downlink_tun_tx: mpsc::Sender<Bytes>,
    stop_flag: Arc<AtomicBool>,
    pool_wake_notify: Arc<Notify>,
    tunnel_last_activity_ms: Arc<AtomicU64>,
    tunnel_reader_wake_notify: Arc<Notify>,
) {
    let mut seen_meta: HashMap<String, (String, u64, i64)> = HashMap::new();
    let mut write_buf = BytesMut::with_capacity(64 * 1024);
    let mut force_immediate = false;
    let mut dl_fail_streak = 0u32;
    let mut rx_batches = 0u64;
    let mut poll_err_streak = 0u32;
    let mut last_poll_at: Option<Instant> = None;
    let ack_threshold = ((max_inflight / 2).max(2)) as u64;

    info!(
        "[Maild Downlink][Acc #{} ({})] Poller active (Active: {} ms, Quiet: {} ms, Workers: {})",
        slot.index, slot.account.email, poll_active_ms, poll_quiet_ms, workers_per_dir
    );

    while !stop_flag.load(Ordering::Relaxed) {
        let since_active = now_epoch_ms().saturating_sub(tunnel_last_activity_ms.load(Ordering::Relaxed));
        let wait_ms = if force_immediate {
            poll_active_ms.min(80)
        } else if since_active <= poll_active_window_ms {
            let hint = slot.server_poll_hint_ms.load(Ordering::Relaxed);
            poll_active_ms.max(hint).clamp(50, 5_000)
        } else {
            poll_quiet_ms.max(250)
        };
        force_immediate = false;
        let mut woken_by_tx = false;
        tokio::select! {
            _ = tunnel_reader_wake_notify.notified() => {
                woken_by_tx = true;
            }
            _ = tokio::time::sleep(Duration::from_millis(wait_ms)) => {}
        }
        if woken_by_tx {
            if let Some(prev_poll) = last_poll_at {
                let min_gap = Duration::from_millis(poll_active_ms.min(80));
                let elapsed = prev_poll.elapsed();
                if elapsed < min_gap {
                    tokio::time::sleep(min_gap - elapsed).await;
                }
            }
        }
        if stop_flag.load(Ordering::Relaxed) {
            break;
        }
        last_poll_at = Some(Instant::now());

        let entries = match slot.client.list_folder(&slot.dn_dir).await {
            Ok(list) => {
                if poll_err_streak > 0 {
                    info!(
                        "[Maild Downlink][Acc #{}] Folder polling recovered after {} error(s)",
                        slot.index, poll_err_streak
                    );
                    poll_err_streak = 0;
                }
                if dl_fail_streak < 3 {
                    slot.healthy.store(true, Ordering::Release);
                }
                list
            }
            Err(e) if e.is_not_found() => {
                warn!(
                    "[Maild Downlink][Acc #{}] dn_dir {} not found yet: {e:#}",
                    slot.index, slot.dn_dir
                );
                tokio::time::sleep(Duration::from_millis(250)).await;
                continue;
            }
            Err(MaildApiError::RateLimited { message, .. }) => {
                warn!(
                    "[Maild Downlink][Acc #{}] Rate limit/captcha polling {}: {message}",
                    slot.index, slot.dn_dir
                );
                let cd = slot.client.meta_limiter().remaining_cooldown().await;
                let wait = (cd.max(Duration::from_secs(1)) + Duration::from_millis(250))
                    .min(throttle_backoff.max(Duration::from_secs(15)));
                let deadline = Instant::now() + wait;
                while !stop_flag.load(Ordering::Relaxed) {
                    let rem = deadline.saturating_duration_since(Instant::now());
                    if rem.is_zero() {
                        break;
                    }
                    tokio::time::sleep(rem.min(Duration::from_millis(500))).await;
                }
                continue;
            }
            Err(e) => {
                poll_err_streak = poll_err_streak.saturating_add(1);
                warn!(
                    "[Maild Downlink][Acc #{}] Poll error #{} on {}: {e:#}",
                    slot.index, poll_err_streak, slot.dn_dir
                );
                tokio::time::sleep(Duration::from_millis(500)).await;
                continue;
            }
        };

        let mut to_download = Vec::new();
        for entry in entries {
            if entry.is_dir || entry.size == 0 {
                continue;
            }
            let fp = (entry.hash.clone(), entry.size, entry.mtime);
            if seen_meta.get(&entry.name) == Some(&fp) {
                continue;
            }
            to_download.push((entry, fp));
        }

        if !to_download.is_empty() {
            let client_ref = &slot.client;
            let results: Vec<_> = stream::iter(to_download.into_iter().map(|(entry, fp)| async move {
                let res = client_ref.download_chunk(&entry.home).await;
                (entry, fp, res)
            }))
            .buffer_unordered(workers_per_dir.max(1))
            .collect()
            .await;

            let mut decoded_envelopes = Vec::new();
            for (entry, fp, dl_res) in results {
                match dl_res {
                    Ok(raw) => {
                        dl_fail_streak = 0;
                        slot.healthy.store(true, Ordering::Release);
                        match unwrap_packet(&cipher, &raw) {
                            Ok(dec) => match RingEnvelope::decode(&dec) {
                                Ok(env) => {
                                    seen_meta.insert(entry.name, fp);
                                    decoded_envelopes.push(env);
                                }
                                Err(e) => {
                                    error!("[Maild Downlink][Acc #{}] RingEnvelope decode error on {}: {e:#}", slot.index, entry.name);
                                }
                            },
                            Err(e) => {
                                error!("[Maild Downlink][Acc #{}] AEAD unwrap error on {}: {e:#}", slot.index, entry.name);
                            }
                        }
                    }
                    Err(MaildApiError::NotFound(m)) => {
                        warn!("[Maild Downlink][Acc #{}] Chunk {} disappeared/404: {m}", slot.index, entry.home);
                    }
                    Err(e) => {
                        dl_fail_streak = dl_fail_streak.saturating_add(1);
                        if dl_fail_streak >= 3 {
                            error!(
                                "[Maild Downlink][Acc #{}] Download chunk {} failed (streak={}, marking unhealthy): {e:#}",
                                slot.index, entry.home, dl_fail_streak
                            );
                            slot.healthy.store(false, Ordering::Release);
                        } else {
                            warn!(
                                "[Maild Downlink][Acc #{}] Download chunk {} failed (streak={}): {e:#}",
                                slot.index, entry.home, dl_fail_streak
                            );
                        }
                    }
                }
            }

            decoded_envelopes.sort_by_key(|e| e.ring_seq);
            let mut got_new_data = false;
            let mut ack_advanced = false;

            for env in decoded_envelopes {
                if env.has_poll_hint() && env.poll_hint_ms > 0 {
                    slot.server_poll_hint_ms
                        .store(env.poll_hint_ms as u64, Ordering::Relaxed);
                }
                if slot.tx_window.lock().await.on_ack(env.ring_ack) {
                    ack_advanced = true;
                }
                if env.is_ack_only() || env.is_bind_only() {
                    if rx_batches < 5 {
                        info!(
                            "[Maild Downlink][Acc #{}] Control frame: flags=0x{:02x}, ring_ack={}, poll_hint={}ms",
                            slot.index, env.flags, env.ring_ack, env.poll_hint_ms
                        );
                    }
                    continue;
                }
                let is_new = slot.rx_window.lock().await.on_recv(env.ring_seq);
                if !is_new {
                    continue;
                }
                got_new_data = true;
                let packets = unpack_batch(&env.batch_payload);
                rx_batches += 1;
                if rx_batches <= 5 || rx_batches % 50 == 0 {
                    info!(
                        "[Maild Downlink][Acc #{}] Batch #{}: ring_seq={}, ring_ack={}, payload={}B, pkts={}",
                        slot.index, rx_batches, env.ring_seq, env.ring_ack, env.batch_payload.len(), packets.len()
                    );
                }
                write_buf.clear();
                for pkt in packets {
                    if pkt.len() >= 20 {
                        frame_packet_into(&mut write_buf, &pkt);
                    }
                }
                if !write_buf.is_empty() {
                    let chunk = write_buf.split().freeze();
                    if downlink_tun_tx.send(chunk).await.is_err() {
                        stop_flag.store(true, Ordering::SeqCst);
                        return;
                    }
                }
            }

            if ack_advanced {
                pool_wake_notify.notify_waiters();
            }
            if got_new_data {
                tunnel_last_activity_ms.store(now_epoch_ms(), Ordering::Relaxed);
                force_immediate = true;
            }
        }

        // Standalone ACK on dedicated control slot (ring_slots) if reverse channel was quiet (non-blocking)
        let cur_rx_contig = slot.rx_window.lock().await.contiguous_seq;
        let last_acked = slot.last_acked_rx.load(Ordering::Acquire);
        if cur_rx_contig > last_acked {
            let unacked = cur_rx_contig - last_acked;
            let since_ack = now_epoch_ms().saturating_sub(slot.last_ack_sent_ms.load(Ordering::Relaxed));
            let in_cooldown = !slot.client.meta_limiter().remaining_cooldown().await.is_zero();
            if !in_cooldown
                && (unacked >= ack_threshold || since_ack >= 300)
                && slot
                    .ack_inflight
                    .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
                    .is_ok()
            {
                if let Ok(permit) = slot.upload_sem.clone().try_acquire_owned() {
                    let env = RingEnvelope {
                        flags: RING_FLAG_ACK_ONLY,
                        poll_hint_ms: 0,
                        ring_seq: u64::MAX,
                        ring_ack: cur_rx_contig,
                        batch_payload: Bytes::new(),
                    };
                    let encoded = env.encode_padded(&padding_buckets);
                    let astp_seq = sequence.fetch_add(1, Ordering::Relaxed);
                    if let Ok(encrypted) =
                        wrap_packet_slice(&cipher, &nonce_prefix, astp_seq, &encoded, 0)
                    {
                        let ctrl_path = format!(
                            "{}/{}",
                            slot.up_dir,
                            format_slot_filename(&naming, ring_slots)
                        );
                        let slot_c = slot.clone();
                        tokio::spawn(async move {
                            let _held = permit;
                            match slot_c.client.upload_chunk(&ctrl_path, encrypted).await {
                                Ok(_) => {
                                    slot_c.last_acked_rx.fetch_max(cur_rx_contig, Ordering::Release);
                                    slot_c
                                        .last_ack_sent_ms
                                        .store(now_epoch_ms(), Ordering::Release);
                                }
                                Err(e) => {
                                    warn!(
                                        "[Maild Uplink][Acc #{}] Standalone ACK upload failed ({}): {e:#}",
                                        slot_c.index, ctrl_path
                                    );
                                }
                            }
                            slot_c.ack_inflight.store(false, Ordering::Release);
                        });
                    } else {
                        drop(permit);
                        slot.ack_inflight.store(false, Ordering::Release);
                    }
                } else {
                    slot.ack_inflight.store(false, Ordering::Release);
                }
            }
        }
    }
}

#[async_trait]
impl ClientTransport for MaildCloudTransport {
    async fn connect(&self) -> Result<ConnectionResult> {
        let accounts = parse_maild_accounts_from_dsn(&self.server.dsn)?;
        let cfg = self.effective_maild_config();
        let naming = cfg.to_path_naming();
        let root_dir = naming.normalized_root_dir();

        let ring_slots = cfg.ring_slots.clamp(4, 64);
        let max_batch_bytes = cfg.max_batch_kb.clamp(8, 512) * 1024;
        let coalesce_ms = cfg.batch_coalesce_ms.clamp(0, 100);
        let workers_per_dir = cfg.workers_per_dir.clamp(1, 8);
        let max_inflight = cfg.max_inflight.clamp(1, ring_slots);
        let meta_rps_budget = cfg.meta_rps_budget.clamp(2, 30);
        let poll_active_ms = cfg.poll_active_ms.clamp(50, 5_000);
        let poll_quiet_ms = cfg.poll_quiet_ms.clamp(250, 30_000);
        let poll_active_window_ms = cfg.poll_active_window_ms.clamp(1_000, 60_000);
        let command_timeout = Duration::from_millis(cfg.command_timeout_ms.max(5_000));
        let throttle_backoff = Duration::from_millis(cfg.throttle_backoff_ms.max(2_000));
        let tx_queue_capacity = cfg.tx_queue_capacity.clamp(32, 2048);
        let padding_buckets = parse_padding_buckets(&cfg.padding_buckets);
        let tls_cfg = self.server.effective_tls_config(&self.config.stealth);

        info!(
            "[Maild Client] Connecting (Accounts: {}, RingSlots: {}, Batch: {} KiB, Workers/dir: {}, MaxInflight: {}, SharedMetaRPS: {})",
            accounts.len(),
            ring_slots,
            max_batch_bytes / 1024,
            workers_per_dir,
            max_inflight,
            meta_rps_budget
        );

        let dns_resolver = Arc::new(MaildDnsResolver::new());
        let shared_meta_limiter = Arc::new(MaildMetaLimiter::new(meta_rps_budget));
        let mut clients = Vec::with_capacity(accounts.len());
        for acc in &accounts {
            clients.push(MaildCloudClient::new_with_shared(
                acc.clone(),
                tls_cfg.clone(),
                command_timeout,
                workers_per_dir.saturating_mul(3).max(8),
                dns_resolver.clone(),
                shared_meta_limiter.clone(),
            )?);
        }

        // Phase 1..4 Ephemeral Blind Rendezvous on primary available account
        let mut primary_idx = 0usize;
        let mut auth_outcome = None;
        let mut last_err = None;
        for (idx, cli) in clients.iter().enumerate() {
            if let Err(e) = cli.ensure_dir_recursive(&root_dir).await {
                warn!(
                    "[Maild Client] Account {} failed to prepare root_dir {}: {e}",
                    cli.email(),
                    root_dir
                );
                last_err = Some(anyhow!("{e}"));
                continue;
            }
            let auth_handler = AuthHandler::new_with_resume(
                &self.config,
                self.server.server_pub_key.as_deref(),
                None,
            )?;
            let client_dh_pub = auth_handler.ephemeral_public_bytes();
            let auth_channel = MaildAuthChannel::new(
                cli.clone(),
                naming.clone(),
                root_dir.clone(),
                client_dh_pub,
                command_timeout,
            );
            match auth_handler.authenticate_once(&auth_channel).await {
                Ok(res) => {
                    primary_idx = idx;
                    auth_outcome = Some(res);
                    break;
                }
                Err(e) => {
                    warn!(
                        "[Maild Client] Account {} failed ASTP handshake: {e:#}",
                        cli.email()
                    );
                    last_err = Some(e);
                }
            }
        }

        let (auth_response, shared_key) = auth_outcome.ok_or_else(|| {
            last_err.unwrap_or_else(|| anyhow!("All Mail.ru accounts failed during handshake"))
        })?;

        let nonce_prefix: [u8; 4] = auth_response
            .nonce_prefix
            .as_slice()
            .try_into()
            .context("Invalid nonce_prefix in AuthResponse")?;
        let cipher = Arc::new(Cipher::new(&shared_key));
        let sequence = Arc::new(AtomicU64::new(CLIENT_SEQUENCE_START));

        let learned_ul_mode = clients[primary_idx].upload_mode();
        let learned_dl_mode = clients[primary_idx].download_mode();
        for (idx, cli) in clients.iter().enumerate() {
            if idx != primary_idx {
                cli.set_upload_mode(learned_ul_mode);
                cli.set_download_mode(learned_dl_mode);
            }
        }

        let mut bypass_ips = Vec::new();
        for (idx, cli) in clients.iter().enumerate() {
            let samples = if idx == primary_idx { 4 } else { 2 };
            bypass_ips.extend(cli.prewarm_for_bypass(samples).await);
        }
        let remote_ip = bypass_ips.first().copied();
        if let Ok((host, port)) = self.server.host_port() {
            if let Ok(Ok(addrs)) = tokio::time::timeout(
                Duration::from_secs(2),
                tokio::net::lookup_host((host.as_str(), port)),
            )
            .await
            {
                for a in addrs {
                    if !bypass_ips.contains(&a.ip()) {
                        bypass_ips.push(a.ip());
                    }
                }
            }
        }
        bypass_ips.sort_unstable();
        bypass_ips.dedup();
        info!("[Maild Client] Final bypass_ips ({}): {:?}", bypass_ips.len(), bypass_ips);

        info!(
            "[Maild Client] Handshake succeeded on primary account {}! Assigned IP: {}, Session: {}",
            accounts[primary_idx].email, auth_response.ip, auth_response.session_id
        );

        let mut slots = Vec::with_capacity(accounts.len());
        for (idx, (acc, cli)) in accounts.into_iter().zip(clients.into_iter()).enumerate() {
            let up_dir = naming.join_root(&derive_ring_dir_name(
                &shared_key,
                &naming,
                &acc.email,
                "up",
            ));
            let dn_dir = naming.join_root(&derive_ring_dir_name(
                &shared_key,
                &naming,
                &acc.email,
                "dn",
            ));

            if let Err(e) = cli.ensure_dir_recursive(&up_dir).await {
                warn!("[Maild Client] Failed to create up_dir {} for {}: {e:#}", up_dir, acc.email);
            }
            if let Err(e) = cli.ensure_dir_recursive(&dn_dir).await {
                warn!("[Maild Client] Failed to create dn_dir {} for {}: {e:#}", dn_dir, acc.email);
            }

            let tx_win = TxRingWindow::new(ring_slots, max_inflight);
            // Secondary accounts immediately upload an encrypted BIND_ONLY frame on the dedicated
            // control slot (`ring_slots`, `ring_seq = u64::MAX`) so the server binds their ring
            // directory into SessionRingPool without consuming data ring sequence 0.
            if idx != primary_idx {
                let bind_env = RingEnvelope {
                    flags: RING_FLAG_BIND_ONLY,
                    poll_hint_ms: 0,
                    ring_seq: u64::MAX,
                    ring_ack: 0,
                    batch_payload: Bytes::new(),
                };
                let encoded = bind_env.encode_padded(&padding_buckets);
                let astp_seq = sequence.fetch_add(1, Ordering::Relaxed);
                if let Ok(encrypted) =
                    wrap_packet_slice(&cipher, &nonce_prefix, astp_seq, &encoded, 0)
                {
                    let bind_path =
                        format!("{up_dir}/{}", format_slot_filename(&naming, ring_slots));
                    if let Err(e) = cli.upload_chunk(&bind_path, encrypted).await {
                        error!(
                            "[Maild Client] Secondary account {} bind frame failed ({}): {e:#}",
                            acc.email, bind_path
                        );
                    } else {
                        info!(
                            "[Maild Client] Bound secondary account {} into Active-Active ring pool",
                            acc.email
                        );
                    }
                }
            }

            slots.push(ClientAccountSlot {
                index: idx,
                account: acc,
                client: cli,
                up_dir,
                dn_dir,
                tx_window: Arc::new(Mutex::new(tx_win)),
                rx_window: Arc::new(Mutex::new(RxRingWindow::new())),
                last_acked_rx: Arc::new(AtomicU64::new(0)),
                last_ack_sent_ms: Arc::new(AtomicU64::new(now_epoch_ms())),
                ack_inflight: Arc::new(AtomicBool::new(false)),
                upload_sem: Arc::new(Semaphore::new(workers_per_dir)),
                healthy: Arc::new(AtomicBool::new(true)),
                server_poll_hint_ms: Arc::new(AtomicU64::new(poll_active_ms)),
            });
        }

        let (client_stream, internal_router) = tokio::io::duplex(512 * 1024);
        let (mut tunnel_read, mut tunnel_write) = tokio::io::split(internal_router);
        let stop_flag = Arc::new(AtomicBool::new(false));
        let pool_wake_notify = Arc::new(Notify::new());
        let tunnel_last_activity_ms = Arc::new(AtomicU64::new(now_epoch_ms()));
        let tunnel_reader_wake_notify = Arc::new(Notify::new());

        let (prio_tx, prio_rx) = mpsc::channel::<Bytes>(512);
        let (bulk_tx, bulk_rx) = mpsc::channel::<Bytes>(tx_queue_capacity);

        let stop_tun_reader = stop_flag.clone();
        let tun_reader_task = tokio::spawn(async move {
            let mut frame_reader = FrameReader::new();
            while !stop_tun_reader.load(Ordering::Relaxed) {
                match frame_reader.read_next_packet(&mut tunnel_read).await {
                    Ok(Some(packet)) => {
                        if packet.len() < 20 {
                            continue;
                        }
                        if is_priority_ip_packet(&packet) {
                            match prio_tx.try_send(packet) {
                                Ok(()) => {}
                                Err(mpsc::error::TrySendError::Full(pkt)) => {
                                    if bulk_tx.send(pkt).await.is_err() {
                                        break;
                                    }
                                }
                                Err(mpsc::error::TrySendError::Closed(_)) => break,
                            }
                        } else if bulk_tx.send(packet).await.is_err() {
                            break;
                        }
                    }
                    Ok(None) => break,
                    Err(e) => {
                        error!("[Maild Uplink] TUN read error: {e:#}");
                        break;
                    }
                }
            }
            stop_tun_reader.store(true, Ordering::SeqCst);
        });

        let (downlink_tun_tx, mut downlink_tun_rx) =
            mpsc::channel::<Bytes>((tx_queue_capacity * 2).max(128));
        let stop_tun_writer = stop_flag.clone();
        let tun_writer_task = tokio::spawn(async move {
            while let Some(chunk) = downlink_tun_rx.recv().await {
                if let Err(e) = tunnel_write.write_all(&chunk).await {
                    error!("[Maild Downlink] TUN write error: {e:#}");
                    stop_tun_writer.store(true, Ordering::SeqCst);
                    break;
                }
            }
        });

        let mut poller_aborts = Vec::with_capacity(slots.len());
        for slot in slots.iter().cloned() {
            let c_cipher = cipher.clone();
            let c_seq = sequence.clone();
            let c_naming = naming.clone();
            let c_buckets = padding_buckets.clone();
            let c_dl_tx = downlink_tun_tx.clone();
            let c_stop = stop_flag.clone();
            let c_wake = pool_wake_notify.clone();
            let c_act = tunnel_last_activity_ms.clone();
            let c_rwake = tunnel_reader_wake_notify.clone();
            let handle = tokio::spawn(async move {
                run_client_account_poller(
                    slot,
                    c_cipher,
                    nonce_prefix,
                    c_seq,
                    c_naming,
                    ring_slots,
                    max_inflight,
                    workers_per_dir,
                    poll_active_ms,
                    poll_quiet_ms,
                    poll_active_window_ms,
                    c_buckets,
                    throttle_backoff,
                    c_dl_tx,
                    c_stop,
                    c_wake,
                    c_act,
                    c_rwake,
                )
                .await;
            });
            poller_aborts.push(handle.abort_handle());
        }

        let dispatcher_task = tokio::spawn(run_client_uplink_dispatcher(
            prio_rx,
            bulk_rx,
            slots,
            cipher,
            nonce_prefix,
            sequence,
            naming,
            max_batch_bytes,
            coalesce_ms,
            padding_buckets,
            throttle_backoff,
            stop_flag.clone(),
            pool_wake_notify.clone(),
            tunnel_last_activity_ms,
            tunnel_reader_wake_notify,
        ));

        let tun_reader_abort = tun_reader_task.abort_handle();
        let tun_writer_abort = tun_writer_task.abort_handle();
        let dispatcher_abort = dispatcher_task.abort_handle();
        let stop_hook = stop_flag.clone();
        let wake_hook = pool_wake_notify.clone();
        let shutdown_hook: super::ShutdownHook = Box::pin(async move {
            stop_hook.store(true, Ordering::SeqCst);
            wake_hook.notify_waiters();
            tun_reader_abort.abort();
            tun_writer_abort.abort();
            dispatcher_abort.abort();
            for h in poller_aborts {
                h.abort();
            }
        });

        Ok(ConnectionResult {
            auth_response,
            vpn_stream: Box::new(client_stream),
            endpoint: None,
            connection: None,
            health_pause: None,
            remote_ip,
            bypass_ips,
            effective_mode: Some("MAILD".to_string()),
            shutdown_hook: Some(shutdown_hook),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn effective_maild_config_parses_dsn_overrides() {
        let mut core = CoreConfig::default();
        core.maild.max_batch_kb = 128;
        let server = ServerConfig {
            dsn: "maild://u%40mail.ru:p@cloud.mail.ru:443?root_dir=%2FBackup%2FData&path_domain_sep=custom42&ring_slots=16&max_batch_kb=256&workers_per_dir=4&max_inflight=8&meta_rps_budget=12&poll_active_ms=75&poll_quiet_ms=1500&padding_buckets=32768,131072".to_string(),
            ..Default::default()
        };
        let transport = MaildCloudTransport::new(core, server);
        let eff = transport.effective_maild_config();
        assert_eq!(eff.root_dir, "/Backup/Data");
        assert_eq!(eff.path_domain_sep, "custom42");
        assert_eq!(eff.ring_slots, 16);
        assert_eq!(eff.max_batch_kb, 256);
        assert_eq!(eff.workers_per_dir, 4);
        assert_eq!(eff.max_inflight, 8);
        assert_eq!(eff.meta_rps_budget, 12);
        assert_eq!(eff.poll_active_ms, 75);
        assert_eq!(eff.poll_quiet_ms, 1500);
        assert_eq!(eff.padding_buckets, "32768,131072");
    }

    #[test]
    fn secondary_bind_on_control_slot_preserves_seq_zero_for_data() {
        let mut tx = TxRingWindow::new(16, 8);
        let bind_env = RingEnvelope {
            flags: RING_FLAG_BIND_ONLY,
            poll_hint_ms: 0,
            ring_seq: u64::MAX,
            ring_ack: 0,
            batch_payload: Bytes::new(),
        };
        let encoded = bind_env.encode_padded(&[]);
        let decoded = RingEnvelope::decode(&encoded).unwrap();
        assert!(decoded.is_bind_only());
        assert_eq!(decoded.ring_seq, u64::MAX);
        assert_eq!(tx.allocate_slot(), Some((0, 0)));
    }
}
