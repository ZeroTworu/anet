use crate::auth_handler::ServerAuthHandler;
use crate::client_registry::{ClientRegistry, ClientTransportInfo};
use crate::config::Config;
use anyhow::{anyhow, Context, Result};
use anet_common::batcher::{unpack_batch, PacketBatcher};
use anet_common::consts::{MIN_HANDSHAKE_LEN, NONCE_LEN};
use anet_common::maild::{
    derive_handshake_eph_secret, derive_hs_filename, derive_ring_dir_name, format_slot_filename,
    parse_maild_accounts_from_dsn, parse_padding_buckets, virtual_addr_from_token, CloudEntry,
    MaildAccount, MaildApiError, MaildCloudClient, MaildDnsResolver, MaildMetaLimiter,
    MaildPathNaming, RingEnvelope, RxRingWindow, TxRingWindow, RING_FLAG_ACK_ONLY,
    RING_FLAG_HAS_POLL_HINT,
};
use anet_common::transport::{unwrap_packet, wrap_packet_slice};
use bytes::Bytes;
use dashmap::DashMap;
use futures::stream::{self, StreamExt};
use log::{error, info, warn};
use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::str::FromStr;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::sync::{mpsc, Mutex, Notify, OwnedSemaphorePermit, RwLock, Semaphore};

#[inline]
fn now_epoch_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

fn get_safe_fake_base(vpn_net_str: &str) -> Ipv4Addr {
    let vpn_ip = Ipv4Addr::from_str(vpn_net_str).unwrap_or(Ipv4Addr::new(10, 0, 0, 0));
    if vpn_ip.octets()[0] == 127 {
        Ipv4Addr::new(198, 18, 0, 0)
    } else {
        Ipv4Addr::new(127, 127, 0, 0)
    }
}

struct PendingHandshake {
    fake_addr: std::net::SocketAddr,
    p2_name: String,
    p4_name: String,
    created_at: Instant,
}

struct ServerAccountRing {
    account_idx: usize,
    session_id: String,
    client_info: Arc<ClientTransportInfo>,
    scheduler: Arc<AccountScheduler>,
    up_dir: String,
    up_dir_name: String,
    dn_dir: String,
    tx_window: Mutex<TxRingWindow>,
    rx_window: Mutex<RxRingWindow>,
    seen_meta: Mutex<HashMap<String, (String, u64, i64)>>,
    last_acked_rx: AtomicU64,
    last_ack_sent_ms: AtomicU64,
    ack_inflight: AtomicBool,
    last_activity_ms: AtomicU64,
    next_poll_at: Mutex<Instant>,
    healthy: AtomicBool,
}

struct SessionRingPool {
    rings: RwLock<Vec<Arc<ServerAccountRing>>>,
    rr_cursor: AtomicUsize,
    pool_updated: Notify,
}

impl SessionRingPool {
    fn new() -> Self {
        Self {
            rings: RwLock::new(Vec::new()),
            rr_cursor: AtomicUsize::new(0),
            pool_updated: Notify::new(),
        }
    }

    async fn register_ring(&self, ring: Arc<ServerAccountRing>) -> bool {
        {
            let rd = self.rings.read().await;
            if rd.iter().any(|r| r.account_idx == ring.account_idx) {
                return false;
            }
        }
        let mut wr = self.rings.write().await;
        if wr.iter().any(|r| r.account_idx == ring.account_idx) {
            return false;
        }
        wr.push(ring);
        drop(wr);
        self.pool_updated.notify_waiters();
        true
    }

    async fn remove_account(&self, account_idx: usize) {
        let mut wr = self.rings.write().await;
        wr.retain(|r| r.account_idx != account_idx);
        drop(wr);
        self.pool_updated.notify_waiters();
    }
}

struct ServerSessionEntry {
    session_id: String,
    shared_key: [u8; 32],
    client_info: Arc<ClientTransportInfo>,
    session_pool: Arc<SessionRingPool>,
    created_at: Instant,
    stop_flag: AtomicBool,
    last_activity_ms: AtomicU64,
}

struct AccountScheduler {
    account_idx: usize,
    num_accounts: usize,
    account: MaildAccount,
    client: MaildCloudClient,
    upload_sem: Arc<Semaphore>,
    rings: DashMap<String, Arc<ServerAccountRing>>,
    up_dir_to_session: DashMap<String, String>,
    pending_hs: DashMap<String, PendingHandshake>,
    server_reply_files: DashMap<String, Instant>,
    failed_candidates: DashMap<String, (String, u64, i64, Instant, u32)>,
}

impl AccountScheduler {
    fn new(
        account_idx: usize,
        num_accounts: usize,
        account: MaildAccount,
        client: MaildCloudClient,
        upload_slots_per_account: usize,
    ) -> Self {
        Self {
            account_idx,
            num_accounts: num_accounts.max(1),
            account,
            client,
            upload_sem: Arc::new(Semaphore::new(upload_slots_per_account.clamp(1, 8))),
            rings: DashMap::new(),
            up_dir_to_session: DashMap::new(),
            pending_hs: DashMap::new(),
            server_reply_files: DashMap::new(),
            failed_candidates: DashMap::new(),
        }
    }

    fn active_client_count(&self, active_window_ms: u64) -> usize {
        let now = now_epoch_ms();
        self.rings
            .iter()
            .filter(|e| now.saturating_sub(e.value().last_activity_ms.load(Ordering::Relaxed)) <= active_window_ms)
            .count()
    }
}

fn compute_poll_hint_ms(
    scheduler: &AccountScheduler,
    poll_active_ms: u64,
    active_window_ms: u64,
    meta_rps_budget: usize,
) -> u16 {
    let active_n = scheduler.active_client_count(active_window_ms).max(1) as u64;
    let acc_n = scheduler.num_accounts.max(1) as u64;
    let per_acc_share = (meta_rps_budget as u64 / (2 * acc_n)).max(2);
    let ms = (1000 * active_n) / per_acc_share;
    ms.clamp(poll_active_ms.max(80), 1500) as u16
}

#[allow(clippy::too_many_arguments)]
async fn run_client_downlink_batcher(
    mut rx_router: mpsc::Receiver<Bytes>,
    registry: Arc<ClientRegistry>,
    client_info: Arc<ClientTransportInfo>,
    session_entry: Arc<ServerSessionEntry>,
    naming: MaildPathNaming,
    max_batch_bytes: usize,
    coalesce_ms: u64,
    poll_active_ms: u64,
    poll_active_window_ms: u64,
    meta_rps_budget: usize,
    padding_buckets: Vec<usize>,
    throttle_backoff: Duration,
) {
    let mut batcher = PacketBatcher::new(max_batch_bytes, coalesce_ms);
    let mut sent_batches = 0u64;
    info!(
        "[Maild Downlink] Started Self-Clocking Downlink Batcher for session {} ({})",
        client_info.session_id, client_info.assigned_ip
    );

    while !session_entry.stop_flag.load(Ordering::Relaxed) {
        if rx_router.is_closed() || registry.get_by_session(&client_info.session_id).is_none() {
            session_entry.stop_flag.store(true, Ordering::SeqCst);
            break;
        }
        if batcher.is_empty() {
            tokio::select! {
                pkt_opt = rx_router.recv() => {
                    let Some(pkt) = pkt_opt else {
                        session_entry.stop_flag.store(true, Ordering::SeqCst);
                        break;
                    };
                    batcher.push(pkt);
                }
                _ = tokio::time::sleep(Duration::from_millis(500)) => continue,
            }
        }

        while batcher.current_bytes() < max_batch_bytes {
            match rx_router.try_recv() {
                Ok(pkt) => batcher.push(pkt),
                Err(_) => break,
            }
        }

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
                    pkt_opt = rx_router.recv() => {
                        let Some(pkt) = pkt_opt else {
                            session_entry.stop_flag.store(true, Ordering::SeqCst);
                            return;
                        };
                        batcher.push(pkt);
                    }
                    _ = tokio::time::sleep(rem) => break,
                }
            }
            while batcher.current_bytes() < max_batch_bytes {
                match rx_router.try_recv() {
                    Ok(pkt) => batcher.push(pkt),
                    Err(_) => break,
                }
            }
        }

        // Fair/Self-Clocking acquisition of an account slot & ring slot
        let mut chosen: Option<(Arc<ServerAccountRing>, OwnedSemaphorePermit, u64, usize)> = None;
        let wait_started = Instant::now();
        let mut last_stall_log = Instant::now();
        while !session_entry.stop_flag.load(Ordering::Relaxed) {
            if rx_router.is_closed() || registry.get_by_session(&client_info.session_id).is_none() {
                session_entry.stop_flag.store(true, Ordering::SeqCst);
                break;
            }
            let rings = session_entry.session_pool.rings.read().await.clone();
            if !rings.is_empty() {
                let any_healthy = rings.iter().any(|r| r.healthy.load(Ordering::Acquire));
                let n = rings.len();
                let start = session_entry.session_pool.rr_cursor.load(Ordering::Relaxed);
                for offset in 0..n {
                    let idx = (start + offset) % n;
                    let ring = &rings[idx];
                    if any_healthy && !ring.healthy.load(Ordering::Acquire) {
                        continue;
                    }
                    let Ok(permit) = ring.scheduler.upload_sem.clone().try_acquire_owned() else {
                        continue;
                    };
                    let mut tx_w = ring.tx_window.lock().await;
                    if let Some((ring_seq, ring_slot)) = tx_w.allocate_slot() {
                        session_entry
                            .session_pool
                            .rr_cursor
                            .store((idx + 1) % n, Ordering::Relaxed);
                        chosen = Some((ring.clone(), permit, ring_seq, ring_slot));
                        break;
                    }
                    drop(tx_w);
                    drop(permit);
                }
            }
            if chosen.is_some() {
                break;
            }
            if wait_started.elapsed() >= Duration::from_secs(2)
                && last_stall_log.elapsed() >= Duration::from_secs(2)
            {
                last_stall_log = Instant::now();
                let mut state_summary = Vec::with_capacity(rings.len());
                for r in &rings {
                    let tx_w = r.tx_window.lock().await;
                    state_summary.push(format!(
                        "Acc#{}[healthy={},permits={},tx_next={},tx_ack={},inflight={}]",
                        r.account_idx,
                        r.healthy.load(Ordering::Acquire),
                        r.scheduler.upload_sem.available_permits(),
                        tx_w.next_seq,
                        tx_w.ack_seq,
                        tx_w.inflight_count()
                    ));
                }
                warn!(
                    "[Maild Downlink][{}] Stalled waiting {:.1}s for free ring/slot (queued={}B): {}",
                    client_info.session_id,
                    wait_started.elapsed().as_secs_f32(),
                    batcher.current_bytes(),
                    state_summary.join(", ")
                );
            }
            tokio::select! {
                _ = session_entry.session_pool.pool_updated.notified() => {}
                _ = tokio::time::sleep(Duration::from_millis(20)) => {}
            }
        }

        let Some((ring, permit, ring_seq, ring_slot)) = chosen else {
            break;
        };
        let Some(raw_batch) = batcher.flush() else {
            drop(permit);
            continue;
        };

        let ring_ack = ring.rx_window.lock().await.contiguous_seq;
        ring.last_acked_rx.fetch_max(ring_ack, Ordering::Release);
        let now_ms = now_epoch_ms();
        ring.last_ack_sent_ms.store(now_ms, Ordering::Release);
        ring.last_activity_ms.store(now_ms, Ordering::Relaxed);
        session_entry
            .last_activity_ms
            .store(now_ms, Ordering::Relaxed);

        let poll_hint_ms = compute_poll_hint_ms(
            &ring.scheduler,
            poll_active_ms,
            poll_active_window_ms,
            meta_rps_budget,
        );
        let raw_len = raw_batch.len();
        let env = RingEnvelope {
            flags: RING_FLAG_HAS_POLL_HINT,
            poll_hint_ms,
            ring_seq,
            ring_ack,
            batch_payload: Bytes::from(raw_batch),
        };
        let encoded = env.encode_padded(&padding_buckets);
        let wire_len = encoded.len();
        let astp_seq = client_info.sequence.fetch_add(1, Ordering::Relaxed);
        let encrypted = match wrap_packet_slice(
            &client_info.cipher,
            &client_info.nonce_prefix,
            astp_seq,
            &encoded,
            0,
        ) {
            Ok(b) => b,
            Err(e) => {
                error!("[Maild Downlink][{}] wrap_packet_slice failed: {e:#}", client_info.session_id);
                drop(permit);
                continue;
            }
        };

        sent_batches += 1;
        if sent_batches <= 5 || sent_batches % 50 == 0 {
            info!(
                "[Maild Downlink][{}][Acc #{}] Batch #{}: ring_seq={}, slot={}, ring_ack={}, batch={}B, wire={}B, poll_hint={}ms",
                client_info.session_id, ring.account_idx, sent_batches, ring_seq, ring_slot, ring_ack, raw_len, wire_len, poll_hint_ms
            );
        }

        let slot_path = format!("{}/{}", ring.dn_dir, format_slot_filename(&naming, ring_slot));
        let sess_c = session_entry.clone();
        tokio::spawn(async move {
            let _held = permit;
            let mut delay = Duration::from_millis(250);
            let mut attempt = 0u32;
            while !sess_c.stop_flag.load(Ordering::Relaxed) {
                attempt = attempt.saturating_add(1);
                match ring
                    .scheduler
                    .client
                    .upload_chunk(&slot_path, encrypted.clone())
                    .await
                {
                    Ok(_) => {
                        if attempt > 1 {
                            info!(
                                "[Maild Downlink][{}][Acc #{}] Upload recovered on attempt {} ({})",
                                ring.session_id, ring.account_idx, attempt, slot_path
                            );
                        }
                        ring.healthy.store(true, Ordering::Release);
                        break;
                    }
                    Err(MaildApiError::RateLimited {
                        is_captcha,
                        message,
                        ..
                    }) => {
                        warn!(
                            "[Maild Downlink][{}][Acc #{}] Rate limit/captcha uploading {} (attempt {}, captcha={}): {message}",
                            ring.session_id, ring.account_idx, slot_path, attempt, is_captcha
                        );
                        if attempt >= 3 {
                            ring.healthy.store(false, Ordering::Release);
                        }
                        let wait = ring
                            .scheduler
                            .client
                            .meta_limiter()
                            .remaining_cooldown()
                            .await
                            .max(delay.min(Duration::from_secs(2)))
                            .min(throttle_backoff.max(Duration::from_secs(15)));
                        let deadline = Instant::now() + wait;
                        while !sess_c.stop_flag.load(Ordering::Relaxed) {
                            let rem = deadline.saturating_duration_since(Instant::now());
                            if rem.is_zero() {
                                break;
                            }
                            tokio::time::sleep(rem.min(Duration::from_millis(500))).await;
                        }
                        if attempt >= 3 {
                            ring.healthy.store(true, Ordering::Release);
                        }
                    }
                    Err(e) => {
                        if attempt >= 3 {
                            error!(
                                "[Maild Downlink][{}][Acc #{}] Upload attempt {} failed ({}, marking unhealthy): {e:#}",
                                ring.session_id, ring.account_idx, attempt, slot_path
                            );
                            ring.healthy.store(false, Ordering::Release);
                        } else {
                            warn!(
                                "[Maild Downlink][{}][Acc #{}] Upload attempt {} failed ({}): {e:#}",
                                ring.session_id, ring.account_idx, attempt, slot_path
                            );
                        }
                        tokio::time::sleep(delay).await;
                    }
                }
                delay = (delay * 2).min(Duration::from_secs(5));
            }
            sess_c.session_pool.pool_updated.notify_waiters();
        });
    }
}

async fn process_ring_entries(
    ring: &Arc<ServerAccountRing>,
    entries: Vec<CloudEntry>,
    naming: &MaildPathNaming,
    ring_slots: usize,
    max_inflight: usize,
    workers_per_dir: usize,
    server_clamp_mtu: usize,
    registry: &Arc<ClientRegistry>,
    tun_tx: &mpsc::Sender<Bytes>,
    poll_active_ms: u64,
    poll_active_window_ms: u64,
    meta_rps_budget: usize,
    padding_buckets: &[usize],
) -> (bool, bool) {
    let mut to_download = Vec::new();
    {
        let seen = ring.seen_meta.lock().await;
        for entry in entries {
            if entry.is_dir || entry.size == 0 {
                continue;
            }
            let fp = (entry.hash.clone(), entry.size, entry.mtime);
            if seen.get(&entry.name) == Some(&fp) {
                continue;
            }
            to_download.push((entry, fp));
        }
    }

    let mut had_new_data = false;
    let mut ack_advanced = false;
    if !to_download.is_empty() {
        let client_ref = &ring.scheduler.client;
        let results: Vec<_> = stream::iter(to_download.into_iter().map(|(entry, fp)| async move {
            let res = client_ref.download_chunk(&entry.home).await;
            (entry, fp, res)
        }))
        .buffer_unordered(workers_per_dir.max(1))
        .collect()
        .await;

        let mut decoded = Vec::new();
        {
            let mut seen = ring.seen_meta.lock().await;
            for (entry, fp, res) in results {
                match res {
                    Ok(raw) => match unwrap_packet(&ring.client_info.cipher, &raw) {
                        Ok(dec) => match RingEnvelope::decode(&dec) {
                            Ok(env) => {
                                seen.insert(entry.name, fp);
                                decoded.push(env);
                            }
                            Err(e) => {
                                error!(
                                    "[Maild Uplink][{}][Acc #{}] RingEnvelope decode error on {}: {e:#}",
                                    ring.session_id, ring.account_idx, entry.name
                                );
                            }
                        },
                        Err(e) => {
                            error!(
                                "[Maild Uplink][{}][Acc #{}] AEAD unwrap failed on {}: {e:#}",
                                ring.session_id, ring.account_idx, entry.name
                            );
                        }
                    },
                    Err(MaildApiError::NotFound(m)) => {
                        warn!(
                            "[Maild Uplink][{}][Acc #{}] Chunk {} disappeared/404: {m}",
                            ring.session_id, ring.account_idx, entry.home
                        );
                    }
                    Err(e) => {
                        warn!(
                            "[Maild Uplink][{}][Acc #{}] Download chunk {} failed: {e:#}",
                            ring.session_id, ring.account_idx, entry.home
                        );
                    }
                }
            }
        }

        decoded.sort_by_key(|e| e.ring_seq);
        let now_ms = now_epoch_ms();

        for env in decoded {
            registry.touch_client(&ring.client_info);
            ring.last_activity_ms.store(now_ms, Ordering::Relaxed);
            if ring.tx_window.lock().await.on_ack(env.ring_ack) {
                ack_advanced = true;
            }
            if env.is_bind_only() {
                info!(
                    "[Maild Uplink][{}][Acc #{}] Received BIND_ONLY frame (ring_seq={}, ring_ack={})",
                    ring.session_id, ring.account_idx, env.ring_seq, env.ring_ack
                );
                if env.ring_seq != u64::MAX {
                    let _ = ring.rx_window.lock().await.on_recv(env.ring_seq);
                }
                continue;
            }
            if env.is_ack_only() {
                if env.ring_ack <= 5 || env.ring_ack % 50 == 0 {
                    info!(
                        "[Maild Uplink][{}][Acc #{}] Received standalone ACK (ring_ack={})",
                        ring.session_id, ring.account_idx, env.ring_ack
                    );
                }
                continue;
            }
            if !ring.rx_window.lock().await.on_recv(env.ring_seq) {
                continue;
            }
            if env.ring_seq < 5 || env.ring_seq % 50 == 0 {
                info!(
                    "[Maild Uplink][{}][Acc #{}] Decoded batch: ring_seq={}, ring_ack={}, payload={}B",
                    ring.session_id, ring.account_idx, env.ring_seq, env.ring_ack, env.batch_payload.len()
                );
            }
            had_new_data = true;
            for pkt in unpack_batch(&env.batch_payload) {
                if pkt.len() < 20 {
                    continue;
                }
                if let Some(reply) = anet_common::icmp_probe::handle_in_tunnel_icmp_probe(&pkt) {
                    if let Some(dst_ip) = crate::utils::extract_ip_dst(&reply) {
                        registry.route_packet_to_ipv4(dst_ip, reply).await;
                    }
                    continue;
                }
                let pkt = anet_common::icmp_probe::clamp_tcp_mss_bytes(pkt, server_clamp_mtu);
                let pkt_len = pkt.len();
                match tun_tx.try_send(pkt) {
                    Ok(()) => {
                        registry.record_rx(&ring.client_info, pkt_len, "maild");
                    }
                    Err(mpsc::error::TrySendError::Full(deferred)) => {
                        if tokio::time::timeout(Duration::from_millis(120), tun_tx.send(deferred))
                            .await
                            .is_ok_and(|r| r.is_ok())
                        {
                            registry.record_rx(&ring.client_info, pkt_len, "maild");
                        }
                    }
                    Err(mpsc::error::TrySendError::Closed(_)) => {}
                }
            }
        }


    }

    // Standalone ACK on control slot `ring_slots` if downlink had no recent packets to carry ack (non-blocking)
    let cur_rx_contig = ring.rx_window.lock().await.contiguous_seq;
    let last_acked = ring.last_acked_rx.load(Ordering::Acquire);
    let ack_threshold = ((max_inflight / 2).max(2)) as u64;
    if cur_rx_contig > last_acked {
        let unacked = cur_rx_contig - last_acked;
        let since_ack = now_epoch_ms().saturating_sub(ring.last_ack_sent_ms.load(Ordering::Relaxed));
        let in_cooldown = !ring
            .scheduler
            .client
            .meta_limiter()
            .remaining_cooldown()
            .await
            .is_zero();
        if !in_cooldown
            && (unacked >= ack_threshold || since_ack >= 300)
            && ring
                .ack_inflight
                .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
        {
            if let Ok(permit) = ring.scheduler.upload_sem.clone().try_acquire_owned() {
                let poll_hint_ms = compute_poll_hint_ms(
                    &ring.scheduler,
                    poll_active_ms,
                    poll_active_window_ms,
                    meta_rps_budget,
                );
                let env = RingEnvelope {
                    flags: RING_FLAG_ACK_ONLY | RING_FLAG_HAS_POLL_HINT,
                    poll_hint_ms,
                    ring_seq: u64::MAX,
                    ring_ack: cur_rx_contig,
                    batch_payload: Bytes::new(),
                };
                let encoded = env.encode_padded(padding_buckets);
                let astp_seq = ring.client_info.sequence.fetch_add(1, Ordering::Relaxed);
                if let Ok(encrypted) = wrap_packet_slice(
                    &ring.client_info.cipher,
                    &ring.client_info.nonce_prefix,
                    astp_seq,
                    &encoded,
                    0,
                ) {
                    let ctrl_path = format!(
                        "{}/{}",
                        ring.dn_dir,
                        format_slot_filename(naming, ring_slots)
                    );
                    let ring_c = ring.clone();
                    tokio::spawn(async move {
                        let _held = permit;
                        match ring_c
                            .scheduler
                            .client
                            .upload_chunk(&ctrl_path, encrypted)
                            .await
                        {
                            Ok(_) => {
                                ring_c
                                    .last_acked_rx
                                    .fetch_max(cur_rx_contig, Ordering::Release);
                                ring_c
                                    .last_ack_sent_ms
                                    .store(now_epoch_ms(), Ordering::Release);
                            }
                            Err(e) => {
                                warn!(
                                    "[Maild Downlink][{}][Acc #{}] Standalone ACK upload failed ({}): {e:#}",
                                    ring_c.session_id, ring_c.account_idx, ctrl_path
                                );
                            }
                        }
                        ring_c.ack_inflight.store(false, Ordering::Release);
                    });
                } else {
                    drop(permit);
                    ring.ack_inflight.store(false, Ordering::Release);
                }
            } else {
                ring.ack_inflight.store(false, Ordering::Release);
            }
        }
    }

    (had_new_data, ack_advanced)
}

#[allow(clippy::too_many_arguments)]
async fn run_account_scheduler_loop(
    scheduler: Arc<AccountScheduler>,
    safe_base_ip: Ipv4Addr,
    naming: MaildPathNaming,
    root_dir: String,
    ring_slots: usize,
    max_batch_bytes: usize,
    coalesce_ms: u64,
    workers_per_dir: usize,
    max_inflight: usize,
    meta_rps_budget: usize,
    poll_active_ms: u64,
    poll_quiet_ms: u64,
    poll_active_window_ms: u64,
    handshake_poll_ms: u64,
    handshake_stale_ttl: Duration,
    tx_queue_capacity: usize,
    throttle_backoff: Duration,
    padding_buckets: Vec<usize>,
    server_clamp_mtu: usize,
    registry: Arc<ClientRegistry>,
    tun_tx: mpsc::Sender<Bytes>,
    auth_handler: ServerAuthHandler,
    active_sessions: Arc<DashMap<String, Arc<ServerSessionEntry>>>,
) {
    let acc_email = scheduler.account.email.clone();
    let mut ensure_backoff = throttle_backoff;
    loop {
        if let Err(e) = scheduler.client.ensure_dir_recursive(&root_dir).await {
            let wait = if e.is_rate_limit_or_captcha() {
                let d = ensure_backoff;
                ensure_backoff = (ensure_backoff * 2).min(Duration::from_secs(60));
                d
            } else {
                Duration::from_secs(3)
            };
            warn!(
                "[Maild Server][Acc #{} ({})] Failed to ensure root_dir {} (retry in {}s): {e:#}",
                scheduler.account_idx,
                acc_email,
                root_dir,
                wait.as_secs()
            );
            tokio::time::sleep(wait).await;
            continue;
        }
        info!(
            "[Maild Server][Acc #{} ({})] Scheduler active (Root: {}, MetaRPS: {}, UploadSlots: {})",
            scheduler.account_idx,
            acc_email,
            root_dir,
            meta_rps_budget,
            scheduler.upload_sem.available_permits()
        );
        break;
    }

    let mut next_root_poll = Instant::now();

    loop {
        let now = Instant::now();
        let has_pending_hs = !scheduler.pending_hs.is_empty();
        let has_recent_unbound_session = active_sessions.iter().any(|sess_ref| {
            let sess = sess_ref.value();
            !sess.stop_flag.load(Ordering::Relaxed)
                && !scheduler.rings.contains_key(&sess.session_id)
                && sess.created_at.elapsed() <= Duration::from_secs(10)
        });
        let adaptive_root_interval_ms = if has_pending_hs || has_recent_unbound_session {
            250
        } else if scheduler.account_idx == 0 {
            handshake_poll_ms.max(500)
        } else {
            (handshake_poll_ms * 4).max(4_000)
        };
        if (has_pending_hs || has_recent_unbound_session)
            && scheduler.client.meta_limiter().remaining_cooldown().await.is_zero()
        {
            let fast_cap = now + Duration::from_millis(250);
            if next_root_poll > fast_cap {
                next_root_poll = fast_cap;
            }
        }

        // 1. Poll root_dir for Handshakes (Phase 1 / Phase 3) & Secondary Account Multi-Account Striping Binds
        if now >= next_root_poll {
            match scheduler.client.list_folder(&root_dir).await {
                Ok(entries) => {
                    next_root_poll = Instant::now() + Duration::from_millis(adaptive_root_interval_ms);

                    // 1a. Match newly created ring directories from already authenticated sessions (Active-Active bind)
                    if !active_sessions.is_empty() {
                        let mut candidate_dirs: HashMap<String, Arc<ServerSessionEntry>> = HashMap::new();
                        for sess_ref in active_sessions.iter() {
                            let sess = sess_ref.value();
                            if sess.stop_flag.load(Ordering::Relaxed)
                                || scheduler.rings.contains_key(&sess.session_id)
                            {
                                continue;
                            }
                            let expected_up = derive_ring_dir_name(
                                &sess.shared_key,
                                &naming,
                                &acc_email,
                                "up",
                            );
                            candidate_dirs.insert(expected_up, sess.clone());
                        }
                        if !candidate_dirs.is_empty() {
                            for entry in &entries {
                                if !entry.is_dir {
                                    continue;
                                }
                                if let Some(sess) = candidate_dirs.get(&entry.name) {
                                    let dn_name = derive_ring_dir_name(
                                        &sess.shared_key,
                                        &naming,
                                        &acc_email,
                                        "dn",
                                    );
                                    let dn_dir = naming.join_root(&dn_name);
                                    let _ = scheduler.client.ensure_dir_recursive(&dn_dir).await;
                                    let ring = Arc::new(ServerAccountRing {
                                        account_idx: scheduler.account_idx,
                                        session_id: sess.session_id.clone(),
                                        client_info: sess.client_info.clone(),
                                        scheduler: scheduler.clone(),
                                        up_dir: entry.home.clone(),
                                        up_dir_name: entry.name.clone(),
                                        dn_dir,
                                        tx_window: Mutex::new(TxRingWindow::new(ring_slots, max_inflight)),
                                        rx_window: Mutex::new(RxRingWindow::new()),
                                        seen_meta: Mutex::new(HashMap::new()),
                                        last_acked_rx: AtomicU64::new(0),
                                        last_ack_sent_ms: AtomicU64::new(now_epoch_ms()),
                                        ack_inflight: AtomicBool::new(false),
                                        last_activity_ms: AtomicU64::new(now_epoch_ms()),
                                        next_poll_at: Mutex::new(Instant::now()),
                                        healthy: AtomicBool::new(true),
                                    });
                                    scheduler.up_dir_to_session.insert(entry.name.clone(), sess.session_id.clone());
                                    scheduler.rings.insert(sess.session_id.clone(), ring.clone());
                                    if sess.session_pool.register_ring(ring).await {
                                        info!(
                                            "[Maild Server][Acc #{}] Attached secondary ring for session {}",
                                            scheduler.account_idx, sess.session_id
                                        );
                                    }
                                }
                            }
                        }
                    }

                    // 1b. Process handshake files in root_dir
                    for entry in entries {
                        if entry.is_dir {
                            continue;
                        }
                        if scheduler.server_reply_files.contains_key(&entry.name) {
                            continue;
                        }

                        // Case A: Expected Phase 3 file for an active handshake
                        if let Some((_, pending)) = scheduler.pending_hs.remove(&entry.name) {
                            let _ = scheduler.client.remove_path(&naming.join_root(&pending.p2_name)).await;
                            scheduler.server_reply_files.remove(&pending.p2_name);
                            match scheduler.client.download_chunk(&entry.home).await {
                                Ok(raw) => {
                                    let _ = scheduler.client.remove_path(&entry.home).await;
                                    let temp_shared = auth_handler.get_temp_shared_key(&pending.fake_addr);
                                    match auth_handler
                                        .process_handshake_packet(raw, pending.fake_addr, "maild")
                                        .await
                                    {
                                        Ok((resp_opt, auth_tuple_opt)) => {
                                            if let (Some((client_info, _auth_resp)), Some(shared_key)) =
                                                (auth_tuple_opt, temp_shared)
                                            {
                                                let assigned_ip = client_info.assigned_ip.clone();
                                                let session_id = client_info.session_id.clone();
                                                let up_dir_name = derive_ring_dir_name(
                                                    &shared_key,
                                                    &naming,
                                                    &acc_email,
                                                    "up",
                                                );
                                                let dn_dir_name = derive_ring_dir_name(
                                                    &shared_key,
                                                    &naming,
                                                    &acc_email,
                                                    "dn",
                                                );
                                                let up_dir = naming.join_root(&up_dir_name);
                                                let dn_dir = naming.join_root(&dn_dir_name);
                                                let _ = scheduler.client.ensure_dir_recursive(&up_dir).await;
                                                let _ = scheduler.client.ensure_dir_recursive(&dn_dir).await;

                                                let session_pool = Arc::new(SessionRingPool::new());
                                                let session_entry = Arc::new(ServerSessionEntry {
                                                    session_id: session_id.clone(),
                                                    shared_key,
                                                    client_info: client_info.clone(),
                                                    session_pool: session_pool.clone(),
                                                    created_at: Instant::now(),
                                                    stop_flag: AtomicBool::new(false),
                                                    last_activity_ms: AtomicU64::new(now_epoch_ms()),
                                                });
                                                active_sessions.insert(session_id.clone(), session_entry.clone());

                                                let ring = Arc::new(ServerAccountRing {
                                                    account_idx: scheduler.account_idx,
                                                    session_id: session_id.clone(),
                                                    client_info: client_info.clone(),
                                                    scheduler: scheduler.clone(),
                                                    up_dir,
                                                    up_dir_name: up_dir_name.clone(),
                                                    dn_dir,
                                                    tx_window: Mutex::new(TxRingWindow::new(ring_slots, max_inflight)),
                                                    rx_window: Mutex::new(RxRingWindow::new()),
                                                    seen_meta: Mutex::new(HashMap::new()),
                                                    last_acked_rx: AtomicU64::new(0),
                                                    last_ack_sent_ms: AtomicU64::new(now_epoch_ms()),
                                                    ack_inflight: AtomicBool::new(false),
                                                    last_activity_ms: AtomicU64::new(now_epoch_ms()),
                                                    next_poll_at: Mutex::new(Instant::now()),
                                                    healthy: AtomicBool::new(true),
                                                });
                                                scheduler.up_dir_to_session.insert(up_dir_name, session_id.clone());
                                                scheduler.rings.insert(session_id.clone(), ring.clone());
                                                session_pool.register_ring(ring).await;

                                                let (tx_router, rx_router) =
                                                    mpsc::channel::<Bytes>(tx_queue_capacity);
                                                registry.finalize_client(&assigned_ip, tx_router);

                                                info!(
                                                    "[Maild Server][Acc #{}] Client authenticated! IP: {}, Session: {}",
                                                    scheduler.account_idx, assigned_ip, session_id
                                                );

                                                let naming_c = naming.clone();
                                                let buckets_c = padding_buckets.clone();
                                                let reg_dl = registry.clone();
                                                tokio::spawn(async move {
                                                    run_client_downlink_batcher(
                                                        rx_router,
                                                        reg_dl,
                                                        client_info,
                                                        session_entry,
                                                        naming_c,
                                                        max_batch_bytes,
                                                        coalesce_ms,
                                                        poll_active_ms,
                                                        poll_active_window_ms,
                                                        meta_rps_budget,
                                                        buckets_c,
                                                        throttle_backoff,
                                                    )
                                                    .await;
                                                });
                                            }
                                            if let Some(resp_bytes) = resp_opt {
                                                let p4_path = naming.join_root(&pending.p4_name);
                                                scheduler
                                                    .server_reply_files
                                                    .insert(pending.p4_name.clone(), Instant::now());
                                                if let Err(e) =
                                                    scheduler.client.upload_chunk(&p4_path, resp_bytes).await
                                                {
                                                    error!("[Maild Auth] Phase 4 upload failed: {e:#}");
                                                }
                                            }
                                        }
                                        Err(e) => {
                                            warn!("[Maild Auth][Acc #{}] Phase 3 process error for {}: {e:#}", scheduler.account_idx, entry.name);
                                        }
                                    }
                                }
                                Err(e) => {
                                    warn!("[Maild Auth][Acc #{}] Phase 3 download error for {}: {e:#}", scheduler.account_idx, entry.home);
                                }
                            }
                            continue;
                        }

                        // Case B: Candidate Phase 1 blind packet (`MIN_HANDSHAKE_LEN..=65536`)
                        if entry.size < MIN_HANDSHAKE_LEN as u64 || entry.size > 65536 {
                            continue;
                        }
                        if let Some(prev) = scheduler.failed_candidates.get(&entry.name) {
                            let (ref h, sz, mt, retry_at, _) = *prev;
                            if *h == entry.hash
                                && sz == entry.size
                                && mt == entry.mtime
                                && Instant::now() < retry_at
                            {
                                continue;
                            }
                        }
                        match scheduler.client.download_chunk(&entry.home).await {
                            Ok(raw) => {
                                scheduler.failed_candidates.remove(&entry.name);
                                if let Some(client_dh_pub) = auth_handler.peek_dh_client_pub(&raw) {
                                    let _ = scheduler.client.remove_path(&entry.home).await;
                                    if raw.len() < NONCE_LEN {
                                        continue;
                                    }
                                    let eph_secret =
                                        derive_handshake_eph_secret(&client_dh_pub, &raw[..NONCE_LEN]);
                                    let p2_name = derive_hs_filename(&eph_secret, &naming, b"p2");
                                    let p3_name = derive_hs_filename(&eph_secret, &naming, b"p3");
                                    let p4_name = derive_hs_filename(&eph_secret, &naming, b"p4");
                                    let fake_addr = virtual_addr_from_token(&client_dh_pub, safe_base_ip);
                                    match auth_handler
                                        .process_handshake_packet(raw, fake_addr, "maild")
                                        .await
                                    {
                                        Ok((Some(resp_bytes), _)) => {
                                            scheduler.pending_hs.insert(
                                                p3_name,
                                                PendingHandshake {
                                                    fake_addr,
                                                    p2_name: p2_name.clone(),
                                                    p4_name,
                                                    created_at: Instant::now(),
                                                },
                                            );
                                            let p2_path = naming.join_root(&p2_name);
                                            scheduler
                                                .server_reply_files
                                                .insert(p2_name.clone(), Instant::now());
                                            if let Err(e) =
                                                scheduler.client.upload_chunk(&p2_path, resp_bytes).await
                                            {
                                                error!("[Maild Auth][Acc #{}] Phase 2 upload failed ({}): {e:#}", scheduler.account_idx, p2_path);
                                            } else {
                                                info!("[Maild Auth][Acc #{}] Processed Phase 1 -> uploaded Phase 2 ({})", scheduler.account_idx, p2_name);
                                            }
                                        }
                                        Ok((None, _)) => {}
                                        Err(e) => {
                                            let fails = scheduler
                                                .failed_candidates
                                                .get(&entry.name)
                                                .map(|v| v.4.saturating_add(1))
                                                .unwrap_or(1);
                                            let wait = Duration::from_secs((5u64 << fails.min(3)).min(60));
                                            scheduler.failed_candidates.insert(
                                                entry.name.clone(),
                                                (entry.hash, entry.size, entry.mtime, Instant::now() + wait, fails),
                                            );
                                            warn!("[Maild Auth][Acc #{}] Phase 1 rejected for {}: {e:#}", scheduler.account_idx, entry.name);
                                        }
                                    }
                                } else {
                                    let fails = scheduler
                                        .failed_candidates
                                        .get(&entry.name)
                                        .map(|v| v.4.saturating_add(1))
                                        .unwrap_or(1);
                                    scheduler.failed_candidates.insert(
                                        entry.name.clone(),
                                        (
                                            entry.hash,
                                            entry.size,
                                            entry.mtime,
                                            Instant::now() + Duration::from_secs(60),
                                            fails,
                                        ),
                                    );
                                    warn!(
                                        "[Maild Auth][Acc #{}] Candidate {} ({} B) failed ASTP peek_dh_client_pub (key mismatch or non-handshake file)",
                                        scheduler.account_idx,
                                        entry.name,
                                        raw.len()
                                    );
                                }
                            }
                            Err(e) => {
                                let prev_fails = scheduler
                                    .failed_candidates
                                    .get(&entry.name)
                                    .filter(|v| v.0 == entry.hash && v.1 == entry.size && v.2 == entry.mtime)
                                    .map(|v| v.4)
                                    .unwrap_or(0);
                                let fails = prev_fails.saturating_add(1);
                                let wait_secs = (3u64 << prev_fails.min(4)).min(48);
                                let is_rate_limited = e.is_rate_limit_or_captcha();
                                scheduler.failed_candidates.insert(
                                    entry.name.clone(),
                                    (
                                        entry.hash,
                                        entry.size,
                                        entry.mtime,
                                        Instant::now() + Duration::from_secs(wait_secs),
                                        fails,
                                    ),
                                );
                                warn!(
                                    "[Maild Auth][Acc #{}] Candidate download failed for {} (retry in {}s): {e}",
                                    scheduler.account_idx, entry.home, wait_secs
                                );
                                if is_rate_limited {
                                    let cd = scheduler.client.meta_limiter().remaining_cooldown().await;
                                    next_root_poll = Instant::now()
                                        + cd.max(Duration::from_secs(1))
                                        + Duration::from_millis(250);
                                    break;
                                }
                            }
                        }
                    }
                }
                Err(MaildApiError::RateLimited { message, .. }) => {
                    warn!(
                        "[Maild Server][Acc #{}] Rate limit polling root_dir: {message}",
                        scheduler.account_idx
                    );
                    let cd = scheduler.client.meta_limiter().remaining_cooldown().await;
                    next_root_poll = Instant::now()
                        + cd.max(Duration::from_secs(1))
                        + Duration::from_millis(250);
                }
                Err(e) => {
                    warn!("[Maild Server][Acc #{}] Root poll error ({}): {e:#}", scheduler.account_idx, root_dir);
                    next_root_poll = Instant::now() + Duration::from_secs(2);
                }
            }

            // Cleanup expired pending handshakes & reply files in root_dir
            let mut expired_replies = Vec::new();
            scheduler.pending_hs.retain(|_, v| {
                let keep = v.created_at.elapsed() <= handshake_stale_ttl;
                if !keep {
                    expired_replies.push(v.p2_name.clone());
                    expired_replies.push(v.p4_name.clone());
                }
                keep
            });
            scheduler.server_reply_files.retain(|name, ts| {
                let keep = ts.elapsed() <= handshake_stale_ttl;
                if !keep {
                    expired_replies.push(name.clone());
                }
                keep
            });
            scheduler
                .failed_candidates
                .retain(|_, (_, _, _, retry_at, _)| Instant::now() < *retry_at + Duration::from_secs(60));
            for fname in expired_replies {
                let _ = scheduler.client.remove_path(&naming.join_root(&fname)).await;
            }
        }

        // 2. Activity-Weighted Uplink Ring Polling across N clients on this account
        let rings_snapshot: Vec<Arc<ServerAccountRing>> =
            scheduler.rings.iter().map(|e| e.value().clone()).collect();
        let active_n = scheduler.active_client_count(poll_active_window_ms).max(1) as u64;
        let now_ms = now_epoch_ms();

        for ring in rings_snapshot {
            if registry.get_by_session(&ring.session_id).is_none() {
                if let Some((_, sess)) = active_sessions.remove(&ring.session_id) {
                    sess.stop_flag.store(true, Ordering::SeqCst);
                    sess.session_pool.pool_updated.notify_waiters();
                }
                if let Some((_, removed_ring)) = scheduler.rings.remove(&ring.session_id) {
                    scheduler.up_dir_to_session.remove(&removed_ring.up_dir_name);
                }
                continue;
            }
            let due = *ring.next_poll_at.lock().await <= Instant::now();
            if !due {
                continue;
            }
            match scheduler.client.list_folder(&ring.up_dir).await {
                Ok(entries) => {
                    ring.healthy.store(true, Ordering::Release);
                    let (had_new, ack_advanced) = process_ring_entries(
                        &ring,
                        entries,
                        &naming,
                        ring_slots,
                        max_inflight,
                        workers_per_dir,
                        server_clamp_mtu,
                        &registry,
                        &tun_tx,
                        poll_active_ms,
                        poll_active_window_ms,
                        meta_rps_budget,
                        &padding_buckets,
                    )
                    .await;

                    if had_new || ack_advanced {
                        if let Some(sess) = active_sessions.get(&ring.session_id) {
                            if had_new {
                                sess.last_activity_ms.store(now_epoch_ms(), Ordering::Relaxed);
                            }
                            sess.session_pool.pool_updated.notify_waiters();
                        }
                    }

                    let since_active =
                        now_ms.saturating_sub(ring.last_activity_ms.load(Ordering::Relaxed));
                    let next_delay_ms = if had_new {
                        poll_active_ms.min(80)
                    } else if since_active <= poll_active_window_ms {
                        (poll_active_ms.saturating_mul(active_n)).clamp(poll_active_ms, 1500)
                    } else {
                        poll_quiet_ms
                    };
                    *ring.next_poll_at.lock().await =
                        Instant::now() + Duration::from_millis(next_delay_ms);
                }
                Err(MaildApiError::NotFound(_)) => {
                    *ring.next_poll_at.lock().await = Instant::now() + Duration::from_millis(poll_quiet_ms);
                }
                Err(MaildApiError::RateLimited { message, .. }) => {
                    warn!(
                        "[Maild Server][Acc #{}] Rate limit polling {}: {message}",
                        scheduler.account_idx, ring.up_dir
                    );
                    let cd = scheduler.client.meta_limiter().remaining_cooldown().await;
                    *ring.next_poll_at.lock().await =
                        Instant::now() + cd.max(Duration::from_secs(1)) + Duration::from_millis(250);
                }
                Err(e) => {
                    warn!(
                        "[Maild Server][Acc #{}] Uplink poll error for {} ({}): {e:#}",
                        scheduler.account_idx, ring.session_id, ring.up_dir
                    );
                    *ring.next_poll_at.lock().await = Instant::now() + Duration::from_millis(500);
                }
            }
        }

        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

pub async fn run_maild_server(
    config: Arc<Config>,
    registry: Arc<ClientRegistry>,
    tun_tx: mpsc::Sender<Bytes>,
    auth_handler: ServerAuthHandler,
) -> Result<()> {
    let maild_dsn = config
        .server
        .maild_dsn
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .or_else(|| {
            config
                .maild
                .maild_dsn
                .as_deref()
                .filter(|s| !s.trim().is_empty())
        })
        .ok_or_else(|| anyhow!("Mail.ru Cloud DSN is not configured in [server] or [maild]"))?;

    let accounts = parse_maild_accounts_from_dsn(maild_dsn)?;
    let cfg = &config.maild;
    let naming = cfg.to_path_naming();
    let root_dir = naming.normalized_root_dir();

    let ring_slots = cfg.ring_slots.clamp(4, 64);
    let max_batch_bytes = cfg.max_batch_kb.clamp(8, 512) * 1024;
    let coalesce_ms = cfg.batch_coalesce_ms.clamp(0, 100);
    let workers_per_dir = cfg.workers_per_dir.clamp(1, 8);
    let upload_slots_per_account = cfg.upload_slots_per_account.clamp(1, 8);
    let max_inflight = cfg.max_inflight.clamp(1, ring_slots);
    let meta_rps_budget = cfg.meta_rps_budget.clamp(2, 30);
    let poll_active_ms = cfg.poll_active_ms.clamp(50, 5_000);
    let poll_quiet_ms = cfg.poll_quiet_ms.clamp(250, 30_000);
    let poll_active_window_ms = cfg.poll_active_window_ms.clamp(1_000, 60_000);
    let handshake_poll_ms = cfg.handshake_poll_ms.clamp(100, 5_000);
    let handshake_stale_ttl = Duration::from_millis(cfg.handshake_stale_ttl_ms.max(15_000));
    let session_ttl_ms = cfg.session_ttl_ms.max(30_000);
    let cleanup_interval = Duration::from_millis(cfg.cleanup_interval_ms.max(5_000));
    let command_timeout = Duration::from_millis(cfg.command_timeout_ms.max(5_000));
    let throttle_backoff = Duration::from_millis(cfg.throttle_backoff_ms.max(2_000));
    let tx_queue_capacity = cfg.tx_queue_capacity.clamp(32, 2048);
    let padding_buckets = parse_padding_buckets(&cfg.padding_buckets);
    let server_clamp_mtu = (config.network.mtu as usize).clamp(576, 1500);
    let safe_base_ip = get_safe_fake_base(&config.network.net);
    let tls_cfg = config.stealth.to_tls_client_config();

    let num_accounts = accounts.len().max(1);
    info!(
        "[Maild Server] Initializing with {} account(s) (Root: {}, RingSlots: {}, Batch: {} KiB, UploadSlots/acc: {}, SharedMetaRPS: {})",
        accounts.len(),
        root_dir,
        ring_slots,
        max_batch_bytes / 1024,
        upload_slots_per_account,
        meta_rps_budget
    );

    let shared_dns = Arc::new(MaildDnsResolver::new());
    let shared_meta_limiter = Arc::new(MaildMetaLimiter::new(meta_rps_budget));
    let active_sessions: Arc<DashMap<String, Arc<ServerSessionEntry>>> = Arc::new(DashMap::new());
    let mut schedulers = Vec::with_capacity(accounts.len());
    for (idx, acc) in accounts.into_iter().enumerate() {
        let client = MaildCloudClient::new_with_shared(
            acc.clone(),
            tls_cfg.clone(),
            command_timeout,
            upload_slots_per_account.saturating_mul(3).max(8),
            shared_dns.clone(),
            shared_meta_limiter.clone(),
        )
        .with_context(|| format!("Failed to initialize MaildCloudClient for {}", acc.email))?;
        schedulers.push(Arc::new(AccountScheduler::new(
            idx,
            num_accounts,
            acc,
            client,
            upload_slots_per_account,
        )));
    }

    // Background GC removing expired/disconnected session ring directories cleanly
    let gc_sessions = active_sessions.clone();
    let gc_schedulers = schedulers.clone();
    let gc_registry = registry.clone();
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(cleanup_interval);
        loop {
            ticker.tick().await;
            let now_ms = now_epoch_ms();
            let mut expired_sids = Vec::new();
            for entry in gc_sessions.iter() {
                let sid = entry.key();
                let sess = entry.value();
                let alive_in_reg = gc_registry.get_by_session(sid).is_some();
                let idle_ms = now_ms.saturating_sub(sess.last_activity_ms.load(Ordering::Relaxed));
                if !alive_in_reg || idle_ms > session_ttl_ms {
                    expired_sids.push(sid.clone());
                }
            }
            for sid in expired_sids {
                if let Some((_, sess)) = gc_sessions.remove(&sid) {
                    sess.stop_flag.store(true, Ordering::SeqCst);
                    sess.session_pool.pool_updated.notify_waiters();
                    for sched in &gc_schedulers {
                        if let Some((_, ring)) = sched.rings.remove(&sid) {
                            sched.up_dir_to_session.remove(&ring.up_dir_name);
                            let _ = sched.client.remove_path(&ring.up_dir).await;
                            let _ = sched.client.remove_path(&ring.dn_dir).await;
                        }
                        sess.session_pool.remove_account(sched.account_idx).await;
                    }
                    info!("[Maild Server][GC] Cleaned up session directories for {sid}");
                }
            }
        }
    });

    let mut handles = Vec::with_capacity(schedulers.len());
    for sched in schedulers {
        let naming_c = naming.clone();
        let root_c = root_dir.clone();
        let buckets_c = padding_buckets.clone();
        let reg_c = registry.clone();
        let tun_c = tun_tx.clone();
        let auth_c = auth_handler.clone();
        let sess_c = active_sessions.clone();
        handles.push(tokio::spawn(async move {
            run_account_scheduler_loop(
                sched,
                safe_base_ip,
                naming_c,
                root_c,
                ring_slots,
                max_batch_bytes,
                coalesce_ms,
                workers_per_dir,
                max_inflight,
                meta_rps_budget,
                poll_active_ms,
                poll_quiet_ms,
                poll_active_window_ms,
                handshake_poll_ms,
                handshake_stale_ttl,
                tx_queue_capacity,
                throttle_backoff,
                buckets_c,
                server_clamp_mtu,
                reg_c,
                tun_c,
                auth_c,
                sess_c,
            )
            .await;
        }));
    }

    futures::future::join_all(handles).await;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn safe_fake_base_avoids_loopback_collision() {
        assert_eq!(get_safe_fake_base("10.0.0.0"), Ipv4Addr::new(127, 127, 0, 0));
        assert_eq!(get_safe_fake_base("127.0.0.0"), Ipv4Addr::new(198, 18, 0, 0));
    }

    #[test]
    fn bind_only_sequence_does_not_stall_rx_window() {
        // Control-slot BIND_ONLY (`ring_seq = u64::MAX`) leaves `contiguous_seq = 0` for data packet 0.
        let mut rx_ctrl = RxRingWindow::new();
        let bind_seq_ctrl = u64::MAX;
        if bind_seq_ctrl != u64::MAX {
            rx_ctrl.on_recv(bind_seq_ctrl);
        }
        assert!(rx_ctrl.on_recv(0));
        assert_eq!(rx_ctrl.contiguous_seq, 1);

        // Legacy client BIND_ONLY (`ring_seq = 0`) advances `contiguous_seq` to 1 before data packet 1.
        let mut rx_legacy = RxRingWindow::new();
        let bind_seq_legacy = 0u64;
        if bind_seq_legacy != u64::MAX {
            assert!(rx_legacy.on_recv(bind_seq_legacy));
        }
        assert!(rx_legacy.on_recv(1));
        assert_eq!(rx_legacy.contiguous_seq, 2);
    }
}
