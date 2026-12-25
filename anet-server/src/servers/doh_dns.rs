use crate::auth_handler::ServerAuthHandler;
use crate::client_registry::{ClientRegistry, ClientTransportInfo};
use crate::config::{Config, DohServerConfig};
use anet_common::astp_lite::AstpLiteCipher;
use anet_common::base32;
use anet_common::consts::CHANNEL_BUFFER_SIZE;
use anet_common::dns_proto::{
    build_dl_probe_payload, build_dns_txt_response, build_dns_zone_response, parse_dns_query,
};
use anet_common::doh_chunking::{DohReassemblyQueue, RAW_TXT_FRAME_MAGIC};
use anyhow::Result;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use base64::Engine;
use bytes::Bytes;
use dashmap::DashMap;
use log::{debug, info, warn};
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::hash::{Hash, Hasher};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::net::UdpSocket;
use tokio::sync::{mpsc, Mutex, Notify, Semaphore};

#[derive(Clone)]
struct InflightDownlinkFrame {
    raw_frame: Vec<u8>,
    sent_at: Instant,
    retries: u8,
}

struct DohRxState {
    pending_frags: VecDeque<Bytes>,
    pending_frags_created_at: Option<Instant>,
    prio_queue: VecDeque<(Bytes, Instant)>,
    bulk_queue: VecDeque<(Bytes, Instant)>,
    next_frag_id: u16,
    next_dl_seq: u32,
    highest_cum_ack: u32,
    highest_sacked_seq: u32,
    inflight_dl: BTreeMap<u32, InflightDownlinkFrame>,
    recent_queries: HashMap<u64, (Instant, Option<Vec<u8>>)>,
    recent_order: VecDeque<u64>,
    dl_srtt_ms: f64,
    dl_rttvar_ms: f64,
    dl_has_rtt: bool,
    dl_min_rto_ms: u64,
    dl_max_rto_ms: u64,
    dl_min_fast_ms: u64,
    current_dl_rto: Duration,
    current_dl_fast_rto: Duration,
    dropped_prio_overflow: u64,
    dropped_bulk_overflow: u64,
    dropped_codel_expired: u64,
    dropped_dl_arq_retries: u64,
    dropped_dl_window_evict: u64,
    dropped_dl_frags_ttl: u64,
    dropped_dl_oversize: u64,
    total_dl_sent: u64,
    total_dl_retrans: u64,
    total_dl_acked: u64,
}

impl DohRxState {
    fn new(doh_cfg: &DohServerConfig) -> Self {
        let (init_rto_ms, min_rto_ms, max_rto_ms, min_fast_ms) =
            doh_cfg.effective_downlink_rto_bounds_ms();
        let init_fast_ms = ((init_rto_ms as f64) * 0.35)
            .round()
            .clamp(min_fast_ms as f64, (init_rto_ms / 2).max(min_fast_ms) as f64)
            as u64;
        Self {
            pending_frags: VecDeque::new(),
            pending_frags_created_at: None,
            prio_queue: VecDeque::new(),
            bulk_queue: VecDeque::new(),
            next_frag_id: 1,
            next_dl_seq: 1,
            highest_cum_ack: 0,
            highest_sacked_seq: 0,
            inflight_dl: BTreeMap::new(),
            recent_queries: HashMap::new(),
            recent_order: VecDeque::new(),
            dl_srtt_ms: init_rto_ms as f64,
            dl_rttvar_ms: (init_rto_ms as f64) * 0.5,
            dl_has_rtt: false,
            dl_min_rto_ms: min_rto_ms,
            dl_max_rto_ms: max_rto_ms,
            dl_min_fast_ms: min_fast_ms,
            current_dl_rto: Duration::from_millis(init_rto_ms),
            current_dl_fast_rto: Duration::from_millis(init_fast_ms),
            dropped_prio_overflow: 0,
            dropped_bulk_overflow: 0,
            dropped_codel_expired: 0,
            dropped_dl_arq_retries: 0,
            dropped_dl_window_evict: 0,
            dropped_dl_frags_ttl: 0,
            dropped_dl_oversize: 0,
            total_dl_sent: 0,
            total_dl_retrans: 0,
            total_dl_acked: 0,
        }
    }

    fn observe_dl_rtt_sample(&mut self, sample_ms: f64) {
        let sample = sample_ms.clamp(10.0, self.dl_max_rto_ms as f64);
        if !self.dl_has_rtt {
            self.dl_srtt_ms = sample;
            self.dl_rttvar_ms = sample * 0.5;
            self.dl_has_rtt = true;
        } else {
            let err = (sample - self.dl_srtt_ms).abs();
            self.dl_rttvar_ms = 0.75 * self.dl_rttvar_ms + 0.25 * err;
            self.dl_srtt_ms = 0.875 * self.dl_srtt_ms + 0.125 * sample;
        }
        let rto_ms = (self.dl_srtt_ms + 4.0 * self.dl_rttvar_ms.max(25.0))
            .round()
            .clamp(self.dl_min_rto_ms as f64, self.dl_max_rto_ms as f64)
            as u64;
        self.current_dl_rto = Duration::from_millis(rto_ms);
        let fast_ms = (self.dl_srtt_ms * 0.5 + 30.0)
            .round()
            .clamp(
                self.dl_min_fast_ms as f64,
                (rto_ms / 2).max(self.dl_min_fast_ms) as f64,
            ) as u64;
        self.current_dl_fast_rto = Duration::from_millis(fast_ms);
    }

    fn process_downlink_ack(&mut self, ack_seq: u32, sack_bitmap: u16) {
        let now = Instant::now();
        if ack_seq > self.highest_cum_ack {
            self.highest_cum_ack = ack_seq;
        }
        let cum = self.highest_cum_ack;
        let mut rtt_samples = Vec::new();
        if cum > 0 {
            for (&seq, frame) in self.inflight_dl.iter() {
                if seq <= cum && frame.retries == 0 {
                    rtt_samples.push(now.duration_since(frame.sent_at).as_millis() as f64);
                }
            }
            let before = self.inflight_dl.len();
            self.inflight_dl.retain(|&seq, _| seq > cum);
            self.total_dl_acked += before.saturating_sub(self.inflight_dl.len()) as u64;
        }
        for bit in 0..16u32 {
            if (sack_bitmap & (1u16 << bit)) != 0 {
                let sacked_seq = ack_seq.wrapping_add(1 + bit);
                if let Some(frame) = self.inflight_dl.remove(&sacked_seq) {
                    self.total_dl_acked += 1;
                    if frame.retries == 0 {
                        rtt_samples.push(now.duration_since(frame.sent_at).as_millis() as f64);
                    }
                }
                if sacked_seq > self.highest_sacked_seq {
                    self.highest_sacked_seq = sacked_seq;
                }
            }
        }
        for sample in rtt_samples {
            self.observe_dl_rtt_sample(sample);
        }
    }

    fn check_recent_query(&mut self, qname_hash: u64, ttl: Duration) -> Option<Option<Vec<u8>>> {
        let now = Instant::now();
        if let Some((ts, cached)) = self.recent_queries.get(&qname_hash) {
            if now.duration_since(*ts) <= ttl {
                return Some(cached.clone());
            }
        }
        None
    }

    fn record_recent_query(
        &mut self,
        qname_hash: u64,
        resp_raw: Option<Vec<u8>>,
        cache_max: usize,
    ) {
        let now = Instant::now();
        let cap = cache_max.max(32);
        while self.recent_order.len() >= cap {
            if let Some(old_key) = self.recent_order.pop_front() {
                self.recent_queries.remove(&old_key);
            }
        }
        self.recent_queries.insert(qname_hash, (now, resp_raw));
        self.recent_order.push_back(qname_hash);
    }
}

fn hash_qname(qname: &str) -> u64 {
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    qname.hash(&mut hasher);
    hasher.finish()
}

static LAST_TUN_DROP_LOG_MS: AtomicU64 = AtomicU64::new(0);
static LAST_UNKNOWN_UL_LOG_MS: AtomicU64 = AtomicU64::new(0);
static LAST_UNKNOWN_POLL_LOG_MS: AtomicU64 = AtomicU64::new(0);
static LAST_FRAG_STALL_LOG_MS: AtomicU64 = AtomicU64::new(0);

fn should_log_throttled(slot: &AtomicU64, interval_ms: u64) -> bool {
    let now_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64;
    let prev = slot.load(Ordering::Relaxed);
    now_ms.saturating_sub(prev) >= interval_ms
        && slot
            .compare_exchange(prev, now_ms, Ordering::Relaxed, Ordering::Relaxed)
            .is_ok()
}

fn warn_tun_tx_full(session_id: u32) {
    if should_log_throttled(&LAST_TUN_DROP_LOG_MS, 2_000) {
        warn!(
            "[DoH-DNS] TUN inbound channel full, dropping uplink packet for session {:08x}",
            session_id
        );
    }
}

async fn send_udp_resp(socket: &UdpSocket, resp: &[u8], remote_addr: SocketAddr, ctx: &str) {
    if let Err(e) = socket.send_to(resp, remote_addr).await {
        warn!(
            "[DoH-DNS] UDP send_to ({}) to {} failed ({}B): {:#}",
            ctx,
            remote_addr,
            resp.len(),
            anyhow::Error::from(e)
        );
    }
}

struct DohClientSession {
    rx_state: Mutex<DohRxState>,
    uplink_reassembler: std::sync::Mutex<DohReassemblyQueue>,
    cipher: Arc<AstpLiteCipher>,
    waiting_polls: AtomicUsize,
    data_notify: Arc<Notify>,
}

struct WaitingPollGuard<'a> {
    counter: &'a AtomicUsize,
}

impl<'a> Drop for WaitingPollGuard<'a> {
    fn drop(&mut self) {
        self.counter.fetch_sub(1, Ordering::AcqRel);
    }
}

fn create_doh_session(
    registry: &ClientRegistry,
    client_info: &ClientTransportInfo,
    doh_cfg: &DohServerConfig,
) -> Arc<DohClientSession> {
    let (tx_router, mut rx_router) = mpsc::channel::<Bytes>(CHANNEL_BUFFER_SIZE);
    registry.finalize_client(&client_info.assigned_ip, tx_router);
    let cipher = Arc::new(AstpLiteCipher::new(client_info.cipher.raw_key()));
    let session = Arc::new(DohClientSession {
        rx_state: Mutex::new(DohRxState::new(doh_cfg)),
        uplink_reassembler: std::sync::Mutex::new(DohReassemblyQueue::with_gap_timeout(
            doh_cfg.effective_uplink_reassembly_ttl(),
            doh_cfg.effective_uplink_gap_skip_timeout(),
        )),
        cipher,
        waiting_polls: AtomicUsize::new(0),
        data_notify: Arc::new(Notify::new()),
    });

    let weak_sess = Arc::downgrade(&session);
    let feeder_cfg = doh_cfg.clone();
    let feeder_sid = u32::from_be_bytes(client_info.nonce_prefix);
    tokio::spawn(async move {
        while let Some(first_pkt) = rx_router.recv().await {
            let Some(sess) = weak_sess.upgrade() else {
                break;
            };
            {
                let mut state = sess.rx_state.lock().await;
                let now = Instant::now();
                enqueue_classified_packet(&mut state, feeder_sid, first_pkt, now, &feeder_cfg);
                let mut drained = 1usize;
                while drained < 64 {
                    match rx_router.try_recv() {
                        Ok(pkt) => {
                            enqueue_classified_packet(&mut state, feeder_sid, pkt, now, &feeder_cfg);
                            drained += 1;
                        }
                        Err(_) => break,
                    }
                }
                prune_expired_bulk(&mut state, feeder_sid, now, feeder_cfg.effective_codel_max_sojourn());
            }
            sess.data_notify.notify_waiters();
        }
    });

    session
}

/// Returns true if the IP packet is latency-sensitive (ICMP ping/probe, DNS port 53, or small TCP SYN/ACK/control).
fn is_priority_packet(pkt: &[u8]) -> bool {
    if pkt.len() < 20 {
        return true;
    }
    let version = pkt[0] >> 4;
    if version == 4 {
        let ihl = ((pkt[0] & 0x0F) as usize) * 4;
        let proto = pkt[9];
        // ICMPv4
        if proto == 1 {
            return true;
        }
        // UDP DNS (src or dst port 53)
        if proto == 17 && pkt.len() >= ihl + 4 {
            let src_port = u16::from_be_bytes([pkt[ihl], pkt[ihl + 1]]);
            let dst_port = u16::from_be_bytes([pkt[ihl + 2], pkt[ihl + 3]]);
            if src_port == 53 || dst_port == 53 {
                return true;
            }
        }
        // Small TCP control packets (SYN, ACK, FIN, RST)
        if proto == 6 && pkt.len() <= 100 {
            return true;
        }
    } else if version == 6 && pkt.len() >= 40 {
        let next_hdr = pkt[6];
        // ICMPv6
        if next_hdr == 58 {
            return true;
        }
        if next_hdr == 17 && pkt.len() >= 44 {
            let src_port = u16::from_be_bytes([pkt[40], pkt[41]]);
            let dst_port = u16::from_be_bytes([pkt[42], pkt[43]]);
            if src_port == 53 || dst_port == 53 {
                return true;
            }
        }
        if next_hdr == 6 && pkt.len() <= 120 {
            return true;
        }
    }
    false
}

/// Clamps TCP MSS option on IPv4/IPv6 SYN / SYN-ACK packets so TCP segments fit cleanly inside single <=512B DoH DNS responses.
fn clamp_tcp_mss(pkt: &mut [u8], max_mss: u16) {
    if pkt.len() < 40 {
        return;
    }
    let version = pkt[0] >> 4;
    let tcp_start = if version == 4 {
        let ihl = ((pkt[0] & 0x0F) as usize) * 4;
        if ihl < 20 || pkt[9] != 6 {
            return;
        }
        let frag_off = u16::from_be_bytes([pkt[6], pkt[7]]) & 0x1FFF;
        if frag_off != 0 {
            return;
        }
        ihl
    } else if version == 6 {
        if pkt.len() < 60 || pkt[6] != 6 {
            return;
        }
        40
    } else {
        return;
    };

    if pkt.len() < tcp_start + 20 {
        return;
    }
    let flags = pkt[tcp_start + 13];
    // Only inspect SYN packets (SYN=0x02, not RST=0x04)
    if (flags & 0x02) == 0 || (flags & 0x04) != 0 {
        return;
    }
    let doff = ((pkt[tcp_start + 12] >> 4) as usize) * 4;
    if doff <= 20 || pkt.len() < tcp_start + doff {
        return;
    }

    let opts_end = tcp_start + doff;
    let mut idx = tcp_start + 20;
    let mut modified = false;

    while idx < opts_end {
        let kind = pkt[idx];
        if kind == 0 {
            break;
        }
        if kind == 1 {
            idx += 1;
            continue;
        }
        if idx + 1 >= opts_end {
            break;
        }
        let opt_len = pkt[idx + 1] as usize;
        if opt_len < 2 || idx + opt_len > opts_end {
            break;
        }
        if kind == 2 && opt_len == 4 {
            let old_mss = u16::from_be_bytes([pkt[idx + 2], pkt[idx + 3]]);
            if old_mss > max_mss {
                let new_bytes = max_mss.to_be_bytes();
                pkt[idx + 2] = new_bytes[0];
                pkt[idx + 3] = new_bytes[1];
                modified = true;
            }
            break;
        }
        idx += opt_len;
    }

    if !modified {
        return;
    }

    // Recompute TCP checksum
    pkt[tcp_start + 16] = 0;
    pkt[tcp_start + 17] = 0;
    let tcp_len = pkt.len() - tcp_start;
    let mut sum: u32 = 0;

    if version == 4 {
        for i in (12..20).step_by(2) {
            sum += u16::from_be_bytes([pkt[i], pkt[i + 1]]) as u32;
        }
        sum += 6u32;
        sum += tcp_len as u32;
    } else {
        for i in (8..40).step_by(2) {
            sum += u16::from_be_bytes([pkt[i], pkt[i + 1]]) as u32;
        }
        sum += 6u32;
        sum += tcp_len as u32;
    }

    let tcp_slice = &pkt[tcp_start..];
    let mut i = 0;
    while i + 1 < tcp_slice.len() {
        sum += u16::from_be_bytes([tcp_slice[i], tcp_slice[i + 1]]) as u32;
        i += 2;
    }
    if i < tcp_slice.len() {
        sum += (tcp_slice[i] as u32) << 8;
    }

    while (sum >> 16) != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    let csum = !(sum as u16);
    let csum_bytes = csum.to_be_bytes();
    pkt[tcp_start + 16] = csum_bytes[0];
    pkt[tcp_start + 17] = csum_bytes[1];
}

fn prune_expired_bulk(state: &mut DohRxState, session_id: u32, now: Instant, codel_max: Duration) {
    let mut dropped = 0u64;
    while let Some((_, ts)) = state.bulk_queue.front() {
        if now.duration_since(*ts) > codel_max {
            state.bulk_queue.pop_front();
            dropped += 1;
        } else {
            break;
        }
    }
    if dropped > 0 {
        state.dropped_codel_expired += dropped;
        warn!(
            "[DoH-DNS] Session {:08x} CoDel dropped {} expired downlink bulk packet(s) (sojourn > {:?}, total_codel_drops={})",
            session_id, dropped, codel_max, state.dropped_codel_expired
        );
    }
}

fn enqueue_classified_packet(
    state: &mut DohRxState,
    session_id: u32,
    raw_pkt: Bytes,
    now: Instant,
    doh_cfg: &DohServerConfig,
) {
    let mut vec = raw_pkt.to_vec();
    clamp_tcp_mss(&mut vec, doh_cfg.tcp_max_mss.max(64));
    let pkt = Bytes::from(vec);
    let max_prio = doh_cfg.max_prio_queue_len.max(16);
    let max_bulk = doh_cfg.max_bulk_queue_len.max(32);
    let codel_max = doh_cfg.effective_codel_max_sojourn();

    if is_priority_packet(&pkt) {
        if state.prio_queue.len() >= max_prio {
            state.prio_queue.pop_front();
            state.dropped_prio_overflow += 1;
            if state.dropped_prio_overflow == 1 || state.dropped_prio_overflow % 25 == 0 {
                warn!(
                    "[DoH-DNS] Session {:08x} downlink PRIO queue overflow (cap={}, total_prio_drops={})",
                    session_id, max_prio, state.dropped_prio_overflow
                );
            }
        }
        state.prio_queue.push_back((pkt, now));
    } else {
        prune_expired_bulk(state, session_id, now, codel_max);
        if state.bulk_queue.len() >= max_bulk {
            state.bulk_queue.pop_front();
            state.dropped_bulk_overflow += 1;
            if state.dropped_bulk_overflow == 1 || state.dropped_bulk_overflow % 50 == 0 {
                warn!(
                    "[DoH-DNS] Session {:08x} downlink BULK queue overflow (cap={}, total_bulk_drops={})",
                    session_id, max_bulk, state.dropped_bulk_overflow
                );
            }
        }
        state.bulk_queue.push_back((pkt, now));
    }
}

fn pop_next_packet(state: &mut DohRxState, session_id: u32, codel_max: Duration) -> Option<(Bytes, Instant, bool)> {
    let now = Instant::now();
    if let Some((pkt, ts)) = state.prio_queue.pop_front() {
        return Some((pkt, ts, true));
    }
    let mut dropped = 0u64;
    while let Some((pkt, ts)) = state.bulk_queue.pop_front() {
        if now.duration_since(ts) <= codel_max {
            if dropped > 0 {
                state.dropped_codel_expired += dropped;
                warn!(
                    "[DoH-DNS] Session {:08x} CoDel dropped {} expired downlink bulk packet(s) while popping (total_codel_drops={})",
                    session_id, dropped, state.dropped_codel_expired
                );
            }
            return Some((pkt, ts, false));
        }
        dropped += 1;
    }
    if dropped > 0 {
        state.dropped_codel_expired += dropped;
        warn!(
            "[DoH-DNS] Session {:08x} CoDel drained {} expired downlink bulk packet(s) (total_codel_drops={})",
            session_id, dropped, state.dropped_codel_expired
        );
    }
    None
}

#[allow(clippy::too_many_arguments)]
async fn pop_downlink_payload(
    session: &DohClientSession,
    _client_info: &ClientTransportInfo,
    session_id: u32,
    max_raw_bytes: usize,
    wait_timeout: Duration,
    qname_hash: Option<u64>,
    dl_ack: Option<(u32, u16)>,
    doh_cfg: &DohServerConfig,
) -> Option<Vec<u8>> {
    let lock_deadline = tokio::time::Instant::now() + doh_cfg.effective_rx_lock_timeout();
    let mut state = match tokio::time::timeout_at(lock_deadline, session.rx_state.lock()).await {
        Ok(guard) => guard,
        Err(e) => {
            warn!(
                "[DoH-DNS] Session {:08x} rx_state initial lock timed out: {:#}",
                session_id,
                anyhow::Error::from(e)
            );
            return None;
        }
    };

    if let Some((ack_seq, sack_bitmap)) = dl_ack {
        state.process_downlink_ack(ack_seq, sack_bitmap);
    }

    let recent_ttl = doh_cfg.effective_recent_dns_cache_ttl();
    let recent_cap = doh_cfg.recent_dns_cache_max;
    if let Some(qhash) = qname_hash {
        if let Some(cached_opt) = state.check_recent_query(qhash, recent_ttl) {
            if let Some(cached) = cached_opt {
                if cached.len() <= 4 + max_raw_bytes {
                    return Some(cached);
                }
                return None;
            }
            return None;
        }
    }

    let codel_max = doh_cfg.effective_codel_max_sojourn();
    prune_expired_bulk(&mut state, session_id, Instant::now(), codel_max);

    let max_wire_frame_len = 4 + max_raw_bytes;

    // 0. Check DownlinkArqWindow for frames needing fast SACK retransmission or adaptive RTO retransmission
    {
        let now = Instant::now();
        let highest_sacked = state.highest_sacked_seq;
        let base_rto = state.current_dl_rto;
        let max_rto = Duration::from_millis(state.dl_max_rto_ms);
        let fast_rto = state.current_dl_fast_rto;
        let max_retries = doh_cfg.downlink_max_retries.max(1);
        let mut expired_keys = Vec::new();
        let mut retransmit_raw = None;

        for (&seq, frame) in state.inflight_dl.iter_mut() {
            let elapsed = now.duration_since(frame.sent_at);
            let fast_nack = highest_sacked >= seq.saturating_add(3) && elapsed >= fast_rto;
            let shift = frame.retries.min(2) as u32;
            let eff_rto = base_rto.saturating_mul(1u32 << shift).min(max_rto);
            let rto_expired = elapsed >= eff_rto;

            if fast_nack || rto_expired {
                if frame.retries >= max_retries {
                    expired_keys.push(seq);
                } else if frame.raw_frame.len() <= max_wire_frame_len {
                    frame.sent_at = now;
                    frame.retries += 1;
                    state.total_dl_retrans += 1;
                    retransmit_raw = Some(frame.raw_frame.clone());
                    break;
                }
            }
        }

        if !expired_keys.is_empty() {
            let expired_cnt = expired_keys.len() as u64;
            state.dropped_dl_arq_retries += expired_cnt;
            warn!(
                "[DoH-DNS] Session {:08x} DOWNLINK ARQ DROPPED {} frame(s) {:?} after {} retries (rto={}ms, total_dl_arq_drops={})",
                session_id,
                expired_cnt,
                expired_keys,
                max_retries,
                base_rto.as_millis(),
                state.dropped_dl_arq_retries
            );
            for k in expired_keys {
                state.inflight_dl.remove(&k);
            }
        }

        if let Some(raw_frame) = retransmit_raw {
            if let Some(qhash) = qname_hash {
                state.record_recent_query(qhash, Some(raw_frame.clone()), recent_cap);
            }
            return Some(raw_frame);
        }
    }

    if !state.pending_frags.is_empty()
        && state
            .pending_frags_created_at
            .is_some_and(|t| Instant::now().duration_since(t) > codel_max)
    {
        let dropped = state.pending_frags.len() as u64;
        state.dropped_dl_frags_ttl += dropped;
        warn!(
            "[DoH-DNS] Session {:08x} cleared {} stalled downlink fragment(s) after {:?} CoDel TTL (total_frag_drops={})",
            session_id, dropped, codel_max, state.dropped_dl_frags_ttl
        );
        state.pending_frags.clear();
        state.pending_frags_created_at = None;
    }

    if state.pending_frags.is_empty()
        && state.prio_queue.is_empty()
        && state.bulk_queue.is_empty()
        && !wait_timeout.is_zero()
    {
        // Allow up to `max_waiting_polls` idle poll queries to sleep on data_notify without holding rx_state
        // so other polls carrying ACKs or new uplink data never contend on rx_state and burst pollers avoid hot spin.
        let prev_waiting = session.waiting_polls.fetch_add(1, Ordering::AcqRel);
        let _wait_guard = WaitingPollGuard {
            counter: &session.waiting_polls,
        };
        if prev_waiting < doh_cfg.max_waiting_polls.max(1) {
            let notified = session.data_notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            drop(state);

            tokio::select! {
                _ = &mut notified => {},
                _ = tokio::time::sleep(wait_timeout) => {},
            }

            let relock_deadline = tokio::time::Instant::now() + doh_cfg.effective_rx_lock_timeout();
            state = match tokio::time::timeout_at(relock_deadline, session.rx_state.lock()).await {
                Ok(guard) => guard,
                Err(e) => {
                    warn!(
                        "[DoH-DNS] Session {:08x} rx_state relock timed out: {:#}",
                        session_id,
                        anyhow::Error::from(e)
                    );
                    return None;
                }
            };
        }
    }

    if !state.pending_frags.is_empty()
        && state
            .pending_frags_created_at
            .is_some_and(|t| Instant::now().duration_since(t) > codel_max)
    {
        let dropped = state.pending_frags.len() as u64;
        state.dropped_dl_frags_ttl += dropped;
        warn!(
            "[DoH-DNS] Session {:08x} cleared {} stalled downlink fragment(s) post-wait after {:?} CoDel TTL (total_frag_drops={})",
            session_id, dropped, codel_max, state.dropped_dl_frags_ttl
        );
        state.pending_frags.clear();
        state.pending_frags_created_at = None;
    }

    // Evict oldest inflight frame if window is full so new traffic never deadlocks
    let max_inflight = doh_cfg.downlink_max_inflight.max(16);
    while state.inflight_dl.len() >= max_inflight {
        if let Some(&oldest_seq) = state.inflight_dl.keys().next() {
            state.inflight_dl.remove(&oldest_seq);
            state.dropped_dl_window_evict += 1;
            if state.dropped_dl_window_evict == 1 || state.dropped_dl_window_evict % 20 == 0 {
                warn!(
                    "[DoH-DNS] Session {:08x} DOWNLINK ARQ EVICTED oldest seq={} (window full max={}, total_evicts={})",
                    session_id, oldest_seq, max_inflight, state.dropped_dl_window_evict
                );
            }
        } else {
            break;
        }
    }

    let mut packet_buf: Vec<u8> = Vec::new();
    let _max_single_pkt = doh_cfg.max_single_downlink_pkt.max(128);
    let frag_cap = max_raw_bytes.saturating_sub(5).max(64);
    let frag_min = doh_cfg.downlink_frag_data_len.clamp(64, frag_cap);
    let frag_max = doh_cfg.downlink_max_frag_data_len.clamp(frag_min, frag_cap);
    let batch_max = doh_cfg.downlink_batch_max_packets.max(1);

    // 1. If there is a pending fragment of a large packet, send it if it fits within max_raw_bytes
    if let Some(front_frag) = state.pending_frags.front() {
        if front_frag.len() <= max_raw_bytes {
            packet_buf = state.pending_frags.pop_front().unwrap().to_vec();
            if state.pending_frags.is_empty() {
                state.pending_frags_created_at = None;
            }
        } else {
            if should_log_throttled(&LAST_FRAG_STALL_LOG_MS, 2_000) {
                warn!(
                    "[DoH-DNS] Session {:08x} pending downlink fragment ({}B) exceeds poll max_raw_bytes ({}B); waiting for larger resolver",
                    session_id,
                    front_frag.len(),
                    max_raw_bytes
                );
            }
            return None;
        }
    } else if let Some((first_pkt, _first_ts, _first_is_prio)) = pop_next_packet(&mut state, session_id, codel_max) {
        if first_pkt.len() > max_raw_bytes {
            // Split oversized packet into fragments fitting within `max_raw_bytes` with 0x01 header:
            // [0x01, pkt_id_be16, frag_idx: u8, total_frags: u8, data...]
            let mut frag_data_len = max_raw_bytes
                .saturating_sub(5)
                .clamp(frag_min, frag_max);
            let mut total_frags = (first_pkt.len() + frag_data_len - 1) / frag_data_len;
            if total_frags > 16 {
                let min_needed = (first_pkt.len() + 15) / 16;
                if min_needed <= frag_cap {
                    frag_data_len = min_needed;
                    total_frags = (first_pkt.len() + frag_data_len - 1) / frag_data_len;
                }
            }
            if total_frags > 16 {
                state.dropped_dl_oversize += 1;
                warn!(
                    "[DoH-DNS] Session {:08x} dropping unfragmentable downlink packet ({}B > 16 * {}B, max_raw_bytes={}, total_oversize_drops={})",
                    session_id,
                    first_pkt.len(),
                    frag_cap,
                    max_raw_bytes,
                    state.dropped_dl_oversize
                );
                return None;
            }
            let pkt_id = state.next_frag_id;
            state.next_frag_id = state.next_frag_id.wrapping_add(1);
            let now_frag = Instant::now();
            for idx in 0..total_frags {
                let start = idx * frag_data_len;
                let end = (start + frag_data_len).min(first_pkt.len());
                let mut fbuf = Vec::with_capacity(5 + (end - start));
                fbuf.push(0x01);
                fbuf.extend_from_slice(&pkt_id.to_be_bytes());
                fbuf.push(idx as u8);
                fbuf.push(total_frags as u8);
                fbuf.extend_from_slice(&first_pkt[start..end]);
                if idx == 0 {
                    packet_buf = fbuf;
                } else {
                    if state.pending_frags_created_at.is_none() {
                        state.pending_frags_created_at = Some(now_frag);
                    }
                    state.pending_frags.push_back(Bytes::from(fbuf));
                }
            }
        } else {
            // Packet fits inside `max_raw_bytes`: try batching additional packets that fit strictly within `max_raw_bytes`
            let mut packets: Vec<Bytes> = Vec::with_capacity(batch_max);
            let mut total_raw = first_pkt.len();
            packets.push(first_pkt);

            while packets.len() < batch_max {
                let Some((next_pkt, next_ts, next_is_prio)) = pop_next_packet(&mut state, session_id, codel_max) else {
                    break;
                };
                let needed = if packets.len() == 1 {
                    1 + 2 + total_raw + 2 + next_pkt.len()
                } else {
                    total_raw + 2 + next_pkt.len()
                };

                if next_pkt.len() <= max_raw_bytes && needed <= max_raw_bytes {
                    total_raw = needed;
                    packets.push(next_pkt);
                } else {
                    // Put back at the front preserving original CoDel timestamp so it expires properly and never loops!
                    if next_is_prio {
                        state.prio_queue.push_front((next_pkt, next_ts));
                    } else {
                        state.bulk_queue.push_front((next_pkt, next_ts));
                    }
                    break;
                }
            }

            if packets.len() == 1 {
                packet_buf = packets[0].to_vec();
            } else {
                packet_buf = Vec::with_capacity(total_raw);
                packet_buf.push(0x00); // Batch marker
                for pkt in &packets {
                    packet_buf.extend_from_slice(&(pkt.len() as u16).to_be_bytes());
                    packet_buf.extend_from_slice(pkt);
                }
            }
        }
    }

    if packet_buf.is_empty() {
        if let Some(qhash) = qname_hash {
            state.record_recent_query(qhash, None, recent_cap);
        }
        return None;
    }

    let seq = state.next_dl_seq & 0x7FFF_FFFF;
    state.next_dl_seq = (seq % 0x7FFF_FFFE) + 1;

    session
        .cipher
        .apply_keystream(seq, session_id, &mut packet_buf);

    prune_expired_bulk(&mut state, session_id, Instant::now(), codel_max);
    let more_data_pending = !state.pending_frags.is_empty()
        || !state.prio_queue.is_empty()
        || !state.bulk_queue.is_empty();
    let wire_seq = if more_data_pending {
        seq | 0x8000_0000
    } else {
        seq
    };

    let mut downlink_bytes = Vec::with_capacity(4 + packet_buf.len());
    downlink_bytes.extend_from_slice(&wire_seq.to_be_bytes());
    downlink_bytes.extend_from_slice(&packet_buf);

    state.total_dl_sent += 1;
    state.inflight_dl.insert(
        seq,
        InflightDownlinkFrame {
            raw_frame: downlink_bytes.clone(),
            sent_at: Instant::now(),
            retries: 0,
        },
    );
    if let Some(qhash) = qname_hash {
        state.record_recent_query(qhash, Some(downlink_bytes.clone()), recent_cap);
    }

    Some(downlink_bytes)
}

fn encode_downlink_txt(raw_frame: &[u8], want_raw: bool) -> Vec<u8> {
    if want_raw {
        let mut out = Vec::with_capacity(1 + raw_frame.len());
        out.push(RAW_TXT_FRAME_MAGIC);
        out.extend_from_slice(raw_frame);
        out
    } else {
        BASE64_STANDARD.encode(raw_frame).into_bytes()
    }
}

fn parse_poll_capabilities(cap_hex: Option<&str>, doh_cfg: &DohServerConfig) -> (bool, usize) {
    let default_dl = doh_cfg.max_single_downlink_pkt.max(128);
    let max_neg = doh_cfg.max_negotiated_downlink_raw.max(default_dl);
    let Some(token) = cap_hex else {
        return (false, default_dl);
    };
    if token.len() != 6 {
        return (false, default_dl);
    }
    let flags = u8::from_str_radix(&token[0..2], 16).unwrap_or(0);
    let max_dl = usize::from_str_radix(&token[2..6], 16).unwrap_or(default_dl);
    ((flags & 0x01) != 0, max_dl.clamp(128, max_neg))
}

/// Определяет основной внешний IPv4-адрес сервера через таблицу маршрутизации ядра (без отправки пакетов).
fn detect_primary_ipv4() -> Option<std::net::IpAddr> {
    let sock = std::net::UdpSocket::bind("0.0.0.0:0").ok()?;
    sock.connect("1.1.1.1:53").ok()?;
    let ip = sock.local_addr().ok()?.ip();
    if ip.is_unspecified() || ip.is_loopback() {
        None
    } else {
        Some(ip)
    }
}

pub async fn run_doh_dns_server(
    config: Arc<Config>,
    registry: Arc<ClientRegistry>,
    tun_tx: mpsc::Sender<Bytes>,
    auth_handler: ServerAuthHandler,
) -> Result<()> {
    let raw_bind = config.server.doh_bind_to.trim();
    let bind_to = if !raw_bind.contains(':') {
        format!("0.0.0.0:{}", raw_bind)
    } else {
        raw_bind.to_string()
    };
    let doh_cfg = Arc::new(config.doh_transport.clone());
    let domain_zone = doh_cfg
        .domain
        .trim_matches('.')
        .to_ascii_lowercase();
    let effective_hold = doh_cfg.effective_poll_hold_timeout();

    info!(
        "[DoH-DNS] Initializing authoritative UDP DNS server on {} for zone '*.{}' (Hold: {}ms, effective: {}ms)",
        bind_to,
        domain_zone,
        doh_cfg.poll_hold_timeout_ms,
        effective_hold.as_millis()
    );

    let socket = match UdpSocket::bind(&bind_to).await {
        Ok(s) => Arc::new(s),
        Err(e) => {
            let mut fallback_socket = None;
            if e.kind() == std::io::ErrorKind::AddrInUse && bind_to.starts_with("0.0.0.0:") {
                if let Some(port_str) = bind_to.strip_prefix("0.0.0.0:") {
                    if let Ok(port) = port_str.parse::<u16>() {
                        if let Some(primary_ip) = detect_primary_ipv4() {
                            let fallback_addr = SocketAddr::new(primary_ip, port);
                            match UdpSocket::bind(fallback_addr).await {
                                Ok(s) => {
                                    warn!(
                                        "[DoH-DNS] Could not bind wildcard {} ({}) — likely systemd-resolved occupying 127.0.0.53:{}. Automatically bound to primary interface {} instead.",
                                        bind_to, e, port, fallback_addr
                                    );
                                    fallback_socket = Some(Arc::new(s));
                                }
                                Err(fallback_err) => {
                                    warn!(
                                        "[DoH-DNS] Fallback bind to primary interface {} also failed: {:#}",
                                        fallback_addr,
                                        anyhow::Error::from(fallback_err)
                                    );
                                }
                            }
                        }
                    }
                }
            }

            match fallback_socket {
                Some(s) => s,
                None => {
                    return Err(anyhow::Error::new(e).context(format!(
                        "Failed to bind UDP {} for DoH DNS (hint: check if systemd-resolved/dnsmasq occupies port 53 via `ss -ulpn | grep :53`, or set `doh_bind_to = \"<SERVER_PUBLIC_IP>:53\"`)",
                        bind_to
                    )));
                }
            }
        }
    };

    let active_sessions: Arc<DashMap<u32, Arc<DohClientSession>>> = Arc::new(DashMap::new());
    let handshake_reassembler: Arc<Mutex<DohReassemblyQueue>> = Arc::new(Mutex::new(
        DohReassemblyQueue::new(doh_cfg.effective_handshake_reassembly_ttl()),
    ));
    let temp_handshake_responses: Arc<DashMap<u32, (String, Instant)>> = Arc::new(DashMap::new());
    let phase_handshake_responses: Arc<DashMap<(u32, u32), (String, Instant)>> =
        Arc::new(DashMap::new());
    let max_datagrams = doh_cfg.max_concurrent_datagrams.max(64);
    let datagram_sem = Arc::new(Semaphore::new(max_datagrams));

    // Background garbage collector for incomplete packets, handshake state, and expired sessions
    {
        let handshake_reassembler = handshake_reassembler.clone();
        let temp_responses = temp_handshake_responses.clone();
        let phase_responses = phase_handshake_responses.clone();
        let active_sessions_gc = active_sessions.clone();
        let gc_registry = registry.clone();
        let gc_interval = doh_cfg.effective_gc_interval();
        let hs_cache_ttl = doh_cfg.effective_handshake_cache_ttl();
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(gc_interval).await;
                handshake_reassembler.lock().await.cleanup();
                temp_responses.retain(|_, (_, created)| created.elapsed() < hs_cache_ttl);
                phase_responses.retain(|_, (_, created)| created.elapsed() < hs_cache_ttl);
                active_sessions_gc
                    .retain(|sid, _| gc_registry.get_by_prefix(&sid.to_be_bytes()).is_some());
                for entry in active_sessions_gc.iter() {
                    if let Ok(mut reasm) = entry.value().uplink_reassembler.lock() {
                        reasm.cleanup();
                    }
                }
            }
        });
    }

    // Periodic 5s diagnostic heartbeat for DoH/DNS-53 rollout visibility
    {
        let stats_sessions = active_sessions.clone();
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(Duration::from_secs(5)).await;
                if stats_sessions.is_empty() {
                    continue;
                }
                for entry in stats_sessions.iter() {
                    let sid = *entry.key();
                    let sess = entry.value();
                    if let Ok(st) = sess.rx_state.try_lock() {
                        let has_activity = st.total_dl_sent > 0
                            || !st.prio_queue.is_empty()
                            || !st.bulk_queue.is_empty()
                            || !st.inflight_dl.is_empty()
                            || st.dropped_codel_expired > 0
                            || st.dropped_dl_arq_retries > 0
                            || st.dropped_bulk_overflow > 0;
                        if has_activity {
                            info!(
                                "[DoH-DNS Stats sid={:08x}] dl_sent={} acked={} retrans={} inflight={} prio_q={} bulk_q={} frags={} cum_ack={} rto={}ms | drops(codel={} arq={} evict={} bulk_ovf={} prio_ovf={} frag_ttl={} oversize={})",
                                sid,
                                st.total_dl_sent,
                                st.total_dl_acked,
                                st.total_dl_retrans,
                                st.inflight_dl.len(),
                                st.prio_queue.len(),
                                st.bulk_queue.len(),
                                st.pending_frags.len(),
                                st.highest_cum_ack,
                                st.current_dl_rto.as_millis(),
                                st.dropped_codel_expired,
                                st.dropped_dl_arq_retries,
                                st.dropped_dl_window_evict,
                                st.dropped_bulk_overflow,
                                st.dropped_prio_overflow,
                                st.dropped_dl_frags_ttl,
                                st.dropped_dl_oversize,
                            );
                        }
                    }
                }
            }
        });
    }

    let mut buf = [0u8; 4096];
    let mut last_overload_log: Option<Instant> = None;

    loop {
        let (len, remote_addr) = match socket.recv_from(&mut buf).await {
            Ok(res) => res,
            Err(e) => {
                warn!("[DoH-DNS] recv_from error: {:#}", anyhow::Error::from(e));
                continue;
            }
        };

        let Ok(datagram_permit) = datagram_sem.clone().try_acquire_owned() else {
            let now = Instant::now();
            if last_overload_log
                .map(|t| now.duration_since(t) >= Duration::from_secs(5))
                .unwrap_or(true)
            {
                warn!(
                    "[DoH-DNS] Datagram concurrency limit ({}) reached, dropping incoming DNS query",
                    max_datagrams
                );
                last_overload_log = Some(now);
            }
            continue;
        };

        let raw_query = buf[..len].to_vec();
        let socket = socket.clone();
        let doh_cfg = doh_cfg.clone();
        let registry = registry.clone();
        let tun_tx = tun_tx.clone();
        let auth_handler = auth_handler.clone();
        let domain_zone = domain_zone.clone();
        let active_sessions = active_sessions.clone();
        let handshake_reassembler = handshake_reassembler.clone();
        let temp_handshake_responses = temp_handshake_responses.clone();
        let phase_handshake_responses = phase_handshake_responses.clone();

        tokio::spawn(async move {
            let _permit = datagram_permit;
            if let Err(e) = handle_dns_datagram(
                raw_query,
                remote_addr,
                socket,
                domain_zone,
                doh_cfg,
                registry,
                tun_tx,
                auth_handler,
                active_sessions,
                handshake_reassembler,
                temp_handshake_responses,
                phase_handshake_responses,
            )
            .await
            {
                warn!("[DoH-DNS] Error handling DNS query from {}: {:#}", remote_addr, e);
            }
        });
    }
}

#[allow(clippy::too_many_arguments)]
async fn handle_dns_datagram(
    raw_query: Vec<u8>,
    remote_addr: SocketAddr,
    socket: Arc<UdpSocket>,
    domain_zone: String,
    doh_cfg: Arc<DohServerConfig>,
    registry: Arc<ClientRegistry>,
    tun_tx: mpsc::Sender<Bytes>,
    auth_handler: ServerAuthHandler,
    active_sessions: Arc<DashMap<u32, Arc<DohClientSession>>>,
    handshake_reassembler: Arc<Mutex<DohReassemblyQueue>>,
    temp_handshake_responses: Arc<DashMap<u32, (String, Instant)>>,
    phase_handshake_responses: Arc<DashMap<(u32, u32), (String, Instant)>>,
) -> Result<()> {
    let parsed_q = match parse_dns_query(&raw_query) {
        Some(q) => q,
        None => return Ok(()),
    };

    // Validate domain zone suffix
    if !parsed_q.qname.ends_with(&domain_zone) {
        let resp = build_dns_txt_response(&raw_query, &parsed_q, None, 0);
        send_udp_resp(&socket, &resp, remote_addr, "wrong_zone").await;
        return Ok(());
    }

    let prefix = parsed_q
        .qname
        .trim_end_matches(&domain_zone)
        .trim_end_matches('.');

    // Respond to QNAME-minimization and zone-liveness probes (NS, SOA, A, or empty zone apex)
    // with proper authoritative NS/SOA records so recursive resolvers never mark the zone as lame.
    if parsed_q.qtype != anet_common::dns_proto::DNS_QTYPE_TXT || prefix.is_empty() {
        let resp =
            build_dns_zone_response(&raw_query, &parsed_q, &domain_zone, doh_cfg.zone_ttl_secs);
        send_udp_resp(&socket, &resp, remote_addr, "zone_probe").await;
        return Ok(());
    }

    // Case 0: Stateless Upload/Download MTU & Raw 8-bit TXT Probe
    // Format:
    //   pr.u.<nonce_hex>[.<pad_labels>...]         -> replies "OK:<nonce_hex>:<full_qname_len>"
    //   pr.d.<r|b>.<req_size>.<nonce_hex>          -> replies 8-bit Raw or Base64 probe payload
    if prefix.starts_with("pr.") {
        let parts: Vec<&str> = prefix.split('.').collect();
        if parts.len() >= 3 && parts[1] == "u" {
            if let Ok(nonce) = u32::from_str_radix(parts[2], 16) {
                let txt = format!("OK:{:08x}:{}", nonce, parsed_q.qname.len());
                let resp =
                    build_dns_txt_response(&raw_query, &parsed_q, Some(txt.as_bytes()), 0);
                send_udp_resp(&socket, &resp, remote_addr, "probe_ul").await;
                return Ok(());
            }
        } else if parts.len() == 5 && parts[1] == "d" {
            let mode = parts[2];
            if let (Ok(req_size_raw), Ok(nonce)) =
                (parts[3].parse::<usize>(), u32::from_str_radix(parts[4], 16))
            {
                let max_neg = doh_cfg.max_negotiated_downlink_raw.max(64);
                let req_size = req_size_raw.clamp(6, max_neg);
                let probe_payload = build_dl_probe_payload(nonce, req_size);
                if mode == "r" {
                    let mut raw_txt = Vec::with_capacity(1 + probe_payload.len());
                    raw_txt.push(RAW_TXT_FRAME_MAGIC);
                    raw_txt.extend_from_slice(&probe_payload);
                    let resp =
                        build_dns_txt_response(&raw_query, &parsed_q, Some(&raw_txt), 0);
                    send_udp_resp(&socket, &resp, remote_addr, "probe_dl_raw").await;
                    return Ok(());
                } else if mode == "b" {
                    let b64 = BASE64_STANDARD.encode(&probe_payload);
                    let resp =
                        build_dns_txt_response(&raw_query, &parsed_q, Some(b64.as_bytes()), 0);
                    send_udp_resp(&socket, &resp, remote_addr, "probe_dl_b64").await;
                    return Ok(());
                }
            }
        }
        let resp = build_dns_txt_response(&raw_query, &parsed_q, None, 0);
        send_udp_resp(&socket, &resp, remote_addr, "probe_unknown").await;
        return Ok(());
    }

    let qhash = hash_qname(&parsed_q.qname);

    // Case 1: Downlink Poll query
    // Formats:
    //   "poll.<sid_hex>.<dl_ack_hex>.<dl_sack_hex>.<nonce_hex>[.<cap_hex6>]"
    //   or legacy "poll.<sid_hex>.<nonce_hex>"
    if prefix.starts_with("poll.") {
        let parts: Vec<&str> = prefix.split('.').collect();
        if parts.len() >= 2 {
            let session_id = match u32::from_str_radix(parts[1], 16) {
                Ok(sid) => sid,
                Err(e) => {
                    warn!(
                        "[DoH-DNS] Invalid session_id in poll qname '{}' from {}: {:#}",
                        parsed_q.qname,
                        remote_addr,
                        anyhow::Error::from(e)
                    );
                    let resp = build_dns_txt_response(&raw_query, &parsed_q, None, 0);
                    send_udp_resp(&socket, &resp, remote_addr, "poll_bad_sid").await;
                    return Ok(());
                }
            };

            let dl_ack = if parts.len() >= 5 {
                let ack_seq = u32::from_str_radix(parts[2], 16).unwrap_or(0);
                let sack_bitmap = u16::from_str_radix(parts[3], 16).unwrap_or(0);
                Some((ack_seq, sack_bitmap))
            } else {
                None
            };

            let (want_raw, max_dl_raw) =
                parse_poll_capabilities(parts.get(5).copied(), &doh_cfg);

            let prefix_bytes = session_id.to_be_bytes();
            if let Some(client_info) = registry.get_by_prefix(&prefix_bytes) {
                client_info.last_activity.store(
                    std::time::SystemTime::now()
                        .duration_since(std::time::SystemTime::UNIX_EPOCH)
                        .unwrap_or_default()
                        .as_secs(),
                    Ordering::Relaxed,
                );

                let session = active_sessions
                    .entry(session_id)
                    .or_insert_with(|| create_doh_session(&registry, &client_info, &doh_cfg))
                    .value()
                    .clone();

                let effective_hold = doh_cfg.effective_poll_hold_timeout();
                if let Some(raw_frame) = pop_downlink_payload(
                    &session,
                    &client_info,
                    session_id,
                    max_dl_raw,
                    effective_hold,
                    Some(qhash),
                    dl_ack,
                    &doh_cfg,
                )
                .await
                {
                    let txt_payload = encode_downlink_txt(&raw_frame, want_raw);
                    let resp =
                        build_dns_txt_response(&raw_query, &parsed_q, Some(&txt_payload), 0);
                    send_udp_resp(&socket, &resp, remote_addr, "poll_data").await;
                    return Ok(());
                } else {
                    // When no downlink data is pending, return current Uplink ARQ cumulative ACK + NACKs
                    // so poll responses double as a continuous ACK channel for the client's UplinkArqState!
                    let (ul_cum_ack, ul_nacks) = {
                        let mut reasm = session
                            .uplink_reassembler
                            .lock()
                            .unwrap_or_else(|e| e.into_inner());
                        reasm.get_session_feedback(session_id)
                    };
                    let mut ack_txt = format!("OK:{:x}", ul_cum_ack);
                    for (nseq, nmask) in ul_nacks {
                        ack_txt.push_str(&format!(":{:x}:{:x}", nseq, nmask));
                    }
                    let resp =
                        build_dns_txt_response(&raw_query, &parsed_q, Some(ack_txt.as_bytes()), 0);
                    send_udp_resp(&socket, &resp, remote_addr, "poll_ack").await;
                    return Ok(());
                }
            } else if let Some(saved) = temp_handshake_responses.get(&session_id) {
                let resp =
                    build_dns_txt_response(&raw_query, &parsed_q, Some(saved.0.as_bytes()), 0);
                send_udp_resp(&socket, &resp, remote_addr, "poll_hs_cached").await;
                return Ok(());
            } else {
                if should_log_throttled(&LAST_UNKNOWN_POLL_LOG_MS, 2_000) {
                    warn!(
                        "[DoH-DNS] Poll for unknown/expired session {:08x} from {}",
                        session_id, remote_addr
                    );
                }
                let resp = build_dns_txt_response(&raw_query, &parsed_q, None, 0);
                send_udp_resp(&socket, &resp, remote_addr, "poll_unknown_sid").await;
                return Ok(());
            }
        }
    }

    // Case 2: Handshake query ("hs.<session_id_hex>.<chunk_idx>.<total_chunks>.<base32_chunk>")
    if prefix.starts_with("hs.") {
        let parts: Vec<&str> = prefix.splitn(5, '.').collect();
        if parts.len() == 5 {
            let temp_session_id = u32::from_str_radix(parts[1], 16).unwrap_or(0);
            let b32_str = base32::join_labels(parts[4]);

            if let Ok(chunk_raw) =
                base32::decode(&b32_str).or_else(|_| base32::decode_base36(&b32_str))
            {
                let parsed_hdr = anet_common::doh_chunking::DohChunkHeader::decode(&chunk_raw).ok();
                if let Some(hdr) = parsed_hdr {
                    if let Some(cached) =
                        phase_handshake_responses.get(&(temp_session_id, hdr.sequence))
                    {
                        let dns_resp = build_dns_txt_response(
                            &raw_query,
                            &parsed_q,
                            Some(cached.0.as_bytes()),
                            0,
                        );
                        send_udp_resp(&socket, &dns_resp, remote_addr, "hs_cached_phase").await;
                        return Ok(());
                    }
                }

                let (assembled_opt, already_completed) = {
                    let mut reasm = handshake_reassembler.lock().await;
                    let was_done = parsed_hdr
                        .map(|h| reasm.is_completed(temp_session_id, h.sequence))
                        .unwrap_or(false);
                    if !was_done {
                        if let Some(hdr) = parsed_hdr {
                            if hdr.sequence > 0
                                && hdr.chunk_index == 0
                                && !phase_handshake_responses
                                    .contains_key(&(temp_session_id, hdr.sequence))
                            {
                                temp_handshake_responses.remove(&temp_session_id);
                            }
                        }
                    }
                    let res = reasm.feed(&chunk_raw)?;
                    (res, was_done)
                };

                if let Some((_sid, seq, full_handshake)) = assembled_opt {
                    if let Some(cached) = phase_handshake_responses.get(&(temp_session_id, seq)) {
                        let dns_resp = build_dns_txt_response(
                            &raw_query,
                            &parsed_q,
                            Some(cached.0.as_bytes()),
                            0,
                        );
                        send_udp_resp(&socket, &dns_resp, remote_addr, "hs_cached_reasm").await;
                        return Ok(());
                    }

                    info!(
                        "[DoH-DNS] Handshake phase {} packet reassembled (sid={:08x}, len={} bytes, resolver={})",
                        seq,
                        temp_session_id,
                        full_handshake.len(),
                        remote_addr
                    );

                    let hs_addr = SocketAddr::from((
                        [
                            127,
                            254,
                            ((temp_session_id >> 16) & 0xFF) as u8,
                            ((temp_session_id >> 8) & 0xFF) as u8,
                        ],
                        (temp_session_id & 0xFFFF) as u16,
                    ));
                    let (response_opt, authenticated) = auth_handler
                        .process_handshake_packet(full_handshake, hs_addr, "doh")
                        .await?;

                    if let Some((client_info, _)) = authenticated {
                        let session_id = u32::from_be_bytes(client_info.nonce_prefix);
                        active_sessions
                            .entry(session_id)
                            .or_insert_with(|| create_doh_session(&registry, &client_info, &doh_cfg));
                    }

                    if let Some(resp) = response_opt {
                        let b64 = BASE64_STANDARD.encode(&resp);
                        let now = Instant::now();
                        phase_handshake_responses
                            .insert((temp_session_id, seq), (b64.clone(), now));
                        temp_handshake_responses.insert(temp_session_id, (b64.clone(), now));

                        let dns_resp = build_dns_txt_response(
                            &raw_query,
                            &parsed_q,
                            Some(b64.as_bytes()),
                            0,
                        );
                        send_udp_resp(&socket, &dns_resp, remote_addr, "hs_resp").await;
                        return Ok(());
                    }
                } else if already_completed {
                    if let Some(hdr) = parsed_hdr {
                        if hdr.chunk_index + 1 == hdr.total_chunks {
                            // Another hedged copy of the final handshake chunk is currently processing;
                            // wait briefly so this duplicate also returns the real Base64 handshake response instead of "ACK".
                            let wait_polls = doh_cfg.hs_dup_wait_polls.max(1);
                            let wait_step =
                                Duration::from_millis(doh_cfg.hs_dup_wait_step_ms.max(1));
                            for _ in 0..wait_polls {
                                if let Some(cached) =
                                    phase_handshake_responses.get(&(temp_session_id, hdr.sequence))
                                {
                                    let dns_resp = build_dns_txt_response(
                                        &raw_query,
                                        &parsed_q,
                                        Some(cached.0.as_bytes()),
                                        0,
                                    );
                                    send_udp_resp(&socket, &dns_resp, remote_addr, "hs_dup_wait").await;
                                    return Ok(());
                                }
                                tokio::time::sleep(wait_step).await;
                            }
                        }
                    }
                }

                let dns_resp = build_dns_txt_response(&raw_query, &parsed_q, Some(b"ACK"), 0);
                send_udp_resp(&socket, &dns_resp, remote_addr, "hs_ack").await;
                return Ok(());
            }
        }
    }

    // Case 3: Data Uplink chunk ("<base36_or_base32_chunk_labels>")
    // Evaluate both Base36 and Base32 decodings and pick the candidate whose session_id matches an active client in registry.
    let b32_str = base32::join_labels(prefix);
    let mut matched_uplink = None;
    for candidate_res in [
        base32::decode_base36(&b32_str),
        base32::decode(&b32_str),
    ] {
        if let Ok(raw) = candidate_res {
            if let Ok((hdr, _)) = anet_common::doh_chunking::DohChunkHeader::decode_with_len(&raw) {
                let prefix_bytes = hdr.session_id.to_be_bytes();
                if let Some(c_info) = registry.get_by_prefix(&prefix_bytes) {
                    matched_uplink = Some((raw, hdr, c_info));
                    break;
                }
            }
        }
    }

    if let Some((chunk_raw, hdr, client_info)) = matched_uplink {
        let session = active_sessions
            .entry(hdr.session_id)
            .or_insert_with(|| create_doh_session(&registry, &client_info, &doh_cfg))
            .value()
            .clone();

        let (assembled_opt, (ul_cum_ack, ul_nacks)) = {
            let mut reasm = session
                .uplink_reassembler
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            let res = reasm.feed(&chunk_raw)?;
            let fb = reasm.get_session_feedback(hdr.session_id);
            (res, fb)
        };

        let clamped_mss = doh_cfg.tcp_max_mss.max(64);
        if let Some((session_id, seq, full_payload)) = assembled_opt {
            client_info.last_activity.store(
                std::time::SystemTime::now()
                    .duration_since(std::time::SystemTime::UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_secs(),
                Ordering::Relaxed,
            );

            let mut decrypted = full_payload.to_vec();
            session.cipher.apply_keystream(seq, session_id, &mut decrypted);

            if decrypted.first() == Some(&0x00) {
                // Unpack batched uplink packets: [0x00, len_be16, pkt1, len_be16, pkt2, ...]
                let mut pos = 1;
                while pos + 2 <= decrypted.len() {
                    let pkt_len = u16::from_be_bytes([decrypted[pos], decrypted[pos + 1]]) as usize;
                    pos += 2;
                    if pos + pkt_len <= decrypted.len() {
                        let mut single_pkt = decrypted[pos..pos + pkt_len].to_vec();
                        clamp_tcp_mss(&mut single_pkt, clamped_mss);
                        if tun_tx.try_send(Bytes::from(single_pkt)).is_ok() {
                            registry.record_rx(&client_info, pkt_len, "doh");
                        } else {
                            warn_tun_tx_full(session_id);
                        }
                        pos += pkt_len;
                    } else {
                        warn!(
                            "[DoH-DNS] Session {:08x} malformed batched uplink packet (pos={}, pkt_len={}, decrypted_len={})",
                            session_id, pos, pkt_len, decrypted.len()
                        );
                        break;
                    }
                }
            } else if !decrypted.is_empty() {
                let packet_len = decrypted.len();
                clamp_tcp_mss(&mut decrypted, clamped_mss);
                if tun_tx.try_send(Bytes::from(decrypted)).is_ok() {
                    registry.record_rx(&client_info, packet_len, "doh");
                } else {
                    warn_tun_tx_full(session_id);
                }
            }
        }

        // Always return immediate Uplink ARQ cumulative ACK + selective chunk NACK mask ("OK:<ul_cum_ack>[:<seq>:<mask>]")
        // so UplinkArqState is never starved of ACKs during heavy downloads and UDP DNS responses stay tiny (~290B).
        let mut ack_txt = format!("OK:{:x}", ul_cum_ack);
        for (nseq, nmask) in ul_nacks {
            ack_txt.push_str(&format!(":{:x}:{:x}", nseq, nmask));
        }

        let resp = build_dns_txt_response(&raw_query, &parsed_q, Some(ack_txt.as_bytes()), 0);
        send_udp_resp(&socket, &resp, remote_addr, "uplink_ack").await;
        return Ok(());
    }

    if should_log_throttled(&LAST_UNKNOWN_UL_LOG_MS, 2_000) {
        warn!(
            "[DoH-DNS] Unmatched/unknown session uplink DNS query from {} (prefix='{}')",
            remote_addr, prefix
        );
    }
    let resp = build_dns_txt_response(&raw_query, &parsed_q, None, 0);
    send_udp_resp(&socket, &resp, remote_addr, "unknown_query").await;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_poll_capabilities_and_encode_downlink() {
        let cfg = DohServerConfig::default();
        assert_eq!(parse_poll_capabilities(None, &cfg), (false, cfg.max_single_downlink_pkt));
        assert_eq!(
            parse_poll_capabilities(Some("bad"), &cfg),
            (false, cfg.max_single_downlink_pkt)
        );
        assert_eq!(parse_poll_capabilities(Some("0103da"), &cfg), (true, 986));
        assert_eq!(parse_poll_capabilities(Some("000136"), &cfg), (false, 310));
        assert_eq!(
            parse_poll_capabilities(Some("01ffff"), &cfg),
            (true, cfg.max_negotiated_downlink_raw)
        );

        let raw = vec![0x80, 0x00, 0x00, 0x01, 0x00, 0xFF, 0x10];
        let wire_raw = encode_downlink_txt(&raw, true);
        assert_eq!(wire_raw[0], RAW_TXT_FRAME_MAGIC);
        assert_eq!(&wire_raw[1..], raw.as_slice());

        let wire_b64 = encode_downlink_txt(&raw, false);
        assert_ne!(wire_b64[0], RAW_TXT_FRAME_MAGIC);
        assert_eq!(BASE64_STANDARD.decode(&wire_b64).unwrap(), raw);
    }

    #[test]
    fn test_downlink_adaptive_rto_and_ack() {
        let cfg = DohServerConfig::default();
        let mut st = DohRxState::new(&cfg);
        assert_eq!(
            st.current_dl_rto,
            Duration::from_millis(cfg.downlink_arq_rto_initial_ms)
        );
        st.inflight_dl.insert(
            1,
            InflightDownlinkFrame {
                raw_frame: vec![1, 2, 3, 4],
                sent_at: Instant::now() - Duration::from_millis(120),
                retries: 0,
            },
        );
        st.inflight_dl.insert(
            2,
            InflightDownlinkFrame {
                raw_frame: vec![5, 6, 7, 8],
                sent_at: Instant::now() - Duration::from_millis(110),
                retries: 0,
            },
        );
        st.process_downlink_ack(1, 0);
        assert!(st.dl_has_rtt);
        assert!(!st.inflight_dl.contains_key(&1));
        assert!(st.inflight_dl.contains_key(&2));
        st.process_downlink_ack(1, 0x0001);
        assert!(!st.inflight_dl.contains_key(&2));
    }
}
