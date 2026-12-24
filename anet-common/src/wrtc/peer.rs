use crate::config::WrtcConfig;
use crate::consts::{
    TAG_UNTAGGED, VP8_ASTP_PREFIX_LEN, VP8_KEYFRAME_1080P_HEADER,
    WRTC_COLIBRI_CHANNEL_CAPACITY, WRTC_COLIBRI_WS_DRAIN_MAX_FRAMES,
    WRTC_COLIBRI_WS_PROBE_CHECK_INTERVAL_SECS,
    WRTC_COLIBRI_WS_PROBE_PING_DELAY_MS, WRTC_COLIBRI_WS_PROBE_TIMEOUT_SECS,
    WRTC_COLIBRI_WS_RECONNECT_GRACE_SECS,
    WRTC_COLIBRI_WS_TCP_KEEPALIVE_INTERVAL_SECS,
    WRTC_COLIBRI_WS_TCP_KEEPALIVE_TIME_SECS, WRTC_CONSTRAINTS_RETRY_ATTEMPTS,
    WRTC_CONSTRAINTS_RETRY_INTERVAL_MS, WRTC_DC_SEND_MAX_RETRIES, WRTC_DC_SEND_RETRY_DELAY_MS,
    WRTC_ICE_GATHER_POLL_ATTEMPTS,
    WRTC_ICE_GATHER_POLL_INTERVAL_MS, WRTC_INITIAL_FORCE_KEYFRAMES, WRTC_OPUS_CHANNELS,
    WRTC_OPUS_CLOCK_RATE, WRTC_OPUS_PAYLOAD_TYPE, WRTC_OPUS_SILENCE_FRAME,
    WRTC_OUTGOING_BULK_CHANNEL_CAPACITY, WRTC_P2P_CHANNEL_CAPACITY,
    WRTC_REASSERT_FORCE_KEYFRAMES, WRTC_TWCC_RECEIVER_INTERVAL_MS, WRTC_VIDEO_CHANNEL_CAPACITY,
    WRTC_VP8_CLOCK_RATE, WRTC_VP8_FALLBACK_PAYLOAD_TYPE,
    WRTC_VP8_PRIMARY_PAYLOAD_TYPE, WRTC_WS_BULK_CHANNEL_CAPACITY, WRTC_WS_CTRL_CHANNEL_CAPACITY,
};
use crate::http_help::BrowserProfile;
use crate::transport_trait::VpnStream;
use crate::wrtc::colibri::{
    is_valid_vp8_frame_header, ColibriClass, ColibriMessage, ReceiverVideoConstraints, WrtcBweMode,
    WrtcMessage, WrtcMode,
};
use crate::wrtc::jingle::{
    append_remote_audio_ssrc_to_sdp, append_remote_ssrcs_with_rtx_to_sdp,
    append_remote_video_ssrc_to_sdp, is_valid_jvb_candidate_ip, parse_sdp_answer,
    JingleAcceptNegotiation, JingleSession,
};
use crate::wrtc::providers::ProviderKind;
use crate::wrtc::stealth::generate_random_uuid_v4;
use crate::boring_tls::{get_default_tls_config, TlsClientConfig};
use crate::wrtc::turns_proxy::{spawn_turns_udp_proxy, TurnsProxyHandle};
use crate::wrtc::xmpp::XmppSession;
use crate::wrtc::xmpp_xml::XmppIceServer;
use anyhow::{anyhow, bail, Error as AnyhowError, Result as AnyhowResult};
use async_trait::async_trait;
use bytes::{BufMut, Bytes, BytesMut};
use futures::{SinkExt, StreamExt};
use http::Uri;
use log::{info, trace, warn};
use boring::asn1::Asn1Time;
use boring::bn::BigNum;
use boring::hash::MessageDigest;
use boring::nid::Nid;
use boring::pkey::PKey;
use boring::x509::{X509Builder, X509NameBuilder};
use rand::random;
use rtc::crypto::{self as rtc_crypto, SignatureScheme};
use rtc::interceptor::{
    Interceptor, ReceiverReportBuilder, Registry, SenderReportBuilder, Slot, StreamInfo,
    TaggedPacket, TwccReceiverBuilder,
};
use rtc::media_stream::MediaStreamTrack;
use rtc::peer_connection::certificate::RTCCertificate;
use rtc::peer_connection::configuration::interceptor_registry::{
    configure_rtcp_reports, configure_twcc_sender_only, register_default_interceptors,
};
use rtc::sansio::Protocol as SansioProtocol;
use rtc::shared::error::Error as RtcError;
use rustls::pki_types::CertificateDer;
use rtc::peer_connection::configuration::media_engine::{MediaEngine, MIME_TYPE_OPUS, MIME_TYPE_VP8};
use rtc::peer_connection::configuration::setting_engine::SettingEngineBuilder;
use rtc::peer_connection::configuration::{
    RTCConfigurationBuilder, RTCIceServer, RTCIceTransportPolicy,
};
use rtc::peer_connection::sdp::RTCSessionDescription;
use rtc::peer_connection::transport::RTCDtlsRole;
use rtc::rtp::{Header as RtpHeader, Packet as RtpPacket};
use rtc::rtp_transceiver::rtp_sender::{
    RTCPFeedback, RTCRtpCodec, RTCRtpCodecParameters, RTCRtpCodingParameters,
    RTCRtpEncodingParameters, RtpCodecKind,
};
use socket2::{SockRef, TcpKeepalive};
use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::io::{IoSliceMut, Result as IoResult};
use std::net::{IpAddr, SocketAddr, TcpListener, UdpSocket};
use std::pin::Pin;
use std::str::from_utf8;
use std::sync::atomic::{AtomicBool, AtomicU16, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex, OnceLock};
use std::task::{Context as TaskContext, Poll};
use std::thread::available_parallelism;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::net::TcpStream;
use tokio::runtime::Handle as TokioHandle;
use tokio::sync::mpsc::error::TrySendError;
use tokio::sync::{mpsc, Mutex, Notify};
use tokio::task::AbortHandle;
use tokio::time::{
    interval, sleep, sleep_until, timeout, Instant as TokioInstant, MissedTickBehavior,
};
use tokio_tungstenite::{client_async_with_config, tungstenite::Message as WsMessage};
use webrtc::data_channel::{DataChannel, DataChannelEvent, RTCDataChannelInit};
use webrtc::media_stream::track_local::static_rtp::TrackLocalStaticRTP;
use webrtc::media_stream::track_local::TrackLocal;
use webrtc::media_stream::track_remote::{TrackRemote, TrackRemoteEvent};
use webrtc::peer_connection::{
    PeerConnection, PeerConnectionBuilder, PeerConnectionEventHandler, RTCIceCandidateInit,
    RTCIceCandidateType, RTCPeerConnectionIceEvent, RTCPeerConnectionState,
};
use webrtc::runtime::{
    AsyncInterval, AsyncTcpListener, AsyncTcpStream, AsyncUdpSocket, JoinHandle as WrtcJoinHandle,
    RecvMeta, Runtime as WrtcRuntime, TokioRuntime, Transmit,
};

const _: () = assert!(rtc::turn::ANET_RTC_TURN_PATCHED);

static ICE_HOST_IP_CACHE: OnceLock<StdMutex<HashMap<String, Vec<IpAddr>>>> = OnceLock::new();

fn ice_ip_cache() -> &'static StdMutex<HashMap<String, Vec<IpAddr>>> {
    ICE_HOST_IP_CACHE.get_or_init(|| StdMutex::new(HashMap::new()))
}

/// Сохраняет предварительно разрешённые IP-адреса ICE/TURN/Colibri-WS хостов до подъёма TUN-маршрутов.
pub fn cache_resolved_ice_host(host: &str, ips: &[IpAddr]) {
    let key = host.trim().to_ascii_lowercase();
    if key.is_empty() || ips.is_empty() {
        return;
    }
    if let Ok(mut guard) = ice_ip_cache().lock() {
        guard.insert(key, ips.to_vec());
    }
}

/// Возвращает кэшированные IP-адреса хоста (или парсит IP-литерал напрямую).
pub fn get_cached_ice_ips(host: &str) -> Vec<IpAddr> {
    let key = host.trim().to_ascii_lowercase();
    if key.is_empty() {
        return Vec::new();
    }
    if let Ok(ip) = key.parse::<IpAddr>() {
        return vec![ip];
    }
    ice_ip_cache()
        .lock()
        .ok()
        .and_then(|g| g.get(&key).cloned())
        .unwrap_or_default()
}

/// Асинхронно предразрешает доменные имена STUN/TURN серверов с коротким таймаутом и сохраняет их в кэш.
pub async fn pre_resolve_ice_servers(servers: &mut [XmppIceServer]) {
    let mut missing_hosts: Vec<(String, u16)> = Vec::new();
    for s in servers.iter_mut() {
        if s.resolved_ips.is_empty() {
            let cached = get_cached_ice_ips(&s.host);
            if !cached.is_empty() {
                s.resolved_ips = cached;
            } else if !s.host.trim().is_empty()
                && !missing_hosts
                    .iter()
                    .any(|(h, _)| h.eq_ignore_ascii_case(&s.host))
            {
                missing_hosts.push((s.host.clone(), s.port.max(1)));
            }
        } else {
            cache_resolved_ice_host(&s.host, &s.resolved_ips);
        }
    }
    if missing_hosts.is_empty() {
        return;
    }
    let mut resolved_map: HashMap<String, Vec<IpAddr>> = HashMap::new();
    for (host, port) in missing_hosts {
        if let Ok(Ok(addrs)) = timeout(
            Duration::from_millis(800),
            tokio::net::lookup_host((host.as_str(), port)),
        )
        .await
        {
            let mut ips: Vec<IpAddr> = Vec::new();
            for addr in addrs {
                if !ips.contains(&addr.ip()) {
                    ips.push(addr.ip());
                }
            }
            if !ips.is_empty() {
                ips.sort_by_key(|ip| if ip.is_ipv4() { 0u8 } else { 1u8 });
                cache_resolved_ice_host(&host, &ips);
                resolved_map.insert(host.to_ascii_lowercase(), ips);
            }
        }
    }
    for s in servers.iter_mut() {
        if s.resolved_ips.is_empty() {
            if let Some(ips) = resolved_map.get(&s.host.trim().to_ascii_lowercase()) {
                s.resolved_ips = ips.clone();
            }
        }
    }
}

fn rewrite_ice_url_with_ip(url: &str, host: &str, ips: &[IpAddr]) -> Option<String> {
    let ip = ips.iter().find(|ip| ip.is_ipv4()).or_else(|| ips.first())?;
    if host.is_empty() || host.parse::<IpAddr>().is_ok() {
        return Some(url.to_string());
    }
    let ip_str = match ip {
        IpAddr::V4(v4) => v4.to_string(),
        IpAddr::V6(v6) => format!("[{v6}]"),
    };
    let colon_host = format!(":{host}:");
    if url.contains(&colon_host) {
        Some(url.replacen(&colon_host, &format!(":{ip_str}:"), 1))
    } else if let Some(pos) = url.find(host) {
        let mut out = String::with_capacity(url.len() + ip_str.len());
        out.push_str(&url[..pos]);
        out.push_str(&ip_str);
        out.push_str(&url[pos + host.len()..]);
        Some(out)
    } else {
        None
    }
}

#[derive(Debug)]
struct HybridAsyncUdpSocket {
    primary: Arc<dyn AsyncUdpSocket>,
    loopback: Option<Arc<dyn AsyncUdpSocket>>,
}

impl AsyncUdpSocket for HybridAsyncUdpSocket {
    fn local_addr(&self) -> IoResult<SocketAddr> {
        self.primary.local_addr()
    }

    fn poll_send(&self, cx: &mut TaskContext<'_>, transmit: &Transmit<'_>) -> Poll<IoResult<usize>> {
        if transmit.destination.ip().is_loopback() {
            if let Some(ref lo) = self.loopback {
                return match lo.poll_send(cx, transmit) {
                    Poll::Ready(Err(e)) => {
                        trace!(
                            "[WRTC UDP] Transient loopback send error to {} ignored to preserve TURN/ICE state: {e}",
                            transmit.destination
                        );
                        Poll::Ready(Ok(transmit.contents.len()))
                    }
                    other => other,
                };
            }
        }
        match self.primary.poll_send(cx, transmit) {
            Poll::Ready(Err(e)) => {
                trace!(
                    "[WRTC UDP] Transient UDP send error to {} ignored to preserve TURN allocation: {e}",
                    transmit.destination
                );
                Poll::Ready(Ok(transmit.contents.len()))
            }
            other => other,
        }
    }

    fn poll_recv(
        &self,
        cx: &mut TaskContext<'_>,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<IoResult<usize>> {
        if let Poll::Ready(res) = self.primary.poll_recv(cx, bufs, meta) {
            return Poll::Ready(res);
        }
        if let Some(ref lo) = self.loopback {
            if let Poll::Ready(res) = lo.poll_recv(cx, bufs, meta) {
                return Poll::Ready(res);
            }
        }
        Poll::Pending
    }

    fn max_gso_segments(&self) -> usize {
        1
    }

    fn max_gro_segments(&self) -> usize {
        self.primary.max_gro_segments()
    }
}

#[derive(Debug)]
struct TunedTokioRuntime {
    inner: TokioRuntime,
    udp_socket_buffer_size: usize,
}

impl WrtcRuntime for TunedTokioRuntime {
    fn spawn(&self, future: Pin<Box<dyn Future<Output = ()> + Send>>) -> Box<dyn WrtcJoinHandle> {
        self.inner.spawn(future)
    }

    fn spawn_reactor(
        &self,
        reactor_pool_size: usize,
        future: Pin<Box<dyn Future<Output = ()> + Send>>,
    ) -> Box<dyn WrtcJoinHandle> {
        self.inner.spawn_reactor(reactor_pool_size, future)
    }

    fn wrap_udp_socket(&self, sock: UdpSocket) -> IoResult<Arc<dyn AsyncUdpSocket>> {
        let sock_ref = SockRef::from(&sock);
        let _ = sock_ref.set_recv_buffer_size(self.udp_socket_buffer_size);
        let _ = sock_ref.set_send_buffer_size(self.udp_socket_buffer_size);
        if let (Ok(rcv), Ok(snd)) = (sock_ref.recv_buffer_size(), sock_ref.send_buffer_size()) {
            info!(
                "[WRTC UDP] Tuned WebRTC UDP socket buffers: SO_RCVBUF={} KiB, SO_SNDBUF={} KiB",
                rcv / 1024,
                snd / 1024
            );
        }
        let primary = self.inner.wrap_udp_socket(sock)?;
        let need_loopback = primary
            .local_addr()
            .map(|a| a.is_ipv4() && !a.ip().is_loopback())
            .unwrap_or(false);
        let loopback = if need_loopback {
            if let Ok(lo_std) = UdpSocket::bind("127.0.0.1:0") {
                let lo_ref = SockRef::from(&lo_std);
                let _ = lo_ref.set_recv_buffer_size(self.udp_socket_buffer_size);
                let _ = lo_ref.set_send_buffer_size(self.udp_socket_buffer_size);
                self.inner.wrap_udp_socket(lo_std).ok()
            } else {
                None
            }
        } else {
            None
        };
        Ok(Arc::new(HybridAsyncUdpSocket { primary, loopback }))
    }

    fn wrap_tcp_listener(&self, listener: TcpListener) -> IoResult<Arc<dyn AsyncTcpListener>> {
        self.inner.wrap_tcp_listener(listener)
    }

    fn connect_tcp<'a>(
        &'a self,
        remote_addr: SocketAddr,
    ) -> Pin<Box<dyn Future<Output = IoResult<Arc<dyn AsyncTcpStream>>> + Send + 'a>> {
        self.inner.connect_tcp(remote_addr)
    }

    fn resolve_host<'a>(
        &'a self,
        host: &'a str,
    ) -> Pin<Box<dyn Future<Output = IoResult<Vec<SocketAddr>>> + Send + 'a>> {
        let fut = self.inner.resolve_host(host);
        Box::pin(async move {
            let addrs = fut.await?;
            let ipv4_addrs: Vec<SocketAddr> =
                addrs.iter().copied().filter(|a| a.is_ipv4()).collect();
            if !ipv4_addrs.is_empty() {
                Ok(ipv4_addrs)
            } else {
                Ok(addrs)
            }
        })
    }

    fn now(&self) -> Instant {
        self.inner.now()
    }

    fn sleep(&self, duration: Duration) -> Pin<Box<dyn Future<Output = ()> + Send + 'static>> {
        self.inner.sleep(duration)
    }

    fn interval(&self, period: Duration) -> Box<dyn AsyncInterval> {
        self.inner.interval(period)
    }

    fn block_on(&self, future: Pin<Box<dyn Future<Output = ()> + '_>>) {
        self.inner.block_on(future)
    }

    fn yield_now(&self) -> Pin<Box<dyn Future<Output = ()> + Send + 'static>> {
        self.inner.yield_now()
    }

    fn name(&self) -> &'static str {
        self.inner.name()
    }
}

fn generate_random_ssrc() -> u32 {
    (random::<u32>() & 0x7FFFFFFF) | 0x1000
}

/// Корректный парсинг и отсечение VP8 Payload Descriptor (RFC 7741).
pub fn strip_vp8_payload_descriptor(payload: Bytes) -> Option<Bytes> {
    if payload.is_empty() {
        return None;
    }
    let mut offset = 1;
    let b0 = payload[0];
    let has_x = (b0 & 0x80) != 0;
    if has_x {
        if payload.len() <= offset {
            return None;
        }
        let b1 = payload[offset];
        offset += 1;
        let has_i = (b1 & 0x80) != 0;
        let has_l = (b1 & 0x40) != 0;
        let has_t = (b1 & 0x20) != 0;
        let has_k = (b1 & 0x10) != 0;
        if has_i {
            if payload.len() <= offset {
                return None;
            }
            let pic_id_b0 = payload[offset];
            offset += 1;
            if (pic_id_b0 & 0x80) != 0 {
                if payload.len() <= offset {
                    return None;
                }
                offset += 1;
            }
        }
        if has_l {
            if payload.len() <= offset {
                return None;
            }
            offset += 1;
        }
        if has_t || has_k {
            if payload.len() <= offset {
                return None;
            }
            offset += 1;
        }
    }
    if payload.len() < offset {
        return None;
    }
    Some(payload.slice(offset..))
}

/// Определяет локальный IPv4-адрес физического сетевого интерфейса до поднятия TUN,
/// чтобы сокет WebRTC не захватывал виртуальный IP `172.112.x.x` после включения маршрута `0.0.0.0/1`.
fn detect_physical_bind_addr(
    session_opt: Option<&JingleSession>,
    fallback_ip: &str,
    fallback_port: u16,
) -> String {
    let (target_ip, target_port) = session_opt
        .and_then(|s| {
            s.transport
                .candidates
                .iter()
                .find(|c| is_valid_jvb_candidate_ip(&c.ip))
                .map(|c| (c.ip.as_str(), c.port))
        })
        .unwrap_or((fallback_ip, fallback_port));

    if let Ok(sock) = UdpSocket::bind("0.0.0.0:0") {
        if sock.connect((target_ip, target_port.max(1))).is_ok() {
            if let Ok(local_addr) = sock.local_addr() {
                let ip = local_addr.ip();
                let ip_str = ip.to_string();
                if ip.is_ipv4()
                    && !ip.is_loopback()
                    && !ip.is_unspecified()
                    && !ip_str.starts_with("172.112.")
                {
                    info!(
                        "[WRTC Media] Pinned WebRTC UDP socket to physical interface IP: {ip_str}"
                    );
                    return format!("{ip_str}:0");
                }
            }
        }
    }
    "0.0.0.0:0".to_string()
}

/// Выделяет `count` уникальных локальных эфемерных UDP-портов на заданном адресе интерфейса (`ip:0`),
/// чтобы ICE-агент `webrtc-rs` создавал `count` независимых UDP-сокетов с различными исходными портами
/// для равномерного распределения по сетевым маршрутам.
fn allocate_distinct_udp_bind_addrs(bind_addr: &str, count: usize) -> Vec<String> {
    let target_count = count.clamp(1, 16);
    if target_count <= 1 {
        return vec![bind_addr.to_string()];
    }
    let mut held_sockets = Vec::with_capacity(target_count);
    let mut addrs = Vec::with_capacity(target_count);
    for _ in 0..target_count {
        if let Ok(sock) = UdpSocket::bind(bind_addr) {
            if let Ok(local_addr) = sock.local_addr() {
                addrs.push(local_addr.to_string());
                held_sockets.push(sock);
            }
        }
    }
    drop(held_sockets);
    if addrs.is_empty() {
        vec![bind_addr.to_string()]
    } else {
        addrs
    }
}

#[derive(Default)]
pub struct VideoDiagCounters {
    pub raw_video_rtp_rx: AtomicU64,
    pub valid_video_rx: AtomicU64,
    pub empty_keepalive_rx: AtomicU64,
    pub drop_desc: AtomicU64,
    pub drop_hdr: AtomicU64,
    pub drop_ssrc: AtomicU64,
    pub drop_chan_full: AtomicU64,
    pub video_tx_frames: AtomicU64,
    pub video_tx_errors: AtomicU64,
    pub video_tx_closed: AtomicBool,
    pub last_tx_err_log_ms: AtomicU64,
    pub last_raw_video_rx_ms: AtomicU64,
    pub last_video_rx_ssrc: AtomicU32,
    pub audio_rtp_rx: AtomicU64,
    pub last_audio_rx_ms: AtomicU64,
}

/// Классифицирует ошибку `track.write_rtp(...)`: возвращает `(is_channel_closed, compact_msg)`.
/// Для `SendError(SenderRtp(..., Packet { ... }))` отрезает полный `Debug`-дамп RTP-пакета.
fn classify_write_rtp_error(err: &str) -> (bool, String) {
    if err.contains("SendError(") || err.contains("channel closed") {
        let head = err
            .split(", Packet")
            .next()
            .unwrap_or(err)
            .chars()
            .take(96)
            .collect::<String>();
        let open = head.chars().filter(|&c| c == '(').count();
        let close = head.chars().filter(|&c| c == ')').count();
        let mut compact = head;
        for _ in 0..open.saturating_sub(close) {
            compact.push(')');
        }
        (true, compact)
    } else {
        (false, err.chars().take(160).collect())
    }
}

/// Rate-limit (раз в 5 с) для временных ошибок `write_rtp`.
fn should_log_video_tx_err(diag: &VideoDiagCounters, now_ms: u64) -> bool {
    let prev = diag.last_tx_err_log_ms.load(Ordering::Relaxed);
    now_ms.saturating_sub(prev) >= 5_000
        && diag
            .last_tx_err_log_ms
            .compare_exchange(prev, now_ms, Ordering::Relaxed, Ordering::Relaxed)
            .is_ok()
}

/// Фиксирует смерть канала `SenderRtp` ровно один раз: гасит `is_connected`,
/// записывает `disconnected_at_ms` и, если нет активного Colibri-WS, переводит пир в `is_failed`.
/// Возвращает `true`, если именно этот вызов перевёл `video_tx_closed` из `false` в `true`.
#[allow(clippy::too_many_arguments)]
fn mark_video_tx_closed(
    diag: &VideoDiagCounters,
    is_connected: &AtomicBool,
    disconnected_at_ms: &AtomicU64,
    has_ws: &AtomicBool,
    is_failed: &AtomicBool,
    failed_notify: &Notify,
    ws_only_no_sctp: bool,
    now_ms: u64,
) -> bool {
    if diag.video_tx_closed.swap(true, Ordering::AcqRel) {
        return false;
    }
    is_connected.store(false, Ordering::SeqCst);
    let _ = disconnected_at_ms.compare_exchange(0, now_ms.max(1), Ordering::SeqCst, Ordering::SeqCst);
    if !has_ws.load(Ordering::SeqCst) && !ws_only_no_sctp {
        is_failed.store(true, Ordering::SeqCst);
        failed_notify.notify_waiters();
        failed_notify.notify_one();
    }
    true
}

pub struct JvbControlState {
    pub start_instant: Instant,
    pub local_endpoint_id: String,
    pub last_forwarded_sources_ms: AtomicU64,
    pub any_remote_video_forwarded: AtomicBool,
    pub forwarded_sources: StdMutex<Vec<String>>,
    pub jvb_estimated_dl_bps: AtomicU64,
    pub last_jvb_bwe_ms: AtomicU64,
    pub sender_ideal_height: AtomicU32,
    pub last_bwe_log_ms: AtomicU64,
}

impl JvbControlState {
    pub fn new(start_instant: Instant, local_endpoint_id: String) -> Self {
        Self {
            start_instant,
            local_endpoint_id,
            last_forwarded_sources_ms: AtomicU64::new(0),
            any_remote_video_forwarded: AtomicBool::new(false),
            forwarded_sources: StdMutex::new(Vec::new()),
            jvb_estimated_dl_bps: AtomicU64::new(0),
            last_jvb_bwe_ms: AtomicU64::new(0),
            sender_ideal_height: AtomicU32::new(u32::MAX),
            last_bwe_log_ms: AtomicU64::new(0),
        }
    }
}

fn build_video_rtcp_feedback(bwe_mode: WrtcBweMode) -> Vec<RTCPFeedback> {
    if bwe_mode == WrtcBweMode::Off {
        return Vec::new();
    }
    // Без полноценного RFC 4588 RTX (rtx_ssrc + деинкапсуляции OSN в on_track)
    // generic `nack` вызывает повторную отправку пакетов с исходным SRTP index
    // и спам `srtp ...: duplicated` (3–7× на пакет). Оставляем только PLI/FIR + BWE.
    let mut fb = vec![
        RTCPFeedback {
            typ: "nack".to_owned(),
            parameter: "pli".to_owned(),
        },
        RTCPFeedback {
            typ: "ccm".to_owned(),
            parameter: "fir".to_owned(),
        },
    ];
    match bwe_mode {
        WrtcBweMode::Twcc => fb.push(RTCPFeedback {
            typ: "transport-cc".to_owned(),
            parameter: String::new(),
        }),
        WrtcBweMode::RtcpOnly => fb.push(RTCPFeedback {
            typ: "goog-remb".to_owned(),
            parameter: String::new(),
        }),
        WrtcBweMode::Off => {}
    }
    fb
}

fn build_audio_rtcp_feedback(bwe_mode: WrtcBweMode) -> Vec<RTCPFeedback> {
    match bwe_mode {
        WrtcBweMode::Twcc => vec![RTCPFeedback {
            typ: "transport-cc".to_owned(),
            parameter: String::new(),
        }],
        WrtcBweMode::Off | WrtcBweMode::RtcpOnly => Vec::new(),
    }
}

fn handle_jvb_control_message(jvb_ctrl: &JvbControlState, source: &str, text: &str) {
    let trimmed = text.trim();
    if trimmed.is_empty() || trimmed.contains(r#""EndpointStats""#) {
        return;
    }

    let now_ms = (jvb_ctrl.start_instant.elapsed().as_millis() as u64).max(1);
    if let Ok(val) = serde_json::from_str::<serde_json::Value>(trimmed) {
        let colibri_class = val
            .get("colibriClass")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        match colibri_class {
            "ForwardedSources" => {
                if let Some(arr) = val.get("forwardedSources").and_then(|v| v.as_array()) {
                    let remote_sources: Vec<String> = arr
                        .iter()
                        .filter_map(|v| v.as_str())
                        .map(|s| s.trim().to_string())
                        .filter(|s| !s.is_empty())
                        .filter(|s| {
                            if jvb_ctrl.local_endpoint_id.is_empty() {
                                true
                            } else {
                                let base = s.strip_suffix("-v0").unwrap_or(s.as_str());
                                base != jvb_ctrl.local_endpoint_id
                            }
                        })
                        .collect();
                    jvb_ctrl
                        .last_forwarded_sources_ms
                        .store(now_ms, Ordering::Relaxed);
                    jvb_ctrl
                        .any_remote_video_forwarded
                        .store(!remote_sources.is_empty(), Ordering::Relaxed);
                    let changed = if let Ok(mut guard) = jvb_ctrl.forwarded_sources.lock() {
                        if *guard != remote_sources {
                            *guard = remote_sources.clone();
                            true
                        } else {
                            false
                        }
                    } else {
                        true
                    };
                    if changed {
                        info!("[{source}] ForwardedSources updated: {:?}", remote_sources);
                    }
                    return;
                }
            }
            "ConnectionStats" => {
                if let Some(bps) = val
                    .get("estimatedDownlinkBandwidth")
                    .and_then(|v| {
                        v.as_u64()
                            .or_else(|| v.as_f64().map(|f| f.max(0.0) as u64))
                    })
                {
                    if bps > 0 {
                        jvb_ctrl
                            .jvb_estimated_dl_bps
                            .store(bps, Ordering::Relaxed);
                        jvb_ctrl.last_jvb_bwe_ms.store(now_ms, Ordering::Relaxed);
                    }
                    let prev_log = jvb_ctrl.last_bwe_log_ms.load(Ordering::Relaxed);
                    if now_ms.saturating_sub(prev_log) >= 10_000
                        && jvb_ctrl
                            .last_bwe_log_ms
                            .compare_exchange(prev_log, now_ms, Ordering::Relaxed, Ordering::Relaxed)
                            .is_ok()
                    {
                        info!(
                            "[{source}] ConnectionStats estimatedDownlinkBandwidth={} kbps",
                            bps / 1000
                        );
                    }
                    return;
                }
            }
            "SenderVideoConstraints" | "SenderSourceConstraints" => {
                let target_h = val
                    .get("idealHeight")
                    .or_else(|| val.get("maxHeight"))
                    .and_then(|v| v.as_u64())
                    .or_else(|| {
                        val.get("constraints")
                            .and_then(|v| v.as_array())
                            .and_then(|arr| {
                                arr.iter()
                                    .filter_map(|item| {
                                        item.get("idealHeight")
                                            .or_else(|| item.get("maxHeight"))
                                            .and_then(|h| h.as_u64())
                                    })
                                    .max()
                            })
                    });
                if let Some(h) = target_h {
                    jvb_ctrl
                        .sender_ideal_height
                        .store(h.min(u32::MAX as u64) as u32, Ordering::Relaxed);
                }
            }
            _ => {
                if let Some(bps) = val
                    .get("estimatedDownlinkBandwidth")
                    .and_then(|v| {
                        v.as_u64()
                            .or_else(|| v.as_f64().map(|f| f.max(0.0) as u64))
                    })
                    .filter(|&b| b > 0)
                {
                    jvb_ctrl
                        .jvb_estimated_dl_bps
                        .store(bps, Ordering::Relaxed);
                    jvb_ctrl.last_jvb_bwe_ms.store(now_ms, Ordering::Relaxed);
                }
            }
        }
    }

    if trimmed.len() <= 512 {
        info!("[{source}]: {trimmed}");
    } else {
        let mut end = 512;
        while end > 0 && !trimmed.is_char_boundary(end) {
            end -= 1;
        }
        info!("[{source}]: {}...(truncated, {}B)", &trimmed[..end], trimmed.len());
    }
}

struct PeerEvents {
    connected_tx: mpsc::Sender<()>,
    is_connected: Arc<AtomicBool>,
    is_failed: Arc<AtomicBool>,
    has_ws: Arc<AtomicBool>,
    mode: WrtcMode,
    ws_only_no_sctp: bool,
    disconnected_at_ms: Arc<AtomicU64>,
    start_instant: Instant,
    failed_notify: Arc<Notify>,
    dc_is_open: Arc<AtomicBool>,
    dc_open_notify: Arc<Notify>,
    incoming_tx: mpsc::Sender<ColibriMessage>,
    remote_dc: Arc<Mutex<Option<Arc<dyn DataChannel>>>>,
    video_incoming_tx: mpsc::Sender<Bytes>,
    expected_peer_video_ssrc: Arc<AtomicU32>,
    first_video_rx: Arc<AtomicBool>,
    last_video_rx_ms: Arc<AtomicU64>,
    video_diag: Arc<VideoDiagCounters>,
    jvb_ctrl: Arc<JvbControlState>,
    local_video_ssrc: u32,
    bg_tasks: Arc<StdMutex<Vec<AbortHandle>>>,
    xmpp_endpoints: Arc<StdMutex<HashSet<String>>>,
}

#[async_trait]
impl PeerConnectionEventHandler for PeerEvents {
    async fn on_connection_state_change(&self, state: RTCPeerConnectionState) {
        info!("[WRTC Media] WebRTC PeerConnection state: {state:?}");
        if state == RTCPeerConnectionState::Connected {
            self.is_connected.store(true, Ordering::SeqCst);
            self.disconnected_at_ms.store(0, Ordering::SeqCst);
            let _ = self.connected_tx.try_send(());
        } else if state == RTCPeerConnectionState::Disconnected
            || state == RTCPeerConnectionState::Failed
            || state == RTCPeerConnectionState::Closed
        {
            self.is_connected.store(false, Ordering::SeqCst);
            if state == RTCPeerConnectionState::Disconnected {
                let now_ms = (self.start_instant.elapsed().as_millis() as u64).max(1);
                let _ = self.disconnected_at_ms.compare_exchange(
                    0,
                    now_ms,
                    Ordering::SeqCst,
                    Ordering::SeqCst,
                );
            }
            if state == RTCPeerConnectionState::Closed {
                self.is_failed.store(true, Ordering::SeqCst);
                self.failed_notify.notify_waiters();
                self.failed_notify.notify_one();
            } else if state == RTCPeerConnectionState::Failed {
                if self.has_ws.load(Ordering::SeqCst) || self.ws_only_no_sctp {
                    warn!(
                        "[WRTC Media] UDP PeerConnection entered Failed state, but WebSocket transport is active (mode={:?}, has_ws={}). Continuing without tearing session.",
                        self.mode,
                        self.has_ws.load(Ordering::SeqCst)
                    );
                } else {
                    self.is_failed.store(true, Ordering::SeqCst);
                    self.failed_notify.notify_waiters();
                    self.failed_notify.notify_one();
                }
            }
        }
    }

    async fn on_track(&self, track: Arc<dyn TrackRemote>) {
        let kind = track.kind().await;
        info!("[WRTC Media] Inbound remote track: kind={kind:?}");
        if kind == RtpCodecKind::Video {
            let in_tx = self.video_incoming_tx.clone();
            let expected_ssrc = self.expected_peer_video_ssrc.clone();
            let first_rx = self.first_video_rx.clone();
            let last_rx_ms = self.last_video_rx_ms.clone();
            let diag = self.video_diag.clone();
            let start_inst = self.start_instant;
            let local_v_ssrc = self.local_video_ssrc;
            let t = tokio::spawn(async move {
                while let Some(event) = track.poll().await {
                    match event {
                        TrackRemoteEvent::OnRtpPacket(pkt) => {
                            if pkt.header.ssrc == local_v_ssrc {
                                continue;
                            }

                            let now_ms = (start_inst.elapsed().as_millis() as u64).max(1);
                            diag.raw_video_rtp_rx.fetch_add(1, Ordering::Relaxed);
                            diag.last_raw_video_rx_ms.store(now_ms, Ordering::Relaxed);
                            diag.last_video_rx_ssrc.store(pkt.header.ssrc, Ordering::Relaxed);

                            let raw_payload = pkt.payload;
                            if raw_payload.is_empty() {
                                continue;
                            }

                            if let Some(mut data) = strip_vp8_payload_descriptor(raw_payload) {
                                if !is_valid_vp8_frame_header(&data) {
                                    diag.drop_hdr.fetch_add(1, Ordering::Relaxed);
                                    continue;
                                }

                                data = data.slice(VP8_KEYFRAME_1080P_HEADER.len()..);

                                let exp = expected_ssrc.load(Ordering::Relaxed);
                                if exp != 0 && pkt.header.ssrc != exp {
                                    // Не перепривязываем закреплённый beacon/Jingle SSRC сервера на чужого пира:
                                    // иначе пакеты другого anet-клиента сбрасывают last_rx_ms и скрывают video-rx-stall.
                                    diag.drop_ssrc.fetch_add(1, Ordering::Relaxed);
                                    continue;
                                }

                                last_rx_ms.store(now_ms, Ordering::Relaxed);
                                if data.is_empty() {
                                    diag.empty_keepalive_rx.fetch_add(1, Ordering::Relaxed);
                                    continue;
                                }
                                diag.valid_video_rx.fetch_add(1, Ordering::Relaxed);
                                if first_rx.swap(false, Ordering::Relaxed) {
                                    info!(
                                        "[WRTC Media Video IN] First video frame received (SSRC: {}, len: {} bytes)",
                                        pkt.header.ssrc, data.len()
                                    );
                                }
                                if in_tx.try_send(data).is_err() {
                                    diag.drop_chan_full.fetch_add(1, Ordering::Relaxed);
                                }
                            } else {
                                diag.drop_desc.fetch_add(1, Ordering::Relaxed);
                            }
                        }
                        TrackRemoteEvent::OnEnded => {
                            info!("[WRTC Media] Remote video track ended");
                            break;
                        }
                        _ => {}
                    }
                }
            });
            if let Ok(mut guard) = self.bg_tasks.lock() {
                guard.push(t.abort_handle());
            }
        } else if kind == RtpCodecKind::Audio {
            let diag = self.video_diag.clone();
            let start_inst = self.start_instant;
            let t = tokio::spawn(async move {
                while let Some(event) = track.poll().await {
                    match event {
                        TrackRemoteEvent::OnRtpPacket(_) => {
                            let now_ms = (start_inst.elapsed().as_millis() as u64).max(1);
                            diag.audio_rtp_rx.fetch_add(1, Ordering::Relaxed);
                            diag.last_audio_rx_ms.store(now_ms, Ordering::Relaxed);
                        }
                        TrackRemoteEvent::OnEnded => {
                            info!("[WRTC Media] Remote audio track ended");
                            break;
                        }
                        _ => {}
                    }
                }
            });
            if let Ok(mut guard) = self.bg_tasks.lock() {
                guard.push(t.abort_handle());
            }
        }
    }

    async fn on_data_channel(&self, data_channel: Arc<dyn DataChannel>) {
        if self.ws_only_no_sctp {
            return;
        }
        let label = data_channel.label().await.unwrap_or_default();
        let proto = data_channel.protocol().await.unwrap_or_default();
        info!(
            "[WRTC DataChannel] Inbound DataChannel negotiated by JVB/peer: label='{label}', protocol='{proto}'"
        );
        *self.remote_dc.lock().await = Some(Arc::clone(&data_channel));
        self.dc_is_open.store(true, Ordering::SeqCst);
        self.dc_open_notify.notify_waiters();

        let in_tx = self.incoming_tx.clone();
        let dc_is_open_c = self.dc_is_open.clone();
        let dc_poll = Arc::clone(&data_channel);
        let xmpp_eps_dc = self.xmpp_endpoints.clone();
        let jvb_ctrl_dc = self.jvb_ctrl.clone();

        let t = tokio::spawn(async move {
            while let Some(event) = dc_poll.poll().await {
                match event {
                    DataChannelEvent::OnOpen => {
                        info!("[WRTC DataChannel] Inbound DataChannel state is OPEN!");
                        dc_is_open_c.store(true, Ordering::SeqCst);
                    }
                    DataChannelEvent::OnClose => {
                        info!("[WRTC DataChannel] Inbound DataChannel closed.");
                        dc_is_open_c.store(false, Ordering::SeqCst);
                        break;
                    }
                    DataChannelEvent::OnMessage(msg) => {
                        if let Ok(c_msg) = serde_json::from_slice::<ColibriMessage>(&msg.data) {
                            if c_msg.colibri_class == ColibriClass::EndpointMessage {
                                if let Some(ref sender) = c_msg.from {
                                    if let Ok(mut set) = xmpp_eps_dc.lock() {
                                        set.remove(sender);
                                    }
                                }
                                if let Err(TrySendError::Full(_)) = in_tx.try_send(c_msg) {
                                    warn!("[WRTC DataChannel] incoming_tx full, dropping EndpointMessage");
                                }
                            } else if let Ok(text) = from_utf8(&msg.data) {
                                handle_jvb_control_message(&jvb_ctrl_dc, "JVB DC IN", text);
                            }
                        } else if let Ok(text) = from_utf8(&msg.data) {
                            handle_jvb_control_message(&jvb_ctrl_dc, "JVB DC IN", text);
                        }
                    }
                    _ => {}
                }
            }
        });
        if let Ok(mut guard) = self.bg_tasks.lock() {
            guard.push(t.abort_handle());
        }
    }
}

struct P2pEvents {
    is_open: Arc<AtomicBool>,
    is_connected: Arc<AtomicBool>,
    is_failed: Arc<AtomicBool>,
    disconnected_at_ms: Arc<AtomicU64>,
    start_instant: Instant,
    relay_only: bool,
    candidate_tx: mpsc::UnboundedSender<String>,
}

#[async_trait]
impl PeerConnectionEventHandler for P2pEvents {
    async fn on_ice_candidate(&self, event: RTCPeerConnectionIceEvent) {
        if self.relay_only && event.candidate.typ != RTCIceCandidateType::Relay {
            return;
        }
        let addr = &event.candidate.address;
        if addr.is_empty()
            || addr.starts_with("127.")
            || addr.starts_with("172.112.")
            || addr == "::1"
        {
            return;
        }
        if let Ok(init) = event.candidate.to_json() {
            if !init.candidate.is_empty()
                && (!self.relay_only || init.candidate.contains(" typ relay"))
            {
                let _ = self.candidate_tx.send(init.candidate);
            }
        }
    }

    async fn on_connection_state_change(&self, state: RTCPeerConnectionState) {
        info!("[P2P Direct] WebRTC PeerConnection state: {state:?}");
        match state {
            RTCPeerConnectionState::Connected => {
                self.is_connected.store(true, Ordering::SeqCst);
                self.disconnected_at_ms.store(0, Ordering::SeqCst);
            }
            RTCPeerConnectionState::Disconnected => {
                self.is_connected.store(false, Ordering::SeqCst);
                let now_ms = (self.start_instant.elapsed().as_millis() as u64).max(1);
                let _ = self.disconnected_at_ms.compare_exchange(
                    0,
                    now_ms,
                    Ordering::SeqCst,
                    Ordering::SeqCst,
                );
            }
            RTCPeerConnectionState::Failed | RTCPeerConnectionState::Closed => {
                self.is_connected.store(false, Ordering::SeqCst);
                self.is_open.store(false, Ordering::SeqCst);
                self.is_failed.store(true, Ordering::SeqCst);
            }
            _ => {}
        }
    }
}

pub struct P2pSession {
    pub pc: Arc<dyn PeerConnection>,
    pub dc: Arc<dyn DataChannel>,
    pub is_open: Arc<AtomicBool>,
    pub is_connected: Arc<AtomicBool>,
    pub is_failed: Arc<AtomicBool>,
    pub disconnected_at_ms: Arc<AtomicU64>,
    pub start_instant: Instant,
    pub open_notify: Arc<Notify>,
    pub incoming_rx: Mutex<mpsc::Receiver<Bytes>>,
    pub turns_proxies: Vec<TurnsProxyHandle>,
    pub active_ice_servers: StdMutex<Vec<RTCIceServer>>,
    pub relay_only_policy: bool,
    pub remote_desc_set: AtomicBool,
    pub pending_remote_candidates: Mutex<Vec<String>>,
    pub candidate_rx: StdMutex<Option<mpsc::UnboundedReceiver<String>>>,
    pub bg_tasks: StdMutex<Vec<AbortHandle>>,
    pub peer_close_timeout_secs: u64,
    pub pc_closed: AtomicBool,
}

impl P2pSession {
    #[inline]
    pub fn is_ready(&self) -> bool {
        self.is_open.load(Ordering::Relaxed)
            && self.is_connected.load(Ordering::Relaxed)
            && !self.is_failed.load(Ordering::Relaxed)
    }

    pub fn take_candidate_rx(&self) -> Option<mpsc::UnboundedReceiver<String>> {
        self.candidate_rx.lock().ok().and_then(|mut g| g.take())
    }

    pub async fn set_remote_description_and_flush(
        &self,
        desc: RTCSessionDescription,
    ) -> AnyhowResult<()> {
        self.pc
            .set_remote_description(desc)
            .await
            .map_err(|e| anyhow!("P2P set_remote_description error: {e}"))?;
        let buffered = {
            let mut pending = self.pending_remote_candidates.lock().await;
            self.remote_desc_set.store(true, Ordering::SeqCst);
            std::mem::take(&mut *pending)
        };
        for cand in buffered {
            let init = RTCIceCandidateInit {
                candidate: cand,
                sdp_mid: Some(String::new()),
                sdp_mline_index: Some(0),
                ..Default::default()
            };
            if let Err(e) = self.pc.add_ice_candidate(init).await {
                trace!("[P2P Direct] add_ice_candidate (buffered) warning: {e}");
            }
        }
        Ok(())
    }

    pub async fn add_remote_candidate(&self, cand_line: String) {
        let trimmed = cand_line
            .trim()
            .strip_prefix("a=")
            .unwrap_or(cand_line.trim())
            .to_string();
        if trimmed.is_empty() {
            return;
        }
        if self.relay_only_policy && !trimmed.contains(" typ relay") {
            return;
        }
        {
            let mut pending = self.pending_remote_candidates.lock().await;
            if !self.remote_desc_set.load(Ordering::SeqCst) {
                pending.push(trimmed);
                return;
            }
        }
        let init = RTCIceCandidateInit {
            candidate: trimmed,
            sdp_mid: Some(String::new()),
            sdp_mline_index: Some(0),
            ..Default::default()
        };
        if let Err(e) = self.pc.add_ice_candidate(init).await {
            trace!("[P2P Direct] add_ice_candidate warning: {e}");
        }
    }

    pub fn should_renegotiate(&self, disconnected_timeout_ms: u64, handshake_timeout_ms: u64) -> bool {
        if self.is_failed.load(Ordering::SeqCst) {
            return true;
        }
        let now_ms = self.start_instant.elapsed().as_millis() as u64;
        let disc_ms = self.disconnected_at_ms.load(Ordering::SeqCst);
        if disc_ms > 0 && now_ms.saturating_sub(disc_ms) >= disconnected_timeout_ms {
            return true;
        }
        if !self.is_open.load(Ordering::SeqCst) && now_ms >= handshake_timeout_ms {
            return true;
        }
        false
    }

    pub async fn send_packet(&self, data: &Bytes) -> AnyhowResult<()> {
        if !self.is_ready() {
            bail!("P2P DataChannel is not ready (disconnected or closed)");
        }
        self.dc
            .send(BytesMut::from(data.as_ref()))
            .await
            .map_err(|e| anyhow!("P2P DataChannel send error: {e}"))?;
        Ok(())
    }

    pub async fn recv_packet(&self) -> Option<Bytes> {
        let mut rx = self.incoming_rx.lock().await;
        rx.recv().await
    }

    pub fn try_recv_packet(&self) -> Option<Bytes> {
        if let Ok(mut rx) = self.incoming_rx.try_lock() {
            rx.try_recv().ok()
        } else {
            None
        }
    }

    pub async fn rotate_turn_credentials(&self, discovered: &[XmppIceServer]) {
        let Some(fresh_turn) = discovered
            .iter()
            .find(|s| s.is_turn && !s.username.is_empty() && !s.credential.is_empty())
        else {
            return;
        };
        let updated_servers = {
            let Ok(mut guard) = self.active_ice_servers.lock() else {
                return;
            };
            if guard.is_empty() {
                return;
            }
            let mut changed = false;
            for srv in guard.iter_mut() {
                if !srv.username.is_empty()
                    && (srv.username != fresh_turn.username
                        || srv.credential != fresh_turn.credential)
                {
                    srv.username = fresh_turn.username.clone();
                    srv.credential = fresh_turn.credential.clone();
                    changed = true;
                }
            }
            if !changed {
                return;
            }
            guard.clone()
        };
        let mut cfg_builder = RTCConfigurationBuilder::new().with_ice_servers(updated_servers);
        if self.relay_only_policy {
            cfg_builder = cfg_builder.with_ice_transport_policy(RTCIceTransportPolicy::Relay);
        }
        let new_cfg = cfg_builder.build();
        if let Err(e) = self.pc.set_configuration(new_cfg).await {
            warn!("[P2P Direct] TURN credential rotation warning: {e}");
        } else {
            info!(
                "[P2P Direct] Rotated live TURN credentials via extdisco (username={})",
                fresh_turn.username
            );
        }
    }

    pub async fn close(&self) {
        self.is_open.store(false, Ordering::SeqCst);
        self.is_connected.store(false, Ordering::SeqCst);
        self.is_failed.store(true, Ordering::SeqCst);
        if let Ok(mut tasks) = self.bg_tasks.lock() {
            for handle in tasks.drain(..) {
                handle.abort();
            }
        }
        if !self.pc_closed.swap(true, Ordering::SeqCst) {
            let _ = timeout(
                Duration::from_secs(self.peer_close_timeout_secs.max(1)),
                self.pc.close(),
            )
            .await;
        }
    }
}

impl Drop for P2pSession {
    fn drop(&mut self) {
        self.is_open.store(false, Ordering::SeqCst);
        self.is_connected.store(false, Ordering::SeqCst);
        self.is_failed.store(true, Ordering::SeqCst);
        if let Ok(mut tasks) = self.bg_tasks.lock() {
            for handle in tasks.drain(..) {
                handle.abort();
            }
        }
        if !self.pc_closed.swap(true, Ordering::SeqCst) {
            let pc = Arc::clone(&self.pc);
            let close_secs = self.peer_close_timeout_secs.max(1);
            if let Ok(handle) = TokioHandle::try_current() {
                handle.spawn(async move {
                    let _ = timeout(Duration::from_secs(close_secs), pc.close()).await;
                });
            }
        }
    }
}

/// Возвращает длительность с равномерным джиттером `±jitter_percent%` (при `0` — без изменений).
pub fn jittered_duration(base: Duration, jitter_percent: u8) -> Duration {
    let pct = jitter_percent.min(95);
    if pct == 0 || base.is_zero() {
        return base;
    }
    let frac = f64::from(pct) / 100.0;
    let lo = 1.0 - frac;
    let hi = 1.0 + frac;
    let factor = lo + rand::random::<f64>() * (hi - lo);
    Duration::from_secs_f64((base.as_secs_f64() * factor).max(0.000_001))
}

fn format_x509_utc(unix_secs: i64) -> String {
    let days = unix_secs.div_euclid(86_400);
    let secs_of_day = unix_secs.rem_euclid(86_400);
    let hour = secs_of_day / 3600;
    let minute = (secs_of_day % 3600) / 60;
    let second = secs_of_day % 60;
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + if month <= 2 { 1 } else { 0 };
    if (1950..=2049).contains(&year) {
        format!(
            "{:02}{month:02}{day:02}{hour:02}{minute:02}{second:02}Z",
            year % 100
        )
    } else {
        format!("{year:04}{month:02}{day:02}{hour:02}{minute:02}{second:02}Z")
    }
}

fn parse_der_tlv(input: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (&tag, rest) = input.split_first()?;
    let (&len_byte, rest) = rest.split_first()?;
    let (len, body_and_tail) = if len_byte & 0x80 == 0 {
        (usize::from(len_byte), rest)
    } else {
        let num_bytes = usize::from(len_byte & 0x7f);
        if num_bytes == 0 || num_bytes > std::mem::size_of::<usize>() || rest.len() < num_bytes {
            return None;
        }
        let (len_bytes, tail) = rest.split_at(num_bytes);
        if len_bytes[0] == 0 {
            return None;
        }
        let mut len = 0usize;
        for &b in len_bytes {
            len = (len << 8) | usize::from(b);
        }
        if len < 0x80 {
            return None;
        }
        (len, tail)
    };
    if body_and_tail.len() < len {
        return None;
    }
    let (value, trailing) = body_and_tail.split_at(len);
    Some((tag, value, trailing))
}

/// Строго валидирует ASN.1 DER-структуру PKCS#8 (v1 RFC 8410 или v2 RFC 5958 от `ring`)
/// и возвращает каноничный 48-байтный PKCS#8 v1 для BoringSSL `d2i_PKCS8_PRIV_KEY_INFO`.
fn normalize_ed25519_pkcs8_to_v1(pkcs8_bytes: &[u8]) -> AnyhowResult<Vec<u8>> {
    const ED25519_ALG_ID_VALUE: &[u8] = &[0x06, 0x03, 0x2b, 0x65, 0x70];
    const V1_HEADER: &[u8] = &[
        0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04,
        0x20,
    ];

    let (outer_tag, seq_body, outer_tail) = parse_der_tlv(pkcs8_bytes)
        .ok_or_else(|| anyhow!("Ed25519 PKCS#8 outer DER TLV is malformed"))?;
    if outer_tag != 0x30 || !outer_tail.is_empty() {
        bail!(
            "Ed25519 PKCS#8 must be a single outer SEQUENCE (tag=0x{outer_tag:02x}, trailing={})",
            outer_tail.len()
        );
    }

    let (ver_tag, ver_val, after_ver) = parse_der_tlv(seq_body)
        .ok_or_else(|| anyhow!("Ed25519 PKCS#8 version TLV is malformed"))?;
    if ver_tag != 0x02 || ver_val.len() != 1 || (ver_val[0] != 0x00 && ver_val[0] != 0x01) {
        bail!("Unsupported Ed25519 PKCS#8 version: tag=0x{ver_tag:02x}, val={ver_val:02x?}");
    }
    let version = ver_val[0];

    let (alg_tag, alg_val, after_alg) = parse_der_tlv(after_ver)
        .ok_or_else(|| anyhow!("Ed25519 PKCS#8 AlgorithmIdentifier TLV is malformed"))?;
    if alg_tag != 0x30 || alg_val != ED25519_ALG_ID_VALUE {
        bail!(
            "Unexpected Ed25519 PKCS#8 AlgorithmIdentifier: tag=0x{alg_tag:02x}, val={alg_val:02x?}"
        );
    }

    let (priv_tag, priv_val, mut tail) = parse_der_tlv(after_alg)
        .ok_or_else(|| anyhow!("Ed25519 PKCS#8 privateKey TLV is malformed"))?;
    if priv_tag != 0x04 {
        bail!("Ed25519 PKCS#8 privateKey must be OCTET STRING, got tag=0x{priv_tag:02x}");
    }
    let (inner_tag, seed, inner_tail) = parse_der_tlv(priv_val)
        .ok_or_else(|| anyhow!("Ed25519 PKCS#8 inner CurvePrivateKey TLV is malformed"))?;
    if inner_tag != 0x04 || seed.len() != 32 || !inner_tail.is_empty() {
        bail!(
            "Unexpected Ed25519 PKCS#8 inner key OCTET STRING (tag=0x{inner_tag:02x}, len={}, trailing={})",
            seed.len(),
            inner_tail.len()
        );
    }

    if version == 0x00 {
        if !tail.is_empty() {
            bail!(
                "Ed25519 PKCS#8 v1 must not contain trailing fields ({} bytes)",
                tail.len()
            );
        }
    } else {
        if let Some((tag, _, rest)) = parse_der_tlv(tail) {
            if tag == 0xa0 {
                tail = rest;
            }
        }
        if !tail.is_empty() {
            let (pub_tag, pub_val, after_pub) = parse_der_tlv(tail)
                .ok_or_else(|| anyhow!("Ed25519 PKCS#8 v2 trailing TLV is malformed"))?;
            if pub_tag != 0x81 && pub_tag != 0xa1 {
                bail!("Unexpected Ed25519 PKCS#8 v2 trailing tag=0x{pub_tag:02x}");
            }
            if pub_tag == 0x81 && (pub_val.len() != 33 || pub_val[0] != 0x00) {
                bail!(
                    "Unexpected Ed25519 PKCS#8 v2 publicKey BIT STRING layout (len={})",
                    pub_val.len()
                );
            }
            tail = after_pub;
        }
        if !tail.is_empty() {
            bail!(
                "Ed25519 PKCS#8 v2 contains unexpected trailing bytes ({} bytes)",
                tail.len()
            );
        }
    }

    let mut v1 = Vec::with_capacity(V1_HEADER.len() + 32);
    v1.extend_from_slice(V1_HEADER);
    v1.extend_from_slice(seed);
    Ok(v1)
}

/// Генерирует Chrome-совместимый самоподписанный DTLS X.509 сертификат WebRTC:
/// по умолчанию `ECDSA P-256` (`CN="WebRTC"`, без SAN, срок 30 дней, UTCTime, положительный serial).
/// При `dtls_cert_key_type = "default"` возвращает `Ok(None)` (стандартная генерация `rtc`).
fn build_webrtc_dtls_certificate(wrtc_cfg: &WrtcConfig) -> AnyhowResult<Option<RTCCertificate>> {
    let raw_kind = wrtc_cfg.dtls_cert_key_type.trim().to_ascii_lowercase();
    if raw_kind == "default" || raw_kind == "rtc_default" {
        return Ok(None);
    }

    enum CertSigAlg {
        Sha256,
        Sha384,
        Ed25519,
    }

    let (scheme, sig_alg) = match raw_kind.as_str() {
        "" | "ecdsa_p256" | "p256" => (SignatureScheme::EcdsaP256Sha256, CertSigAlg::Sha256),
        "ecdsa_p384" | "p384" => (SignatureScheme::EcdsaP384Sha384, CertSigAlg::Sha384),
        "ed25519" => (SignatureScheme::Ed25519, CertSigAlg::Ed25519),
        other => {
            warn!(
                "[WRTC DTLS] Unknown dtls_cert_key_type '{other}', falling back to 'ecdsa_p256'"
            );
            (SignatureScheme::EcdsaP256Sha256, CertSigAlg::Sha256)
        }
    };

    let provider = rtc_crypto::default_provider()
        .map_err(|e| anyhow!("DTLS crypto provider unavailable: {e}"))?;
    let signing_key = provider
        .crypto()
        .generate_signing_key(scheme)
        .map_err(|e| anyhow!("DTLS keygen ({scheme:?}) failed: {e}"))?;
    let pkcs8_der = signing_key
        .to_pkcs8_der()
        .map_err(|e| anyhow!("DTLS PKCS8 export failed: {e}"))?
        .ok_or_else(|| anyhow!("DTLS signing key is non-exportable"))?;
    let pkcs8_bytes = pkcs8_der.as_ref();
    let normalized_ed25519: Option<Vec<u8>> = if matches!(sig_alg, CertSigAlg::Ed25519) {
        Some(normalize_ed25519_pkcs8_to_v1(pkcs8_bytes).map_err(|e| {
            warn!("[WRTC DTLS] Ed25519 PKCS#8 normalization failed: {e}");
            e
        })?)
    } else {
        None
    };
    let pkey = PKey::private_key_from_pkcs8(normalized_ed25519.as_deref().unwrap_or(pkcs8_bytes))
        .map_err(|e| anyhow!("BoringSSL PKCS8 import failed: {e}"))?;

    let serial_bytes = ((rand::random::<u64>() & 0x7FFF_FFFF_FFFF_FFFF) | 1).to_be_bytes();
    let serial_bn = BigNum::from_slice(&serial_bytes)
        .map_err(|e| anyhow!("DTLS serial BigNum failed: {e}"))?;
    let serial_asn1 = serial_bn
        .to_asn1_integer()
        .map_err(|e| anyhow!("DTLS serial ASN.1 failed: {e}"))?;

    let cn = wrtc_cfg.dtls_cert_common_name.trim();
    let cn = if cn.is_empty() { "WebRTC" } else { cn };
    let mut name_builder =
        X509NameBuilder::new().map_err(|e| anyhow!("X509NameBuilder init failed: {e}"))?;
    name_builder
        .append_entry_by_nid(Nid::COMMONNAME, cn)
        .map_err(|e| anyhow!("X509NameBuilder CN failed: {e}"))?;
    let subject_name = name_builder.build();

    let now_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64;
    let lifetime_days = wrtc_cfg.dtls_cert_lifetime_days.clamp(1, 3650) as i64;
    let not_before_unix = now_unix.saturating_sub(86_400);
    let not_after_unix = now_unix.saturating_add(lifetime_days.saturating_mul(86_400));
    let not_before = Asn1Time::from_str_x509(&format_x509_utc(not_before_unix))
        .map_err(|e| anyhow!("DTLS notBefore failed: {e}"))?;
    let not_after = Asn1Time::from_str_x509(&format_x509_utc(not_after_unix))
        .map_err(|e| anyhow!("DTLS notAfter failed: {e}"))?;

    let mut builder = X509Builder::new().map_err(|e| anyhow!("X509Builder init failed: {e}"))?;
    builder
        .set_version(2)
        .map_err(|e| anyhow!("X509 set_version failed: {e}"))?;
    builder
        .set_serial_number(&serial_asn1)
        .map_err(|e| anyhow!("X509 set_serial_number failed: {e}"))?;
    builder
        .set_subject_name(&subject_name)
        .map_err(|e| anyhow!("X509 set_subject_name failed: {e}"))?;
    builder
        .set_issuer_name(&subject_name)
        .map_err(|e| anyhow!("X509 set_issuer_name failed: {e}"))?;
    builder
        .set_not_before(&not_before)
        .map_err(|e| anyhow!("X509 set_not_before failed: {e}"))?;
    builder
        .set_not_after(&not_after)
        .map_err(|e| anyhow!("X509 set_not_after failed: {e}"))?;
    builder
        .set_pubkey(&pkey)
        .map_err(|e| anyhow!("X509 set_pubkey failed: {e}"))?;

    let md = match sig_alg {
        CertSigAlg::Sha256 => MessageDigest::sha256(),
        CertSigAlg::Sha384 => MessageDigest::sha384(),
        CertSigAlg::Ed25519 => unsafe { MessageDigest::from_ptr(std::ptr::null()) },
    };
    builder
        .sign(&pkey, md)
        .map_err(|e| anyhow!("X509 sign failed: {e}"))?;

    let cert_der = builder
        .build()
        .to_der()
        .map_err(|e| anyhow!("X509 to_der failed: {e}"))?;
    let expires = UNIX_EPOCH + Duration::from_secs(not_after_unix.max(0) as u64);

    Ok(Some(RTCCertificate::from_signing_key(
        vec![CertificateDer::from(cert_der)],
        signing_key,
        expires,
    )))
}

struct JitteredRtcpReportInterceptor<I> {
    inner: I,
    base_interval: Duration,
    min_inner_interval: Duration,
    jitter_percent: u8,
    next_due: Option<Instant>,
}

impl<I> JitteredRtcpReportInterceptor<I> {
    fn min_interval_for(base_interval: Duration, jitter_percent: u8) -> Duration {
        let pct = u128::from(jitter_percent.min(95));
        let nanos = ((base_interval.as_nanos() * (100 - pct)) / 100).max(1);
        Duration::from_nanos(nanos as u64)
    }

    fn new(
        inner: I,
        base_interval: Duration,
        min_inner_interval: Duration,
        jitter_percent: u8,
    ) -> Self {
        Self {
            inner,
            base_interval,
            min_inner_interval,
            jitter_percent: jitter_percent.min(95),
            next_due: None,
        }
    }

    fn next_jittered_delay(&self) -> Duration {
        jittered_duration(self.base_interval, self.jitter_percent).max(self.min_inner_interval)
    }
}

impl<I> JitteredRtcpReportInterceptor<I>
where
    I: SansioProtocol<
        TaggedPacket,
        TaggedPacket,
        (),
        Rout = TaggedPacket,
        Wout = TaggedPacket,
        Eout = (),
        Time = Instant,
        Error = RtcError,
    >,
{
    fn maybe_sync_timer(&mut self) {
        match self.inner.poll_timeout() {
            Some(inner_due) => {
                if self.next_due.is_none() {
                    let base_now = inner_due
                        .checked_sub(self.min_inner_interval)
                        .unwrap_or(inner_due);
                    self.next_due = Some(base_now + self.next_jittered_delay());
                }
            }
            None => {
                self.next_due = None;
            }
        }
    }
}

impl<I> SansioProtocol<TaggedPacket, TaggedPacket, ()> for JitteredRtcpReportInterceptor<I>
where
    I: SansioProtocol<
            TaggedPacket,
            TaggedPacket,
            (),
            Rout = TaggedPacket,
            Wout = TaggedPacket,
            Eout = (),
            Time = Instant,
            Error = RtcError,
        > + Send
        + Sync,
{
    type Rout = TaggedPacket;
    type Wout = TaggedPacket;
    type Eout = ();
    type Error = RtcError;
    type Time = Instant;

    fn handle_read(&mut self, msg: TaggedPacket) -> Result<(), Self::Error> {
        self.inner.handle_read(msg)?;
        self.maybe_sync_timer();
        Ok(())
    }

    fn poll_read(&mut self) -> Option<Self::Rout> {
        self.inner.poll_read()
    }

    fn handle_write(&mut self, msg: TaggedPacket) -> Result<(), Self::Error> {
        self.inner.handle_write(msg)?;
        self.maybe_sync_timer();
        Ok(())
    }

    fn poll_write(&mut self) -> Option<Self::Wout> {
        self.inner.poll_write()
    }

    fn handle_timeout(&mut self, now: Instant) -> Result<(), Self::Error> {
        self.maybe_sync_timer();
        if let Some(due) = self.next_due {
            if now >= due {
                self.inner.handle_timeout(now)?;
                if self.inner.poll_timeout().is_some() {
                    self.next_due = Some(now + self.next_jittered_delay());
                } else {
                    self.next_due = None;
                }
            }
        }
        Ok(())
    }

    fn poll_timeout(&mut self) -> Option<Instant> {
        self.maybe_sync_timer();
        self.next_due
    }
}

impl<I> Interceptor for JitteredRtcpReportInterceptor<I>
where
    I: Interceptor,
{
    fn bind_local_stream(&mut self, info: &StreamInfo) {
        self.inner.bind_local_stream(info);
        self.maybe_sync_timer();
    }

    fn unbind_local_stream(&mut self, info: &StreamInfo) {
        self.inner.unbind_local_stream(info);
        self.maybe_sync_timer();
    }

    fn bind_remote_stream(&mut self, info: &StreamInfo) {
        self.inner.bind_remote_stream(info);
        self.maybe_sync_timer();
    }

    fn unbind_remote_stream(&mut self, info: &StreamInfo) {
        self.inner.unbind_remote_stream(info);
        self.maybe_sync_timer();
    }
}

fn configure_rtcp_reports_with_jitter(registry: Registry, jitter_percent: u8) -> Registry {
    if jitter_percent == 0 {
        return configure_rtcp_reports(registry);
    }
    let interval = Duration::from_secs(1);
    let min_inner = JitteredRtcpReportInterceptor::<()>::min_interval_for(interval, jitter_percent);
    registry
        .with(
            Slot::ReceiverReport,
            JitteredRtcpReportInterceptor::new(
                ReceiverReportBuilder::new().with_interval(min_inner).build(),
                interval,
                min_inner,
                jitter_percent,
            ),
        )
        .with(
            Slot::SenderReport,
            JitteredRtcpReportInterceptor::new(
                SenderReportBuilder::new().with_interval(min_inner).build(),
                interval,
                min_inner,
                jitter_percent,
            ),
        )
}

struct DeferredTurnsProxySpec {
    host: String,
    resolved_ips: Vec<IpAddr>,
    port: u16,
    use_tls: bool,
    remote_url: String,
    connect_timeout: Duration,
    udp_buf_size: usize,
    username: String,
    credential: String,
}

struct IceTierEntry {
    label: &'static str,
    servers: Vec<RTCIceServer>,
    display_urls: Vec<String>,
    has_turn: bool,
    deferred_turns: Vec<DeferredTurnsProxySpec>,
}

fn materialize_tier_turns_proxies(
    tier: &mut IceTierEntry,
    proxies: &mut Vec<TurnsProxyHandle>,
    tls_cfg: &TlsClientConfig,
    turns_alpn: bool,
) {
    for spec in tier.deferred_turns.drain(..) {
        match spawn_turns_udp_proxy(
            spec.host,
            spec.resolved_ips,
            spec.port,
            spec.use_tls,
            spec.remote_url.clone(),
            spec.connect_timeout,
            spec.udp_buf_size,
            tls_cfg.clone(),
            turns_alpn,
        ) {
            Ok(handle) => {
                let local_url = handle.local_turn_url.clone();
                let disp = format!("{} (via {local_url})", spec.remote_url);
                proxies.push(handle);
                tier.servers.push(RTCIceServer {
                    urls: vec![local_url],
                    username: spec.username,
                    credential: spec.credential,
                });
                tier.display_urls.push(disp);
                tier.has_turn = true;
            }
            Err(e) => {
                warn!(
                    "[WRTC TURNS Proxy] Failed to spawn local UDP bridge for {}: {e}",
                    spec.remote_url
                );
            }
        }
    }
}

fn build_ice_server_tiers(
    discovered: &[XmppIceServer],
    wrtc_cfg: &WrtcConfig,
    allow_turn: bool,
    prioritize_turns_proxy: bool,
    tls_cfg: &TlsClientConfig,
) -> (Vec<IceTierEntry>, Vec<TurnsProxyHandle>) {
    let mut proxies: Vec<TurnsProxyHandle> = Vec::new();
    let connect_timeout = Duration::from_secs(wrtc_cfg.http_connect_timeout_secs.max(5));

    let make_spec = |s: &XmppIceServer| -> DeferredTurnsProxySpec {
        let use_tls = s
            .urls
            .iter()
            .any(|u| u.starts_with("turns:") || u.starts_with("stuns:"));
        let remote_url = s
            .urls
            .first()
            .cloned()
            .unwrap_or_else(|| format!("turns:{}:{}", s.host, s.port));
        let resolved_ips = if !s.resolved_ips.is_empty() {
            s.resolved_ips.clone()
        } else {
            get_cached_ice_ips(&s.host)
        };
        DeferredTurnsProxySpec {
            host: s.host.clone(),
            resolved_ips,
            port: s.port,
            use_tls,
            remote_url,
            connect_timeout,
            udp_buf_size: wrtc_cfg.udp_socket_buffer_size,
            username: s.username.clone(),
            credential: s.credential.clone(),
        }
    };

    let mut proxy_by_idx: Vec<Option<(String, String)>> = vec![None; discovered.len()];
    if !wrtc_cfg.turns_lazy_proxy {
        for (idx, s) in discovered.iter().enumerate() {
            if allow_turn && s.is_turn && s.is_tcp_or_tls {
                let spec = make_spec(s);
                let remote_url = spec.remote_url.clone();
                match spawn_turns_udp_proxy(
                    spec.host,
                    spec.resolved_ips,
                    spec.port,
                    spec.use_tls,
                    spec.remote_url,
                    spec.connect_timeout,
                    spec.udp_buf_size,
                    tls_cfg.clone(),
                    wrtc_cfg.turns_alpn,
                ) {
                    Ok(handle) => {
                        let local_url = handle.local_turn_url.clone();
                        let disp = format!("{remote_url} (via {local_url})");
                        proxies.push(handle);
                        proxy_by_idx[idx] = Some((local_url, disp));
                    }
                    Err(e) => {
                        warn!(
                            "[WRTC TURNS Proxy] Failed to spawn local UDP bridge for {remote_url}: {e}"
                        );
                    }
                }
            }
        }
    }

    let filter_tier = |include_turn: bool,
                       include_tcp_tls: bool|
     -> (Vec<RTCIceServer>, Vec<String>, bool, Vec<DeferredTurnsProxySpec>) {
        let mut list = Vec::new();
        let mut display_urls = Vec::new();
        let mut has_turn = false;
        let mut deferred_turns = Vec::new();
        for (idx, s) in discovered.iter().enumerate() {
            if !include_turn && s.is_turn {
                continue;
            }
            if s.is_tcp_or_tls {
                if include_turn && s.is_turn && include_tcp_tls {
                    if wrtc_cfg.turns_lazy_proxy {
                        deferred_turns.push(make_spec(s));
                    } else if let Some((ref local_url, ref disp)) = proxy_by_idx[idx] {
                        has_turn = true;
                        list.push(RTCIceServer {
                            urls: vec![local_url.clone()],
                            username: s.username.clone(),
                            credential: s.credential.clone(),
                        });
                        display_urls.push(disp.clone());
                    }
                }
                continue;
            }
            if s.is_turn {
                has_turn = true;
            }
            let cached_ips = if !s.resolved_ips.is_empty() {
                &s.resolved_ips[..]
            } else {
                &get_cached_ice_ips(&s.host)[..]
            };
            let rewritten_urls: Vec<String> = s
                .urls
                .iter()
                .map(|u| rewrite_ice_url_with_ip(u, &s.host, cached_ips).unwrap_or_else(|| u.clone()))
                .collect();
            display_urls.extend(rewritten_urls.iter().cloned());
            list.push(RTCIceServer {
                urls: rewritten_urls,
                username: s.username.clone(),
                credential: s.credential.clone(),
            });
        }
        (list, display_urls, has_turn, deferred_turns)
    };

    let tier_order: [(&'static str, bool, bool); 3] = if prioritize_turns_proxy {
        [
            ("Tier 2: STUN + TURN + TURNS (priority)", true, true),
            ("Tier 1: UDP STUN + UDP TURN", true, false),
            ("Tier 0: STUN", false, false),
        ]
    } else {
        [
            ("Tier 1: UDP STUN + UDP TURN", true, false),
            ("Tier 2: STUN + TURN + TURNS", true, true),
            ("Tier 0: STUN", false, false),
        ]
    };

    let mut tiers: Vec<IceTierEntry> = Vec::with_capacity(4);
    for (tier_label, inc_turn, inc_tcp) in tier_order {
        if inc_turn && !allow_turn {
            continue;
        }
        let (list, display_urls, has_turn, deferred_turns) = filter_tier(inc_turn, inc_tcp);
        if !list.is_empty() || !deferred_turns.is_empty() {
            let urls_flat: Vec<&str> = list
                .iter()
                .flat_map(|i| i.urls.iter().map(|u| u.as_str()))
                .collect();
            let deferred_flat: Vec<&str> = deferred_turns
                .iter()
                .map(|d| d.remote_url.as_str())
                .collect();
            let already_present = tiers.iter().any(|existing| {
                let ex_urls: Vec<&str> = existing
                    .servers
                    .iter()
                    .flat_map(|i| i.urls.iter().map(|u| u.as_str()))
                    .collect();
                let ex_deferred: Vec<&str> = existing
                    .deferred_turns
                    .iter()
                    .map(|d| d.remote_url.as_str())
                    .collect();
                ex_urls == urls_flat && ex_deferred == deferred_flat
            });
            if !already_present {
                tiers.push(IceTierEntry {
                    label: tier_label,
                    servers: list,
                    display_urls,
                    has_turn,
                    deferred_turns,
                });
            }
        }
    }
    tiers.push(IceTierEntry {
        label: "Tier 3: host",
        servers: Vec::new(),
        display_urls: Vec::new(),
        has_turn: false,
        deferred_turns: Vec::new(),
    });
    (tiers, proxies)
}

pub async fn create_p2p_channel(
    ice_servers_info: &[XmppIceServer],
    wrtc_cfg: &WrtcConfig,
    bind_addr: &str,
    tls_cfg: &TlsClientConfig,
) -> AnyhowResult<P2pSession> {
    let is_open = Arc::new(AtomicBool::new(false));
    let is_connected = Arc::new(AtomicBool::new(false));
    let is_failed = Arc::new(AtomicBool::new(false));
    let disconnected_at_ms = Arc::new(AtomicU64::new(0));
    let start_instant = Instant::now();
    let open_notify = Arc::new(Notify::new());

    let effective_bind_addr = if !bind_addr.is_empty() && bind_addr != "0.0.0.0:0" {
        bind_addr.to_string()
    } else {
        detect_physical_bind_addr(None, "1.1.1.1", 443)
    };
    info!(
        "[P2P Direct] Pinned P2P UDP socket to physical interface: {effective_bind_addr}"
    );

    let mut resolved_ice = ice_servers_info.to_vec();
    pre_resolve_ice_servers(&mut resolved_ice).await;

    let dtls_cert_opt = build_webrtc_dtls_certificate(wrtc_cfg)?;
    let (tiers, mut turns_proxies) =
        build_ice_server_tiers(&resolved_ice, wrtc_cfg, true, true, tls_cfg);
    let mut last_err = None;
    let mut built_pc = None;
    let mut active_ice_servers: Vec<RTCIceServer> = Vec::new();
    let mut relay_only_policy = false;
    let mut chosen_candidate_rx: Option<mpsc::UnboundedReceiver<String>> = None;

    for mut tier in tiers {
        materialize_tier_turns_proxies(&mut tier, &mut turns_proxies, tls_cfg, wrtc_cfg.turns_alpn);
        if tier.servers.is_empty() {
            continue;
        }
        let tier_label = tier.label;
        let tier_has_turn = tier.has_turn;
        let tier_urls = tier.display_urls;
        let tier_servers_clone = tier.servers.clone();
        let mut media_engine = MediaEngine::default();
        let registry = register_default_interceptors(Registry::new(), &mut media_engine)?;

        let mut cfg_builder = RTCConfigurationBuilder::new().with_ice_servers(tier.servers);
        if let Some(ref cert) = dtls_cert_opt {
            cfg_builder = cfg_builder.with_certificates(vec![cert.clone()]);
        }
        if tier_has_turn {
            cfg_builder = cfg_builder.with_ice_transport_policy(RTCIceTransportPolicy::Relay);
        }
        let config = cfg_builder.build();

        let setting_engine = SettingEngineBuilder::new()
            .with_ice_timeouts(
                Some(Duration::from_millis(wrtc_cfg.ice_disconnected_timeout_ms)),
                Some(Duration::from_millis(wrtc_cfg.ice_failed_timeout_ms)),
                Some(Duration::from_millis(wrtc_cfg.ice_keepalive_interval_ms)),
            )
            .with_turn_allocation_refresh_interval_cap(Duration::from_secs(
                wrtc_cfg.turn_refresh_interval_secs.max(10),
            ))
            .with_sctp_max_receive_buffer_size(wrtc_cfg.sctp_max_receive_buffer_size)
            .with_sctp_mtu(wrtc_cfg.sctp_mtu.min(1200) as _)
            .with_receive_mtu(wrtc_cfg.receive_mtu)
            .build();

        let (candidate_tx, candidate_rx) = mpsc::unbounded_channel::<String>();
        let handler = Arc::new(P2pEvents {
            is_open: is_open.clone(),
            is_connected: is_connected.clone(),
            is_failed: is_failed.clone(),
            disconnected_at_ms: disconnected_at_ms.clone(),
            start_instant,
            relay_only: tier_has_turn,
            candidate_tx,
        });

        match PeerConnectionBuilder::new()
            .with_configuration(config)
            .with_setting_engine(setting_engine)
            .with_media_engine(media_engine)
            .with_interceptor_registry(registry)
            .with_handler(handler)
            .with_runtime(Arc::new(TunedTokioRuntime {
                inner: TokioRuntime,
                udp_socket_buffer_size: wrtc_cfg.udp_socket_buffer_size,
            }))
            .with_udp_addrs(allocate_distinct_udp_bind_addrs(
                &effective_bind_addr,
                wrtc_cfg.udp_ice_socket_count.clamp(1, 16),
            ))
            .with_dedicated_reactor_pool_size(
                available_parallelism()
                    .map(|n| n.get())
                    .unwrap_or(1)
                    .clamp(1, wrtc_cfg.reactor_pool_size.max(1)),
            )
            .build()
            .await
        {
            Ok(pc_res) => {
                info!(
                    "[P2P Direct] PeerConnection built with {tier_label} (TURN={tier_has_turn}, relay_only={tier_has_turn}): {:?}",
                    tier_urls
                );
                active_ice_servers = tier_servers_clone;
                relay_only_policy = tier_has_turn;
                chosen_candidate_rx = Some(candidate_rx);
                built_pc = Some(pc_res);
                break;
            }
            Err(e) => {
                info!(
                    "[P2P Direct] ICE {tier_label} rejected by engine ({e}), falling back to next tier..."
                );
                last_err = Some(e);
            }
        }
    }

    let pc_res = match built_pc {
        Some(pc) => pc,
        None => return Err(anyhow!("Failed to build P2P PeerConnection: {:?}", last_err)),
    };
    turns_proxies.retain(|p| {
        active_ice_servers
            .iter()
            .any(|srv| srv.urls.iter().any(|u| u == &p.local_turn_url))
    });

    let pc: Arc<dyn PeerConnection> = Arc::new(pc_res);

    let dc_init = RTCDataChannelInit {
        ordered: false,
        max_packet_life_time: None,
        max_retransmits: Some(0),
        protocol: "anet-tunnel-v1".to_string(),
        negotiated: Some(0),
    };

    let dc: Arc<dyn DataChannel> = pc.create_data_channel("anet-data", Some(dc_init)).await?;

    let (incoming_tx, incoming_rx) = mpsc::channel::<Bytes>(WRTC_P2P_CHANNEL_CAPACITY);
    let in_tx = incoming_tx;

    let is_open_c = is_open.clone();
    let is_connected_c = is_connected.clone();
    let is_failed_c = is_failed.clone();
    let disconnected_at_c = disconnected_at_ms.clone();
    let notify_c = open_notify.clone();
    let dc_poll = Arc::clone(&dc);

    let dc_task = tokio::spawn(async move {
        while let Some(event) = dc_poll.poll().await {
            match event {
                DataChannelEvent::OnOpen => {
                    info!("[P2P Direct] established: DataChannel 'anet-data' is now OPEN!");
                    is_connected_c.store(true, Ordering::SeqCst);
                    disconnected_at_c.store(0, Ordering::SeqCst);
                    is_open_c.store(true, Ordering::SeqCst);
                    notify_c.notify_waiters();
                }
                DataChannelEvent::OnClose => {
                    info!("[P2P Direct] DataChannel closed");
                    is_open_c.store(false, Ordering::SeqCst);
                    is_failed_c.store(true, Ordering::SeqCst);
                    break;
                }
                DataChannelEvent::OnMessage(msg) => {
                    let _ = in_tx.try_send(msg.data.into());
                }
                _ => {}
            }
        }
    });

    Ok(P2pSession {
        pc,
        dc,
        is_open,
        is_connected,
        is_failed,
        disconnected_at_ms,
        start_instant,
        open_notify,
        incoming_rx: Mutex::new(incoming_rx),
        turns_proxies,
        active_ice_servers: StdMutex::new(active_ice_servers),
        relay_only_policy,
        remote_desc_set: AtomicBool::new(false),
        pending_remote_candidates: Mutex::new(Vec::new()),
        candidate_rx: StdMutex::new(chosen_candidate_rx),
        bg_tasks: StdMutex::new(vec![dc_task.abort_handle()]),
        peer_close_timeout_secs: wrtc_cfg.peer_close_timeout_secs.max(1),
        pc_closed: AtomicBool::new(false),
    })
}

pub struct WrtcPeer {
    pub peer_connection: Option<Arc<dyn PeerConnection>>,
    pub data_channel: Option<Arc<dyn DataChannel>>,
    pub audio_track: Option<Arc<TrackLocalStaticRTP>>,
    pub video_track: Option<Arc<TrackLocalStaticRTP>>,
    pub ssrc: u32,
    pub video_ssrc: u32,
    pub video_payload_type: u8,
    pub video_seq: Arc<AtomicU16>,
    pub video_ts: Arc<AtomicU32>,
    pub expected_peer_video_ssrc: Arc<AtomicU32>,
    pub outgoing_tx: mpsc::Sender<ColibriMessage>,
    pub ctrl_outgoing_tx: mpsc::Sender<ColibriMessage>,
    pub raw_outgoing_tx: mpsc::Sender<String>,
    pub incoming_rx: Mutex<mpsc::Receiver<ColibriMessage>>,
    pub video_incoming_rx: Mutex<mpsc::Receiver<Bytes>>,
    pub provider_kind: ProviderKind,
    pub mode: WrtcMode,
    pub ws_fallback_to_sctp: bool,
    pub dc_is_open: Arc<AtomicBool>,
    pub has_ws: Arc<AtomicBool>,
    pub ws_reconnect_since_ms: Arc<AtomicU64>,
    pub p2p_alive: Arc<AtomicBool>,
    pub is_connected: Arc<AtomicBool>,
    pub is_failed: Arc<AtomicBool>,
    pub disconnected_at_ms: Arc<AtomicU64>,
    pub failed_notify: Arc<Notify>,
    pub first_video_rx: Arc<AtomicBool>,
    pub first_video_tx: Arc<AtomicBool>,
    pub start_instant: Instant,
    pub last_video_rx_ms: Arc<AtomicU64>,
    pub last_video_tx_ms: Arc<AtomicU64>,
    pub video_diag: Arc<VideoDiagCounters>,
    pub jvb_ctrl: Arc<JvbControlState>,
    pub force_keyframe_remaining: Arc<AtomicU32>,
    pub video_write_lock: Arc<Mutex<u32>>,
    pub remote_sdp: Mutex<String>,
    pub colibri_ws_ip: Arc<StdMutex<Option<IpAddr>>>,
    pub active_video_constraints: Arc<StdMutex<Option<ReceiverVideoConstraints>>>,
    pub video_assumed_bandwidth_bps: Option<i64>,
    pub video_max_height: u32,
    pub bind_addr: String,
    pub ice_tier_summary: String,
    pub local_candidates_summary: Vec<String>,
    pub turns_proxies: Vec<TurnsProxyHandle>,
    pub active_ice_servers: StdMutex<Vec<RTCIceServer>>,
    pub bg_tasks: Arc<StdMutex<Vec<AbortHandle>>>,
    pub watchdog_disconnected_timeout_ms: u64,
    pub watchdog_channel_grace_secs: u64,
    pub peer_close_timeout_secs: u64,
    pub pc_closed: AtomicBool,
}

impl WrtcPeer {
    pub async fn create(
        session_opt: Option<&JingleSession>,
        xmpp_opt: Option<&XmppSession>,
        fallback_ip: &str,
        fallback_port: u16,
        audio_keepalive_ms: u64,
        mode: WrtcMode,
        wrtc_cfg: &WrtcConfig,
    ) -> AnyhowResult<Self> {
        let (incoming_tx, incoming_rx) =
            mpsc::channel::<ColibriMessage>(WRTC_COLIBRI_CHANNEL_CAPACITY);
        let (video_incoming_tx, video_incoming_rx) =
            mpsc::channel::<Bytes>(WRTC_VIDEO_CHANNEL_CAPACITY);
        let (outgoing_tx, mut outgoing_rx) =
            mpsc::channel::<ColibriMessage>(WRTC_OUTGOING_BULK_CHANNEL_CAPACITY);
        let (ctrl_outgoing_tx, mut ctrl_outgoing_rx) = mpsc::channel::<ColibriMessage>(1024);
        let (raw_outgoing_tx, mut raw_outgoing_rx) =
            mpsc::channel::<String>(WRTC_COLIBRI_CHANNEL_CAPACITY);
        let (connected_tx, _connected_rx) = mpsc::channel::<()>(1);
        let is_connected = Arc::new(AtomicBool::new(false));
        let is_failed = Arc::new(AtomicBool::new(false));
        let disconnected_at_ms = Arc::new(AtomicU64::new(0));
        let failed_notify = Arc::new(Notify::new());
        let dc_is_open = Arc::new(AtomicBool::new(false));
        let first_video_rx = Arc::new(AtomicBool::new(true));
        let first_video_tx = Arc::new(AtomicBool::new(true));

        let local_ssrc = generate_random_ssrc();
        let local_video_ssrc = generate_random_ssrc();
        let video_pt = session_opt
            .map(|s| s.video_payload_type)
            .unwrap_or(WRTC_VP8_PRIMARY_PAYLOAD_TYPE);
        let has_video_flag = matches!(mode, WrtcMode::MediaVideo | WrtcMode::Auto)
            && (session_opt.map(|s| s.has_video).unwrap_or(false) || mode == WrtcMode::MediaVideo);
        let provider_kind = xmpp_opt
            .map(|x| x.provider_kind)
            .unwrap_or(ProviderKind::KonturTalk);
        let constraints_format = provider_kind.video_constraints_format();
        let video_assumed_bandwidth_bps = wrtc_cfg.video_assumed_bandwidth_bps;
        let video_max_height = wrtc_cfg.video_max_height.max(180);
        let has_colibri_ws = session_opt
            .and_then(|s| s.transport.colibri_ws_url.as_ref())
            .is_some();
        let ws_fallback_to_sctp = matches!(mode, WrtcMode::Ws) && !has_colibri_ws;
        if ws_fallback_to_sctp {
            warn!(
                "[WRTC] Requested mode 'ws', but provider did not offer Colibri-WS URL; enabling SCTP DataChannel fallback."
            );
        }
        let use_sctp_dc = !matches!(mode, WrtcMode::Ws) || ws_fallback_to_sctp;
        let ws_only_no_sctp = matches!(mode, WrtcMode::Ws) && !use_sctp_dc;
        let effective_bwe_mode = if matches!(mode, WrtcMode::Ws) && !wrtc_cfg.rtcp_in_ws_mode {
            WrtcBweMode::Off
        } else {
            wrtc_cfg.bwe_mode
        };
        let feedback_policy = provider_kind.jingle_feedback_policy(effective_bwe_mode);
        let video_seq = Arc::new(AtomicU16::new(0));
        let video_ts = Arc::new(AtomicU32::new(0));
        let expected_peer_video_ssrc = Arc::new(AtomicU32::new(0));
        let _remote_ssrc = 0;
        let start_instant = Instant::now();
        let last_video_rx_ms = Arc::new(AtomicU64::new(0));
        let last_video_tx_ms = Arc::new(AtomicU64::new(0));
        let video_diag = Arc::new(VideoDiagCounters::default());
        let local_ep = xmpp_opt.map(|x| x.endpoint_id.clone()).unwrap_or_default();
        let jvb_ctrl = Arc::new(JvbControlState::new(start_instant, local_ep.clone()));
        let force_keyframe_remaining = Arc::new(AtomicU32::new(WRTC_INITIAL_FORCE_KEYFRAMES));
        let video_write_lock = Arc::new(Mutex::new(0u32));
        let mut initial_remote_sdp = String::new();

        let (ws_ctrl_tx, mut ws_ctrl_rx) =
            mpsc::channel::<String>(WRTC_WS_CTRL_CHANNEL_CAPACITY);
        let (ws_bulk_tx, mut ws_bulk_rx) =
            mpsc::channel::<String>(WRTC_WS_BULK_CHANNEL_CAPACITY);
        let has_ws = Arc::new(AtomicBool::new(false));
        let ws_reconnect_since_ms = Arc::new(AtomicU64::new(0));
        let p2p_alive = Arc::new(AtomicBool::new(false));
        let ws_open_notify = Arc::new(Notify::new());
        let ws_last_inbound_ms = Arc::new(AtomicU64::new(0));
        let ws_ping_probe_ms = Arc::new(AtomicU64::new(0));
        let xmpp_endpoints: Arc<StdMutex<HashSet<String>>> =
            Arc::new(StdMutex::new(HashSet::new()));
        let colibri_ws_ip: Arc<StdMutex<Option<IpAddr>>> = Arc::new(StdMutex::new(None));
        let active_video_constraints: Arc<StdMutex<Option<ReceiverVideoConstraints>>> =
            Arc::new(StdMutex::new(None));

        let bg_tasks: Arc<StdMutex<Vec<AbortHandle>>> = Arc::new(StdMutex::new(Vec::new()));

        if let Some(session) = session_opt {
            if let Some(ref ws_url) = session.transport.colibri_ws_url {
                let ws_url_c = ws_url.clone();
                let local_ep_ws = local_ep.clone();
                let jvb_ctrl_ws = jvb_ctrl.clone();
                let ws_profile = xmpp_opt
                    .map(|x| x.profile.clone())
                    .unwrap_or_else(BrowserProfile::random);
                let ws_origin = xmpp_opt.map(|x| x.origin.clone());
                let has_xmpp_fallback = xmpp_opt.is_some();
                let in_tx_ws = incoming_tx.clone();
                let has_ws_c = has_ws.clone();
                let ws_reconnect_since_c = ws_reconnect_since_ms.clone();
                let ws_open_notify_c = ws_open_notify.clone();
                let ws_last_inbound_c = ws_last_inbound_ms.clone();
                let ws_probe_c = ws_ping_probe_ms.clone();
                let ws_start_instant = start_instant;
                let xmpp_eps_ws = xmpp_endpoints.clone();
                let colibri_ws_ip_c = colibri_ws_ip.clone();
                let active_constraints_ws = active_video_constraints.clone();
                let dc_open_ws = dc_is_open.clone();
                let is_connected_ws = is_connected.clone();
                let is_failed_ws = is_failed.clone();
                let failed_notify_ws = failed_notify.clone();
                let colibri_connect_timeout = wrtc_cfg.colibri_ws_connect_timeout_secs.max(1);
                let colibri_read_timeout =
                    Duration::from_secs(wrtc_cfg.colibri_ws_read_timeout_secs.max(5));
                let colibri_ws_ping_secs = wrtc_cfg.colibri_ws_ping_interval_secs.max(1);
                let colibri_ws_ping_jitter = wrtc_cfg.ws_ping_jitter_percent;
                let ws_write_timeout = wrtc_cfg.ws_write_timeout_secs.max(1);
                let hop_attempts = wrtc_cfg.tcp_port_hop_attempts.clamp(1, 32);
                let hop_timeout =
                    Duration::from_millis(wrtc_cfg.tcp_port_hop_timeout_ms.max(200));
                let ws_task = tokio::spawn(async move {
                    let mut reconnect_attempts = 0u32;
                    loop {
                        if is_failed_ws.load(Ordering::SeqCst) {
                            ws_reconnect_since_c.store(0, Ordering::SeqCst);
                            break;
                        }
                        let mut req = match ws_profile.build_ws_request(&ws_url_c, ws_origin.as_deref()) {
                            Ok(r) => r,
                            Err(e) => {
                                warn!("[WRTC WS] Failed to build Colibri-WS request: {e}");
                                ws_reconnect_since_c.store(0, Ordering::SeqCst);
                                if !dc_open_ws.load(Ordering::SeqCst)
                                    && !(has_video_flag && is_connected_ws.load(Ordering::SeqCst))
                                    && !has_xmpp_fallback
                                {
                                    is_failed_ws.store(true, Ordering::SeqCst);
                                    failed_notify_ws.notify_waiters();
                                    failed_notify_ws.notify_one();
                                }
                                return;
                            }
                        };

                        // tokio-tungstenite не поддерживает RFC 7692 permessage-deflate: если предложить
                        // это расширение стороннему Jetty/JVB Colibri-WS, сервер включит сжатие (RSV1=1),
                        // что приводит к ошибке `WebSocket protocol error: Reserved bits are non-zero`.
                        req.headers_mut().remove("sec-websocket-extensions");
                        let parsed_uri = ws_url_c.parse::<Uri>().ok();
                        let is_wss = parsed_uri
                            .as_ref()
                            .and_then(|u| u.scheme_str())
                            .map(|s| s.eq_ignore_ascii_case("wss") || s.eq_ignore_ascii_case("https"))
                            .unwrap_or(true);
                        let target_host = parsed_uri
                            .as_ref()
                            .and_then(|u| u.host())
                            .unwrap_or("")
                            .to_string();
                        let target_port = parsed_uri
                            .as_ref()
                            .and_then(|u| u.port_u16())
                            .unwrap_or(if is_wss { 443 } else { 80 });

                        let cached_ws_ip = colibri_ws_ip_c
                            .lock()
                            .ok()
                            .and_then(|g| *g)
                            .or_else(|| get_cached_ice_ips(&target_host).into_iter().next());

                        let connect_res = timeout(
                            Duration::from_secs(colibri_connect_timeout),
                            async {
                                let mut connected_tcp = None;
                                if reconnect_attempts > 0 {
                                    if let Some(ip) = cached_ws_ip {
                                        if let Ok(Ok(s)) = timeout(
                                            hop_timeout,
                                            TcpStream::connect((ip, target_port)),
                                        )
                                        .await
                                        {
                                            connected_tcp = Some(s);
                                        }
                                    }
                                }
                                if connected_tcp.is_none() {
                                    for attempt in 1..=hop_attempts {
                                        match timeout(
                                            hop_timeout,
                                            TcpStream::connect((target_host.as_str(), target_port)),
                                        )
                                        .await
                                        {
                                            Ok(Ok(s)) => {
                                                connected_tcp = Some(s);
                                                break;
                                            }
                                            Ok(Err(e)) => {
                                                if let Some(ip) = cached_ws_ip {
                                                    if let Ok(Ok(s)) = timeout(
                                                        hop_timeout,
                                                        TcpStream::connect((ip, target_port)),
                                                    )
                                                    .await
                                                    {
                                                        connected_tcp = Some(s);
                                                        break;
                                                    }
                                                }
                                                warn!(
                                                    "[WRTC WS] Colibri TCP connect attempt {attempt}/{hop_attempts} error: {e}"
                                                );
                                            }
                                            Err(_) => {
                                                if let Some(ip) = cached_ws_ip {
                                                    if let Ok(Ok(s)) = timeout(
                                                        hop_timeout,
                                                        TcpStream::connect((ip, target_port)),
                                                    )
                                                    .await
                                                    {
                                                        connected_tcp = Some(s);
                                                        break;
                                                    }
                                                }
                                                warn!(
                                                    "[WRTC WS] Colibri TCP port-hop attempt {attempt}/{hop_attempts} timed out after {:?}, hopping port...",
                                                    hop_timeout
                                                );
                                            }
                                        }
                                    }
                                }
                                let tcp = match connected_tcp {
                                    Some(s) => s,
                                    None => {
                                        if let Some(ip) = cached_ws_ip {
                                            TcpStream::connect((ip, target_port)).await?
                                        } else {
                                            anyhow::bail!(
                                                "Colibri-WS TCP connect to {target_host}:{target_port} failed after {hop_attempts} attempts"
                                            );
                                        }
                                    }
                                };
                                let peer_ip = tcp.peer_addr().ok().map(|a| a.ip());
                                let _ = tcp.set_nodelay(true);
                                let sock_ref = SockRef::from(&tcp);
                                let ka = TcpKeepalive::new()
                                    .with_time(Duration::from_secs(
                                        WRTC_COLIBRI_WS_TCP_KEEPALIVE_TIME_SECS,
                                    ))
                                    .with_interval(Duration::from_secs(
                                        WRTC_COLIBRI_WS_TCP_KEEPALIVE_INTERVAL_SECS,
                                    ));
                                let _ = sock_ref.set_tcp_keepalive(&ka);
                                let stream: Box<dyn VpnStream> = if is_wss {
                                    let tls = ws_profile.connect_ws_tls(&target_host, tcp).await?;
                                    Box::new(tls)
                                } else {
                                    Box::new(tcp)
                                };
                                let (ws_stream, _resp) =
                                    client_async_with_config(req, stream, None).await?;
                                Ok::<_, AnyhowError>((ws_stream, peer_ip))
                            },
                        )
                        .await;

                        if let Ok(Ok((mut ws_stream, peer_ip))) = connect_res {
                            reconnect_attempts = 0;
                            if let Some(ip) = peer_ip {
                                if let Ok(mut g) = colibri_ws_ip_c.lock() {
                                    *g = Some(ip);
                                }
                                cache_resolved_ice_host(&target_host, &[ip]);
                            }
                            ws_last_inbound_c.store(
                                (ws_start_instant.elapsed().as_millis() as u64).max(1),
                                Ordering::Relaxed,
                            );
                            ws_probe_c.store(0, Ordering::SeqCst);
                            // Сначала публикуем has_ws=true, затем сбрасываем ws_reconnect_since_c,
                            // чтобы check_dead_reason() не увидел зазор has_ws==false && grace==0.
                            has_ws_c.store(true, Ordering::SeqCst);
                            ws_reconnect_since_c.store(0, Ordering::SeqCst);
                            ws_open_notify_c.notify_waiters();
                            info!(
                                "[WRTC WS] Parallel Colibri-WS fallback connected (remote_ip: {:?})",
                                peer_ip
                            );

                            // Активируем endpoint message transport в JVB отправкой ClientHello
                            let _ = timeout(
                                Duration::from_secs(ws_write_timeout),
                                ws_stream.send(WsMessage::Text(
                                    r#"{"colibriClass":"ClientHello"}"#.into(),
                                )),
                            )
                            .await;
                            if has_video_flag && !local_ep_ws.is_empty() {
                                let vtype_msg = format!(
                                    r#"{{"colibriClass":"SourceVideoTypeMessage","sourceName":"{}-v0","videoType":"desktop"}}"#,
                                    local_ep_ws
                                );
                                let _ = timeout(
                                    Duration::from_secs(ws_write_timeout),
                                    ws_stream.send(WsMessage::Text(vtype_msg.into())),
                                )
                                .await;
                            }

                            let initial_constraints = if has_video_flag {
                                active_constraints_ws
                                    .lock()
                                    .ok()
                                    .and_then(|g| g.clone())
                                    .or_else(|| {
                                        Some(ReceiverVideoConstraints::new_all(
                                            video_max_height,
                                        ))
                                    })
                            } else {
                                Some(ReceiverVideoConstraints::new_all(0))
                            };
                            if let Some(constraints) = initial_constraints {
                                let normalized = constraints
                                    .with_assumed_bandwidth_bps(video_assumed_bandwidth_bps)
                                    .normalized_for(constraints_format);
                                if let Ok(json) = serde_json::to_string(&normalized) {
                                    let _ = timeout(
                                        Duration::from_secs(ws_write_timeout),
                                        ws_stream.send(WsMessage::Text(json.into())),
                                    )
                                    .await;
                                }
                            }

                            // Сбрасываем устаревшие bulk-кадры, накопившиеся до переподключения сокета,
                            // сохраняя при этом управляющую очередь `ws_ctrl_rx`.
                            while ws_bulk_rx.try_recv().is_ok() {}
                            // Единый неразделённый цикл `ws_stream` (без `split()` / `BiLock`,
                            // которые конфликтуют с общим SSL-состоянием `tokio_boring::SslStream`).
                            // Без `biased;`: честный round-robin между чтением и записью исключает голодание
                            // исходящих TCP ACK (`ws_bulk_rx`) при плотном входящем потоке (`iperf3 -R`).
                            let write_timeout_dur = Duration::from_secs(ws_write_timeout);
                            let ping_period = Duration::from_secs(colibri_ws_ping_secs);
                            let mut next_ws_ping_at = TokioInstant::now()
                                + jittered_duration(ping_period, colibri_ws_ping_jitter);
                            let mut probe_check_interval = interval(Duration::from_secs(
                                WRTC_COLIBRI_WS_PROBE_CHECK_INTERVAL_SECS,
                            ));
                            probe_check_interval.set_missed_tick_behavior(MissedTickBehavior::Delay);
                            let mut last_inbound_at = TokioInstant::now();
                            let mut ws_ping_awaiting_pong_at: Option<TokioInstant> = None;
                            let mut ws_ping_sent_for_probe = false;
                            let mut channel_closed = false;
                            loop {
                                tokio::select! {
                                    msg_opt = ws_stream.next() => {
                                        match msg_opt {
                                            Some(Ok(WsMessage::Text(text))) => {
                                                last_inbound_at = TokioInstant::now();
                                                ws_last_inbound_c.store(
                                                    (ws_start_instant.elapsed().as_millis() as u64).max(1),
                                                    Ordering::Relaxed,
                                                );
                                                ws_ping_awaiting_pong_at = None;
                                                if let Ok(c_msg) = serde_json::from_str::<ColibriMessage>(&text) {
                                                    if c_msg.colibri_class == ColibriClass::EndpointMessage {
                                                        ws_probe_c.store(0, Ordering::SeqCst);
                                                        ws_ping_sent_for_probe = false;
                                                        if let Some(ref sender) = c_msg.from {
                                                            if let Ok(mut set) = xmpp_eps_ws.lock() {
                                                                set.remove(sender);
                                                            }
                                                        }
                                                        if let Err(TrySendError::Full(_)) = in_tx_ws.try_send(c_msg) {
                                                            warn!("[WRTC WS] incoming_tx full, dropping Text EndpointMessage");
                                                        }
                                                    } else {
                                                        handle_jvb_control_message(&jvb_ctrl_ws, "JVB WS IN", &text);
                                                    }
                                                } else {
                                                    handle_jvb_control_message(&jvb_ctrl_ws, "JVB WS IN", &text);
                                                }
                                            }
                                            Some(Ok(WsMessage::Binary(bin))) => {
                                                last_inbound_at = TokioInstant::now();
                                                ws_last_inbound_c.store(
                                                    (ws_start_instant.elapsed().as_millis() as u64).max(1),
                                                    Ordering::Relaxed,
                                                );
                                                ws_ping_awaiting_pong_at = None;
                                                if let Ok(c_msg) = serde_json::from_slice::<ColibriMessage>(&bin) {
                                                    if c_msg.colibri_class == ColibriClass::EndpointMessage {
                                                        ws_probe_c.store(0, Ordering::SeqCst);
                                                        ws_ping_sent_for_probe = false;
                                                        if let Some(ref sender) = c_msg.from {
                                                            if let Ok(mut set) = xmpp_eps_ws.lock() {
                                                                set.remove(sender);
                                                            }
                                                        }
                                                        if let Err(TrySendError::Full(_)) = in_tx_ws.try_send(c_msg) {
                                                            warn!("[WRTC WS] incoming_tx full, dropping Binary EndpointMessage");
                                                        }
                                                    } else if let Ok(text) = from_utf8(&bin) {
                                                        handle_jvb_control_message(&jvb_ctrl_ws, "JVB WS IN", text);
                                                    }
                                                } else if let Ok(text) = from_utf8(&bin) {
                                                    handle_jvb_control_message(&jvb_ctrl_ws, "JVB WS IN", text);
                                                }
                                            }
                                            Some(Ok(WsMessage::Ping(data))) => {
                                                last_inbound_at = TokioInstant::now();
                                                ws_last_inbound_c.store(
                                                    (ws_start_instant.elapsed().as_millis() as u64).max(1),
                                                    Ordering::Relaxed,
                                                );
                                                ws_ping_awaiting_pong_at = None;
                                                let pong_res = timeout(
                                                    write_timeout_dur,
                                                    ws_stream.send(WsMessage::Pong(data)),
                                                )
                                                .await;
                                                if pong_res.map_or(true, |r| r.is_err()) {
                                                    warn!("[WRTC WS] Colibri-WS pong write failed or timed out");
                                                    break;
                                                }
                                            }
                                            Some(Ok(WsMessage::Pong(_))) => {
                                                last_inbound_at = TokioInstant::now();
                                                ws_last_inbound_c.store(
                                                    (ws_start_instant.elapsed().as_millis() as u64).max(1),
                                                    Ordering::Relaxed,
                                                );
                                                ws_ping_awaiting_pong_at = None;
                                            }
                                            Some(Ok(WsMessage::Close(frame))) => {
                                                warn!("[WRTC WS] Colibri-WS closed by JVB: {frame:?}");
                                                break;
                                            }
                                            Some(Err(e)) => {
                                                warn!("[WRTC WS] Colibri-WS read error: {e}");
                                                break;
                                            }
                                            None => {
                                                warn!("[WRTC WS] Colibri-WS stream ended");
                                                break;
                                            }
                                            _ => {}
                                        }
                                    }
                                    ctrl_opt = ws_ctrl_rx.recv() => {
                                        let Some(ctrl_text) = ctrl_opt else {
                                            channel_closed = true;
                                            break;
                                        };
                                        let send_res = timeout(
                                            write_timeout_dur,
                                            async {
                                                ws_stream
                                                    .feed(WsMessage::Text(ctrl_text.into()))
                                                    .await?;
                                                for _ in 0..WRTC_COLIBRI_WS_DRAIN_MAX_FRAMES {
                                                    match ws_ctrl_rx.try_recv() {
                                                        Ok(more_ctrl) => {
                                                            ws_stream
                                                                .feed(WsMessage::Text(
                                                                    more_ctrl.into(),
                                                                ))
                                                                .await?;
                                                        }
                                                        Err(_) => break,
                                                    }
                                                }
                                                ws_stream.flush().await
                                            },
                                        )
                                        .await;
                                        if send_res.map_or(true, |r| r.is_err()) {
                                            warn!("[WRTC WS] Colibri-WS control write failed or timed out");
                                            break;
                                        }
                                    }
                                    bulk_opt = ws_bulk_rx.recv() => {
                                        let Some(json_text) = bulk_opt else {
                                            channel_closed = true;
                                            break;
                                        };
                                        let send_res = timeout(
                                            write_timeout_dur,
                                            async {
                                                // Управляющие кадры (video-rx-stall, bwe-report, ping) всегда уходят
                                                // в TCP-сокет первыми перед bulk-батчем, исключая HOL-задержку.
                                                while let Ok(ctrl_text) = ws_ctrl_rx.try_recv() {
                                                    ws_stream
                                                        .feed(WsMessage::Text(ctrl_text.into()))
                                                        .await?;
                                                }
                                                ws_stream
                                                    .feed(WsMessage::Text(json_text.into()))
                                                    .await?;
                                                let mut drained_bulk = 0usize;
                                                for _ in 0..WRTC_COLIBRI_WS_DRAIN_MAX_FRAMES {
                                                    if !ws_ctrl_rx.is_empty() {
                                                        break;
                                                    }
                                                    match ws_bulk_rx.try_recv() {
                                                        Ok(more_text) => {
                                                            ws_stream
                                                                .feed(WsMessage::Text(
                                                                    more_text.into(),
                                                                ))
                                                                .await?;
                                                            drained_bulk += 1;
                                                        }
                                                        Err(_) => break,
                                                    }
                                                }
                                                ws_stream.flush().await.map(|()| drained_bulk)
                                            },
                                        )
                                        .await;
                                        match send_res {
                                            Ok(Ok(drained_bulk)) => {
                                                if drained_bulk >= WRTC_COLIBRI_WS_DRAIN_MAX_FRAMES {
                                                    tokio::task::yield_now().await;
                                                }
                                            }
                                            _ => {
                                                warn!("[WRTC WS] Colibri-WS bulk write failed or timed out");
                                                break;
                                            }
                                        }
                                    }
                                    _ = sleep_until(next_ws_ping_at) => {
                                        next_ws_ping_at = TokioInstant::now()
                                            + jittered_duration(ping_period, colibri_ws_ping_jitter);
                                        let ping_res = timeout(
                                            write_timeout_dur,
                                            ws_stream.send(WsMessage::Ping(Vec::new().into())),
                                        )
                                        .await;
                                        if ping_res.map_or(true, |r| r.is_err()) {
                                            warn!("[WRTC WS] Colibri-WS keepalive ping failed or timed out");
                                            break;
                                        }
                                        ws_ping_awaiting_pong_at.get_or_insert_with(TokioInstant::now);
                                    }
                                    _ = probe_check_interval.tick() => {
                                        let probe_timeout_ms = WRTC_COLIBRI_WS_PROBE_TIMEOUT_SECS * 1000;
                                        if let Some(ping_at) = ws_ping_awaiting_pong_at {
                                            let ping_age_ms = ping_at.elapsed().as_millis() as u64;
                                            if ping_age_ms >= probe_timeout_ms {
                                                warn!(
                                                    "[WRTC WS] Colibri-WS keepalive ping timed out after {}ms without inbound frames; reconnecting background socket...",
                                                    ping_age_ms
                                                );
                                                ws_probe_c.store(0, Ordering::SeqCst);
                                                break;
                                            }
                                        }
                                        let probe_ms = ws_probe_c.load(Ordering::Relaxed);
                                        if probe_ms > 0 {
                                            let now_ms = (ws_start_instant.elapsed().as_millis() as u64).max(1);
                                            let probe_age_ms = now_ms.saturating_sub(probe_ms);
                                            if probe_age_ms >= probe_timeout_ms
                                                && !dc_open_ws.load(Ordering::Relaxed)
                                                && !(has_video_flag
                                                    && is_connected_ws.load(Ordering::Relaxed))
                                            {
                                                warn!(
                                                    "[WRTC WS] Colibri-WS active probe timed out after {}ms without peer response; reconnecting background socket...",
                                                    probe_age_ms
                                                );
                                                ws_probe_c.store(0, Ordering::SeqCst);
                                                break;
                                            } else if !ws_ping_sent_for_probe
                                                && probe_age_ms >= WRTC_COLIBRI_WS_PROBE_PING_DELAY_MS
                                                && last_inbound_at.elapsed()
                                                    >= Duration::from_millis(WRTC_COLIBRI_WS_PROBE_PING_DELAY_MS)
                                            {
                                                ws_ping_sent_for_probe = true;
                                                let ping_res = timeout(
                                                    write_timeout_dur,
                                                    ws_stream.send(WsMessage::Ping(Vec::new().into())),
                                                )
                                                .await;
                                                if ping_res.map_or(true, |r| r.is_err()) {
                                                    warn!("[WRTC WS] Colibri-WS active probe ping failed or timed out");
                                                    break;
                                                }
                                                ws_ping_awaiting_pong_at.get_or_insert_with(TokioInstant::now);
                                            }
                                        }
                                    }
                                    _ = sleep_until(last_inbound_at + colibri_read_timeout) => {
                                        warn!(
                                            "[WRTC WS] Colibri-WS read timeout ({:?} without inbound frames); reconnecting background socket...",
                                            colibri_read_timeout
                                        );
                                        break;
                                    }
                                }
                            }

                            let permanent_exit = channel_closed || is_failed_ws.load(Ordering::SeqCst);
                            if !permanent_exit {
                                // Выставляем метку реконнекта ДО has_ws=false (оба SeqCst),
                                // чтобы check_dead_reason() дал шанс 500-мс переподключению.
                                let now_ms = (ws_start_instant.elapsed().as_millis() as u64).max(1);
                                let _ = ws_reconnect_since_c.compare_exchange(
                                    0,
                                    now_ms,
                                    Ordering::SeqCst,
                                    Ordering::SeqCst,
                                );
                            } else {
                                ws_reconnect_since_c.store(0, Ordering::SeqCst);
                            }
                            has_ws_c.store(false, Ordering::SeqCst);
                            if permanent_exit {
                                break;
                            }
                        } else {
                            warn!("[WRTC WS] Failed or timed out connecting to Colibri-WS: {ws_url_c}");
                        }

                        if is_failed_ws.load(Ordering::SeqCst) {
                            ws_reconnect_since_c.store(0, Ordering::SeqCst);
                            break;
                        }
                        reconnect_attempts += 1;
                        if reconnect_attempts > 5 {
                            ws_reconnect_since_c.store(0, Ordering::SeqCst);
                            if !dc_open_ws.load(Ordering::SeqCst)
                                && !(has_video_flag && is_connected_ws.load(Ordering::SeqCst))
                                && !has_xmpp_fallback
                            {
                                warn!(
                                    "[WRTC WS] Colibri-WS reconnect attempts exhausted ({reconnect_attempts}) and no active UDP media/SCTP/XMPP channel; marking peer failed"
                                );
                                is_failed_ws.store(true, Ordering::SeqCst);
                                failed_notify_ws.notify_waiters();
                                failed_notify_ws.notify_one();
                                break;
                            }
                            info!(
                                "[WRTC WS] Colibri-WS still unreachable (attempt {reconnect_attempts}), continuing over active tunnel/XMPP fallback and retrying in 5s..."
                            );
                            sleep(Duration::from_secs(5)).await;
                            continue;
                        }

                        info!(
                            "[WRTC WS] Reconnecting Colibri-WS in 500ms (attempt {reconnect_attempts}/5)..."
                        );
                        sleep(Duration::from_millis(500)).await;
                    }
                });
                if let Ok(mut g) = bg_tasks.lock() {
                    g.push(ws_task.abort_handle());
                }
            }
        }

        let mut peer_connection_opt = None;
        let mut data_channel_opt = None;
        let mut audio_track_opt = None;
        let mut video_track_opt = None;

        let bind_addr = detect_physical_bind_addr(session_opt, fallback_ip, fallback_port);

        let mut ice_tier_summary = "Tier 3: host".to_string();
        let mut local_candidates_summary: Vec<String> = Vec::new();
        let mut turns_proxies: Vec<TurnsProxyHandle> = Vec::new();
        let mut active_ice_servers: Vec<RTCIceServer> = Vec::new();

        if let (Some(session), Some(xmpp)) = (session_opt, xmpp_opt) {
            xmpp.set_colibri_sink_with_tracker(incoming_tx.clone(), xmpp_endpoints.clone());
            let xmpp_json_sender = xmpp.muc_json_sender();
            info!(
                "[WRTC Media] Initializing WebRTC PeerConnection with Audio (Opus) and Video (VP8) (mode={:?}, bwe={:?}, feedback={:?}, use_sctp_dc={})...",
                mode, effective_bwe_mode, feedback_policy, use_sctp_dc
            );

            let audio_rtcp_fb = build_audio_rtcp_feedback(effective_bwe_mode);
            let audio_codec = RTCRtpCodecParameters {
                rtp_codec: RTCRtpCodec {
                    mime_type: MIME_TYPE_OPUS.to_owned(),
                    clock_rate: WRTC_OPUS_CLOCK_RATE,
                    channels: WRTC_OPUS_CHANNELS,
                    sdp_fmtp_line: "".to_owned(),
                    rtcp_feedback: audio_rtcp_fb.clone(),
                },
                payload_type: WRTC_OPUS_PAYLOAD_TYPE,
                ..Default::default()
            };

            let video_rtcp_fb = build_video_rtcp_feedback(effective_bwe_mode);
            let video_codec = RTCRtpCodecParameters {
                rtp_codec: RTCRtpCodec {
                    mime_type: MIME_TYPE_VP8.to_owned(),
                    clock_rate: WRTC_VP8_CLOCK_RATE,
                    channels: 0,
                    sdp_fmtp_line: "".to_owned(),
                    rtcp_feedback: video_rtcp_fb.clone(),
                },
                payload_type: video_pt,
                ..Default::default()
            };

            let remote_dc: Arc<Mutex<Option<Arc<dyn DataChannel>>>> = Arc::new(Mutex::new(None));
            let dc_open_notify = Arc::new(Notify::new());

            let mut discovered_ice = xmpp.get_ice_servers();
            pre_resolve_ice_servers(&mut discovered_ice).await;
            for s in &discovered_ice {
                if !s.resolved_ips.is_empty() {
                    xmpp.cache_resolved_ice_ips(&s.host, &s.resolved_ips);
                }
            }
            let turns_tls_cfg = xmpp_opt
                .map(|x| x.profile.tls_config.clone())
                .unwrap_or_else(get_default_tls_config);
            let dtls_cert_opt = build_webrtc_dtls_certificate(wrtc_cfg)?;
            let allow_turn =
                !ws_only_no_sctp && (wrtc_cfg.jvb_use_turn || wrtc_cfg.turns_proxy_priority);
            let (tiers, built_proxies) = build_ice_server_tiers(
                &discovered_ice,
                wrtc_cfg,
                allow_turn,
                wrtc_cfg.turns_proxy_priority,
                &turns_tls_cfg,
            );
            turns_proxies = built_proxies;
            let mut built_pc = None;
            let mut has_turn_configured = false;

            for mut tier in tiers {
                materialize_tier_turns_proxies(
                    &mut tier,
                    &mut turns_proxies,
                    &turns_tls_cfg,
                    wrtc_cfg.turns_alpn,
                );
                if tier.servers.is_empty() {
                    continue;
                }
                let tier_label = tier.label;
                let tier_has_turn = tier.has_turn;
                let tier_urls = tier.display_urls;
                let mut media_engine = MediaEngine::default();
                media_engine.register_codec(audio_codec.clone(), RtpCodecKind::Audio)?;
                media_engine.register_codec(video_codec.clone(), RtpCodecKind::Video)?;

                let mut registered_audio_pts: HashSet<u8> = HashSet::from([WRTC_OPUS_PAYLOAD_TYPE]);
                let mut registered_video_pts: HashSet<u8> = HashSet::from([video_pt]);

                for pt in &session.audio_payload_types {
                    if pt.id == 0
                        || registered_audio_pts.contains(&pt.id)
                        || pt.name.eq_ignore_ascii_case("rtx")
                    {
                        continue;
                    }
                    let mime = match pt.name.to_ascii_lowercase().as_str() {
                        "opus" => MIME_TYPE_OPUS.to_owned(),
                        "telephone-event" => "audio/telephone-event".to_owned(),
                        other => format!("audio/{other}"),
                    };
                    let clock = if pt.clock_rate > 0 { pt.clock_rate } else { 48000 };
                    let rtcp_feedback = if pt.name.eq_ignore_ascii_case("opus") {
                        audio_rtcp_fb.clone()
                    } else {
                        vec![]
                    };
                    let param = RTCRtpCodecParameters {
                        rtp_codec: RTCRtpCodec {
                            mime_type: mime,
                            clock_rate: clock,
                            channels: pt.channels,
                            sdp_fmtp_line: pt.effective_sdp_fmtp(),
                            rtcp_feedback,
                        },
                        payload_type: pt.id,
                        ..Default::default()
                    };
                    if media_engine.register_codec(param, RtpCodecKind::Audio).is_ok() {
                        registered_audio_pts.insert(pt.id);
                    }
                }
                for pt in &session.audio_payload_types {
                    if pt.id == 0
                        || registered_audio_pts.contains(&pt.id)
                        || !pt.name.eq_ignore_ascii_case("rtx")
                    {
                        continue;
                    }
                    if let Some(apt) = pt.apt {
                        if registered_audio_pts.contains(&apt) {
                            let clock = if pt.clock_rate > 0 { pt.clock_rate } else { 48000 };
                            let param = RTCRtpCodecParameters {
                                rtp_codec: RTCRtpCodec {
                                    mime_type: "audio/rtx".to_owned(),
                                    clock_rate: clock,
                                    channels: 0,
                                    sdp_fmtp_line: format!("apt={apt}"),
                                    rtcp_feedback: vec![],
                                },
                                payload_type: pt.id,
                                ..Default::default()
                            };
                            if media_engine.register_codec(param, RtpCodecKind::Audio).is_ok() {
                                registered_audio_pts.insert(pt.id);
                            }
                        }
                    }
                }

                for pt in &session.video_payload_types {
                    if pt.id == 0
                        || registered_video_pts.contains(&pt.id)
                        || pt.name.eq_ignore_ascii_case("rtx")
                    {
                        continue;
                    }
                    let mime = match pt.name.to_ascii_lowercase().as_str() {
                        "vp8" => MIME_TYPE_VP8.to_owned(),
                        "vp9" => "video/VP9".to_owned(),
                        "h264" => "video/H264".to_owned(),
                        "av1" => "video/AV1".to_owned(),
                        other => format!("video/{other}"),
                    };
                    let clock = if pt.clock_rate > 0 { pt.clock_rate } else { 90000 };
                    let param = RTCRtpCodecParameters {
                        rtp_codec: RTCRtpCodec {
                            mime_type: mime,
                            clock_rate: clock,
                            channels: 0,
                            sdp_fmtp_line: pt.effective_sdp_fmtp(),
                            rtcp_feedback: video_rtcp_fb.clone(),
                        },
                        payload_type: pt.id,
                        ..Default::default()
                    };
                    if media_engine.register_codec(param, RtpCodecKind::Video).is_ok() {
                        registered_video_pts.insert(pt.id);
                    }
                }
                for pt in &session.video_payload_types {
                    if pt.id == 0
                        || registered_video_pts.contains(&pt.id)
                        || !pt.name.eq_ignore_ascii_case("rtx")
                    {
                        continue;
                    }
                    if let Some(apt) = pt.apt {
                        if registered_video_pts.contains(&apt) {
                            let clock = if pt.clock_rate > 0 { pt.clock_rate } else { 90000 };
                            let param = RTCRtpCodecParameters {
                                rtp_codec: RTCRtpCodec {
                                    mime_type: "video/rtx".to_owned(),
                                    clock_rate: clock,
                                    channels: 0,
                                    sdp_fmtp_line: format!("apt={apt}"),
                                    rtcp_feedback: vec![],
                                },
                                payload_type: pt.id,
                                ..Default::default()
                            };
                            if media_engine.register_codec(param, RtpCodecKind::Video).is_ok() {
                                registered_video_pts.insert(pt.id);
                            }
                        }
                    }
                }

                if !registered_video_pts.contains(&WRTC_VP8_FALLBACK_PAYLOAD_TYPE) {
                    let mut fallback_vcodec = video_codec.clone();
                    fallback_vcodec.payload_type = WRTC_VP8_FALLBACK_PAYLOAD_TYPE;
                    let _ = media_engine.register_codec(fallback_vcodec, RtpCodecKind::Video);
                }
                if !registered_video_pts.contains(&WRTC_VP8_PRIMARY_PAYLOAD_TYPE) {
                    let mut fallback_vcodec2 = video_codec.clone();
                    fallback_vcodec2.payload_type = WRTC_VP8_PRIMARY_PAYLOAD_TYPE;
                    let _ = media_engine.register_codec(fallback_vcodec2, RtpCodecKind::Video);
                }

                // Настраиваем RTCP/BWE-интерсепторы согласно политике `effective_bwe_mode`:
                // - Off: пустой Registry (без RTCP и TWCC — максимальная пропускная способность);
                // - RtcpOnly: стандартные RTCP SR/RR без transport-cc (повышенная совместимость в нестабильных сетях);
                // - Twcc: RTCP SR/RR + двусторонний TWCC (TwccSender + TwccReceiver с интервалом 20 мс).
                let rtcp_jitter = wrtc_cfg.rtcp_report_jitter_percent;
                let registry = match effective_bwe_mode {
                    WrtcBweMode::Off => Registry::new(),
                    WrtcBweMode::RtcpOnly => {
                        configure_rtcp_reports_with_jitter(Registry::new(), rtcp_jitter)
                    }
                    WrtcBweMode::Twcc => {
                        // Не включаем configure_nack без RFC 4588 RTX (отправка с rtx_ssrc + OSN unwrap),
                        // иначе при джиттере JVB/rtc переотправляют исходный SRTP index (дубли 3–7×).
                        let registry =
                            configure_rtcp_reports_with_jitter(Registry::new(), rtcp_jitter);
                        configure_twcc_sender_only(registry, &mut media_engine)?.with(
                            Slot::TwccReceiver,
                            TwccReceiverBuilder::new()
                                .with_interval(Duration::from_millis(WRTC_TWCC_RECEIVER_INTERVAL_MS))
                                .build(),
                        )
                    }
                };

                let tier_servers_clone = tier.servers.clone();
                let mut cfg_builder = RTCConfigurationBuilder::new().with_ice_servers(tier.servers);
                if let Some(ref cert) = dtls_cert_opt {
                    cfg_builder = cfg_builder.with_certificates(vec![cert.clone()]);
                }
                let config = cfg_builder.build();

                let setting_engine = SettingEngineBuilder::new()
                    .with_answering_dtls_role(RTCDtlsRole::Client)
                    .with_ice_timeouts(
                        Some(Duration::from_millis(wrtc_cfg.ice_disconnected_timeout_ms)),
                        Some(Duration::from_millis(wrtc_cfg.ice_failed_timeout_ms)),
                        Some(Duration::from_millis(wrtc_cfg.ice_keepalive_interval_ms)),
                    )
                    .with_turn_allocation_refresh_interval_cap(Duration::from_secs(
                        wrtc_cfg.turn_refresh_interval_secs.max(10),
                    ))
                    .with_sctp_max_receive_buffer_size(wrtc_cfg.sctp_max_receive_buffer_size)
                    .with_sctp_mtu(wrtc_cfg.sctp_mtu.min(1200) as _)
                    .with_receive_mtu(wrtc_cfg.receive_mtu)
                    .build();

                let handler = Arc::new(PeerEvents {
                    connected_tx: connected_tx.clone(),
                    is_connected: is_connected.clone(),
                    is_failed: is_failed.clone(),
                    has_ws: has_ws.clone(),
                    mode,
                    ws_only_no_sctp,
                    disconnected_at_ms: disconnected_at_ms.clone(),
                    start_instant,
                    failed_notify: failed_notify.clone(),
                    dc_is_open: dc_is_open.clone(),
                    dc_open_notify: dc_open_notify.clone(),
                    incoming_tx: incoming_tx.clone(),
                    remote_dc: remote_dc.clone(),
                    video_incoming_tx: video_incoming_tx.clone(),
                    expected_peer_video_ssrc: expected_peer_video_ssrc.clone(),
                    first_video_rx: first_video_rx.clone(),
                    last_video_rx_ms: last_video_rx_ms.clone(),
                    video_diag: video_diag.clone(),
                    jvb_ctrl: jvb_ctrl.clone(),
                    local_video_ssrc,
                    bg_tasks: bg_tasks.clone(),
                    xmpp_endpoints: xmpp_endpoints.clone(),
                });

                match PeerConnectionBuilder::new()
                    .with_configuration(config)
                    .with_setting_engine(setting_engine)
                    .with_media_engine(media_engine)
                    .with_interceptor_registry(registry)
                    .with_handler(handler)
                    .with_runtime(Arc::new(TunedTokioRuntime {
                        inner: TokioRuntime,
                        udp_socket_buffer_size: wrtc_cfg.udp_socket_buffer_size,
                    }))
                    .with_udp_addrs(allocate_distinct_udp_bind_addrs(
                        &bind_addr,
                        if ws_only_no_sctp {
                            1
                        } else {
                            wrtc_cfg.udp_ice_socket_count.clamp(1, 16)
                        },
                    ))
                    .with_dedicated_reactor_pool_size(
                        available_parallelism()
                            .map(|n| n.get())
                            .unwrap_or(1)
                            .clamp(1, wrtc_cfg.reactor_pool_size.max(1)),
                    )
                    .build()
                    .await
                {
                    Ok(pc_impl) => {
                        info!(
                            "[WRTC Media] PeerConnection built with {tier_label} (TURN={tier_has_turn}): {:?}",
                            tier_urls
                        );
                        ice_tier_summary = format!("{tier_label} {:?}", tier_urls);
                        has_turn_configured = tier_has_turn;
                        active_ice_servers = tier_servers_clone;
                        built_pc = Some(pc_impl);
                        break;
                    }
                    Err(e) => {
                        info!(
                            "[WRTC Media] ICE {tier_label} rejected by engine ({e}), falling back to next tier..."
                        );
                    }
                }
            }
            turns_proxies.retain(|p| {
                active_ice_servers
                    .iter()
                    .any(|srv| srv.urls.iter().any(|u| u == &p.local_turn_url))
            });

            if let Some(pc_impl) = built_pc {
                let pc: Arc<dyn PeerConnection> = Arc::new(pc_impl);

                let media_stream_id = generate_random_uuid_v4();
                let audio_track_id = generate_random_uuid_v4();
                let video_track_id = generate_random_uuid_v4();

                let audio_track_desc = MediaStreamTrack::new(
                    media_stream_id.clone(),
                    audio_track_id.clone(),
                    audio_track_id,
                    RtpCodecKind::Audio,
                    vec![RTCRtpEncodingParameters {
                        rtp_coding_parameters: RTCRtpCodingParameters {
                            ssrc: Some(local_ssrc),
                            ..Default::default()
                        },
                        codec: audio_codec.rtp_codec.clone(),
                        ..Default::default()
                    }],
                );
                let audio_track = Arc::new(TrackLocalStaticRTP::new(audio_track_desc));
                let _ = pc
                    .add_track(Arc::clone(&audio_track) as Arc<dyn TrackLocal>)
                    .await;

                let video_track_desc = MediaStreamTrack::new(
                    media_stream_id,
                    video_track_id.clone(),
                    video_track_id,
                    RtpCodecKind::Video,
                    vec![RTCRtpEncodingParameters {
                        rtp_coding_parameters: RTCRtpCodingParameters {
                            ssrc: Some(local_video_ssrc),
                            ..Default::default()
                        },
                        codec: video_codec.rtp_codec.clone(),
                        ..Default::default()
                    }],
                );
                let video_track = Arc::new(TrackLocalStaticRTP::new(video_track_desc));
                let _ = pc
                    .add_track(Arc::clone(&video_track) as Arc<dyn TrackLocal>)
                    .await;

                let mut data_channel_res = None;
                let local_ep_for_dc = local_ep.clone();
                let jvb_ctrl_dc_in = jvb_ctrl.clone();
                if session.has_data_channel && use_sctp_dc {
                    let dc_init = RTCDataChannelInit {
                        ordered: true,
                        max_packet_life_time: None,
                        max_retransmits: None,
                        protocol: "http://jitsi.org/protocols/colibri".to_string(),
                        negotiated: None,
                    };
                    match pc.create_data_channel("JVB data channel", Some(dc_init)).await {
                        Ok(dc) => {
                            let dc_is_open_in = dc_is_open.clone();
                            let dc_open_notify_in = dc_open_notify.clone();
                            let dc_in = Arc::clone(&dc);
                            let in_tx = incoming_tx.clone();
                            let active_constraints_dc = active_video_constraints.clone();
                            let xmpp_eps_dc_in = xmpp_endpoints.clone();

                            let dc_poll_task = tokio::spawn(async move {
                                while let Some(event) = dc_in.poll().await {
                                    match event {
                                        DataChannelEvent::OnOpen => {
                                            info!("[WRTC DataChannel] 'JVB data channel' state is now OPEN!");
                                            dc_is_open_in.store(true, Ordering::SeqCst);
                                            dc_open_notify_in.notify_waiters();
                                            let _ = dc_in
                                                .send_text(r#"{"colibriClass":"ClientHello"}"#)
                                                .await;
                                            if has_video_flag {
                                                if !local_ep_for_dc.is_empty() {
                                                    let vtype_msg = format!(
                                                        r#"{{"colibriClass":"SourceVideoTypeMessage","sourceName":"{}-v0","videoType":"desktop"}}"#,
                                                        local_ep_for_dc
                                                    );
                                                    let _ = dc_in.send_text(&vtype_msg).await;
                                                }
                                                let constraints = active_constraints_dc
                                                    .lock()
                                                    .ok()
                                                    .and_then(|g| g.clone())
                                                    .unwrap_or_else(|| {
                                                        ReceiverVideoConstraints::new_all(
                                                            video_max_height,
                                                        )
                                                    });
                                                let normalized = constraints
                                                    .with_assumed_bandwidth_bps(
                                                        video_assumed_bandwidth_bps,
                                                    )
                                                    .normalized_for(constraints_format);
                                                if let Ok(json) = serde_json::to_string(&normalized) {
                                                    info!(
                                                        "[WRTC DataChannel] Sent initial ReceiverVideoConstraints on open: {json}"
                                                    );
                                                    let _ = dc_in.send_text(&json).await;
                                                }
                                            }
                                        }
                                        DataChannelEvent::OnClose => {
                                            info!("[WRTC DataChannel] 'JVB data channel' closed.");
                                            dc_is_open_in.store(false, Ordering::SeqCst);
                                            break;
                                        }
                                        DataChannelEvent::OnError => {
                                            warn!("[WRTC DataChannel] Error event received");
                                        }
                                        DataChannelEvent::OnMessage(msg) => {
                                            if let Ok(colibri_msg) = serde_json::from_slice::<ColibriMessage>(&msg.data) {
                                                if colibri_msg.colibri_class == ColibriClass::EndpointMessage {
                                                    if let Some(ref sender) = colibri_msg.from {
                                                        if let Ok(mut set) = xmpp_eps_dc_in.lock() {
                                                            set.remove(sender);
                                                        }
                                                    }
                                                    if let Err(TrySendError::Full(_)) = in_tx.try_send(colibri_msg) {
                                                        warn!("[WRTC DataChannel] incoming_tx full, dropping EndpointMessage");
                                                    }
                                                } else if let Ok(text) = from_utf8(&msg.data) {
                                                    handle_jvb_control_message(&jvb_ctrl_dc_in, "JVB DC IN", text);
                                                }
                                            } else if let Ok(text) = from_utf8(&msg.data) {
                                                handle_jvb_control_message(&jvb_ctrl_dc_in, "JVB DC IN", text);
                                            }
                                        }
                                        _ => {}
                                    }
                                }
                            });
                            if let Ok(mut g) = bg_tasks.lock() {
                                g.push(dc_poll_task.abort_handle());
                            }
                            data_channel_res = Some(dc);
                        }
                        Err(e) => {
                            warn!("[WRTC DataChannel] Failed to create data channel: {e}");
                        }
                    }
                } else {
                    info!("[WRTC DataChannel] Operating strictly over Colibri-WS / XMPP with PacketBatcher (use_sctp_dc={use_sctp_dc}).");
                }

                let sdp_str = session.to_sdp_with_policy(
                    fallback_ip,
                    fallback_port,
                    0,
                    local_video_ssrc,
                    feedback_policy,
                );
                initial_remote_sdp = sdp_str.clone();
                if let Ok(offer) = RTCSessionDescription::offer(sdp_str) {
                    if pc.set_remote_description(offer).await.is_ok() {
                        if let Ok(answer) = pc.create_answer(None).await {
                            let _ = pc.set_local_description(answer.clone()).await;

                            let mut final_sdp = answer.sdp.clone();
                            let gather_attempts = if ws_only_no_sctp {
                                2
                            } else {
                                WRTC_ICE_GATHER_POLL_ATTEMPTS
                            };
                            for attempt in 0..gather_attempts {
                                if let Some(desc) = pc.local_description().await {
                                    if desc.sdp.contains("a=candidate:") {
                                        final_sdp = desc.sdp;
                                        let has_srflx = final_sdp.contains("typ srflx");
                                        let has_relay = final_sdp.contains("typ relay");
                                        let done = if has_turn_configured {
                                            (has_srflx && has_relay)
                                                || (has_relay && attempt >= 15)
                                                || ((has_srflx || has_relay) && attempt >= 35)
                                        } else {
                                            has_srflx
                                                || (final_sdp.contains("typ host") && attempt >= 15)
                                        };
                                        if done {
                                            break;
                                        }
                                    }
                                }
                                sleep(Duration::from_millis(WRTC_ICE_GATHER_POLL_INTERVAL_MS))
                                    .await;
                            }

                            let local_params = parse_sdp_answer(&final_sdp);
                            let cand_summary: Vec<String> = local_params
                                .candidates
                                .iter()
                                .filter_map(|c| {
                                    let p: Vec<&str> = c.split_whitespace().collect();
                                    if p.len() >= 8 && p[6] == "typ" {
                                        Some(format!("{}:{}:{}", p[7], p[4], p[5]))
                                    } else {
                                        None
                                    }
                                })
                                .collect();

                            info!(
                                "[WRTC Media] Generated local SDP Answer: ufrag={}, pwd={}, fp={}, candidates count={} {:?}",
                                local_params.ufrag,
                                local_params.pwd,
                                local_params.fingerprint,
                                local_params.candidates.len(),
                                cand_summary
                            );
                            local_candidates_summary = cand_summary;

                            let _ = xmpp
                                .accept_session(
                                    &session.sid,
                                    &session.from,
                                    local_ssrc,
                                    local_video_ssrc,
                                    video_pt,
                                    &local_params.ufrag,
                                    &local_params.pwd,
                                    &local_params.fingerprint,
                                    &local_params.fingerprint_hash,
                                    &local_params.candidates,
                                    session.has_data_channel && use_sctp_dc,
                                    has_video_flag,
                                    JingleAcceptNegotiation::from_session(session, feedback_policy),
                                )
                                .await;
                        }
                    }
                }

                let dc_opt_out = data_channel_res.clone();
                let remote_dc_out = remote_dc.clone();
                let dc_is_open_out = dc_is_open.clone();
                let is_connected_out = is_connected.clone();
                let dc_open_notify_out = dc_open_notify.clone();
                let has_ws_out = has_ws.clone();
                let ws_open_notify_out = ws_open_notify.clone();
                let ws_last_inbound_out = ws_last_inbound_ms.clone();
                let ws_probe_out = ws_ping_probe_ms.clone();
                let start_instant_out = start_instant;
                let ws_ctrl_tx_out = ws_ctrl_tx.clone();
                let ws_bulk_tx_out = ws_bulk_tx.clone();
                let xmpp_eps_out = xmpp_endpoints.clone();
                let active_constraints_out = active_video_constraints.clone();

                let has_colibri_ws_cfg = session.transport.colibri_ws_url.is_some();
                let delayed_constraints_pending = Arc::new(AtomicBool::new(false));
                let sender_task = tokio::spawn(async move {
                    if use_sctp_dc && dc_opt_out.is_some() && !dc_is_open_out.load(Ordering::SeqCst) {
                        let _ = timeout(
                            Duration::from_millis(800),
                            dc_open_notify_out.notified(),
                        )
                        .await;
                    } else if !use_sctp_dc && has_colibri_ws_cfg && !has_ws_out.load(Ordering::SeqCst) {
                        let _ = timeout(
                            Duration::from_millis(1200),
                            ws_open_notify_out.notified(),
                        )
                        .await;
                    }
                    info!(
                        "[WRTC DataChannel] Outgoing sender loop active (is_open={}, has_ws={}, use_sctp_dc={})",
                        dc_is_open_out.load(Ordering::SeqCst),
                        has_ws_out.load(Ordering::SeqCst),
                        use_sctp_dc
                    );

                    loop {
                        let (
                            json_str,
                            msg_to_opt,
                            is_batch,
                            is_astp,
                            is_keepalive,
                            is_probe,
                            is_discovery,
                            is_p2p_sig,
                            is_video_stall,
                            is_bwe_report,
                        ) = tokio::select! {
                            biased;
                            ctrl_opt = ctrl_outgoing_rx.recv() => {
                                match ctrl_opt {
                                    Some(msg) => {
                                        let is_batch = matches!(msg.msg_payload, WrtcMessage::AstpBatch { .. });
                                        let is_astp = matches!(msg.msg_payload, WrtcMessage::Astp { .. });
                                        let is_keepalive = matches!(msg.msg_payload, WrtcMessage::Ping | WrtcMessage::Pong);
                                        let is_probe = matches!(msg.msg_payload, WrtcMessage::Ping | WrtcMessage::Astp { .. } | WrtcMessage::AstpBatch { .. });
                                        let is_discovery = matches!(
                                            msg.msg_payload,
                                            WrtcMessage::Discover { .. } | WrtcMessage::Beacon { .. }
                                        );
                                        let is_p2p_sig = matches!(
                                            msg.msg_payload,
                                            WrtcMessage::P2pOffer { .. }
                                                | WrtcMessage::P2pAnswer { .. }
                                                | WrtcMessage::P2pCandidate { .. }
                                        );
                                        let is_video_stall = matches!(msg.msg_payload, WrtcMessage::VideoRxStall { .. } | WrtcMessage::VideoConstraintsRefresh);
                                        let is_bwe_report = matches!(msg.msg_payload, WrtcMessage::BweReport { .. });
                                        let msg_to_opt = msg.to.clone();
                                        let Ok(json_str) = serde_json::to_string(&msg) else { continue; };
                                        (json_str, msg_to_opt, is_batch, is_astp, is_keepalive, is_probe, is_discovery, is_p2p_sig, is_video_stall, is_bwe_report)
                                    }
                                    None => break,
                                }
                            }
                            raw_opt = raw_outgoing_rx.recv() => {
                                match raw_opt {
                                    Some(raw) => (raw, None, false, false, false, false, false, false, false, false),
                                    None => break,
                                }
                            }
                            msg_opt = outgoing_rx.recv() => {
                                match msg_opt {
                                    Some(msg) => {
                                        let is_batch = matches!(msg.msg_payload, WrtcMessage::AstpBatch { .. });
                                        let is_astp = matches!(msg.msg_payload, WrtcMessage::Astp { .. });
                                        let is_keepalive = matches!(msg.msg_payload, WrtcMessage::Ping | WrtcMessage::Pong);
                                        let is_probe = matches!(msg.msg_payload, WrtcMessage::Ping | WrtcMessage::Astp { .. } | WrtcMessage::AstpBatch { .. });
                                        let is_discovery = matches!(
                                            msg.msg_payload,
                                            WrtcMessage::Discover { .. } | WrtcMessage::Beacon { .. }
                                        );
                                        let is_p2p_sig = matches!(
                                            msg.msg_payload,
                                            WrtcMessage::P2pOffer { .. }
                                                | WrtcMessage::P2pAnswer { .. }
                                                | WrtcMessage::P2pCandidate { .. }
                                        );
                                        let is_video_stall = matches!(msg.msg_payload, WrtcMessage::VideoRxStall { .. } | WrtcMessage::VideoConstraintsRefresh);
                                        let is_bwe_report = matches!(msg.msg_payload, WrtcMessage::BweReport { .. });
                                        let msg_to_opt = msg.to.clone();
                                        let Ok(json_str) = serde_json::to_string(&msg) else { continue; };
                                        (json_str, msg_to_opt, is_batch, is_astp, is_keepalive, is_probe, is_discovery, is_p2p_sig, is_video_stall, is_bwe_report)
                                    }
                                    None => break,
                                }
                            }
                        };

                        let target_is_xmpp_only = msg_to_opt
                            .as_deref()
                            .map(|to_ep| {
                                xmpp_eps_out
                                    .lock()
                                    .map(|set| set.contains(to_ep))
                                    .unwrap_or(false)
                            })
                            .unwrap_or(false);

                        let mut sent = false;
                        let mut xmpp_sent = false;
                        // Сигнализация P2P Direct (Offer/Answer/Candidate) идёт в первую очередь через надёжный XMPP MUC,
                        // чтобы провисания Colibri-WS или UDP/SCTP никогда не срывали обмен SDP/ICE.
                        if is_p2p_sig {
                            info!("[XMPP MUC JSON OUT (P2P SIG)]: {json_str}");
                            if xmpp_json_sender.try_send_json(msg_to_opt.as_deref(), &json_str) {
                                sent = true;
                                xmpp_sent = true;
                            }
                        }

                        // Используем SCTP DataChannel ТОЛЬКО когда разрешён SCTP (use_sctp_dc), живы и SCTP (dc_is_open), и UDP ICE (is_connected),
                        // И при этом удалённый пир НЕ находится в режиме только XMPP MUC (target_is_xmpp_only == false).
                        if !sent
                            && !target_is_xmpp_only
                            && use_sctp_dc
                            && dc_is_open_out.load(Ordering::SeqCst)
                            && is_connected_out.load(Ordering::SeqCst)
                        {
                            if let Some(ref dc_out) = dc_opt_out {
                                if is_batch || is_astp || is_keepalive || is_bwe_report {
                                    trace!("[JVB DC OUT]: {json_str}");
                                } else {
                                    info!("[JVB DC OUT]: {json_str}");
                                }

                                for attempt in 0..WRTC_DC_SEND_MAX_RETRIES {
                                    match timeout(
                                        Duration::from_millis(250),
                                        dc_out.send_text(&json_str),
                                    )
                                    .await
                                    {
                                        Ok(Ok(_)) => {
                                            sent = true;
                                            break;
                                        }
                                        _ => {
                                            let r_dc_opt = remote_dc_out.lock().await.clone();
                                            if let Some(r_dc) = r_dc_opt {
                                                if matches!(
                                                    timeout(
                                                        Duration::from_millis(250),
                                                        r_dc.send_text(&json_str),
                                                    )
                                                    .await,
                                                    Ok(Ok(_))
                                                ) {
                                                    sent = true;
                                                    break;
                                                }
                                            }
                                            if attempt + 1 < WRTC_DC_SEND_MAX_RETRIES {
                                                sleep(Duration::from_millis(
                                                    WRTC_DC_SEND_RETRY_DELAY_MS,
                                                ))
                                                .await;
                                            }
                                        }
                                    }
                                }
                            }
                        }

                        let is_constraints = !is_astp && !is_batch && !is_keepalive && json_str.contains("ReceiverVideoConstraints");
                        let constraints_copy = if is_constraints { Some(json_str.clone()) } else { None };

                        if !sent && !target_is_xmpp_only && has_ws_out.load(Ordering::SeqCst) {
                            if is_astp || is_batch || is_keepalive || is_bwe_report {
                                trace!("[JVB WS OUT]: {json_str}");
                            } else {
                                info!("[JVB WS OUT]: {json_str}");
                            }
                            if is_probe {
                                let now_ms = (start_instant_out.elapsed().as_millis() as u64).max(1);
                                let _ = ws_probe_out.compare_exchange(
                                    0,
                                    now_ms,
                                    Ordering::SeqCst,
                                    Ordering::SeqCst,
                                );
                            }
                            if !is_batch {
                                if let Err(e) = ws_ctrl_tx_out.try_send(json_str.clone()) {
                                    match e {
                                        TrySendError::Full(_) => {
                                            warn!("[WRTC WS] Control queue full for control frame, routing to XMPP fallback");
                                        }
                                        TrySendError::Closed(_) => {}
                                    }
                                } else {
                                    sent = true;
                                }
                            } else if let Err(e) = ws_bulk_tx_out.try_send(json_str.clone()) {
                                match e {
                                    TrySendError::Full(_) => {
                                        trace!("[WRTC WS] Bulk queue full, tail-dropping AstpBatch");
                                    }
                                    TrySendError::Closed(_) => {}
                                }
                            } else {
                                sent = true;
                            }
                        } else if !sent && !target_is_xmpp_only && !has_colibri_ws_cfg && use_sctp_dc {
                            if let Some(ref dc_out) = dc_opt_out {
                                if !dc_is_open_out.load(Ordering::SeqCst) {
                                    let _ = timeout(
                                        Duration::from_millis(250),
                                        dc_open_notify_out.notified(),
                                    )
                                    .await;
                                }
                                if dc_is_open_out.load(Ordering::SeqCst)
                                    && matches!(
                                        timeout(
                                            Duration::from_millis(250),
                                            dc_out.send_text(&json_str),
                                        )
                                        .await,
                                        Ok(Ok(_))
                                    )
                                {
                                    sent = true;
                                }
                            }
                        }

                        // Резервная доставка через XMPP MUC `<json-message>`, когда ни SCTP DataChannel, ни Colibri-WS
                        // недоступны (например, под Белыми Списками, когда `*.ktalk.host` заблокирован, а сигналинг `*.ktalk.ru` жив),
                        // либо когда целевой пир (`target_is_xmpp_only`) общается через XMPP MUC.
                        let is_bulk_data = is_batch;
                        let has_fast_text_channel = !target_is_xmpp_only
                            && (has_ws_out.load(Ordering::SeqCst)
                                || (use_sctp_dc
                                    && dc_is_open_out.load(Ordering::SeqCst)
                                    && is_connected_out.load(Ordering::SeqCst)));
                        let allow_xmpp_fallback = !is_constraints
                            && !is_bwe_report
                            && (!is_bulk_data || (!has_fast_text_channel && mode != WrtcMode::MediaVideo));
                        if !sent && allow_xmpp_fallback {
                            if is_astp || is_batch || is_keepalive {
                                trace!("[XMPP MUC JSON OUT]: {json_str}");
                            } else {
                                info!("[XMPP MUC JSON OUT]: {json_str}");
                            }
                            if xmpp_json_sender.try_send_json(msg_to_opt.as_deref(), &json_str) {
                                sent = true;
                                xmpp_sent = true;
                            }
                        }

                        let ws_last_ms = ws_last_inbound_out.load(Ordering::Relaxed);
                        let now_ms = start_instant_out.elapsed().as_millis() as u64;
                        let ws_stale = ws_last_ms > 0 && now_ms.saturating_sub(ws_last_ms) >= 5_000;
                        let mirror_control_to_xmpp = !xmpp_sent
                            && (is_discovery
                                || (ws_stale && (is_keepalive || is_astp || is_video_stall)));
                        if mirror_control_to_xmpp {
                            trace!("[XMPP MUC JSON MIRROR OUT]: {json_str}");
                            let _ = xmpp_json_sender.try_send_json(msg_to_opt.as_deref(), &json_str);
                        }

                        if !sent
                            && is_constraints
                            && delayed_constraints_pending
                                .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
                                .is_ok()
                        {
                            // Критично: отправка отложенных ограничений выполняется в фоне,
                            // чтобы не блокировать основной цикл отправки сообщений (discover, ping, auth)!
                            // Дедупликация через `delayed_constraints_pending` гарантирует не более одной
                            // фоновой задачи повтора; на каждой попытке берётся актуальное значение из
                            // `active_video_constraints`.
                            let dc_is_open_bg = dc_is_open_out.clone();
                            let is_connected_bg = is_connected_out.clone();
                            let dc_opt_bg = dc_opt_out.clone();
                            let remote_dc_bg = remote_dc_out.clone();
                            let has_ws_bg = has_ws_out.clone();
                            let ws_ctrl_tx_bg = ws_ctrl_tx_out.clone();
                            let active_constraints_bg = active_constraints_out.clone();
                            let fallback_json_bg = constraints_copy.unwrap_or_default();
                            let pending_flag_bg = delayed_constraints_pending.clone();
                            tokio::spawn(async move {
                                for _ in 0..WRTC_CONSTRAINTS_RETRY_ATTEMPTS {
                                    sleep(Duration::from_millis(
                                        WRTC_CONSTRAINTS_RETRY_INTERVAL_MS,
                                    ))
                                    .await;
                                    let latest_json = active_constraints_bg
                                        .lock()
                                        .ok()
                                        .and_then(|g| g.as_ref().and_then(|c| serde_json::to_string(c).ok()))
                                        .unwrap_or_else(|| fallback_json_bg.clone());
                                    if use_sctp_dc && dc_is_open_bg.load(Ordering::SeqCst) && is_connected_bg.load(Ordering::SeqCst) {
                                        if let Some(ref dc_out) = dc_opt_bg {
                                            if dc_out.send_text(&latest_json).await.is_ok() {
                                                info!("[WRTC Constraints] Sent delayed video constraints via DataChannel");
                                                break;
                                            }
                                        }
                                        let r_dc_opt = remote_dc_bg.lock().await.clone();
                                        if let Some(r_dc) = r_dc_opt {
                                            if r_dc.send_text(&latest_json).await.is_ok() {
                                                info!("[WRTC Constraints] Sent delayed video constraints via Remote DataChannel");
                                                break;
                                            }
                                        }
                                    }
                                    if has_ws_bg.load(Ordering::SeqCst) {
                                        if ws_ctrl_tx_bg.try_send(latest_json).is_ok() {
                                            info!("[WRTC Constraints] Sent delayed video constraints via Colibri-WS");
                                            break;
                                        }
                                    }
                                }
                                pending_flag_bg.store(false, Ordering::SeqCst);
                            });
                        }
                    }
                });
                if let Ok(mut g) = bg_tasks.lock() {
                    g.push(sender_task.abort_handle());
                }

                // В чистом режиме Colibri-WS (без фолбека на SCTP DataChannel) НЕ запускаем генераторы
                // UDP RTP (Opus / VP8 keepalive), чтобы случайный UDP-пакет в нестабильных сетях
                // не переключил медиасервер с живого TCP/TLS Colibri-WS на нестабильный UDP-транспорт.
                if !ws_only_no_sctp {
                    let track_keepalive = Arc::clone(&audio_track);
                    let seq_c = Arc::new(AtomicU16::new(0));
                    let ts_c = Arc::new(AtomicU32::new(0));
                    // Если активен видеопоток (has_video_flag), не спамим 50 пакетов/сек пустого Opus-аудио,
                    // так как VP8 RTP и ICE STUN уже поддерживают NAT-маппинг, а 50 pps аудио в стандартном Jitsi
                    // вызывают форвардинг немаппированного аудио-SSRC и спам в логах webrtc::peer_connection::driver.
                    let interval_ms = if has_video_flag {
                        5000
                    } else if audio_keepalive_ms > 0 && audio_keepalive_ms <= 100 {
                        audio_keepalive_ms as u64
                    } else {
                        20
                    };
                    let samples_per_packet =
                        (u64::from(WRTC_OPUS_CLOCK_RATE) * interval_ms.min(100) / 1000) as u32;
                    let is_connected_a = Arc::clone(&is_connected);
                    let is_failed_a = Arc::clone(&is_failed);
                    let ice_failed_wait_ms = wrtc_cfg.ice_failed_timeout_ms;

                    let opus_task = tokio::spawn(async move {
                        let start = Instant::now();
                        while !is_connected_a.load(Ordering::SeqCst) {
                            if is_failed_a.load(Ordering::SeqCst)
                                || start.elapsed() > Duration::from_millis(ice_failed_wait_ms)
                            {
                                return;
                            }
                            sleep(Duration::from_millis(50)).await;
                        }
                        info!(
                            "[WRTC Media] Starting Opus silence keepalive (interval: {}ms, samples: {})",
                            interval_ms, samples_per_packet
                        );
                        let mut ka_interval = interval(Duration::from_millis(interval_ms));
                        ka_interval.set_missed_tick_behavior(MissedTickBehavior::Skip);
                        let silence_payload = Bytes::from_static(&WRTC_OPUS_SILENCE_FRAME);
                        loop {
                            ka_interval.tick().await;
                            if is_failed_a.load(Ordering::SeqCst) {
                                break;
                            }
                            let seq = seq_c.fetch_add(1, Ordering::Relaxed);
                            let ts = ts_c.fetch_add(samples_per_packet, Ordering::Relaxed);
                            let rtp_packet = RtpPacket {
                                header: RtpHeader {
                                    version: 2,
                                    padding: false,
                                    extension: false,
                                    marker: false,
                                    payload_type: WRTC_OPUS_PAYLOAD_TYPE,
                                    sequence_number: seq,
                                    timestamp: ts,
                                    ssrc: local_ssrc,
                                    csrc: vec![],
                                    extension_profile: 0,
                                    extensions: vec![],
                                    extensions_padding: 0,
                                },
                                payload: silence_payload.clone(),
                            };
                            if let Err(e) = track_keepalive.write_rtp(rtp_packet).await {
                                trace!("[WRTC Media] Opus silence write_rtp transient error: {e}");
                            }
                        }
                    });
                    if let Ok(mut g) = bg_tasks.lock() {
                        g.push(opus_task.abort_handle());
                    }

                    if has_video_flag {
                        let video_track_keepalive = Arc::clone(&video_track);
                        let video_seq_c = Arc::clone(&video_seq);
                        let video_ts_c = Arc::clone(&video_ts);
                        let last_video_tx_c = Arc::clone(&last_video_tx_ms);
                        let video_write_lock_c = Arc::clone(&video_write_lock);
                        let video_diag_ka = Arc::clone(&video_diag);
                        let start_instant_c = start_instant;
                        let v_pt = video_pt;
                        let v_ssrc = local_video_ssrc;
                        let is_connected_v = Arc::clone(&is_connected);
                        let is_failed_v = Arc::clone(&is_failed);
                        let has_ws_v = Arc::clone(&has_ws);
                        let disconnected_at_v = Arc::clone(&disconnected_at_ms);
                        let failed_notify_v = Arc::clone(&failed_notify);
                        let ws_only_no_sctp_v = ws_only_no_sctp;
                        let video_keepalive_ms = wrtc_cfg.video_keepalive_interval_ms.max(100);
                        let video_keepalive_jitter = wrtc_cfg.video_keepalive_jitter_percent;
                        let video_idle_suppress_ms = (video_keepalive_ms * 4) / 5;
                        let vp8_task = tokio::spawn(async move {
                            let start = Instant::now();
                            while !is_connected_v.load(Ordering::SeqCst) {
                                if is_failed_v.load(Ordering::SeqCst)
                                    || start.elapsed() > Duration::from_millis(ice_failed_wait_ms)
                                {
                                    return;
                                }
                                sleep(Duration::from_millis(50)).await;
                            }
                            info!(
                                "[WRTC Media] Starting VP8 video keepalive (interval: {}ms, jitter: ±{}%)",
                                video_keepalive_ms,
                                video_keepalive_jitter
                            );
                            let ka_base = Duration::from_millis(video_keepalive_ms);
                            let mut next_ka_at = TokioInstant::now()
                                + jittered_duration(ka_base, video_keepalive_jitter);

                            loop {
                                sleep_until(next_ka_at).await;
                                next_ka_at = TokioInstant::now()
                                    + jittered_duration(ka_base, video_keepalive_jitter);
                                if is_failed_v.load(Ordering::SeqCst)
                                    || video_diag_ka.video_tx_closed.load(Ordering::Acquire)
                                {
                                    break;
                                }
                                let elapsed_ms = start_instant_c.elapsed().as_millis() as u64;
                                if elapsed_ms.saturating_sub(last_video_tx_c.load(Ordering::Relaxed))
                                    < video_idle_suppress_ms
                                {
                                    // Не инжектируем пустые кадры посреди активного потока данных
                                    continue;
                                }

                                let mut last_ts_guard = video_write_lock_c.lock().await;
                                let elapsed_ms = start_instant_c.elapsed().as_millis() as u64;
                                if elapsed_ms.saturating_sub(last_video_tx_c.load(Ordering::Relaxed))
                                    < video_idle_suppress_ms
                                {
                                    continue;
                                }

                                let frame_num = video_ts_c.fetch_add(1, Ordering::Relaxed);
                                let seq = (frame_num & 0xFFFF) as u16;
                                video_seq_c.store(seq.wrapping_add(1), Ordering::Relaxed);
                                let pic_id = (frame_num & 0x7FFF) as u16;
                                let wall_ts =
                                    ((start_instant_c.elapsed().as_micros() * 90) / 1000) as u32;
                                let ts = if (wall_ts.wrapping_sub(*last_ts_guard) as i32) <= 0 {
                                    last_ts_guard.wrapping_add(1)
                                } else {
                                    wall_ts
                                };
                                *last_ts_guard = ts;
                                last_video_tx_c.store(elapsed_ms, Ordering::Relaxed);

                                let mut keepalive_payload =
                                    BytesMut::with_capacity(4 + VP8_KEYFRAME_1080P_HEADER.len());

                                keepalive_payload.put_u8(0x90);
                                keepalive_payload.put_u8(0x80);
                                keepalive_payload.put_u8(0x80 | ((pic_id >> 8) as u8));
                                keepalive_payload.put_u8((pic_id & 0xFF) as u8);
                                keepalive_payload.put_slice(&VP8_KEYFRAME_1080P_HEADER);

                                let rtp_packet = RtpPacket {
                                    header: RtpHeader {
                                        version: 2,
                                        padding: false,
                                        extension: false,
                                        marker: true,
                                        payload_type: v_pt,
                                        sequence_number: seq,
                                        timestamp: ts,
                                        ssrc: v_ssrc,
                                        csrc: vec![],
                                        extension_profile: 0,
                                        extensions: vec![],
                                        extensions_padding: 0,
                                    },
                                    payload: keepalive_payload.freeze(),
                                };
                                let write_res = timeout(
                                    Duration::from_millis(250),
                                    video_track_keepalive.write_rtp(rtp_packet),
                                )
                                .await;
                                if let Err(raw_err) = match write_res {
                                    Ok(inner) => inner.map_err(|err| err.to_string()),
                                    Err(_) => Err("keepalive write_rtp timed out after 250ms".to_string()),
                                } {
                                    video_diag_ka.video_tx_errors.fetch_add(1, Ordering::Relaxed);
                                    let now_ms = start_instant_c.elapsed().as_millis() as u64;
                                    let (is_closed, short_err) = classify_write_rtp_error(&raw_err);
                                    if is_closed {
                                        if mark_video_tx_closed(
                                            &video_diag_ka,
                                            &is_connected_v,
                                            &disconnected_at_v,
                                            &has_ws_v,
                                            &is_failed_v,
                                            &failed_notify_v,
                                            ws_only_no_sctp_v,
                                            now_ms,
                                        ) {
                                            warn!(
                                                "[WRTC Media] VP8 keepalive fatal sender channel error: {short_err} (elapsed={now_ms}ms, has_ws={})",
                                                has_ws_v.load(Ordering::SeqCst)
                                            );
                                        }
                                        break;
                                    }
                                    if should_log_video_tx_err(&video_diag_ka, now_ms) {
                                        warn!("[WRTC Media] VP8 video keepalive write_rtp error: {short_err}");
                                    }
                                }
                            }
                        });
                        if let Ok(mut g) = bg_tasks.lock() {
                            g.push(vp8_task.abort_handle());
                        }
                    }
                }

                peer_connection_opt = Some(pc);
                data_channel_opt = data_channel_res;
                audio_track_opt = Some(audio_track);
                video_track_opt = if has_video_flag { Some(video_track) } else { None };
            }
        }

        if mode == WrtcMode::Ws
            && session_opt
                .and_then(|s| s.transport.colibri_ws_url.as_ref())
                .is_some()
        {
            for _ in 0..80 {
                if has_ws.load(Ordering::SeqCst) || is_failed.load(Ordering::SeqCst) {
                    break;
                }
                sleep(Duration::from_millis(25)).await;
            }
        }

        Ok(Self {
            peer_connection: peer_connection_opt,
            data_channel: data_channel_opt,
            audio_track: audio_track_opt,
            video_track: video_track_opt,
            ssrc: local_ssrc,
            video_ssrc: local_video_ssrc,
            video_payload_type: video_pt,
            video_seq,
            video_ts,
            expected_peer_video_ssrc,
            outgoing_tx,
            ctrl_outgoing_tx,
            raw_outgoing_tx,
            incoming_rx: Mutex::new(incoming_rx),
            video_incoming_rx: Mutex::new(video_incoming_rx),
            provider_kind,
            mode,
            ws_fallback_to_sctp,
            dc_is_open,
            has_ws,
            ws_reconnect_since_ms,
            p2p_alive,
            is_connected,
            is_failed,
            disconnected_at_ms,
            failed_notify,
            first_video_rx,
            first_video_tx,
            start_instant,
            last_video_rx_ms,
            last_video_tx_ms,
            video_diag,
            jvb_ctrl,
            force_keyframe_remaining,
            video_write_lock,
            remote_sdp: Mutex::new(initial_remote_sdp),
            colibri_ws_ip,
            active_video_constraints,
            video_assumed_bandwidth_bps,
            video_max_height,
            bind_addr,
            ice_tier_summary,
            local_candidates_summary,
            turns_proxies,
            active_ice_servers: StdMutex::new(active_ice_servers),
            bg_tasks,
            watchdog_disconnected_timeout_ms: wrtc_cfg
                .watchdog_disconnected_timeout_secs
                .saturating_mul(1000)
                .max(1000),
            watchdog_channel_grace_secs: wrtc_cfg.watchdog_channel_grace_secs.max(1),
            peer_close_timeout_secs: wrtc_cfg.peer_close_timeout_secs.max(1),
            pc_closed: AtomicBool::new(false),
        })
    }

    pub fn colibri_ws_ip(&self) -> Option<IpAddr> {
        self.colibri_ws_ip.lock().ok().and_then(|g| *g)
    }

    pub fn set_p2p_alive(&self, alive: bool) {
        self.p2p_alive.store(alive, Ordering::SeqCst);
    }

    pub fn check_dead_reason(&self) -> Option<&'static str> {
        if self.is_failed.load(Ordering::SeqCst) {
            return Some("PeerConnection or Colibri-WS failed/closed");
        }
        // Если активен прямой P2P DataChannel, транзиентные обрывы JVB/Colibri-WS не должны рвать туннель.
        if matches!(self.mode, WrtcMode::P2pDirect | WrtcMode::Auto)
            && self.p2p_alive.load(Ordering::SeqCst)
        {
            return None;
        }
        // Читаем has_ws ДО ws_reconnect_since_ms (оба SeqCst): если Colibri-WS в окне
        // фонового переподключения, не рвём всю MUC/Jingle-сессию на транзиентном разрыве.
        let ws_open = self.has_ws.load(Ordering::SeqCst);
        let ws_reconnecting = if ws_open {
            false
        } else {
            let since_ms = self.ws_reconnect_since_ms.load(Ordering::SeqCst);
            since_ms > 0
                && (self.start_instant.elapsed().as_millis() as u64).saturating_sub(since_ms)
                    < WRTC_COLIBRI_WS_RECONNECT_GRACE_SECS * 1000
        };
        // Если активен TCP/TLS канал Colibri-WS (has_ws == true) или идёт его реконнект,
        // проседание/блокировка UDP ICE (например, Белые Списки) НЕ должны рвать живую сессию!
        if !ws_open && !ws_reconnecting {
            let disc_ms = self.disconnected_at_ms.load(Ordering::SeqCst);
            if disc_ms > 0 {
                let now_ms = self.start_instant.elapsed().as_millis() as u64;
                if now_ms.saturating_sub(disc_ms) >= self.watchdog_disconnected_timeout_ms {
                    return Some("PeerConnection remained Disconnected past watchdog timeout (and no Colibri-WS active)");
                }
            }
        }
        let video_media_alive = matches!(self.mode, WrtcMode::MediaVideo | WrtcMode::Auto)
            && self.video_track.is_some()
            && !self.video_diag.video_tx_closed.load(Ordering::Acquire)
            && self.is_connected.load(Ordering::SeqCst);
        let sctp_dc_alive =
            self.dc_is_open.load(Ordering::SeqCst) && self.is_connected.load(Ordering::SeqCst);
        if self.start_instant.elapsed() > Duration::from_secs(self.watchdog_channel_grace_secs)
            && !ws_open
            && !ws_reconnecting
            && !sctp_dc_alive
            && !video_media_alive
        {
            return Some(
                "All WRTC channels (Colibri-WS, DataChannel, and MediaVideo ICE) are closed/disconnected",
            );
        }
        None
    }

    pub fn force_next_keyframe(&self) {
        self.force_keyframe_remaining
            .store(WRTC_REASSERT_FORCE_KEYFRAMES, Ordering::Relaxed);
    }

    pub fn effective_mode(&self, p2p_open: bool) -> &'static str {
        match self.mode {
            WrtcMode::MediaVideo => "VIDEO",
            WrtcMode::Ws => {
                if self.ws_fallback_to_sctp
                    || (!self.has_ws.load(Ordering::SeqCst) && self.dc_is_open.load(Ordering::SeqCst))
                {
                    "JVB_DC"
                } else {
                    "WS"
                }
            }
            WrtcMode::JvbDatachannel => "JVB_DC",
            WrtcMode::P2pDirect => "P2P",
            WrtcMode::Auto => {
                if p2p_open {
                    "P2P"
                } else if self.dc_is_open.load(Ordering::SeqCst) {
                    "JVB_DC"
                } else if self.has_ws.load(Ordering::SeqCst) {
                    "WS"
                } else if self.video_track.is_some() {
                    "VIDEO"
                } else {
                    "WS"
                }
            }
        }
    }

    pub fn set_expected_peer_video_ssrc(&self, ssrc: u32) {
        self.expected_peer_video_ssrc.store(ssrc, Ordering::SeqCst);
    }

    pub async fn add_remote_video_ssrc(&self, ssrc: u32) {
        if !matches!(self.mode, WrtcMode::MediaVideo | WrtcMode::Auto)
            || ssrc == 0
            || ssrc == self.video_ssrc
            || ssrc == 10002
        {
            return;
        }
        let Some(ref pc) = self.peer_connection else {
            return;
        };

        let mut sdp_guard = self.remote_sdp.lock().await;
        if sdp_guard.is_empty() {
            return;
        }
        if sdp_guard.contains(&format!("a=mid:v_{ssrc}\r\n"))
            || sdp_guard.contains(&format!("a=ssrc:{ssrc} "))
        {
            self.force_next_keyframe();
            return;
        }

        let updated_sdp = append_remote_video_ssrc_to_sdp(&sdp_guard, ssrc, self.video_payload_type);
        match RTCSessionDescription::offer(updated_sdp.clone()) {
            Ok(offer) => {
                if let Err(e) = pc.set_remote_description(offer).await {
                    warn!(
                        "[WRTC Media] add_remote_video_ssrc({ssrc}) set_remote_description error: {e}"
                    );
                    return;
                }
                match pc.create_answer(None).await {
                    Ok(answer) => {
                        if let Err(e) = pc.set_local_description(answer).await {
                            warn!(
                                "[WRTC Media] add_remote_video_ssrc({ssrc}) set_local_description error: {e}"
                            );
                            return;
                        }
                        *sdp_guard = updated_sdp;
                        self.force_next_keyframe();
                        info!(
                            "[WRTC Media] Bound remote video SSRC {ssrc} to dedicated Recvonly transceiver (mid=v_{ssrc})"
                        );
                    }
                    Err(e) => {
                        warn!(
                            "[WRTC Media] add_remote_video_ssrc({ssrc}) create_answer error: {e}"
                        );
                    }
                }
            }
            Err(e) => {
                warn!("[WRTC Media] add_remote_video_ssrc({ssrc}) invalid SDP offer: {e}");
            }
        }
    }

    pub async fn add_remote_audio_ssrc(&self, ssrc: u32) {
        if ssrc == 0 || ssrc == self.ssrc || ssrc == 10001 {
            return;
        }
        let Some(ref pc) = self.peer_connection else {
            return;
        };

        let mut sdp_guard = self.remote_sdp.lock().await;
        if sdp_guard.is_empty() {
            return;
        }
        if sdp_guard.contains(&format!("a=mid:a_{ssrc}\r\n"))
            || sdp_guard.contains(&format!("a=ssrc:{ssrc} "))
        {
            return;
        }

        let updated_sdp = append_remote_audio_ssrc_to_sdp(&sdp_guard, ssrc);
        match RTCSessionDescription::offer(updated_sdp.clone()) {
            Ok(offer) => {
                if let Err(e) = pc.set_remote_description(offer).await {
                    warn!(
                        "[WRTC Media] add_remote_audio_ssrc({ssrc}) set_remote_description error: {e}"
                    );
                    return;
                }
                match pc.create_answer(None).await {
                    Ok(answer) => {
                        if let Err(e) = pc.set_local_description(answer).await {
                            warn!(
                                "[WRTC Media] add_remote_audio_ssrc({ssrc}) set_local_description error: {e}"
                            );
                            return;
                        }
                        *sdp_guard = updated_sdp;
                    }
                    Err(e) => {
                        warn!(
                            "[WRTC Media] add_remote_audio_ssrc({ssrc}) create_answer error: {e}"
                        );
                    }
                }
            }
            Err(e) => {
                warn!("[WRTC Media] add_remote_audio_ssrc({ssrc}) invalid SDP offer: {e}");
            }
        }
    }

    pub fn video_rx_age_ms(&self) -> Option<u64> {
        let last = self.last_video_rx_ms.load(Ordering::Relaxed);
        if last == 0 {
            None
        } else {
            let now = self.start_instant.elapsed().as_millis() as u64;
            Some(now.saturating_sub(last))
        }
    }

    /// Проверяет, форвардит ли JVB видеопоток указанного пира согласно последнему `ForwardedSources`.
    /// Возвращает `None`, если JVB ещё ни разу не присылал `ForwardedSources`.
    pub fn is_remote_video_forwarded(&self, remote_ep: &str) -> Option<bool> {
        if self.jvb_ctrl.last_forwarded_sources_ms.load(Ordering::Relaxed) == 0 {
            return None;
        }
        if remote_ep.is_empty() {
            return Some(self.jvb_ctrl.any_remote_video_forwarded.load(Ordering::Relaxed));
        }
        let target_src = format!("{remote_ep}-v0");
        if let Ok(guard) = self.jvb_ctrl.forwarded_sources.lock() {
            Some(
                guard
                    .iter()
                    .any(|s| s == remote_ep || s == &target_src),
            )
        } else {
            Some(self.jvb_ctrl.any_remote_video_forwarded.load(Ordering::Relaxed))
        }
    }

    /// Возвращает актуальную оценку JVB downlink BWE (бит/с), если она получена за последние 15 секунд.
    pub fn jvb_estimated_dl_bps(&self) -> Option<u64> {
        let bps = self.jvb_ctrl.jvb_estimated_dl_bps.load(Ordering::Relaxed);
        let ts = self.jvb_ctrl.last_jvb_bwe_ms.load(Ordering::Relaxed);
        if bps == 0 || ts == 0 {
            return None;
        }
        let now_ms = self.start_instant.elapsed().as_millis() as u64;
        if now_ms.saturating_sub(ts) <= 15_000 {
            Some(bps)
        } else {
            None
        }
    }

    /// Возвращает `true`, если JVB явно ограничил исходящее видео до 0px (`SenderVideoConstraints idealHeight=0`).
    pub fn is_sender_video_suppressed(&self) -> bool {
        self.jvb_ctrl.sender_ideal_height.load(Ordering::Relaxed) == 0
    }

    /// Возвращает текущее ограничение высоты исходящего видео от JVB
    /// (`SenderVideoConstraints`/`SenderSourceConstraints`, по умолчанию `u32::MAX`).
    pub fn sender_video_height_limit(&self) -> u32 {
        self.jvb_ctrl.sender_ideal_height.load(Ordering::Relaxed)
    }

    pub fn video_tx_errors(&self) -> u64 {
        self.video_diag.video_tx_errors.load(Ordering::Relaxed)
    }

    /// Возвращает `true`, если внутренний канал `SenderRtp` закрылся (`SendError` от `write_rtp`).
    pub fn is_video_tx_closed(&self) -> bool {
        self.video_diag.video_tx_closed.load(Ordering::Acquire)
    }

    pub fn mark_video_rx_verified(&self) {
        let now_ms = (self.start_instant.elapsed().as_millis() as u64).max(1);
        self.last_video_rx_ms.store(now_ms, Ordering::Relaxed);
    }

    pub async fn add_remote_ssrcs(&self, audio_ssrcs: &[u32], video_ssrcs: &[u32]) {
        self.add_remote_ssrcs_with_rtx(audio_ssrcs, video_ssrcs, &[])
            .await;
    }

    pub async fn add_remote_ssrcs_with_rtx(
        &self,
        audio_ssrcs: &[u32],
        video_ssrcs: &[u32],
        rtx_pairs: &[(u32, u32)],
    ) {
        let filtered_audio: Vec<u32> = audio_ssrcs
            .iter()
            .copied()
            .filter(|&s| s != 0 && s != self.ssrc && s != 10001)
            .collect();
        let filtered_video: Vec<u32> = if matches!(self.mode, WrtcMode::MediaVideo | WrtcMode::Auto) {
            video_ssrcs
                .iter()
                .copied()
                .filter(|&s| s != 0 && s != self.video_ssrc && s != 10002)
                .collect()
        } else {
            Vec::new()
        };
        if filtered_audio.is_empty() && filtered_video.is_empty() {
            return;
        }
        let Some(ref pc) = self.peer_connection else {
            return;
        };
        let mut sdp_guard = self.remote_sdp.lock().await;
        if sdp_guard.is_empty() {
            return;
        }
        let updated_sdp = append_remote_ssrcs_with_rtx_to_sdp(
            &sdp_guard,
            &filtered_audio,
            &filtered_video,
            rtx_pairs,
            self.video_payload_type,
        );
        if updated_sdp == *sdp_guard {
            if !filtered_video.is_empty() {
                self.force_next_keyframe();
            }
            return;
        }
        match RTCSessionDescription::offer(updated_sdp.clone()) {
            Ok(offer) => {
                if let Err(e) = pc.set_remote_description(offer).await {
                    warn!("[WRTC Media] add_remote_ssrcs set_remote_description error: {e}");
                    return;
                }
                match pc.create_answer(None).await {
                    Ok(answer) => {
                        if let Err(e) = pc.set_local_description(answer).await {
                            warn!(
                                "[WRTC Media] add_remote_ssrcs set_local_description error: {e}"
                            );
                            return;
                        }
                        *sdp_guard = updated_sdp;
                        if !filtered_video.is_empty() {
                            self.force_next_keyframe();
                        }
                        info!(
                            "[WRTC Media] Batched remote SDP update applied (audio: {:?}, video: {:?})",
                            filtered_audio, filtered_video
                        );
                    }
                    Err(e) => {
                        warn!("[WRTC Media] add_remote_ssrcs create_answer error: {e}");
                    }
                }
            }
            Err(e) => {
                warn!("[WRTC Media] add_remote_ssrcs invalid SDP offer: {e}");
            }
        }
    }

    pub async fn send_video_frame(&self, astp_data: &[u8]) -> AnyhowResult<()> {
        self.send_video_frame_tagged(TAG_UNTAGGED, astp_data).await
    }

    pub async fn send_video_frame_tagged(&self, client_tag: u16, astp_data: &[u8]) -> AnyhowResult<()> {
        let mut payload = BytesMut::with_capacity(VP8_ASTP_PREFIX_LEN + astp_data.len());
        payload.put_bytes(0, VP8_ASTP_PREFIX_LEN);
        payload.put_slice(astp_data);
        self.send_video_frame_preallocated(client_tag, payload).await?;
        Ok(())
    }

    /// Заполняет 26-байтный заголовок VP8 + Client Tag напрямую в начало преаллоцированного `BytesMut`
    /// (созданного через `wrap_packet_slice_with_headroom`) и отправляет RTP-пакет без повторных аллокаций
    /// и без `memcpy` зашифрованного ASTP-пейлоуда. Возвращает замороженный `Bytes` (срез `26..` содержит ASTP).
    pub async fn send_video_frame_preallocated(
        &self,
        client_tag: u16,
        mut payload: BytesMut,
    ) -> AnyhowResult<Bytes> {
        let Some(ref track) = self.video_track else {
            bail!("Video track not initialized");
        };
        if self.video_diag.video_tx_closed.load(Ordering::Acquire) {
            bail!("VP8 sender channel closed");
        }
        if payload.len() < VP8_ASTP_PREFIX_LEN {
            bail!("Preallocated VP8 buffer is shorter than VP8_ASTP_PREFIX_LEN");
        }

        if self.first_video_tx.swap(false, Ordering::Relaxed) {
            info!(
                "[WRTC Media Video OUT] First video frame transmitted (SSRC: {}, tag: 0x{:04X}, len: {} bytes)",
                self.video_ssrc,
                client_tag,
                payload.len() - VP8_ASTP_PREFIX_LEN
            );
        }

        // Сериализуем инкремент (seq, pic_id, ts) и вызов write_rtp через video_write_lock,
        // чтобы при параллельной отправке кадры гарантированно попадали в сокет и JVB
        // строго в порядке возрастания seq и реального 90 кГц RTP timestamp.
        let mut last_ts_guard = self.video_write_lock.lock().await;
        if self.video_diag.video_tx_closed.load(Ordering::Acquire) {
            bail!("VP8 sender channel closed");
        }

        let frame_num = self.video_ts.fetch_add(1, Ordering::Relaxed);
        let seq = (frame_num & 0xFFFF) as u16;
        self.video_seq.store(seq.wrapping_add(1), Ordering::Relaxed);
        let pic_id = (frame_num & 0x7FFF) as u16;
        let wall_ts = ((self.start_instant.elapsed().as_micros() * 90) / 1000) as u32;
        let ts = if (wall_ts.wrapping_sub(*last_ts_guard) as i32) <= 0 {
            last_ts_guard.wrapping_add(1)
        } else {
            wall_ts
        };
        *last_ts_guard = ts;

        let elapsed_ms = self.start_instant.elapsed().as_millis() as u64;
        self.last_video_tx_ms.store(elapsed_ms, Ordering::Relaxed);
        let mut cur = self.force_keyframe_remaining.load(Ordering::Relaxed);
        while cur > 0 {
            match self.force_keyframe_remaining.compare_exchange_weak(
                cur,
                cur - 1,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => break,
                Err(next) => cur = next,
            }
        }
        // КРИТИЧНО: Всегда маркируем каждый RTP-пакет как самодостаточный VP8 Keyframe (P=0, 1920x1080).
        // Использование P-frame (VP8_INTERFRAME_HEADER, P=1) приводит к тому, что при потере даже одного
        // UDP-пакета на участке Server->JVB или JVB->Client фильтр Vp8AdaptiveTrackProjectionContext в JVB
        // переходит в состояние needsKeyframe=true и отбрасывает ВСЕ последующие P-frame пакеты (включая
        // TCP ACK'и и одиночные RTO-ретрансляции), вызывая провалы в 0.00 bits/sec на 9–11 секунд.
        payload[0] = 0x90;
        payload[1] = 0x80;
        payload[2] = 0x80 | ((pic_id >> 8) as u8);
        payload[3] = (pic_id & 0xFF) as u8;
        payload[4..24].copy_from_slice(&VP8_KEYFRAME_1080P_HEADER);
        payload[24..26].copy_from_slice(&client_tag.to_be_bytes());

        let frozen = payload.freeze();
        let rtp_packet = RtpPacket {
            header: RtpHeader {
                version: 2,
                padding: false,
                extension: false,
                marker: true,
                payload_type: self.video_payload_type,
                sequence_number: seq,
                timestamp: ts,
                ssrc: self.video_ssrc,
                csrc: vec![],
                extension_profile: 0,
                extensions: vec![],
                extensions_padding: 0,
            },
            payload: frozen.clone(),
        };

        let write_res = timeout(Duration::from_millis(250), track.write_rtp(rtp_packet)).await;
        if let Err(raw_err) = match write_res {
            Ok(inner) => inner.map_err(|err| err.to_string()),
            Err(_) => Err("write_rtp timed out after 250ms".to_string()),
        } {
            self.video_diag.video_tx_errors.fetch_add(1, Ordering::Relaxed);
            let (is_closed, short_err) = classify_write_rtp_error(&raw_err);
            if is_closed {
                let ws_only_no_sctp =
                    matches!(self.mode, WrtcMode::Ws) && !self.ws_fallback_to_sctp;
                if mark_video_tx_closed(
                    &self.video_diag,
                    &self.is_connected,
                    &self.disconnected_at_ms,
                    &self.has_ws,
                    &self.is_failed,
                    &self.failed_notify,
                    ws_only_no_sctp,
                    elapsed_ms,
                ) {
                    warn!(
                        "[WRTC Media Video OUT] Fatal sender channel error: {short_err} (elapsed={elapsed_ms}ms, has_ws={}, dc_open={}, diag=[{}])",
                        self.has_ws.load(Ordering::SeqCst),
                        self.dc_is_open.load(Ordering::SeqCst),
                        self.video_diag_summary()
                    );
                }
                return Err(anyhow!("VP8 sender channel closed: {short_err}"));
            }
            if should_log_video_tx_err(&self.video_diag, elapsed_ms) {
                warn!("[WRTC Media Video OUT] VP8 write_rtp error: {short_err}");
            }
            return Err(anyhow!("VP8 write_rtp error: {short_err}"));
        }
        self.video_diag.video_tx_frames.fetch_add(1, Ordering::Relaxed);
        Ok(frozen)
    }

    /// Возвращает компактную диагностическую сводку счётчиков RTP/VP8 и возрастов пакетов.
    pub fn video_diag_summary(&self) -> String {
        let now_ms = self.start_instant.elapsed().as_millis() as u64;
        let age_fmt = |ts: u64| -> String {
            if ts == 0 {
                "none".to_string()
            } else {
                format!("{}ms", now_ms.saturating_sub(ts))
            }
        };
        let d = &self.video_diag;
        format!(
            "raw_v_rx={} (age={}, ssrc={}, exp_ssrc={}), valid_v_rx={} (age={}), ka_v_rx={}, drop[desc={},hdr={},ssrc={},full={}], v_tx={} (age={}, err={}, closed={}), a_rx={} (age={})",
            d.raw_video_rtp_rx.load(Ordering::Relaxed),
            age_fmt(d.last_raw_video_rx_ms.load(Ordering::Relaxed)),
            d.last_video_rx_ssrc.load(Ordering::Relaxed),
            self.expected_peer_video_ssrc.load(Ordering::Relaxed),
            d.valid_video_rx.load(Ordering::Relaxed),
            age_fmt(self.last_video_rx_ms.load(Ordering::Relaxed)),
            d.empty_keepalive_rx.load(Ordering::Relaxed),
            d.drop_desc.load(Ordering::Relaxed),
            d.drop_hdr.load(Ordering::Relaxed),
            d.drop_ssrc.load(Ordering::Relaxed),
            d.drop_chan_full.load(Ordering::Relaxed),
            d.video_tx_frames.load(Ordering::Relaxed),
            age_fmt(self.last_video_tx_ms.load(Ordering::Relaxed)),
            d.video_tx_errors.load(Ordering::Relaxed),
            d.video_tx_closed.load(Ordering::Relaxed),
            d.audio_rtp_rx.load(Ordering::Relaxed),
            age_fmt(d.last_audio_rx_ms.load(Ordering::Relaxed)),
        )
    }

    pub async fn send_video_constraints(&self, constraints: &ReceiverVideoConstraints) -> AnyhowResult<()> {
        let normalized = constraints
            .clone()
            .with_assumed_bandwidth_bps(self.video_assumed_bandwidth_bps)
            .normalized_for(self.provider_kind.video_constraints_format());
        if let Ok(mut g) = self.active_video_constraints.lock() {
            *g = Some(normalized.clone());
        }
        let json = serde_json::to_string(&normalized)?;
        match self.raw_outgoing_tx.try_send(json) {
            Ok(()) => Ok(()),
            Err(TrySendError::Full(_)) => {
                warn!("[WRTC] Raw outgoing queue full; dropping ReceiverVideoConstraints update");
                Ok(())
            }
            Err(TrySendError::Closed(_)) => Err(anyhow!("WebRTC DataChannel write channel closed")),
        }
    }

    pub async fn recv_video_frame(&self) -> Option<Bytes> {
        let mut rx = self.video_incoming_rx.lock().await;
        rx.recv().await
    }

    pub fn try_recv_video_frame(&self) -> Option<Bytes> {
        if let Ok(mut rx) = self.video_incoming_rx.try_lock() {
            rx.try_recv().ok()
        } else {
            None
        }
    }

    pub async fn send(&self, msg: ColibriMessage) -> AnyhowResult<()> {
        match &msg.msg_payload {
            WrtcMessage::AstpBatch { .. } => match self.outgoing_tx.try_send(msg) {
                Ok(()) => Ok(()),
                Err(TrySendError::Full(_)) => {
                    trace!("[WRTC] Bulk outgoing queue full; tail-dropping AstpBatch");
                    Ok(())
                }
                Err(TrySendError::Closed(_)) => {
                    Err(anyhow!("WebRTC DataChannel write channel closed"))
                }
            },
            WrtcMessage::BweReport { .. } => match self.ctrl_outgoing_tx.try_send(msg) {
                Ok(()) => Ok(()),
                Err(TrySendError::Full(_)) => {
                    trace!("[WRTC] Control outgoing queue full; dropping BweReport");
                    Ok(())
                }
                Err(TrySendError::Closed(_)) => {
                    Err(anyhow!("WebRTC DataChannel control channel closed"))
                }
            },
            _ => match timeout(Duration::from_millis(250), self.ctrl_outgoing_tx.send(msg)).await {
                Ok(Ok(())) => Ok(()),
                Ok(Err(_)) => Err(anyhow!("WebRTC DataChannel control channel closed")),
                Err(_) => {
                    warn!("[WRTC] Control outgoing queue stalled; dropping control frame");
                    Err(anyhow!("WebRTC DataChannel control channel stalled"))
                }
            },
        }
    }

    pub async fn recv(&self) -> Option<ColibriMessage> {
        let mut rx = self.incoming_rx.lock().await;
        rx.recv().await
    }

    pub async fn rotate_turn_credentials(&self, discovered: &[XmppIceServer]) {
        let Some(ref pc) = self.peer_connection else {
            return;
        };
        let Some(fresh_turn) = discovered
            .iter()
            .find(|s| s.is_turn && !s.username.is_empty() && !s.credential.is_empty())
        else {
            return;
        };
        let updated_servers = {
            let Ok(mut guard) = self.active_ice_servers.lock() else {
                return;
            };
            if guard.is_empty() {
                return;
            }
            let mut changed = false;
            for srv in guard.iter_mut() {
                if !srv.username.is_empty()
                    && (srv.username != fresh_turn.username
                        || srv.credential != fresh_turn.credential)
                {
                    srv.username = fresh_turn.username.clone();
                    srv.credential = fresh_turn.credential.clone();
                    changed = true;
                }
            }
            if !changed {
                return;
            }
            guard.clone()
        };
        let new_cfg = RTCConfigurationBuilder::new()
            .with_ice_servers(updated_servers)
            .build();
        if let Err(e) = pc.set_configuration(new_cfg).await {
            warn!("[WRTC Media] TURN credential rotation warning: {e}");
        } else {
            info!(
                "[WRTC Media] Rotated live TURN credentials via extdisco (username={})",
                fresh_turn.username
            );
        }
    }

    pub async fn close(&self) -> AnyhowResult<()> {
        self.is_failed.store(true, Ordering::SeqCst);
        self.is_connected.store(false, Ordering::SeqCst);
        self.ws_reconnect_since_ms.store(0, Ordering::SeqCst);
        self.has_ws.store(false, Ordering::SeqCst);
        if let Ok(mut tasks) = self.bg_tasks.lock() {
            for handle in tasks.drain(..) {
                handle.abort();
            }
        }
        if !self.pc_closed.swap(true, Ordering::SeqCst) {
            let close_secs = self.peer_close_timeout_secs;
            if let Some(ref pc) = self.peer_connection {
                let _ = timeout(Duration::from_secs(close_secs), pc.close()).await;
            }
        }
        Ok(())
    }
}

impl Drop for WrtcPeer {
    fn drop(&mut self) {
        self.is_failed.store(true, Ordering::SeqCst);
        self.is_connected.store(false, Ordering::SeqCst);
        self.ws_reconnect_since_ms.store(0, Ordering::SeqCst);
        self.has_ws.store(false, Ordering::SeqCst);
        if let Ok(mut tasks) = self.bg_tasks.lock() {
            for handle in tasks.drain(..) {
                handle.abort();
            }
        }
        if !self.pc_closed.swap(true, Ordering::SeqCst) {
            let close_secs = self.peer_close_timeout_secs;
            if let Some(pc) = self.peer_connection.take() {
                if let Ok(handle) = TokioHandle::try_current() {
                    handle.spawn(async move {
                        let _ = timeout(Duration::from_secs(close_secs), pc.close()).await;
                    });
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use boring::x509::X509;
    use rtc::interceptor::SenderReportBuilder;

    #[test]
    fn test_jittered_duration_bounds_and_zero() {
        let base = Duration::from_secs(10);
        assert_eq!(jittered_duration(base, 0), base);
        for _ in 0..64 {
            let d = jittered_duration(base, 25);
            assert!(d >= Duration::from_millis(7499) && d <= Duration::from_millis(12501));
        }
        assert_eq!(jittered_duration(Duration::ZERO, 50), Duration::ZERO);
    }

    #[test]
    fn test_build_webrtc_dtls_certificate_chrome_like_and_variants() {
        let mut cfg = WrtcConfig::default();
        let cert = build_webrtc_dtls_certificate(&cfg)
            .expect("ecdsa_p256 build must succeed")
            .expect("ecdsa_p256 must produce cert");
        let der = cert
            .dtls_certificate
            .certificate
            .first()
            .expect("must have DER cert");
        let parsed = X509::from_der(der.as_ref()).expect("valid X509 DER");
        let subj_cn = parsed
            .subject_name()
            .entries_by_nid(Nid::COMMONNAME)
            .next()
            .and_then(|e| e.data().as_utf8().ok())
            .map(|s| s.to_string());
        assert_eq!(subj_cn.as_deref(), Some("WebRTC"));
        assert!(
            parsed.subject_alt_names().is_none(),
            "Chrome WebRTC DTLS cert must not include SAN extension"
        );
        let serial_bn = parsed.serial_number().to_bn().unwrap();
        assert!(!serial_bn.is_negative());
        // RFC 5280 §4.1.2.5.1: даты до 2050 года обязаны кодироваться как UTCTime (0x17, len=13).
        let utc_time_tags = der.as_ref().windows(2).filter(|w| *w == [0x17, 0x0d]).count();
        assert!(
            utc_time_tags >= 2,
            "expected UTCTime (0x17 0x0d) for both validity dates, got {utc_time_tags}"
        );
        let gen_time_tags = der.as_ref().windows(2).filter(|w| *w == [0x18, 0x0f]).count();
        assert_eq!(
            gen_time_tags, 0,
            "DTLS cert before 2050 must not encode validity as GeneralizedTime"
        );

        cfg.dtls_cert_key_type = "ecdsa_p384".to_string();
        cfg.dtls_cert_common_name = "CustomCN".to_string();
        let cert_p384 = build_webrtc_dtls_certificate(&cfg).unwrap().unwrap();
        let parsed_p384 =
            X509::from_der(cert_p384.dtls_certificate.certificate[0].as_ref()).unwrap();
        assert_eq!(
            AsRef::<str>::as_ref(
                &parsed_p384
                    .subject_name()
                    .entries_by_nid(Nid::COMMONNAME)
                    .next()
                    .unwrap()
                    .data()
                    .as_utf8()
                    .unwrap()
            ),
            "CustomCN"
        );

        cfg.dtls_cert_key_type = "ed25519".to_string();
        assert!(build_webrtc_dtls_certificate(&cfg).unwrap().is_some());

        cfg.dtls_cert_key_type = "default".to_string();
        assert!(build_webrtc_dtls_certificate(&cfg).unwrap().is_none());
    }

    #[test]
    fn test_jittered_rtcp_report_interceptor_bounds() {
        let base = Duration::from_secs(1);
        let min_inner = JitteredRtcpReportInterceptor::<()>::min_interval_for(base, 50);
        assert_eq!(min_inner, Duration::from_millis(500));
        let mut interceptor = JitteredRtcpReportInterceptor::new(
            SenderReportBuilder::new().with_interval(min_inner).build(),
            base,
            min_inner,
            50,
        );
        assert!(interceptor.poll_timeout().is_none());

        let stream_info = StreamInfo {
            ssrc: 0x11223344,
            clock_rate: 90_000,
            ..Default::default()
        };
        interceptor.bind_local_stream(&stream_info);
        let t0 = Instant::now();
        let rtp_pkt = RtpPacket {
            header: RtpHeader {
                version: 2,
                payload_type: 96,
                sequence_number: 1,
                timestamp: 1000,
                ssrc: 0x11223344,
                ..Default::default()
            },
            payload: Bytes::from_static(&[0x90, 0x80, 0x80, 0x01]),
        };
        let tagged = TaggedPacket {
            now: t0,
            transport: Default::default(),
            message: rtc::interceptor::AttributedPacket::new(rtc::interceptor::Packet::Rtp(
                rtp_pkt,
            )),
        };
        interceptor.handle_write(tagged).unwrap();
        let _ = interceptor.poll_write();
        let due = interceptor.poll_timeout().expect("timer must be armed");
        let delta = due.duration_since(t0);
        assert!(delta >= Duration::from_millis(500) && delta <= Duration::from_millis(1501));

        // Early tick before `due` must not fire or re-arm.
        interceptor
            .handle_timeout(due - Duration::from_millis(10))
            .unwrap();
        assert_eq!(interceptor.poll_timeout(), Some(due));

        // Firing at `due` with real timestamp emits RTCP SenderReport and re-arms within bounds.
        interceptor.handle_timeout(due).unwrap();
        assert!(
            interceptor.poll_write().is_some(),
            "real-time handle_timeout at due must trigger inner RTCP SenderReport"
        );
        let next_due = interceptor
            .poll_timeout()
            .expect("timer must re-arm while stream is bound");
        let next_delta = next_due.duration_since(due);
        assert!(
            next_delta >= Duration::from_millis(500) && next_delta <= Duration::from_millis(1501)
        );

        // Unbinding all streams clears timer (no unconditional re-arm / busy-loop).
        interceptor.unbind_local_stream(&stream_info);
        if interceptor.inner.poll_timeout().is_none() {
            assert!(interceptor.poll_timeout().is_none());
        }
    }

    #[test]
    fn test_normalize_ed25519_pkcs8_strict_der() {
        let seed = [0x42u8; 32];
        let mut v1 = vec![
            0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22,
            0x04, 0x20,
        ];
        v1.extend_from_slice(&seed);
        assert_eq!(normalize_ed25519_pkcs8_to_v1(&v1).unwrap(), v1);

        // ring-style PKCS#8 v2 OneAsymmetricKey with [1] BIT STRING publicKey.
        let mut v2 = vec![
            0x30, 0x51, 0x02, 0x01, 0x01, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22,
            0x04, 0x20,
        ];
        v2.extend_from_slice(&seed);
        v2.extend_from_slice(&[0x81, 0x21, 0x00]);
        v2.extend_from_slice(&[0x99u8; 32]);
        assert_eq!(normalize_ed25519_pkcs8_to_v1(&v2).unwrap(), v1);

        // Must reject shifted pattern inside arbitrary bytes (no .windows().position() false positive).
        let mut shifted = vec![0x30, 0x2f, 0x02, 0x01, 0x00, 0xff];
        shifted.extend_from_slice(&[
            0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20,
        ]);
        shifted.extend_from_slice(&seed);
        assert!(normalize_ed25519_pkcs8_to_v1(&shifted).is_err());

        // Must reject trailing garbage on v1 or v2.
        let mut v1_trailing = v1.clone();
        v1_trailing[1] += 1;
        v1_trailing.push(0x00);
        assert!(normalize_ed25519_pkcs8_to_v1(&v1_trailing).is_err());
    }

    #[test]
    fn test_jittered_rtcp_receiver_report_and_exact_timeout_sync() {
        struct MockReportInner {
            min_interval: Duration,
            next_due: Option<Instant>,
            observed_timeout_nows: Vec<Instant>,
            rearm_after_timeout: bool,
        }

        impl SansioProtocol<TaggedPacket, TaggedPacket, ()> for MockReportInner {
            type Rout = TaggedPacket;
            type Wout = TaggedPacket;
            type Eout = ();
            type Error = RtcError;
            type Time = Instant;

            fn handle_read(&mut self, msg: TaggedPacket) -> Result<(), Self::Error> {
                if self.next_due.is_none() {
                    self.next_due = Some(msg.now + self.min_interval);
                }
                Ok(())
            }
            fn poll_read(&mut self) -> Option<Self::Rout> {
                None
            }
            fn handle_write(&mut self, _msg: TaggedPacket) -> Result<(), Self::Error> {
                Ok(())
            }
            fn poll_write(&mut self) -> Option<Self::Wout> {
                None
            }
            fn handle_timeout(&mut self, now: Instant) -> Result<(), Self::Error> {
                self.observed_timeout_nows.push(now);
                self.next_due = if self.rearm_after_timeout {
                    Some(now + self.min_interval)
                } else {
                    None
                };
                Ok(())
            }
            fn poll_timeout(&mut self) -> Option<Instant> {
                self.next_due
            }
        }

        impl Interceptor for MockReportInner {
            fn bind_local_stream(&mut self, _info: &StreamInfo) {}
            fn unbind_local_stream(&mut self, _info: &StreamInfo) {
                self.next_due = None;
            }
            fn bind_remote_stream(&mut self, _info: &StreamInfo) {}
            fn unbind_remote_stream(&mut self, _info: &StreamInfo) {
                self.next_due = None;
            }
        }

        let base = Duration::from_secs(1);
        let min_inner = JitteredRtcpReportInterceptor::<()>::min_interval_for(base, 50);
        assert_eq!(min_inner, Duration::from_millis(500));
        assert_eq!(
            JitteredRtcpReportInterceptor::<()>::min_interval_for(base, 99),
            Duration::from_millis(50)
        );

        let inner = MockReportInner {
            min_interval: min_inner,
            next_due: None,
            observed_timeout_nows: Vec::new(),
            rearm_after_timeout: false,
        };
        let mut mock_jitter = JitteredRtcpReportInterceptor::new(inner, base, min_inner, 50);
        let stream_info = StreamInfo {
            ssrc: 0x55667788,
            clock_rate: 90_000,
            ..Default::default()
        };
        mock_jitter.bind_remote_stream(&stream_info);
        let t0 = Instant::now();
        let pkt = TaggedPacket {
            now: t0,
            transport: Default::default(),
            message: rtc::interceptor::AttributedPacket::new(rtc::interceptor::Packet::Rtp(
                RtpPacket {
                    header: RtpHeader {
                        version: 2,
                        payload_type: 96,
                        sequence_number: 1,
                        timestamp: 1000,
                        ssrc: 0x55667788,
                        ..Default::default()
                    },
                    payload: Bytes::from_static(&[0x90, 0x80, 0x80, 0x01]),
                },
            )),
        };
        mock_jitter.handle_read(pkt).unwrap();
        let due = mock_jitter.poll_timeout().expect("timer must be armed");
        assert!(due >= t0 + Duration::from_millis(500));

        // When fired at `due`, inner must receive exact `due` (never future-shifted) and clear `next_due`.
        mock_jitter.handle_timeout(due).unwrap();
        assert_eq!(mock_jitter.inner.observed_timeout_nows, vec![due]);
        assert!(mock_jitter.poll_timeout().is_none());

        // ReceiverReport integration smoke check.
        let mut rr = JitteredRtcpReportInterceptor::new(
            ReceiverReportBuilder::new().with_interval(min_inner).build(),
            base,
            min_inner,
            50,
        );
        rr.bind_remote_stream(&stream_info);
        rr.handle_read(TaggedPacket {
            now: t0,
            transport: Default::default(),
            message: rtc::interceptor::AttributedPacket::new(rtc::interceptor::Packet::Rtp(
                RtpPacket {
                    header: RtpHeader {
                        version: 2,
                        payload_type: 96,
                        sequence_number: 2,
                        timestamp: 2000,
                        ssrc: 0x55667788,
                        ..Default::default()
                    },
                    payload: Bytes::from_static(&[0x90, 0x80, 0x80, 0x01]),
                },
            )),
        })
        .unwrap();
        let _ = rr.poll_read();
        let rr_due = rr.poll_timeout().expect("ReceiverReport timer must arm");
        rr.handle_timeout(rr_due).unwrap();
        assert!(rr.poll_write().is_some());
    }

    #[test]
    fn test_build_ice_server_tiers_lazy_proxy_has_turn_accuracy() {
        let mut wrtc_cfg = WrtcConfig::default();
        wrtc_cfg.turns_lazy_proxy = true;
        wrtc_cfg.turns_proxy_priority = false;
        let tls_cfg = get_default_tls_config();

        let stun = XmppIceServer {
            urls: vec!["stun:198.51.100.1:3478".to_string()],
            username: String::new(),
            credential: String::new(),
            host: "198.51.100.1".to_string(),
            port: 3478,
            is_turn: false,
            is_tcp_or_tls: false,
            resolved_ips: vec!["198.51.100.1".parse().unwrap()],
        };
        let turns = XmppIceServer {
            urls: vec!["turns:turn.example:443?transport=tcp".to_string()],
            username: "u".to_string(),
            credential: "p".to_string(),
            host: "turn.example".to_string(),
            port: 443,
            is_turn: true,
            is_tcp_or_tls: true,
            resolved_ips: vec!["198.51.100.2".parse().unwrap()],
        };

        let (tiers, proxies) =
            build_ice_server_tiers(&[stun, turns.clone()], &wrtc_cfg, true, false, &tls_cfg);
        assert!(proxies.is_empty(), "lazy mode must not spawn proxies eagerly");
        assert_eq!(tiers[0].label, "Tier 1: UDP STUN + UDP TURN");
        assert!(!tiers[0].has_turn);
        assert_eq!(tiers[1].label, "Tier 2: STUN + TURN + TURNS");
        assert!(!tiers[1].has_turn, "deferred TURNS must not set has_turn before spawn");
        assert_eq!(tiers[1].deferred_turns.len(), 1);

        // Priority mode puts Tier 2 first, still deferring spawn until tier iteration.
        let (prio_tiers, prio_proxies) =
            build_ice_server_tiers(&[turns], &wrtc_cfg, true, true, &tls_cfg);
        assert!(prio_proxies.is_empty());
        assert_eq!(prio_tiers[0].label, "Tier 2: STUN + TURN + TURNS (priority)");
        assert!(!prio_tiers[0].has_turn);
        assert!(prio_tiers[0].servers.is_empty());
        assert_eq!(prio_tiers[0].deferred_turns.len(), 1);
    }

    #[tokio::test]
    async fn test_materialize_tier_turns_proxies_sets_has_turn_on_spawn() {
        let mut wrtc_cfg = WrtcConfig::default();
        wrtc_cfg.turns_lazy_proxy = true;
        let tls_cfg = get_default_tls_config();
        let turns = XmppIceServer {
            urls: vec!["turns:turn.example:443?transport=tcp".to_string()],
            username: "u".to_string(),
            credential: "p".to_string(),
            host: "turn.example".to_string(),
            port: 443,
            is_turn: true,
            is_tcp_or_tls: true,
            resolved_ips: vec!["127.0.0.1".parse().unwrap()],
        };
        let (mut tiers, mut proxies) =
            build_ice_server_tiers(&[turns], &wrtc_cfg, true, true, &tls_cfg);
        assert!(!tiers[0].has_turn);
        materialize_tier_turns_proxies(&mut tiers[0], &mut proxies, &tls_cfg, false);
        assert!(tiers[0].has_turn);
        assert_eq!(tiers[0].servers.len(), 1);
        assert_eq!(proxies.len(), 1);
    }

    #[test]
    fn test_classify_write_rtp_error_strips_packet_dump() {
        let raw = r#"SendError(SenderRtp(RTCRtpSenderId(1), Packet { header: Header { version: 2 }, payload: b"\x90\x80secret" }))"#;
        let (closed, short) = classify_write_rtp_error(raw);
        assert!(closed);
        assert_eq!(short, "SendError(SenderRtp(RTCRtpSenderId(1)))");
        assert!(!short.contains("Packet"));

        let (closed_ch, short_ch) = classify_write_rtp_error("underlying channel closed");
        assert!(closed_ch);
        assert_eq!(short_ch, "underlying channel closed");

        let (closed_to, short_to) = classify_write_rtp_error("write_rtp timed out after 250ms");
        assert!(!closed_to);
        assert_eq!(short_to, "write_rtp timed out after 250ms");

        let long_err = "x".repeat(300);
        let (closed_long, short_long) = classify_write_rtp_error(&long_err);
        assert!(!closed_long);
        assert_eq!(short_long.chars().count(), 160);
    }

    #[test]
    fn test_mark_video_tx_closed_and_rate_limit() {
        // Without WS fallback: first call marks failed, second call is a no-op.
        let diag = VideoDiagCounters::default();
        let is_connected = AtomicBool::new(true);
        let disconnected_at_ms = AtomicU64::new(0);
        let has_ws = AtomicBool::new(false);
        let is_failed = AtomicBool::new(false);
        let failed_notify = Notify::new();
        assert!(mark_video_tx_closed(
            &diag,
            &is_connected,
            &disconnected_at_ms,
            &has_ws,
            &is_failed,
            &failed_notify,
            false,
            1234,
        ));
        assert!(diag.video_tx_closed.load(Ordering::Acquire));
        assert!(!is_connected.load(Ordering::SeqCst));
        assert_eq!(disconnected_at_ms.load(Ordering::SeqCst), 1234);
        assert!(is_failed.load(Ordering::SeqCst));
        assert!(!mark_video_tx_closed(
            &diag,
            &is_connected,
            &disconnected_at_ms,
            &has_ws,
            &is_failed,
            &failed_notify,
            false,
            2000,
        ));
        assert_eq!(disconnected_at_ms.load(Ordering::SeqCst), 1234);

        // With active Colibri-WS: closes video track without tearing down the session.
        let diag_ws = VideoDiagCounters::default();
        let is_connected_ws = AtomicBool::new(true);
        let disconnected_ws = AtomicU64::new(0);
        let has_ws_active = AtomicBool::new(true);
        let is_failed_ws = AtomicBool::new(false);
        let notify_ws = Notify::new();
        assert!(mark_video_tx_closed(
            &diag_ws,
            &is_connected_ws,
            &disconnected_ws,
            &has_ws_active,
            &is_failed_ws,
            &notify_ws,
            false,
            500,
        ));
        assert!(diag_ws.video_tx_closed.load(Ordering::Acquire));
        assert!(!is_connected_ws.load(Ordering::SeqCst));
        assert!(!is_failed_ws.load(Ordering::SeqCst));

        assert!(should_log_video_tx_err(&diag_ws, 5_000));
        assert!(!should_log_video_tx_err(&diag_ws, 9_999));
        assert!(should_log_video_tx_err(&diag_ws, 10_000));
    }
}
