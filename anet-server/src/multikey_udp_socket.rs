use crate::client_registry::ClientRegistry;
use anet_common::config::StealthConfig;
use anet_common::consts::{
    MAX_PACKET_SIZE, MIN_HANDSHAKE_LEN, NONCE_PREFIX_LEN, QUIC_REASSEMBLY_TIMEOUT,
    TRANSPORT_ENVELOPE_OVERHEAD,
};
use anet_common::dto::BillingType;
use anet_common::handshake_fragmentation::DatagramReassembler;
use anet_common::udp_finalmask::{
    DetectedUdpMask, HandshakeWireMode, UdpMask, build_stun_binding_response,
    compute_obfuscated_padding, extract_rtp_ssrc, is_rtcp_packet, is_rtp_vp8_datagram,
    matches_xor_prefix, parse_dtls_handshake_record, parse_valid_stun_binding_request,
    unwrap_masked_datagram_in_place, wrap_masked_datagram,
};
use anet_common::udp_poller::TokioUdpPoller;
use bytes::Bytes;
use dashmap::DashMap;
use log::{debug, warn};
use quinn::{
    AsyncUdpSocket, UdpPoller,
    udp::{RecvMeta, Transmit},
};
use std::fmt::{Debug, Formatter, Result as FmtResult};
use std::io::{ErrorKind, IoSliceMut, Result as IoResult};
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::task::{Context as StdContext, Poll};
use std::time::{Instant, SystemTime, UNIX_EPOCH};
use tokio::io::ReadBuf;
use tokio::net::UdpSocket;
use tokio::sync::mpsc::Sender;

pub type StreamSender = Sender<Bytes>;

#[derive(Clone)]
pub struct TempDHInfo {
    pub shared_key: [u8; 32],
    /// Версия согласованного хендшейка (`0` — legacy X25519, `1` — гибрид X25519 + ML-KEM-768).
    pub handshake_version: u32,
    pub created_at: Instant,
    pub client_fingerprint: String,
    pub static_ip: Option<String>,
    pub user_id: Option<String>,
    pub resume_session_id: String,
    /// Ограничение скорости в kbps из `AccessGrant`, `None` = без
    /// ограничения. Переносится в `ClientTransportInfo` при завершении
    /// хендшейка (см. `auth_handler::handle_encrypted_auth`).
    pub speed_limit_kbps: Option<u32>,

    pub billing_type: Option<BillingType>,
    pub group_name: Option<String>,
    pub traffic_limit: Option<i64>,
    pub traffic_consumed: Option<i64>,

    pub active_sessions: Option<i32>,
    pub allowed_sessions: Option<i32>,
    pub expires_at: Option<String>,
    /// `true`, если в Phase 1 уже выполнялась авторизация через `AuthProvider`.
    pub has_auth_grant: bool,
}

pub type HandshakeData = (Bytes, SocketAddr, HandshakeWireMode);

pub struct MultiKeyAnetUdpSocket {
    io: Arc<UdpSocket>,
    registry: Arc<ClientRegistry>,
    auth_tx: Sender<HandshakeData>,
    stealth_config: StealthConfig,
    // Реассемблер фрагментированных UDP-хендшейков, по адресу источника.
    // Храним вместе с меткой времени первого фрагмента и форматом обёртки (Plain/DTLS),
    // чтобы сервер отвечал клиенту ровно в том же формате.
    reassemblers: Arc<DashMap<SocketAddr, (Instant, DatagramReassembler, HandshakeWireMode)>>,
    last_io_warn_secs: AtomicU64,
    last_reassembly_prune_secs: AtomicU64,
}

fn current_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn is_transient_udp_error(err: &std::io::Error) -> bool {
    if matches!(
        err.kind(),
        ErrorKind::WouldBlock
            | ErrorKind::Interrupted
            | ErrorKind::ConnectionRefused
            | ErrorKind::ConnectionReset
            | ErrorKind::ConnectionAborted
            | ErrorKind::TimedOut
    ) {
        return true;
    }
    matches!(
        err.raw_os_error(),
        Some(4 | 11 | 71 | 101 | 103 | 104 | 105 | 111 | 113)
    )
}

impl MultiKeyAnetUdpSocket {
    pub fn new(
        io: Arc<UdpSocket>,
        registry: Arc<ClientRegistry>,
        auth_tx: Sender<HandshakeData>,
        stealth_config: StealthConfig,
    ) -> Self {
        Self {
            io,
            registry,
            auth_tx,
            stealth_config,
            reassemblers: Arc::new(DashMap::new()),
            last_io_warn_secs: AtomicU64::new(0),
            last_reassembly_prune_secs: AtomicU64::new(0),
        }
    }

    fn log_io_warn_throttled(&self, msg: &str, err: &dyn std::fmt::Display) {
        let now = current_secs();
        let prev = self.last_io_warn_secs.load(Ordering::Relaxed);
        if now.saturating_sub(prev) >= 5
            && self
                .last_io_warn_secs
                .compare_exchange(prev, now, Ordering::Relaxed, Ordering::Relaxed)
                .is_ok()
        {
            warn!("{msg}: {err}");
        }
    }

    fn feed_handshake(
        &self,
        remote_addr: SocketAddr,
        datagram: &[u8],
        wire_mode: HandshakeWireMode,
    ) {
        if self.reassemblers.len() > 2048 {
            let now = current_secs();
            let prev = self.last_reassembly_prune_secs.load(Ordering::Relaxed);
            if now.saturating_sub(prev) >= 5
                && self
                    .last_reassembly_prune_secs
                    .compare_exchange(prev, now, Ordering::Relaxed, Ordering::Relaxed)
                    .is_ok()
            {
                self.reassemblers
                    .retain(|_, (ts, _, _)| ts.elapsed() <= QUIC_REASSEMBLY_TIMEOUT);
            }
        }
        let complete: Option<(Vec<u8>, HandshakeWireMode)> = {
            let mut entry = self
                .reassemblers
                .entry(remote_addr)
                .and_modify(|(ts, reassembler, mode)| {
                    if ts.elapsed() > QUIC_REASSEMBLY_TIMEOUT {
                        *reassembler = DatagramReassembler::new();
                    }
                    *ts = Instant::now();
                    *mode = wire_mode;
                })
                .or_insert_with(|| (Instant::now(), DatagramReassembler::new(), wire_mode));

            let final_mode = entry.2;
            entry.1.feed(datagram).map(|bytes| (bytes, final_mode))
        };

        if let Some((complete, final_mode)) = complete {
            self.reassemblers.remove(&remote_addr);

            if complete.len() >= MIN_HANDSHAKE_LEN {
                let packet_copy = Bytes::from(complete);
                if self
                    .auth_tx
                    .try_send((packet_copy, remote_addr, final_mode))
                    .is_err()
                {
                    warn!("[Socket] Auth channel full, dropping packet");
                }
            } else {
                warn!(
                    "[Socket] Reassembled handshake too short from {} ({} bytes), dropping",
                    remote_addr,
                    complete.len()
                );
            }
        }
    }
}

impl Debug for MultiKeyAnetUdpSocket {
    fn fmt(&self, f: &mut Formatter<'_>) -> FmtResult {
        f.debug_struct("MultiKeyAnetUdpSocket")
            .field("local_addr", &self.io.local_addr())
            .finish_non_exhaustive()
    }
}

impl AsyncUdpSocket for MultiKeyAnetUdpSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Box::pin(TokioUdpPoller {
            io: self.io.clone(),
        })
    }

    #[inline]
    fn try_send(&self, transmit: &Transmit) -> IoResult<()> {
        if let Some(info) = self.registry.get_by_addr(&transmit.destination) {
            let seq = info.sequence.fetch_add(1, Ordering::Relaxed);
            let mask = info.detected_udp_mask().into_mask_or_default();
            let safe_padding = compute_obfuscated_padding(
                mask,
                transmit.contents.len(),
                self.stealth_config.padding_spec(),
            );
            let ssrc = info.active_downlink_ssrc();

            let wrapped = match wrap_masked_datagram(
                mask,
                &info.rtp_clock,
                &info.cipher,
                &info.nonce_prefix,
                &ssrc,
                seq,
                transmit.contents,
                safe_padding,
            ) {
                Ok(w) => w,
                Err(e) => {
                    self.log_io_warn_throttled(
                        "[Socket] Failed to wrap QUIC datagram; dropping",
                        &e,
                    );
                    return Ok(());
                }
            };

            // Периодически подмешиваем валидный RTCP SR/RR на Downlink в режиме rtp_vp8.
            if mask == UdpMask::RtpVp8 {
                if let Some(rtcp) = info.rtp_clock.maybe_build_rtcp(&ssrc) {
                    let _ = self.io.try_send_to(&rtcp, transmit.destination);
                }
            }

            match self.io.try_send_to(&wrapped, transmit.destination) {
                Ok(_) => Ok(()),
                Err(e) if e.kind() == ErrorKind::WouldBlock => Err(e),
                Err(e) => {
                    // Любая не-WouldBlock ошибка (ENOBUFS, ECONNREFUSED, EHOSTUNREACH, EPERM)
                    // роняет весь серверный QUIC Endpoint в Quinn. Дропаем датаграмму, как потерю UDP.
                    self.log_io_warn_throttled(
                        "[Socket] Transient UDP send error (datagram dropped)",
                        &e,
                    );
                    Ok(())
                }
            }
        } else {
            // Не возвращаем Err(NotConnected) в Quinn: любая ошибка try_send кроме WouldBlock
            // немедленно роняет серверное QUIC-соединение (`I/O error: no session for ...`).
            // Для уже удалённого/вытесненного адреса безопасно дропнуть UDP-датаграмму.
            debug!(
                "[Socket] Dropping UDP datagram for unknown/expired session {}",
                transmit.destination
            );
            Ok(())
        }
    }

    fn poll_recv(
        &self,
        cx: &mut StdContext<'_>,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<IoResult<usize>> {
        let mut count = 0;
        let mut i = 0;
        let max_bufs = bufs.len().min(meta.len());
        let mut recv_buf = [0u8; MAX_PACKET_SIZE];

        while i < max_bufs {
            let mut read_buf = ReadBuf::new(&mut recv_buf);

            match self.io.poll_recv_from(cx, &mut read_buf) {
                Poll::Ready(Ok(remote_addr)) => {
                    let filled_len = read_buf.filled().len();
                    if filled_len == 0 {
                        continue;
                    }

                    let raw_packet_mut = &mut recv_buf[..filled_len];
                    let mut packet_handled = false;

                    // 1. Мультиплексированный RTCP SR/RR (`PT=200..=204`, RFC 5761 rtcp-mux) —
                    //    корректно игнорируем до дешифрации, обновляя last_activity известного клиента.
                    if is_rtcp_packet(raw_packet_mut) {
                        if let Some(client_info) = self.registry.get_by_addr(&remote_addr) {
                            self.registry.touch_client(&client_info);
                        }
                        continue;
                    }

                    // 2. Автоопределение RTP VP8 Data Plane по динамическому `hop_ssrc` (O(1) в clients_by_ssrc)
                    if is_rtp_vp8_datagram(raw_packet_mut) {
                        if let Some(ssrc) = extract_rtp_ssrc(raw_packet_mut) {
                            if let Some((client_info, hop_epoch)) = self.registry.get_by_ssrc(&ssrc)
                            {
                                packet_handled = true;
                                match unwrap_masked_datagram_in_place(
                                    UdpMask::RtpVp8,
                                    &client_info.cipher,
                                    &client_info.nonce_prefix,
                                    raw_packet_mut,
                                ) {
                                    Ok(quic_payload) => {
                                        client_info.set_detected_udp_mask(UdpMask::RtpVp8);
                                        self.registry
                                            .advance_client_hop_epoch(&client_info, hop_epoch);
                                        self.registry.update_client_addr(&client_info, remote_addr);
                                        self.registry.touch_client(&client_info);

                                        let buf = &mut bufs[i];
                                        let copy_len = quic_payload.len().min(buf.len());
                                        buf[..copy_len].copy_from_slice(&quic_payload[..copy_len]);
                                        meta[i] = RecvMeta {
                                            addr: remote_addr,
                                            len: copy_len,
                                            stride: copy_len,
                                            dst_ip: None,
                                            ecn: None,
                                        };
                                        count += 1;
                                        i += 1;
                                    }
                                    Err(e) => {
                                        warn!(
                                            "Session RTP VP8 decryption failed for {}: {}",
                                            remote_addr, e
                                        );
                                    }
                                }
                            }
                        }
                    }

                    // 3. Валидный короткий RFC 5389 STUN Binding Request (<= 160 Б, CRC-32 FINGERPRINT) —
                    //    отвечаем штатным 40/52-байтным STUN Binding Success Response (XOR-MAPPED-ADDRESS + FINGERPRINT).
                    if !packet_handled {
                        if let Some(tx_id) = parse_valid_stun_binding_request(raw_packet_mut) {
                            if let Some(client_info) = self.registry.get_by_addr(&remote_addr) {
                                self.registry.touch_client(&client_info);
                            }
                            let resp = build_stun_binding_response(&tx_id, remote_addr);
                            let _ = self.io.try_send_to(&resp, remote_addr);
                            packet_handled = true;
                        }
                    }

                    // 4. Запись DTLS 1.2 Handshake (`0x16 0xfe 0xfd`) — обёртка хендшейка ASTP / probe в `rtp_vp8`.
                    if !packet_handled {
                        if let Some((epoch, seq, inner)) =
                            parse_dtls_handshake_record(raw_packet_mut)
                        {
                            let wire_mode = HandshakeWireMode::DtlsHandshake {
                                epoch,
                                next_seq: seq.wrapping_add(1),
                            };
                            self.feed_handshake(remote_addr, inner, wire_mode);
                            packet_handled = true;
                        }
                    }

                    // 5. Быстрый путь по известному `remote_addr` для `UdpMask::None` и `UdpMask::Xor`
                    //    (в `Xor` все 12 байт нонса замаскированы keyed HP, поэтому O(1) поиск идёт по адресу).
                    if !packet_handled && filled_len >= TRANSPORT_ENVELOPE_OVERHEAD {
                        if let Some(client_info) = self.registry.get_by_addr(&remote_addr) {
                            if client_info.protocol == "quic" {
                                let detected = client_info.detected_udp_mask();
                                let decrypted: Option<usize> = match detected {
                                    DetectedUdpMask::Xor => {
                                        if matches_xor_prefix(
                                            &client_info.cipher,
                                            &client_info.nonce_prefix,
                                            raw_packet_mut,
                                        ) {
                                            packet_handled = true;
                                            match unwrap_masked_datagram_in_place(
                                                UdpMask::Xor,
                                                &client_info.cipher,
                                                &client_info.nonce_prefix,
                                                raw_packet_mut,
                                            ) {
                                                Ok(payload) => {
                                                    let buf = &mut bufs[i];
                                                    let copy_len = payload.len().min(buf.len());
                                                    buf[..copy_len]
                                                        .copy_from_slice(&payload[..copy_len]);
                                                    Some(copy_len)
                                                }
                                                Err(e) => {
                                                    warn!(
                                                        "Session XOR decryption failed for {}: {}",
                                                        remote_addr, e
                                                    );
                                                    None
                                                }
                                            }
                                        } else {
                                            None
                                        }
                                    }
                                    DetectedUdpMask::None => {
                                        if raw_packet_mut[..NONCE_PREFIX_LEN]
                                            == client_info.nonce_prefix
                                        {
                                            packet_handled = true;
                                            match unwrap_masked_datagram_in_place(
                                                UdpMask::None,
                                                &client_info.cipher,
                                                &client_info.nonce_prefix,
                                                raw_packet_mut,
                                            ) {
                                                Ok(payload) => {
                                                    let buf = &mut bufs[i];
                                                    let copy_len = payload.len().min(buf.len());
                                                    buf[..copy_len]
                                                        .copy_from_slice(&payload[..copy_len]);
                                                    Some(copy_len)
                                                }
                                                Err(e) => {
                                                    warn!(
                                                        "Session decryption failed for {}: {}",
                                                        remote_addr, e
                                                    );
                                                    None
                                                }
                                            }
                                        } else {
                                            None
                                        }
                                    }
                                    DetectedUdpMask::Unknown => {
                                        if raw_packet_mut[..NONCE_PREFIX_LEN]
                                            == client_info.nonce_prefix
                                        {
                                            let mut probe_buf = [0u8; MAX_PACKET_SIZE];
                                            probe_buf[..filled_len]
                                                .copy_from_slice(raw_packet_mut);
                                            if let Ok(payload) = unwrap_masked_datagram_in_place(
                                                UdpMask::None,
                                                &client_info.cipher,
                                                &client_info.nonce_prefix,
                                                &mut probe_buf[..filled_len],
                                            ) {
                                                packet_handled = true;
                                                client_info.set_detected_udp_mask(UdpMask::None);
                                                let buf = &mut bufs[i];
                                                let copy_len = payload.len().min(buf.len());
                                                buf[..copy_len]
                                                    .copy_from_slice(&payload[..copy_len]);
                                                Some(copy_len)
                                            } else if matches_xor_prefix(
                                                &client_info.cipher,
                                                &client_info.nonce_prefix,
                                                raw_packet_mut,
                                            ) {
                                                packet_handled = true;
                                                match unwrap_masked_datagram_in_place(
                                                    UdpMask::Xor,
                                                    &client_info.cipher,
                                                    &client_info.nonce_prefix,
                                                    raw_packet_mut,
                                                ) {
                                                    Ok(payload) => {
                                                        client_info
                                                            .set_detected_udp_mask(UdpMask::Xor);
                                                        let buf = &mut bufs[i];
                                                        let copy_len =
                                                            payload.len().min(buf.len());
                                                        buf[..copy_len]
                                                            .copy_from_slice(&payload[..copy_len]);
                                                        Some(copy_len)
                                                    }
                                                    Err(_) => None,
                                                }
                                            } else {
                                                None
                                            }
                                        } else if matches_xor_prefix(
                                            &client_info.cipher,
                                            &client_info.nonce_prefix,
                                            raw_packet_mut,
                                        ) {
                                            packet_handled = true;
                                            match unwrap_masked_datagram_in_place(
                                                UdpMask::Xor,
                                                &client_info.cipher,
                                                &client_info.nonce_prefix,
                                                raw_packet_mut,
                                            ) {
                                                Ok(payload) => {
                                                    client_info.set_detected_udp_mask(UdpMask::Xor);
                                                    let buf = &mut bufs[i];
                                                    let copy_len = payload.len().min(buf.len());
                                                    buf[..copy_len]
                                                        .copy_from_slice(&payload[..copy_len]);
                                                    Some(copy_len)
                                                }
                                                Err(e) => {
                                                    warn!(
                                                        "Session XOR decryption failed for {}: {}",
                                                        remote_addr, e
                                                    );
                                                    None
                                                }
                                            }
                                        } else {
                                            // Повторная передача Plain-хендшейка с того же remote_addr
                                            None
                                        }
                                    }
                                    DetectedUdpMask::RtpVp8 => None,
                                };

                                if let Some(copy_len) = decrypted {
                                    self.registry.touch_client(&client_info);
                                    meta[i] = RecvMeta {
                                        addr: remote_addr,
                                        len: copy_len,
                                        stride: copy_len,
                                        dst_ip: None,
                                        ecn: None,
                                    };
                                    count += 1;
                                    i += 1;
                                }
                            }
                        }
                    }

                    // 6. Роуминг / NAT Rebinding / Port Hopping с неизвестного `remote_addr`
                    //    для `UdpMask::None` (по открытому префиксу) и `UdpMask::Xor` (по keyed HP-маске).
                    if !packet_handled && filled_len >= TRANSPORT_ENVELOPE_OVERHEAD {
                        if let Ok(nonce_prefix) = raw_packet_mut[..NONCE_PREFIX_LEN].try_into() {
                            if let Some(client_info) = self.registry.get_by_prefix(&nonce_prefix) {
                                if let Ok(payload) = unwrap_masked_datagram_in_place(
                                    UdpMask::None,
                                    &client_info.cipher,
                                    &client_info.nonce_prefix,
                                    raw_packet_mut,
                                ) {
                                    packet_handled = true;
                                    client_info.set_detected_udp_mask(UdpMask::None);
                                    self.registry.update_client_addr(&client_info, remote_addr);
                                    self.registry.touch_client(&client_info);

                                    let buf = &mut bufs[i];
                                    let copy_len = payload.len().min(buf.len());
                                    buf[..copy_len].copy_from_slice(&payload[..copy_len]);
                                    meta[i] = RecvMeta {
                                        addr: remote_addr,
                                        len: copy_len,
                                        stride: copy_len,
                                        dst_ip: None,
                                        ecn: None,
                                    };
                                    count += 1;
                                    i += 1;
                                }
                            }
                        }

                        if !packet_handled {
                            if let Some(client_info) =
                                self.registry.find_xor_client_for_packet(raw_packet_mut)
                            {
                                packet_handled = true;
                                match unwrap_masked_datagram_in_place(
                                    UdpMask::Xor,
                                    &client_info.cipher,
                                    &client_info.nonce_prefix,
                                    raw_packet_mut,
                                ) {
                                    Ok(payload) => {
                                        client_info.set_detected_udp_mask(UdpMask::Xor);
                                        self.registry.update_client_addr(&client_info, remote_addr);
                                        self.registry.touch_client(&client_info);

                                        let buf = &mut bufs[i];
                                        let copy_len = payload.len().min(buf.len());
                                        buf[..copy_len].copy_from_slice(&payload[..copy_len]);
                                        meta[i] = RecvMeta {
                                            addr: remote_addr,
                                            len: copy_len,
                                            stride: copy_len,
                                            dst_ip: None,
                                            ecn: None,
                                        };
                                        count += 1;
                                        i += 1;
                                    }
                                    Err(e) => {
                                        warn!(
                                            "Session XOR roaming decryption failed for {}: {}",
                                            remote_addr, e
                                        );
                                    }
                                }
                            }
                        }
                    }

                    // 7. Обычный не-DTLS хендшейк (режимы `none`/`xor` и обратная совместимость)
                    if !packet_handled {
                        self.feed_handshake(remote_addr, raw_packet_mut, HandshakeWireMode::Plain);
                    }
                }
                Poll::Ready(Err(error)) => {
                    if is_transient_udp_error(&error) {
                        self.log_io_warn_throttled(
                            "[Socket] Transient UDP recv error ignored",
                            &error,
                        );
                        continue;
                    }
                    if count > 0 {
                        return Poll::Ready(Ok(count));
                    }
                    return Poll::Ready(Err(error));
                }
                Poll::Pending => {
                    break;
                }
            }
        }

        if count > 0 {
            Poll::Ready(Ok(count))
        } else {
            Poll::Pending
        }
    }

    fn local_addr(&self) -> IoResult<SocketAddr> {
        self.io.local_addr()
    }

    fn may_fragment(&self) -> bool {
        true
    }
}
