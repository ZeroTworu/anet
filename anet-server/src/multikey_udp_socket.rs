use crate::client_registry::ClientRegistry;
use anet_common::config::StealthConfig;
use anet_common::consts::{
    MAX_PACKET_SIZE, MIN_HANDSHAKE_LEN, NONCE_PREFIX_LEN, PADDING_MTU, QUIC_REASSEMBLY_TIMEOUT,
    TRANSPORT_ENVELOPE_OVERHEAD,
};
use anet_common::dto::BillingType;
use anet_common::handshake_fragmentation::DatagramReassembler;
use anet_common::padding_utils::calculate_padding_needed;
use anet_common::udp_finalmask::{
    DetectedUdpMask, HandshakeWireMode, STUN_BINDING_REQUEST, STUN_BINDING_RESPONSE,
    STUN_DATA_INDICATION, STUN_HEADER_LEN, UdpMask, extract_rtp_ssrc, is_rtp_vp8_datagram,
    parse_stun_packet, unwrap_masked_datagram_in_place, wrap_masked_datagram, wrap_stun_packet,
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
use std::io::{Error as IoError, IoSliceMut, Result as IoResult};
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::task::{Context as StdContext, Poll};
use std::time::Instant;
use tokio::io::ReadBuf;
use tokio::net::UdpSocket;
use tokio::sync::mpsc::Sender;

pub type StreamSender = Sender<Bytes>;

#[derive(Clone)]
pub struct TempDHInfo {
    pub shared_key: [u8; 32],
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
    // Храним вместе с меткой времени первого фрагмента и форматом обёртки (Plain/STUN),
    // чтобы сервер отвечал клиенту ровно в том же формате (с эхом STUN Transaction ID).
    reassemblers: Arc<DashMap<SocketAddr, (Instant, DatagramReassembler, HandshakeWireMode)>>,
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
        }
    }

    fn feed_handshake(
        &self,
        remote_addr: SocketAddr,
        datagram: &[u8],
        wire_mode: HandshakeWireMode,
    ) {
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

            let total_len = transmit.contents.len() + mask.total_overhead();
            let padding = calculate_padding_needed(total_len, self.stealth_config.padding_step);
            let safe_padding = if total_len + usize::from(padding) > PADDING_MTU {
                0
            } else {
                padding
            };

            let wrapped = wrap_masked_datagram(
                mask,
                &info.rtp_clock,
                &info.cipher,
                &info.nonce_prefix,
                seq,
                transmit.contents,
                safe_padding,
            )
            .map_err(IoError::other)?;
            self.io
                .try_send_to(&wrapped, transmit.destination)
                .map(|_| ())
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
        // Индекс текущего буфера Quinn, который мы хотим заполнить
        let mut i = 0;
        let max_bufs = bufs.len().min(meta.len());

        let mut recv_buf = [0u8; MAX_PACKET_SIZE];

        // Читаем, пока есть свободные буферы у Quinn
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

                    // 1. Автоопределение RTP VP8 Data Plane (SSRC == nonce_prefix)
                    if is_rtp_vp8_datagram(raw_packet_mut) {
                        if let Some(ssrc) = extract_rtp_ssrc(raw_packet_mut) {
                            if let Some(client_info) = self.registry.get_by_prefix(&ssrc) {
                                packet_handled = true;
                                match unwrap_masked_datagram_in_place(
                                    UdpMask::RtpVp8,
                                    &client_info.cipher,
                                    raw_packet_mut,
                                ) {
                                    Ok(quic_payload) => {
                                        client_info.set_detected_udp_mask(UdpMask::RtpVp8);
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

                    // 2. Автоопределение STUN (Port-Hop probe, STUN Data Plane или STUN-хендшейк)
                    if !packet_handled {
                        let stun_meta = parse_stun_packet(raw_packet_mut)
                            .map(|(msg_type, tx_id, payload)| (msg_type, tx_id, payload.len()));

                        if let Some((msg_type, tx_id, payload_len)) = stun_meta {
                            // 2a. Короткий STUN Binding Request при Port Hopping (payload == nonce_prefix)
                            if msg_type == STUN_BINDING_REQUEST
                                && payload_len == NONCE_PREFIX_LEN
                                && !self.reassemblers.contains_key(&remote_addr)
                            {
                                if let Ok(prefix) = raw_packet_mut
                                    [STUN_HEADER_LEN..STUN_HEADER_LEN + NONCE_PREFIX_LEN]
                                    .try_into()
                                {
                                    if let Some(client_info) = self.registry.get_by_prefix(&prefix)
                                    {
                                        // Не переписываем clients_by_addr до прихода реального QUIC-пакета
                                        // с нового адреса, чтобы in-flight Downlink для старого 5-tuple
                                        // не получил NotConnected во время 2-секундного drain-окна.
                                        self.registry.touch_client(&client_info);
                                        let ack =
                                            wrap_stun_packet(STUN_BINDING_RESPONSE, &tx_id, &[]);
                                        let _ = self.io.try_send_to(&ack, remote_addr);
                                        packet_handled = true;
                                    }
                                }
                            }

                            // 2b. STUN Data Indication с полезной нагрузкой активной сессии (`udp_mask = "stun"`)
                            if !packet_handled
                                && msg_type == STUN_DATA_INDICATION
                                && payload_len >= TRANSPORT_ENVELOPE_OVERHEAD
                            {
                                if let Ok(prefix) = raw_packet_mut
                                    [STUN_HEADER_LEN..STUN_HEADER_LEN + NONCE_PREFIX_LEN]
                                    .try_into()
                                {
                                    if let Some(client_info) = self.registry.get_by_prefix(&prefix)
                                    {
                                        packet_handled = true;
                                        match unwrap_masked_datagram_in_place(
                                            UdpMask::Stun,
                                            &client_info.cipher,
                                            raw_packet_mut,
                                        ) {
                                            Ok(quic_payload) => {
                                                client_info.set_detected_udp_mask(UdpMask::Stun);
                                                self.registry
                                                    .update_client_addr(&client_info, remote_addr);
                                                self.registry.touch_client(&client_info);

                                                let buf = &mut bufs[i];
                                                let copy_len = quic_payload.len().min(buf.len());
                                                buf[..copy_len]
                                                    .copy_from_slice(&quic_payload[..copy_len]);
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
                                                    "Session STUN decryption failed for {}: {}",
                                                    remote_addr, e
                                                );
                                            }
                                        }
                                    }
                                }
                            }

                            // 2c. STUN-обёрнутый хендшейк Phase I / Phase III (или TransportProbe)
                            if !packet_handled {
                                let wire_mode = if msg_type == STUN_DATA_INDICATION {
                                    HandshakeWireMode::StunData(tx_id)
                                } else {
                                    HandshakeWireMode::StunBinding(tx_id)
                                };
                                self.feed_handshake(
                                    remote_addr,
                                    &raw_packet_mut
                                        [STUN_HEADER_LEN..STUN_HEADER_LEN + payload_len],
                                    wire_mode,
                                );
                                packet_handled = true;
                            }
                        }
                    }

                    // 3. Классический ASTP (`none`) или динамический `xor` (префикс в байтах 0..4)
                    if !packet_handled && filled_len >= TRANSPORT_ENVELOPE_OVERHEAD {
                        if let Ok(nonce_prefix) = raw_packet_mut[..NONCE_PREFIX_LEN].try_into() {
                            if let Some(client_info) = self.registry.get_by_prefix(&nonce_prefix) {
                                packet_handled = true;
                                let detected = client_info.detected_udp_mask();

                                // При первом пакете (`Unknown`) тестируем `None` на копии, чтобы не
                                // испортить буфер перед проверкой `Xor`; далее — 0 копирований.
                                let decrypted: Option<usize> = match detected {
                                    DetectedUdpMask::None => match unwrap_masked_datagram_in_place(
                                        UdpMask::None,
                                        &client_info.cipher,
                                        raw_packet_mut,
                                    ) {
                                        Ok(payload) => {
                                            let buf = &mut bufs[i];
                                            let copy_len = payload.len().min(buf.len());
                                            buf[..copy_len].copy_from_slice(&payload[..copy_len]);
                                            Some(copy_len)
                                        }
                                        Err(e) => {
                                            warn!(
                                                "Session decryption failed for {}: {}",
                                                remote_addr, e
                                            );
                                            None
                                        }
                                    },
                                    DetectedUdpMask::Xor => match unwrap_masked_datagram_in_place(
                                        UdpMask::Xor,
                                        &client_info.cipher,
                                        raw_packet_mut,
                                    ) {
                                        Ok(payload) => {
                                            let buf = &mut bufs[i];
                                            let copy_len = payload.len().min(buf.len());
                                            buf[..copy_len].copy_from_slice(&payload[..copy_len]);
                                            Some(copy_len)
                                        }
                                        Err(e) => {
                                            warn!(
                                                "Session XOR decryption failed for {}: {}",
                                                remote_addr, e
                                            );
                                            None
                                        }
                                    },
                                    DetectedUdpMask::Unknown
                                    | DetectedUdpMask::RtpVp8
                                    | DetectedUdpMask::Stun => {
                                        let mut probe_buf = [0u8; MAX_PACKET_SIZE];
                                        probe_buf[..filled_len].copy_from_slice(raw_packet_mut);
                                        if let Ok(payload) = unwrap_masked_datagram_in_place(
                                            UdpMask::None,
                                            &client_info.cipher,
                                            &mut probe_buf[..filled_len],
                                        ) {
                                            client_info.set_detected_udp_mask(UdpMask::None);
                                            let buf = &mut bufs[i];
                                            let copy_len = payload.len().min(buf.len());
                                            buf[..copy_len].copy_from_slice(&payload[..copy_len]);
                                            Some(copy_len)
                                        } else {
                                            match unwrap_masked_datagram_in_place(
                                                UdpMask::Xor,
                                                &client_info.cipher,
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
                                                        "Session decryption failed for {}: {}",
                                                        remote_addr, e
                                                    );
                                                    None
                                                }
                                            }
                                        }
                                    }
                                };

                                if let Some(copy_len) = decrypted {
                                    self.registry.update_client_addr(&client_info, remote_addr);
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

                    // 4. Обычный не-STUN хендшейк (полная обратная совместимость со старыми клиентами)
                    if !packet_handled {
                        self.feed_handshake(remote_addr, raw_packet_mut, HandshakeWireMode::Plain);
                    }
                }
                Poll::Ready(Err(error)) => {
                    if count > 0 {
                        return Poll::Ready(Ok(count));
                    }
                    return Poll::Ready(Err(error));
                }
                Poll::Pending => {
                    // Сокет пуст. Больше читать нечего.
                    break;
                }
            }
        }

        if count > 0 {
            Poll::Ready(Ok(count))
        } else {
            // Если count == 0, но мы вернули Pending - это корректно.
            // Waker был зарегистрирован последним вызовом poll_recv_from.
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
