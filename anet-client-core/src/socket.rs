use anet_common::config::StealthConfig;
use anet_common::consts::{CLIENT_SEQUENCE_START, MAX_PACKET_SIZE, NONCE_PREFIX_LEN};
use anet_common::encryption::Cipher;
use anet_common::udp_finalmask::{
    RtpClockState, UdpMask, build_stun_binding_request, compute_obfuscated_padding, is_rtcp_packet,
    is_stun_binding_response, unwrap_masked_datagram_in_place, wrap_masked_datagram,
};
use arc_swap::{ArcSwap, ArcSwapOption};
use log::debug;
use quinn::{
    AsyncUdpSocket, UdpPoller,
    udp::{RecvMeta, Transmit},
};
use std::fmt::{Debug, Formatter};
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicU16, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};
use std::time::{Duration, Instant};
use tokio::net::UdpSocket;

/// Переходное окно чтения со старого сокета при Port Hopping (> keep_alive_interval),
/// чтобы не терять in-flight пакеты и серверный push в idle до завершения миграции пути.
const PORT_HOP_DRAIN_DURATION: Duration = Duration::from_secs(10);

struct DrainingSocket {
    io: Arc<UdpSocket>,
    expires_at: Instant,
}

#[derive(Debug)]
struct AnetUdpPoller {
    io: Arc<ArcSwap<UdpSocket>>,
}

impl Future for AnetUdpPoller {
    type Output = io::Result<()>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let sock = self.io.load();
        sock.poll_send_ready(cx).map(|res| res.map(|_| ()))
    }
}

impl UdpPoller for AnetUdpPoller {
    fn poll_writable(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut *self).poll(cx)
    }
}

/// Улучшенная реализация AsyncUdpSocket с полным сокрытием QUIC,
/// поддержкой UDP Finalmask (`none`/`xor`/`rtp_vp8`), RTCP-мультиплексирования
/// и несвязываемого Port Hopping (смена SSRC/Seq/Timestamp на каждом прыжке).
pub struct AnetUdpSocket {
    io: Arc<ArcSwap<UdpSocket>>,
    draining: ArcSwapOption<DrainingSocket>,
    cipher: Arc<Cipher>,
    nonce_prefix: [u8; NONCE_PREFIX_LEN],
    sequence: Arc<AtomicU64>,
    stealth_config: StealthConfig,
    udp_mask: UdpMask,
    rtp_clock: RtpClockState,
    hop_epoch: AtomicU32,
    active_ssrc: AtomicU32,
    initial_server_addr: SocketAddr,
    active_dst_port: AtomicU16,
    recv_waker: Mutex<Option<Waker>>,
}

impl AnetUdpSocket {
    pub fn new(
        io: Arc<UdpSocket>,
        cipher: Arc<Cipher>,
        nonce_prefix: [u8; NONCE_PREFIX_LEN],
        stealth_config: StealthConfig,
        udp_mask: UdpMask,
        server_addr: SocketAddr,
    ) -> Self {
        let initial_ssrc = u32::from_be_bytes(cipher.derive_hop_ssrc(0));
        Self {
            io: Arc::new(ArcSwap::new(io)),
            draining: ArcSwapOption::empty(),
            cipher,
            nonce_prefix,
            sequence: Arc::new(AtomicU64::new(CLIENT_SEQUENCE_START)),
            stealth_config,
            udp_mask,
            rtp_clock: RtpClockState::new(),
            hop_epoch: AtomicU32::new(0),
            active_ssrc: AtomicU32::new(initial_ssrc),
            initial_server_addr: server_addr,
            active_dst_port: AtomicU16::new(server_addr.port()),
            recv_waker: Mutex::new(None),
        }
    }

    /// Атомарно переключает сокет на новый локальный `src_port` (и опционально на новый
    /// `dst_port` сервера при наличии DNAT), переводит `hop_epoch` на следующую эпоху
    /// (новый `SSRC`, случайные `RTP SeqNum` и `Timestamp`) и держит старый сокет
    /// в drain-окне на чтение.
    pub fn perform_port_hop(
        &self,
        new_socket: Arc<UdpSocket>,
        new_dst_port: Option<u16>,
    ) -> io::Result<(SocketAddr, SocketAddr)> {
        let new_local = new_socket.local_addr()?;
        let old_socket = self.io.swap(new_socket.clone());
        self.draining.store(Some(Arc::new(DrainingSocket {
            io: old_socket,
            expires_at: Instant::now() + PORT_HOP_DRAIN_DURATION,
        })));

        let dst_port = if let Some(port) = new_dst_port {
            self.active_dst_port.store(port, Ordering::Relaxed);
            port
        } else {
            self.active_dst_port.load(Ordering::Relaxed)
        };
        let dest = SocketAddr::new(self.initial_server_addr.ip(), dst_port);

        // Меняем эпоху Port Hopping -> новый SSRC + сброс RTP SeqNum/Timestamp/PictureID,
        // чтобы старый и новый 5-tuple были криптографически несвязываемы для DPI.
        let new_epoch = self.hop_epoch.fetch_add(1, Ordering::Relaxed).wrapping_add(1);
        let new_ssrc = u32::from_be_bytes(self.cipher.derive_hop_ssrc(new_epoch));
        self.active_ssrc.store(new_ssrc, Ordering::Relaxed);
        self.rtp_clock.reset_for_hop();

        // В режиме rtp_vp8 первым пакетом по новому 5-tuple улетает стандартный 28-байтный
        // RFC 5389 STUN Binding Request с FINGERPRINT (без каких-либо байт сессии).
        if self.udp_mask == UdpMask::RtpVp8 {
            let (stun_probe, _) = build_stun_binding_request();
            let _ = new_socket.try_send_to(&stun_probe, dest);
        }

        // Будим драйвер Quinn, если он заснул на waker старого сокета в idle-состоянии.
        if let Ok(mut guard) = self.recv_waker.lock() {
            if let Some(waker) = guard.take() {
                waker.wake();
            }
        }

        Ok((new_local, dest))
    }

    #[inline]
    fn poll_socket_into(
        &self,
        sock: &UdpSocket,
        cx: &mut Context<'_>,
        bufs: &mut [io::IoSliceMut<'_>],
        meta: &mut [RecvMeta],
        count: &mut usize,
        recv_buf: &mut [u8; MAX_PACKET_SIZE],
    ) -> Result<(), io::Error> {
        let max_count = bufs.len().min(meta.len());
        while *count < max_count {
            let mut read_buf = tokio::io::ReadBuf::new(&mut recv_buf[..]);
            match sock.poll_recv_from(cx, &mut read_buf) {
                Poll::Ready(Ok(remote_addr)) => {
                    let filled_len = read_buf.filled().len();
                    if filled_len == 0 {
                        continue;
                    }

                    let raw_packet_mut = &mut recv_buf[..filled_len];

                    // Игнорируем STUN Binding Response (прогрев хопа) и мультиплексированный RTCP SR/RR.
                    if is_stun_binding_response(raw_packet_mut) || is_rtcp_packet(raw_packet_mut) {
                        continue;
                    }

                    match unwrap_masked_datagram_in_place(
                        self.udp_mask,
                        &self.cipher,
                        &self.nonce_prefix,
                        raw_packet_mut,
                    ) {
                        Ok(quic_payload) => {
                            let buf = &mut bufs[*count];
                            let copy_len = std::cmp::min(quic_payload.len(), buf.len());
                            buf[..copy_len].copy_from_slice(&quic_payload[..copy_len]);

                            // Возвращаем Quinn исходный server_addr, чтобы прыжки dst_port (DNAT)
                            // оставались полностью прозрачными для состояния QUIC-соединения.
                            meta[*count] = RecvMeta {
                                addr: self.initial_server_addr,
                                len: copy_len,
                                stride: copy_len,
                                dst_ip: None,
                                ecn: None,
                            };
                            *count += 1;
                        }
                        Err(e) => {
                            debug!(
                                "[ANet] Drop bad packet from {} (mask={}): {}",
                                remote_addr, self.udp_mask, e
                            );
                        }
                    }
                }
                Poll::Ready(Err(e)) => {
                    if *count > 0 {
                        break;
                    }
                    return Err(e);
                }
                Poll::Pending => {
                    break;
                }
            }
        }
        Ok(())
    }
}

impl Debug for AnetUdpSocket {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        let local = self.io.load().local_addr();
        f.debug_struct("AnetUdpSocket")
            .field("local_addr", &local)
            .field("udp_mask", &self.udp_mask)
            .field("hop_epoch", &self.hop_epoch.load(Ordering::Relaxed))
            .field("active_dst_port", &self.active_dst_port.load(Ordering::Relaxed))
            .finish()
    }
}

impl AsyncUdpSocket for AnetUdpSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Box::pin(AnetUdpPoller {
            io: self.io.clone(),
        })
    }

    #[inline]
    fn try_send(&self, transmit: &Transmit) -> io::Result<()> {
        let seq = self.sequence.fetch_add(1, Ordering::Relaxed);
        let safe_padding = compute_obfuscated_padding(
            self.udp_mask,
            transmit.contents.len(),
            self.stealth_config.padding_spec(),
        );
        let ssrc = self.active_ssrc.load(Ordering::Relaxed).to_be_bytes();

        let wrapped_packet = wrap_masked_datagram(
            self.udp_mask,
            &self.rtp_clock,
            &self.cipher,
            &self.nonce_prefix,
            &ssrc,
            seq,
            transmit.contents,
            safe_padding,
        )
        .map_err(io::Error::other)?;

        let dest = SocketAddr::new(
            transmit.destination.ip(),
            self.active_dst_port.load(Ordering::Relaxed),
        );
        let sock = self.io.load();

        // Периодически подмешиваем валидный RTCP SR/RR поверх активного RTP-сокета (rtcp-mux).
        if self.udp_mask == UdpMask::RtpVp8 {
            if let Some(rtcp) = self.rtp_clock.maybe_build_rtcp(&ssrc) {
                let _ = sock.try_send_to(&rtcp, dest);
            }
        }

        sock.try_send_to(&wrapped_packet, dest).map(|_| ())
    }

    #[inline]
    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        bufs: &mut [io::IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        let mut count = 0usize;
        let mut recv_buf = [0u8; MAX_PACKET_SIZE];

        let active_sock = self.io.load_full();
        if let Err(e) =
            self.poll_socket_into(&active_sock, cx, bufs, meta, &mut count, &mut recv_buf)
        {
            return Poll::Ready(Err(e));
        }

        // Если недавно был Port Hop — дочитываем in-flight пакеты со старого сокета в drain-окне.
        if count < bufs.len() {
            if let Some(draining) = self.draining.load_full() {
                if Instant::now() >= draining.expires_at {
                    self.draining.store(None);
                } else {
                    // Ошибки на умирающем сокете не должны обрывать активную сессию
                    let _ = self.poll_socket_into(
                        &draining.io,
                        cx,
                        bufs,
                        meta,
                        &mut count,
                        &mut recv_buf,
                    );
                }
            }
        }

        if count > 0 {
            Poll::Ready(Ok(count))
        } else {
            if let Ok(mut guard) = self.recv_waker.lock() {
                *guard = Some(cx.waker().clone());
            }
            // Если perform_port_hop успел подменить сокет между load_full() и сохранением waker,
            // сразу будим драйвер Quinn, чтобы зарегистрировать новый fd в epoll/kqueue.
            if !Arc::ptr_eq(&active_sock, &*self.io.load()) {
                cx.waker().wake_by_ref();
            }
            Poll::Pending
        }
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.io.load().local_addr()
    }

    fn may_fragment(&self) -> bool {
        true
    }
}
