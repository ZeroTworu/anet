//! UDP Finalmask (`none` / `xor` / `rtp_vp8`) и утилиты Port Hopping для QUIC-транспорта.
//!
//! - `UdpMask::None`: классический ASTP (+38 Б, 100% совместимость со старыми клиентами).
//! - `UdpMask::Xor`: чистый криптошум (+38 Б, 0 статичных байт) — все 12 байт нонса
//!   маскируются keyed PRF `Cipher::header_protection_mask(tag)` (паддинг управляется `[stealth]`).
//! - `UdpMask::RtpVp8`: полноценная WebRTC-мимикрия (+49 Б) — короткие валидные RFC 5389
//!   `STUN Binding` (с `FINGERPRINT` CRC-32) → `DTLS 1.2 Handshake` (`0x16 0xfe 0xfd`) →
//!   кадровый `RTP/VP8` (`M`, `S`, групповой `Timestamp`/`PictureID`, `hop_ssrc`) +
//!   мультиплексированный `RTCP SR/RR` (`PT=200/201`) + keyed Header Protection + AAD.

use crate::consts::{NONCE_LEN, NONCE_PREFIX_LEN, PADDING_MTU, TRANSPORT_ENVELOPE_OVERHEAD};
use crate::encryption::{Cipher, EncryptionError};
use crate::padding_utils::PaddingSpec;
use crate::transport::{LARGE_PACKET_LEN_SENTINEL, unwrap_packet_in_place};
use anyhow::{Result, anyhow};
use bytes::{BufMut, Bytes, BytesMut};
use rand::{Rng, RngExt};
use serde::{Deserialize, Serialize};
use std::fmt;
use std::net::SocketAddr;
use std::str::FromStr;
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// Длина заголовка STUN (RFC 5389): Type(2) + Length(2) + Magic Cookie(4) + Transaction ID(12).
pub const STUN_HEADER_LEN: usize = 20;
pub const STUN_TX_ID_LEN: usize = 12;
pub const STUN_MAGIC_COOKIE: [u8; 4] = [0x21, 0x12, 0xA4, 0x42];

/// Типы сообщений STUN (RFC 5389).
pub const STUN_BINDING_REQUEST: u16 = 0x0001;
pub const STUN_BINDING_RESPONSE: u16 = 0x0101;

/// Атрибуты RFC 5389 STUN.
const STUN_ATTR_XOR_MAPPED_ADDRESS: u16 = 0x0020;
const STUN_ATTR_FINGERPRINT: u16 = 0x8028;
const STUN_FINGERPRINT_XOR: u32 = 0x5354_554E;

/// Верхний предел длины легитимных STUN-пакетов (RFC 5389 ICE Binding Request/Response).
pub const STUN_MAX_VALID_LEN: usize = 160;

/// Заголовок записи DTLS 1.2 (RFC 6347 §4.1):
/// ContentType(1) + Version(2) + Epoch(2) + SequenceNumber(6) + Length(2) = 13 байт.
pub const DTLS_RECORD_HEADER_LEN: usize = 13;
pub const DTLS_CONTENT_TYPE_HANDSHAKE: u8 = 0x16;
pub const DTLS_VERSION_1_2: [u8; 2] = [0xFE, 0xFD];

/// Длина заголовка RTP (RFC 3550): V/P/X/CC(1) + M/PT(1) + Seq(2) + Timestamp(4) + SSRC(4).
pub const RTP_HEADER_LEN: usize = 12;
/// 3-байтный VP8 Payload Descriptor (RFC 7741 §4.2: X=1, S=0|1; I=1; 7-bit PictureID).
pub const VP8_PAYLOAD_DESC_LEN: usize = 3;
/// Суммарный префикс режима `rtp_vp8` поверх шифроконверта (12 + 3 = 15 байт).
pub const RTP_VP8_HEADER_LEN: usize = RTP_HEADER_LEN + VP8_PAYLOAD_DESC_LEN;
/// Суммарный оверхед режима `rtp_vp8`: 15(RTP+VP8) + 8(masked_seq) + 10(inner seq+len) + 16(tag).
pub const RTP_VP8_TOTAL_OVERHEAD: usize = RTP_VP8_HEADER_LEN + 8 + 10 + 16;

/// Флаги RTP v2 (V=2, P=0, X=0, CC=0).
pub const RTP_VERSION_FLAGS: u8 = 0x80;
/// Динамический Payload Type 96 (VP8 в WebRTC), M=0.
pub const RTP_PT_VP8: u8 = 0x60;
/// Бит маркера конца видеокадра (M=1).
pub const RTP_MARKER_BIT: u8 = 0x80;

/// Типы пакетов RTCP (RFC 3550 / RFC 5761 rtcp-mux).
pub const RTCP_PT_SR: u8 = 200;
pub const RTCP_PT_RR: u8 = 201;
pub const RTCP_PT_SDES: u8 = 202;

/// Тактовая частота видеопотока VP8 RTP: 90 kHz = 90 тиков на миллисекунду.
pub const RTP_CLOCK_TICKS_PER_MS: u64 = 90;
/// Джиттер захвата Timestamp между кадрами (±45 тиков = ±0.5 мс).
const RTP_FRAME_TIMESTAMP_JITTER: i32 = 45;
/// Максимальный промежуток внутри одного логического видеокадра (мс), после которого кадр закрывается с M=1.
const RTP_INTRA_FRAME_MAX_GAP_MS: u64 = 18;
/// Смещение эпохи NTP (1900) относительно UNIX (1970) в секундах.
const NTP_UNIX_EPOCH_OFFSET: u64 = 2_208_988_800;

/// Режим маскировки UDP-датаграмм QUIC (настраивается на клиенте, автоопределяется сервером).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[repr(u8)]
pub enum UdpMask {
    /// Классический ASTP без дополнительной обёртки (+38 Б, max MTU 1412 Б).
    #[default]
    None = 0,
    /// Чистый криптошум: keyed Header Protection всех 12 байт нонса (+38 Б).
    Xor = 1,
    /// WebRTC-мимикрия: STUN → DTLS 1.2 Handshake → кадровый RTP/VP8 + RTCP + HP (+49 Б).
    RtpVp8 = 2,
}

impl UdpMask {
    #[inline]
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    #[inline]
    pub const fn total_overhead(self) -> usize {
        match self {
            UdpMask::None | UdpMask::Xor => TRANSPORT_ENVELOPE_OVERHEAD,
            UdpMask::RtpVp8 => RTP_VP8_TOTAL_OVERHEAD,
        }
    }

    /// Резерв MTU под случайный диапазон паддинга из `[stealth]` (`0`, если паддинг отключён или задан шагом).
    #[inline]
    pub const fn mtu_padding_headroom(self, padding_spec: PaddingSpec) -> usize {
        padding_spec.mtu_headroom()
    }

    /// Использует ли режим каноничную последовательность `STUN Binding → DTLS 1.2 Handshake`.
    #[inline]
    pub const fn uses_dtls_handshake(self) -> bool {
        matches!(self, UdpMask::RtpVp8)
    }

    #[inline]
    pub const fn as_str(self) -> &'static str {
        match self {
            UdpMask::None => "none",
            UdpMask::Xor => "xor",
            UdpMask::RtpVp8 => "rtp_vp8",
        }
    }
}

impl fmt::Display for UdpMask {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for UdpMask {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> Result<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "none" | "off" | "plain" | "" => Ok(UdpMask::None),
            "xor" | "noise" | "obfs" => Ok(UdpMask::Xor),
            "rtp_vp8" | "rtp-vp8" | "rtp" | "vp8" | "webrtc" => Ok(UdpMask::RtpVp8),
            other => Err(anyhow!(
                "unknown udp_mask '{other}' (supported: none, xor, rtp_vp8)"
            )),
        }
    }
}

/// Состояние автоопределённой маски UDP в серверной сессии (`AtomicU8`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum DetectedUdpMask {
    Unknown = 0,
    None = 1,
    Xor = 2,
    RtpVp8 = 3,
}

impl DetectedUdpMask {
    #[inline]
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    #[inline]
    pub const fn from_u8(v: u8) -> Self {
        match v {
            1 => Self::None,
            2 => Self::Xor,
            3 => Self::RtpVp8,
            _ => Self::Unknown,
        }
    }

    #[inline]
    pub const fn from_mask(mask: UdpMask) -> Self {
        match mask {
            UdpMask::None => Self::None,
            UdpMask::Xor => Self::Xor,
            UdpMask::RtpVp8 => Self::RtpVp8,
        }
    }

    #[inline]
    pub const fn into_mask(self) -> Option<UdpMask> {
        match self {
            Self::Unknown => None,
            Self::None => Some(UdpMask::None),
            Self::Xor => Some(UdpMask::Xor),
            Self::RtpVp8 => Some(UdpMask::RtpVp8),
        }
    }

    #[inline]
    pub const fn into_mask_or_default(self) -> UdpMask {
        match self.into_mask() {
            Some(m) => m,
            None => UdpMask::None,
        }
    }
}

/// Формат обёртки входящего UDP-хендшейка (чтобы сервер отвечал тем же форматом).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum HandshakeWireMode {
    #[default]
    Plain,
    DtlsHandshake {
        epoch: u16,
        next_seq: u64,
    },
}

impl HandshakeWireMode {
    pub fn wrap_response(self, resp: &[u8]) -> Bytes {
        match self {
            Self::Plain => Bytes::copy_from_slice(resp),
            Self::DtlsHandshake { epoch, next_seq } => {
                wrap_dtls_handshake_record(epoch, next_seq, resp)
            }
        }
    }
}

// ============================================================================
// RFC 5389 STUN (Binding Request/Response + FINGERPRINT CRC-32)
// ============================================================================

/// Стандартный IEEE 802.3 CRC-32 (полином `0xEDB88320`), требуемый RFC 5389 §15.5 для FINGERPRINT.
fn crc32_ieee(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &byte in data {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320u32 & mask);
        }
    }
    !crc
}

/// Генерирует случайный 12-байтный `Transaction ID` для STUN-пакета.
#[inline]
pub fn random_stun_tx_id() -> [u8; STUN_TX_ID_LEN] {
    let mut tx_id = [0u8; STUN_TX_ID_LEN];
    rand::rng().fill_bytes(&mut tx_id);
    tx_id
}

/// Собирает валидный 28-байтный RFC 5389 `STUN Binding Request` с атрибутом `FINGERPRINT`.
/// Не содержит никаких сессионных байт и строго укладывается в легитимный размер ICE-чека.
pub fn build_stun_binding_request() -> (Bytes, [u8; STUN_TX_ID_LEN]) {
    let tx_id = random_stun_tx_id();
    let mut buf = BytesMut::with_capacity(STUN_HEADER_LEN + 8);
    buf.put_u16(STUN_BINDING_REQUEST);
    buf.put_u16(8); // длина атрибута FINGERPRINT (4B header + 4B CRC)
    buf.put_slice(&STUN_MAGIC_COOKIE);
    buf.put_slice(&tx_id);

    let fp = crc32_ieee(&buf) ^ STUN_FINGERPRINT_XOR;
    buf.put_u16(STUN_ATTR_FINGERPRINT);
    buf.put_u16(4);
    buf.put_u32(fp);

    (buf.freeze(), tx_id)
}

/// Собирает валидный RFC 5389 `STUN Binding Success Response` (`0x0101`) с `XOR-MAPPED-ADDRESS`
/// и `FINGERPRINT` (40 байт для IPv4, 52 байта для IPv6).
pub fn build_stun_binding_response(tx_id: &[u8; STUN_TX_ID_LEN], peer: SocketAddr) -> Bytes {
    let xport = peer.port() ^ u16::from_be_bytes([STUN_MAGIC_COOKIE[0], STUN_MAGIC_COOKIE[1]]);
    let xor_attr_val_len: u16 = match peer {
        SocketAddr::V4(_) => 8,
        SocketAddr::V6(_) => 20,
    };
    let msg_len: u16 = (4 + xor_attr_val_len) + 8; // XOR-MAPPED-ADDRESS + FINGERPRINT

    let mut buf = BytesMut::with_capacity(STUN_HEADER_LEN + usize::from(msg_len));
    buf.put_u16(STUN_BINDING_RESPONSE);
    buf.put_u16(msg_len);
    buf.put_slice(&STUN_MAGIC_COOKIE);
    buf.put_slice(tx_id);

    buf.put_u16(STUN_ATTR_XOR_MAPPED_ADDRESS);
    buf.put_u16(xor_attr_val_len);
    buf.put_u8(0);
    match peer {
        SocketAddr::V4(v4) => {
            buf.put_u8(0x01);
            buf.put_u16(xport);
            let octets = v4.ip().octets();
            for i in 0..4 {
                buf.put_u8(octets[i] ^ STUN_MAGIC_COOKIE[i]);
            }
        }
        SocketAddr::V6(v6) => {
            buf.put_u8(0x02);
            buf.put_u16(xport);
            let octets = v6.ip().octets();
            for i in 0..4 {
                buf.put_u8(octets[i] ^ STUN_MAGIC_COOKIE[i]);
            }
            for i in 0..12 {
                buf.put_u8(octets[4 + i] ^ tx_id[i]);
            }
        }
    }

    let fp = crc32_ieee(&buf) ^ STUN_FINGERPRINT_XOR;
    buf.put_u16(STUN_ATTR_FINGERPRINT);
    buf.put_u16(4);
    buf.put_u32(fp);

    buf.freeze()
}

/// Проверяет, является ли пакет валидным коротким RFC 5389 `STUN Binding Request` (<= 160 Б)
/// с корректной контрольной суммой `FINGERPRINT` (защита от UDP-амплификации и мусора).
#[inline]
pub fn parse_valid_stun_binding_request(raw: &[u8]) -> Option<[u8; STUN_TX_ID_LEN]> {
    if raw.len() < STUN_HEADER_LEN + 8 || raw.len() > STUN_MAX_VALID_LEN || raw.len() % 4 != 0 {
        return None;
    }
    if raw[4..8] != STUN_MAGIC_COOKIE {
        return None;
    }
    let msg_type = u16::from_be_bytes([raw[0], raw[1]]);
    if msg_type != STUN_BINDING_REQUEST {
        return None;
    }
    let msg_len = usize::from(u16::from_be_bytes([raw[2], raw[3]]));
    if STUN_HEADER_LEN.checked_add(msg_len)? != raw.len() {
        return None;
    }

    // Последние 8 байт обязаны быть атрибутом FINGERPRINT с валидным CRC-32 ^ 0x5354554E
    let fp_offset = raw.len() - 8;
    let attr_type = u16::from_be_bytes([raw[fp_offset], raw[fp_offset + 1]]);
    let attr_len = u16::from_be_bytes([raw[fp_offset + 2], raw[fp_offset + 3]]);
    if attr_type != STUN_ATTR_FINGERPRINT || attr_len != 4 {
        return None;
    }
    let wire_fp = u32::from_be_bytes([
        raw[fp_offset + 4],
        raw[fp_offset + 5],
        raw[fp_offset + 6],
        raw[fp_offset + 7],
    ]);
    let expected_fp = crc32_ieee(&raw[..fp_offset]) ^ STUN_FINGERPRINT_XOR;
    if wire_fp != expected_fp {
        return None;
    }

    raw[8..STUN_HEADER_LEN].try_into().ok()
}

/// Проверяет, является ли датаграмма коротким `STUN Binding Success Response` (`0x0101`).
#[inline]
pub fn is_stun_binding_response(raw: &[u8]) -> bool {
    if raw.len() < STUN_HEADER_LEN || raw.len() > STUN_MAX_VALID_LEN {
        return false;
    }
    if raw[4..8] != STUN_MAGIC_COOKIE {
        return false;
    }
    let msg_type = u16::from_be_bytes([raw[0], raw[1]]);
    if msg_type != STUN_BINDING_RESPONSE {
        return false;
    }
    let msg_len = usize::from(u16::from_be_bytes([raw[2], raw[3]]));
    STUN_HEADER_LEN
        .checked_add(msg_len)
        .is_some_and(|total| total <= raw.len())
}

// ============================================================================
// DTLS 1.2 Handshake Record Framing (RFC 6347 §4.1)
// ============================================================================

/// Оборачивает полезную нагрузку хендшейка (ASTP Phase I–IV / TransportProbe)
/// в 13-байтный заголовок записи DTLS 1.2 Handshake (`0x16 0xfe 0xfd`).
pub fn wrap_dtls_handshake_record(epoch: u16, seq: u64, payload: &[u8]) -> Bytes {
    let len = payload.len().min(usize::from(u16::MAX)) as u16;
    let seq_be = seq.to_be_bytes(); // берём младшие 6 байт (u48)
    let mut buf = BytesMut::with_capacity(DTLS_RECORD_HEADER_LEN + usize::from(len));
    buf.put_u8(DTLS_CONTENT_TYPE_HANDSHAKE);
    buf.put_slice(&DTLS_VERSION_1_2);
    buf.put_u16(epoch);
    buf.put_slice(&seq_be[2..8]);
    buf.put_u16(len);
    buf.put_slice(&payload[..usize::from(len)]);
    buf.freeze()
}

/// Разбирает запись DTLS 1.2 Handshake (`0x16 0xfe 0xfd`) и возвращает `(epoch, seq, payload)`.
#[inline]
pub fn parse_dtls_handshake_record(raw: &[u8]) -> Option<(u16, u64, &[u8])> {
    if raw.len() < DTLS_RECORD_HEADER_LEN {
        return None;
    }
    if raw[0] != DTLS_CONTENT_TYPE_HANDSHAKE || raw[1..3] != DTLS_VERSION_1_2 {
        return None;
    }
    let epoch = u16::from_be_bytes([raw[3], raw[4]]);
    let seq = u64::from_be_bytes([0, 0, raw[5], raw[6], raw[7], raw[8], raw[9], raw[10]]);
    let len = usize::from(u16::from_be_bytes([raw[11], raw[12]]));
    if len == 0 || DTLS_RECORD_HEADER_LEN.checked_add(len)? > raw.len() {
        return None;
    }
    Some((epoch, seq, &raw[DTLS_RECORD_HEADER_LEN..DTLS_RECORD_HEADER_LEN + len]))
}

// ============================================================================
// Кадровая модель RTP / VP8 + мультиплексированный RTCP SR/RR
// ============================================================================

#[derive(Debug)]
struct RtpFrameState {
    seq: u16,
    pic_id: u16,
    origin: Instant,
    ts_base: u32,
    timestamp: u32,
    packets_left_in_frame: u8,
    is_first_in_frame: bool,
    last_packet_at: Instant,
    packets_sent: u32,
    octets_sent: u32,
    next_rtcp_at: Instant,
    rtcp_send_sr_next: bool,
}

impl RtpFrameState {
    fn new_randomized() -> Self {
        let mut rng = rand::rng();
        let mut seed = [0u8; 8];
        rng.fill_bytes(&mut seed);
        let now = Instant::now();
        let rtcp_delay_ms = rng.random_range(2000u64..=5000u64);
        let ts_base = u32::from_be_bytes([seed[4], seed[5], seed[6], seed[7]]);
        Self {
            seq: u16::from_be_bytes([seed[0], seed[1]]),
            pic_id: u16::from_be_bytes([seed[2], seed[3]]) & 0x007F,
            origin: now,
            ts_base,
            timestamp: ts_base,
            packets_left_in_frame: 0,
            is_first_in_frame: true,
            last_packet_at: now,
            packets_sent: 0,
            octets_sent: 0,
            next_rtcp_at: now + Duration::from_millis(rtcp_delay_ms),
            rtcp_send_sr_next: true,
        }
    }
}

/// Потокобезопасная кадровая машина состояний RTP/VP8 и генератор RTCP для одной стороны сессии.
///
/// Обеспечивает реалистичную семантику видеопотока VP8 (RFC 3550 + RFC 7741):
/// - Пакеты группируются в логические кадры (`1..9` пакетов или пауза `> 18 мс`).
/// - Внутри одного кадра `RTP Timestamp` и `VP8 PictureID` **одинаковы**.
/// - `VP8 S=1` (`0x90`) выставляется **только** на первом пакете кадра, `S=0` (`0x80`) — на продолжениях.
/// - `RTP M=1` (`0xe0`) выставляется на **последнем** пакете каждого кадра (и на одиночных пакетах).
/// - При смене кадра `Timestamp` шагает квантами ~3000 тиков (30 fps) со случайным джиттером ±180 тиков.
/// - При Port Hopping (`reset_for_hop`) все счётчики сбрасываются в новые случайные значения.
#[derive(Debug)]
pub struct RtpClockState {
    inner: Mutex<RtpFrameState>,
}

impl RtpClockState {
    pub fn new() -> Self {
        Self {
            inner: Mutex::new(RtpFrameState::new_randomized()),
        }
    }

    /// Полностью переинициализирует `Seq`, `Timestamp`, `PictureID` и счётчики RTCP при Port Hopping,
    /// исключая кросс-потоковую корреляцию между старым и новым UDP 5-tuple.
    pub fn reset_for_hop(&self) {
        if let Ok(mut st) = self.inner.lock() {
            *st = RtpFrameState::new_randomized();
        }
    }

    /// Формирует 15-байтный заголовок `[RTP(12) | VP8 Payload Descriptor(3)]` для очередного пакета.
    #[inline]
    pub fn next_header(
        &self,
        ssrc: &[u8; NONCE_PREFIX_LEN],
        payload_len: usize,
    ) -> [u8; RTP_VP8_HEADER_LEN] {
        let mut st = self
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let now = Instant::now();

        let gap_ms = now.duration_since(st.last_packet_at).as_millis() as u64;
        if st.packets_left_in_frame == 0 {
            // Начинаем новый логический видеокадр только после закрытия предыдущего (M=1),
            // вычисляя честный 90 kHz RTP Timestamp напрямую от монотонного Instant.
            st.pic_id = (st.pic_id.wrapping_add(1)) & 0x007F;
            let elapsed_ns = now.duration_since(st.origin).as_nanos();
            let wall_ticks = ((elapsed_ns.saturating_mul(RTP_CLOCK_TICKS_PER_MS as u128))
                / 1_000_000u128) as u32;
            let jitter = rand::rng().random_range(-RTP_FRAME_TIMESTAMP_JITTER..=RTP_FRAME_TIMESTAMP_JITTER);
            let candidate_ts = st
                .ts_base
                .wrapping_add(wall_ticks)
                .wrapping_add(jitter as u32);
            // Строго монотонный рост timestamp между кадрами (RFC 3550 / RFC 7741)
            let delta = candidate_ts.wrapping_sub(st.timestamp) as i32;
            st.timestamp = if delta > 0 {
                candidate_ts
            } else {
                st.timestamp.wrapping_add(1)
            };

            // Мелкие управляющие/ACK пакеты (< 400 Б) оформляем как одиночные кадры (S=1, M=1),
            // а крупные bulk-пакеты объединяем в реалистичные кадры из 3..10 фрагментов.
            let frame_pkts: u8 = if payload_len < 400 {
                1
            } else {
                rand::rng().random_range(3u8..=10u8)
            };
            st.packets_left_in_frame = frame_pkts;
            st.is_first_in_frame = true;
        } else if gap_ms > RTP_INTRA_FRAME_MAX_GAP_MS {
            // Пауза внутри открытого кадра: корректно завершаем текущий кадр этим пакетом (M=1, S=0),
            // вместо того чтобы бросить его незакрытым с M=0 перед сменой PictureID.
            st.packets_left_in_frame = 1;
        }

        let seq = st.seq;
        st.seq = st.seq.wrapping_add(1);

        let is_first = st.is_first_in_frame;
        st.is_first_in_frame = false;
        st.packets_left_in_frame = st.packets_left_in_frame.saturating_sub(1);
        let is_last = st.packets_left_in_frame == 0;

        let ts = st.timestamp;
        let pic_id = (st.pic_id & 0x007F) as u8;
        st.last_packet_at = now;
        st.packets_sent = st.packets_sent.wrapping_add(1);
        st.octets_sent = st.octets_sent.wrapping_add(payload_len as u32);

        let pt_byte = if is_last {
            RTP_PT_VP8 | RTP_MARKER_BIT
        } else {
            RTP_PT_VP8
        };
        let vp8_b0 = if is_first { 0x90 } else { 0x80 };
        let seq_be = seq.to_be_bytes();
        let ts_be = ts.to_be_bytes();

        [
            RTP_VERSION_FLAGS,
            pt_byte,
            seq_be[0],
            seq_be[1],
            ts_be[0],
            ts_be[1],
            ts_be[2],
            ts_be[3],
            ssrc[0],
            ssrc[1],
            ssrc[2],
            ssrc[3],
            // VP8 Payload Descriptor (RFC 7741 §4.2): X=1, S=(1|0); I=1; 7-bit PictureID (M=0)
            vp8_b0,
            0x80,
            pic_id,
        ]
    }

    /// Периодически (раз в `2..5` с со случайным джиттером) формирует валидный пакет
    /// `RTCP SR` (`PT=200`) или `RTCP RR` (`PT=201`, с опциональным SDES CNAME) длиной `28..76` Б
    /// для `rtcp-mux` поверх активного RTP-сокета.
    pub fn maybe_build_rtcp(&self, ssrc: &[u8; NONCE_PREFIX_LEN]) -> Option<Bytes> {
        let mut st = self
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let now = Instant::now();
        if now < st.next_rtcp_at {
            return None;
        }
        let mut rng = rand::rng();
        let next_ms = rng.random_range(2000u64..=5000u64);
        st.next_rtcp_at = now + Duration::from_millis(next_ms);

        let send_sr = st.rtcp_send_sr_next;
        st.rtcp_send_sr_next = !send_sr;
        let rtp_ts = st.timestamp;
        let pkt_cnt = st.packets_sent;
        let oct_cnt = st.octets_sent;
        drop(st);

        let include_sdes = rng.random_bool(0.5);
        let mut buf = BytesMut::with_capacity(80);

        if send_sr {
            // RTCP Sender Report (RFC 3550 §6.4.1): V=2, P=0, RC=0, PT=200, len=6 (28 bytes)
            let unix_dur = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default();
            let ntp_sec = (unix_dur.as_secs().wrapping_add(NTP_UNIX_EPOCH_OFFSET)) as u32;
            let ntp_frac =
                (((u64::from(unix_dur.subsec_nanos())) << 32) / 1_000_000_000u64) as u32;

            buf.put_u8(0x80);
            buf.put_u8(RTCP_PT_SR);
            buf.put_u16(6);
            buf.put_slice(ssrc);
            buf.put_u32(ntp_sec);
            buf.put_u32(ntp_frac);
            buf.put_u32(rtp_ts);
            buf.put_u32(pkt_cnt);
            buf.put_u32(oct_cnt);
        } else {
            // RTCP Receiver Report (RFC 3550 §6.4.2): V=2, P=0, RC=1, PT=201, len=7 (32 bytes)
            let mut peer_ssrc = [0u8; 4];
            rng.fill_bytes(&mut peer_ssrc);
            let jitter: u32 = rng.random_range(40..=450);
            let lsr: u32 = rng.next_u32();
            let dlsr: u32 = rng.random_range(1200..=18000);

            buf.put_u8(0x81);
            buf.put_u8(RTCP_PT_RR);
            buf.put_u16(7);
            buf.put_slice(ssrc);
            // Report Block 1 (24 bytes)
            buf.put_slice(&peer_ssrc);
            buf.put_u32(0); // fraction lost (0) + cumulative lost (0)
            buf.put_u32(pkt_cnt.max(1)); // extended highest seq
            buf.put_u32(jitter);
            buf.put_u32(lsr);
            buf.put_u32(dlsr);
        }

        if include_sdes {
            // Compound RTCP SDES CNAME chunk (24 bytes total: 4B header + 4B SSRC + 2B item hdr + 12B cname + 2B end/pad)
            let mut cname_raw = [0u8; 6];
            rng.fill_bytes(&mut cname_raw);
            let mut cname = [0u8; 12];
            const HEX: &[u8; 16] = b"0123456789abcdef";
            for i in 0..6 {
                cname[i * 2] = HEX[(cname_raw[i] >> 4) as usize];
                cname[i * 2 + 1] = HEX[(cname_raw[i] & 0x0F) as usize];
            }
            // Total SDES length = 4 (hdr) + 4 (ssrc) + 2 (type=1, len=12) + 12 (cname) + 2 (END + pad) = 24 bytes -> words-1 = 5
            buf.put_u8(0x81); // V=2, SC=1
            buf.put_u8(RTCP_PT_SDES);
            buf.put_u16(5);
            buf.put_slice(ssrc);
            buf.put_u8(1); // CNAME
            buf.put_u8(12);
            buf.put_slice(&cname);
            buf.put_u8(0); // END
            buf.put_u8(0); // 32-bit alignment padding
        }

        Some(buf.freeze())
    }
}

impl Default for RtpClockState {
    fn default() -> Self {
        Self::new()
    }
}

/// Проверяет, является ли входящая датаграмма пакетом RTCP (`V=2`, `PT=200..=204`, RFC 5761 rtcp-mux).
#[inline]
pub fn is_rtcp_packet(raw: &[u8]) -> bool {
    raw.len() >= 8 && (raw[0] & 0xC0) == RTP_VERSION_FLAGS && (200..=204).contains(&raw[1])
}

/// Проверяет, начинается ли датаграмма с валидного заголовка RTP v2 VP8 (`PT = 96`, `M = 0 | 1`).
#[inline]
pub fn is_rtp_vp8_datagram(raw: &[u8]) -> bool {
    raw.len() >= RTP_VP8_TOTAL_OVERHEAD
        && (raw[0] & 0xC0) == RTP_VERSION_FLAGS
        && (raw[1] & 0x7F) == RTP_PT_VP8
}

/// Извлекает 4-байтный `SSRC` из заголовка RTP (`raw[8..12]`).
#[inline]
pub fn extract_rtp_ssrc(raw: &[u8]) -> Option<[u8; NONCE_PREFIX_LEN]> {
    if raw.len() < RTP_HEADER_LEN {
        return None;
    }
    raw[8..12].try_into().ok()
}

// ============================================================================
// Анти-фингерпринт паддинг длин и упаковка/распаковка Data Plane
// ============================================================================

/// Вычисляет безопасный размер паддинга (в байтах) строго по спецификации `[stealth]`
/// (`Disabled` / `Step(N)` / `Range { min, max }`) с жёстким потолком `PADDING_MTU`.
#[inline]
pub fn compute_obfuscated_padding(
    mask: UdpMask,
    payload_len: usize,
    padding_spec: PaddingSpec,
) -> u16 {
    let base_wire_len = payload_len + mask.total_overhead();
    padding_spec.calculate_bounded(base_wire_len, PADDING_MTU)
}

/// Упаковывает, шифрует и маскирует датаграмму Data Plane за одну аллокацию `BytesMut`.
#[allow(clippy::too_many_arguments)]
pub fn wrap_masked_datagram(
    mask: UdpMask,
    rtp: &RtpClockState,
    cipher: &Cipher,
    nonce_prefix: &[u8; NONCE_PREFIX_LEN],
    rtp_ssrc: &[u8; NONCE_PREFIX_LEN],
    sequence: u64,
    payload: &[u8],
    padding_size: u16,
) -> Result<Bytes, EncryptionError> {
    let payload_len = payload.len();
    let effective_padding = if payload_len >= usize::from(LARGE_PACKET_LEN_SENTINEL) {
        0usize
    } else {
        usize::from(padding_size)
    };
    let header_len_field = if payload_len >= usize::from(LARGE_PACKET_LEN_SENTINEL) {
        LARGE_PACKET_LEN_SENTINEL
    } else {
        payload_len as u16
    };

    let seq_be = sequence.to_be_bytes();
    let mut nonce = [0u8; NONCE_LEN];
    nonce[..NONCE_PREFIX_LEN].copy_from_slice(nonce_prefix);
    nonce[NONCE_PREFIX_LEN..].copy_from_slice(&seq_be);

    match mask {
        UdpMask::None => {
            let total = NONCE_LEN + 10 + payload_len + effective_padding + 16;
            let mut out = BytesMut::with_capacity(total);
            out.put_slice(&nonce);
            out.put_u64(sequence);
            out.put_u16(header_len_field);
            out.put_slice(payload);
            if effective_padding > 0 {
                out.put_bytes(0, effective_padding);
            }
            let tag = {
                let plaintext = &mut out[NONCE_LEN..];
                cipher.encrypt_in_place_detached(&nonce, plaintext)?
            };
            out.put_slice(&tag);
            Ok(out.freeze())
        }
        UdpMask::Xor => {
            let total = NONCE_LEN + 10 + payload_len + effective_padding + 16;
            let mut out = BytesMut::with_capacity(total);
            out.put_slice(&nonce);
            out.put_u64(sequence);
            out.put_u16(header_len_field);
            out.put_slice(payload);
            if effective_padding > 0 {
                out.put_bytes(0, effective_padding);
            }
            let aad = [UdpMask::Xor.as_u8()];
            let tag = {
                let plaintext = &mut out[NONCE_LEN..];
                cipher.encrypt_in_place_detached_aad(&nonce, &aad, plaintext)?
            };
            out.put_slice(&tag);

            // Keyed Header Protection: маскируем ВСЕ 12 байт нонса (prefix + seq)
            // криптографической маской от полного 16-байтного тега Poly1305.
            let hp_mask = cipher.header_protection_mask(&tag);
            for i in 0..NONCE_LEN {
                out[i] ^= hp_mask[i];
            }
            Ok(out.freeze())
        }
        UdpMask::RtpVp8 => {
            let total = RTP_VP8_HEADER_LEN + 8 + 10 + payload_len + effective_padding + 16;
            let mut out = BytesMut::with_capacity(total);
            let hdr = rtp.next_header(rtp_ssrc, payload_len);
            out.put_slice(&hdr);
            out.put_slice(&seq_be);
            out.put_u64(sequence);
            out.put_u16(header_len_field);
            out.put_slice(payload);
            if effective_padding > 0 {
                out.put_bytes(0, effective_padding);
            }
            let tag = {
                let (hdr_and_seq, plaintext) = out.split_at_mut(RTP_VP8_HEADER_LEN + 8);
                let aad = &hdr_and_seq[..RTP_VP8_HEADER_LEN];
                cipher.encrypt_in_place_detached_aad(&nonce, aad, plaintext)?
            };
            out.put_slice(&tag);

            // Keyed Header Protection: маскируем 8 байт счётчика [15..23] без открытого nonce_prefix.
            let hp_mask = cipher.header_protection_mask(&tag);
            for i in 0..8 {
                out[RTP_VP8_HEADER_LEN + i] ^= hp_mask[i];
            }
            Ok(out.freeze())
        }
    }
}

/// Извлекает полезную нагрузку из уже расшифрованного буфера `[Seq(8) | Len(2) | Payload | Padding]`.
#[inline]
fn extract_astp_plaintext(plaintext: &[u8]) -> Result<&[u8]> {
    if plaintext.len() < 10 {
        return Err(anyhow!("Payload too short (header missing)"));
    }
    let plaintext_len = plaintext.len();
    let raw_len = u16::from_be_bytes([plaintext[8], plaintext[9]]);
    let data_len = if raw_len == LARGE_PACKET_LEN_SENTINEL
        && plaintext_len >= 10 + usize::from(LARGE_PACKET_LEN_SENTINEL)
    {
        plaintext_len - 10
    } else {
        usize::from(raw_len)
    };
    if 10 + data_len > plaintext_len {
        return Err(anyhow!("Malformed packet length"));
    }
    Ok(&plaintext[10..10 + data_len])
}

/// Быстрая проверка префикса `UdpMask::Xor` без модификации буфера и без полной дешифрации.
/// Используется сервером на редком пути NAT Rebinding / Port Hopping с неизвестного `SocketAddr`.
#[inline]
pub fn matches_xor_prefix(
    cipher: &Cipher,
    expected_nonce_prefix: &[u8; NONCE_PREFIX_LEN],
    raw: &[u8],
) -> bool {
    if raw.len() < TRANSPORT_ENVELOPE_OVERHEAD {
        return false;
    }
    let tag: [u8; 16] = match raw[raw.len() - 16..].try_into() {
        Ok(t) => t,
        Err(_) => return false,
    };
    let hp_mask = cipher.header_protection_mask(&tag);
    for i in 0..NONCE_PREFIX_LEN {
        if (raw[i] ^ hp_mask[i]) != expected_nonce_prefix[i] {
            return false;
        }
    }
    true
}

/// Снимает внешнюю маску и расшифровывает ASTP-датаграмму на месте без аллокаций.
pub fn unwrap_masked_datagram_in_place<'a>(
    mask: UdpMask,
    cipher: &Cipher,
    expected_nonce_prefix: &[u8; NONCE_PREFIX_LEN],
    buf: &'a mut [u8],
) -> Result<&'a [u8]> {
    match mask {
        UdpMask::None => unwrap_packet_in_place(cipher, buf),
        UdpMask::Xor => {
            if buf.len() < TRANSPORT_ENVELOPE_OVERHEAD {
                return Err(anyhow!("XOR-masked packet too short"));
            }
            let len = buf.len();
            let tag: [u8; 16] = buf[len - 16..].try_into().unwrap();
            let hp_mask = cipher.header_protection_mask(&tag);

            let mut nonce = [0u8; NONCE_LEN];
            for i in 0..NONCE_LEN {
                nonce[i] = buf[i] ^ hp_mask[i];
            }
            if &nonce[..NONCE_PREFIX_LEN] != expected_nonce_prefix {
                return Err(anyhow!("XOR nonce prefix mismatch"));
            }

            let payload_buf = &mut buf[NONCE_LEN..];
            let aad = [UdpMask::Xor.as_u8()];
            cipher.decrypt_in_place_aad(&nonce, &aad, payload_buf)?;
            let plaintext_len = payload_buf.len() - 16;
            extract_astp_plaintext(&payload_buf[..plaintext_len])
        }
        UdpMask::RtpVp8 => {
            if !is_rtp_vp8_datagram(buf) {
                return Err(anyhow!("Invalid RTP VP8 header"));
            }
            let len = buf.len();
            let tag: [u8; 16] = buf[len - 16..].try_into().unwrap();
            let hp_mask = cipher.header_protection_mask(&tag);

            let mut nonce = [0u8; NONCE_LEN];
            nonce[..NONCE_PREFIX_LEN].copy_from_slice(expected_nonce_prefix);
            for i in 0..8 {
                nonce[NONCE_PREFIX_LEN + i] = buf[RTP_VP8_HEADER_LEN + i] ^ hp_mask[i];
            }

            let (hdr, rest) = buf.split_at_mut(RTP_VP8_HEADER_LEN);
            let payload_buf = &mut rest[8..];
            cipher.decrypt_in_place_aad(&nonce, hdr, payload_buf)?;
            let plaintext_len = payload_buf.len() - 16;
            extract_astp_plaintext(&payload_buf[..plaintext_len])
        }
    }
}

/// Парсит опциональный диапазон вида `"120..300"`, `"120-300"` или `"120"`.
/// Пустая строка или `"0"` возвращают `None` (функция отключена).
pub fn parse_optional_range_u64(
    raw: &str,
    min_allowed: u64,
    max_allowed: u64,
) -> Option<(u64, u64)> {
    let s = raw.trim();
    if s.is_empty() || s == "0" {
        return None;
    }

    let (lo, hi) = if let Some((a, b)) = s.split_once("..") {
        let lo = a.trim().parse::<u64>().ok()?;
        let hi = b.trim().parse::<u64>().ok()?;
        (lo, hi)
    } else if let Some((a, b)) = s.split_once('-') {
        let lo = a.trim().parse::<u64>().ok()?;
        let hi = b.trim().parse::<u64>().ok()?;
        (lo, hi)
    } else {
        let v = s.parse::<u64>().ok()?;
        if v == 0 {
            return None;
        }
        (v, v)
    };

    if lo == 0 && hi == 0 {
        return None;
    }
    let (a, b) = if lo <= hi { (lo, hi) } else { (hi, lo) };
    let lo_clamped = a.clamp(min_allowed, max_allowed);
    let hi_clamped = b.clamp(lo_clamped, max_allowed);
    Some((lo_clamped, hi_clamped))
}

/// Парсит опциональный диапазон UDP-портов вида `"20000..30000"` или `"20000-30000"`.
pub fn parse_optional_port_range(raw: &str) -> Option<(u16, u16)> {
    parse_optional_range_u64(raw, 1, u64::from(u16::MAX)).map(|(lo, hi)| (lo as u16, hi as u16))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_all_udp_masks() {
        let cipher = Cipher::new(&[0x42u8; 32]);
        let prefix = [0xDE, 0xAD, 0xBE, 0xEF];
        let ssrc = cipher.derive_hop_ssrc(0);
        let rtp = RtpClockState::new();
        let payload = b"quic datagram payload for finalmask v2 test";

        for mask in [UdpMask::None, UdpMask::Xor, UdpMask::RtpVp8] {
            let wire = wrap_masked_datagram(mask, &rtp, &cipher, &prefix, &ssrc, 17, payload, 12)
                .expect("wrap must succeed");

            assert_eq!(wire.len(), payload.len() + 12 + mask.total_overhead());

            let mut buf = wire.to_vec();
            let unpacked = unwrap_masked_datagram_in_place(mask, &cipher, &prefix, &mut buf)
                .expect("unwrap must succeed");
            assert_eq!(unpacked, payload);
        }
    }

    #[test]
    fn xor_mode_has_zero_plaintext_constants_and_no_tag_xor_leakage() {
        let cipher = Cipher::new(&[0x11u8; 32]);
        let prefix = [1, 2, 3, 4];
        let ssrc = cipher.derive_hop_ssrc(0);
        let rtp = RtpClockState::new();

        let p1 = wrap_masked_datagram(UdpMask::Xor, &rtp, &cipher, &prefix, &ssrc, 1, b"hello", 0)
            .unwrap();
        let p2 = wrap_masked_datagram(UdpMask::Xor, &rtp, &cipher, &prefix, &ssrc, 2, b"hello", 0)
            .unwrap();

        // Ни один из первых 12 байт не открывает nonce_prefix или нули счётчика
        assert_ne!(&p1[..4], &prefix);
        assert_ne!(&p1[..4], &p2[..4]);
        assert!(matches_xor_prefix(&cipher, &prefix, &p1));
        assert!(matches_xor_prefix(&cipher, &prefix, &p2));

        // Прямой XOR [4..12] ^ [-16..-8] НЕ раскрывает счётчик
        let mut raw_xor = [0u8; 8];
        let tag_start = p1.len() - 16;
        for i in 0..8 {
            raw_xor[i] = p1[4 + i] ^ p1[tag_start + i];
        }
        assert_ne!(raw_xor, 1u64.to_be_bytes());
    }

    #[test]
    fn rtp_vp8_frame_semantics_aad_and_no_prefix_leak() {
        let cipher = Cipher::new(&[0x22u8; 32]);
        let prefix = [0xAA, 0xBB, 0xCC, 0xDD];
        let ssrc = cipher.derive_hop_ssrc(0);
        let rtp = RtpClockState::new();
        let bulk = vec![0x55u8; 900];

        let mut packets = Vec::new();
        for seq in 1u64..=24 {
            packets.push(
                wrap_masked_datagram(UdpMask::RtpVp8, &rtp, &cipher, &prefix, &ssrc, seq, &bulk, 0)
                    .unwrap(),
            );
        }

        let marker_count = packets
            .iter()
            .filter(|p| (p[1] & RTP_MARKER_BIT) != 0)
            .count();
        assert!(marker_count >= 2 && marker_count < packets.len());

        let start_count = packets.iter().filter(|p| p[12] == 0x90).count();
        let cont_count = packets.iter().filter(|p| p[12] == 0x80).count();
        assert!(start_count >= 2 && cont_count >= 1);

        // Внутри пачки есть пакеты с одинаковым Timestamp и PictureID
        let same_ts_pairs = packets
            .windows(2)
            .filter(|w| w[0][4..8] == w[1][4..8] && w[0][14] == w[1][14])
            .count();
        assert!(same_ts_pairs >= 1);

        // Подделка хотя бы 1 бита RTP-заголовка обязана ломать AAD
        let mut tampered = packets[0].to_vec();
        tampered[2] ^= 0x01;
        assert!(
            unwrap_masked_datagram_in_place(UdpMask::RtpVp8, &cipher, &prefix, &mut tampered)
                .is_err()
        );
    }

    #[test]
    fn stun_rfc5389_fingerprint_and_dtls_record_roundtrip() {
        let (req, tx_id) = build_stun_binding_request();
        assert_eq!(req.len(), 28);
        assert_eq!(parse_valid_stun_binding_request(&req), Some(tx_id));

        let mut bad_req = req.to_vec();
        bad_req[27] ^= 0xFF;
        assert_eq!(parse_valid_stun_binding_request(&bad_req), None);

        let peer: SocketAddr = "203.0.113.10:54321".parse().unwrap();
        let resp = build_stun_binding_response(&tx_id, peer);
        assert_eq!(resp.len(), 40);
        assert!(is_stun_binding_response(&resp));

        let payload = vec![0xABu8; 1308];
        let dtls = wrap_dtls_handshake_record(0, 7, &payload);
        let (epoch, seq, inner) = parse_dtls_handshake_record(&dtls).expect("valid DTLS record");
        assert_eq!(epoch, 0);
        assert_eq!(seq, 7);
        assert_eq!(inner, payload.as_slice());
    }

    #[test]
    fn optional_range_parsing() {
        assert_eq!(parse_optional_range_u64("", 5, 3600), None);
        assert_eq!(parse_optional_range_u64("0", 5, 3600), None);
        assert_eq!(parse_optional_range_u64("120..300", 5, 3600), Some((120, 300)));
        assert_eq!(parse_optional_range_u64("300-120", 5, 3600), Some((120, 300)));
        assert_eq!(parse_optional_range_u64("90", 5, 3600), Some((90, 90)));
        assert_eq!(parse_optional_port_range("20000..30000"), Some((20000, 30000)));
        assert_eq!(parse_optional_port_range(""), None);
    }

    #[test]
    fn obfuscated_padding_honors_stealth_spec() {
        assert_eq!(
            compute_obfuscated_padding(UdpMask::RtpVp8, 1370, PaddingSpec::Disabled),
            0
        );
        assert_eq!(
            UdpMask::RtpVp8.mtu_padding_headroom(PaddingSpec::Disabled),
            0
        );
        assert_eq!(
            UdpMask::RtpVp8.mtu_padding_headroom(PaddingSpec::Step(64)),
            0
        );
        assert_eq!(
            UdpMask::RtpVp8.mtu_padding_headroom(PaddingSpec::Range { min: 0, max: 96 }),
            48
        );
        // base_wire_len = 200 + 49 = 249 -> next multiple of 64 is 256 -> pad = 7
        assert_eq!(
            compute_obfuscated_padding(UdpMask::RtpVp8, 200, PaddingSpec::Step(64)),
            7
        );
        for _ in 0..16 {
            let p = compute_obfuscated_padding(
                UdpMask::Xor,
                400,
                PaddingSpec::Range { min: 8, max: 64 },
            );
            assert!((8..=64).contains(&p));
        }
    }
}
