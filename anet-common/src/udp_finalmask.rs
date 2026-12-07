//! UDP Finalmask (STUN / RTP VP8 / Dynamic XOR) и утилиты Port Hopping для QUIC-транспорта.
//!
//! Устраняет статический паттерн первых 12 байт (`[nonce_prefix(4B), 0,0,0,0, seq(4B)]`)
//! и маскирует поток под валидный WebRTC/ICE (STUN → RTP VP8) либо STUN Data Indication,
//! сохраняя 100% обратную совместимость со старыми клиентами (`UdpMask::None`).

use crate::consts::{NONCE_LEN, NONCE_PREFIX_LEN, TRANSPORT_ENVELOPE_OVERHEAD};
use crate::encryption::{Cipher, EncryptionError};
use crate::transport::{LARGE_PACKET_LEN_SENTINEL, unwrap_packet_in_place};
use anyhow::{Result, anyhow};
use bytes::{BufMut, Bytes, BytesMut};
use rand::RngCore;
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use std::fmt;
use std::str::FromStr;
use std::sync::atomic::{AtomicU16, Ordering};
use std::time::Instant;

/// Длина заголовка STUN (RFC 5389): Type(2) + Length(2) + Magic Cookie(4) + Transaction ID(12).
pub const STUN_HEADER_LEN: usize = 20;
pub const STUN_TX_ID_LEN: usize = 12;
pub const STUN_MAGIC_COOKIE: [u8; 4] = [0x21, 0x12, 0xA4, 0x42];

/// Типы сообщений STUN (RFC 5389 / RFC 5766).
pub const STUN_BINDING_REQUEST: u16 = 0x0001;
pub const STUN_BINDING_RESPONSE: u16 = 0x0101;
pub const STUN_DATA_INDICATION: u16 = 0x0017;

/// Длина заголовка RTP (RFC 3550): V/P/X/CC(1) + M/PT(1) + Seq(2) + Timestamp(4) + SSRC(4).
pub const RTP_HEADER_LEN: usize = 12;
/// 3-байтный VP8 Payload Descriptor (RFC 7741 §4.2: X=1, S=1, I=1, 7-bit PictureID).
pub const VP8_PAYLOAD_DESC_LEN: usize = 3;
/// Суммарный префикс режима `rtp_vp8` поверх ASTP-конверта (12 + 3 = 15 байт).
pub const RTP_VP8_HEADER_LEN: usize = RTP_HEADER_LEN + VP8_PAYLOAD_DESC_LEN;

/// Флаги RTP v2 (V=2, P=0, X=0, CC=0).
pub const RTP_VERSION_FLAGS: u8 = 0x80;
/// Динамический Payload Type 96 (VP8 в WebRTC), M=0.
pub const RTP_PT_VP8: u8 = 0x60;
/// Тактовая частота видеопотока VP8 RTP: 90 kHz = 90 тиков на миллисекунду.
pub const RTP_CLOCK_TICKS_PER_MS: u64 = 90;

/// Режим маскировки UDP-датаграмм QUIC (настраивается на клиенте, автоопределяется сервером).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[repr(u8)]
pub enum UdpMask {
    /// Классический ASTP без дополнительной обёртки (+38 Б, max MTU 1412 Б).
    #[default]
    None = 0,
    /// Динамический XOR счётчика `seq` с первыми 8 байтами тега Poly1305 (+38 Б, max MTU 1412 Б).
    Xor = 1,
    /// STUN Binding на хендшейке + RTP VP8 с динамическим XOR на Data Plane (+53 Б, max MTU 1397 Б).
    RtpVp8 = 2,
    /// Все пакеты (хендшейк и Data Plane) в 20-байтном STUN Data Indication (+58 Б, max MTU 1392 Б).
    Stun = 3,
}

impl UdpMask {
    #[inline]
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    #[inline]
    pub const fn extra_overhead(self) -> usize {
        match self {
            UdpMask::None | UdpMask::Xor => 0,
            UdpMask::RtpVp8 => RTP_VP8_HEADER_LEN,
            UdpMask::Stun => STUN_HEADER_LEN,
        }
    }

    #[inline]
    pub const fn total_overhead(self) -> usize {
        TRANSPORT_ENVELOPE_OVERHEAD + self.extra_overhead()
    }

    #[inline]
    pub const fn uses_dynamic_seq_xor(self) -> bool {
        !matches!(self, UdpMask::None)
    }

    #[inline]
    pub const fn uses_stun_handshake(self) -> bool {
        matches!(self, UdpMask::RtpVp8 | UdpMask::Stun)
    }

    #[inline]
    pub const fn handshake_stun_msg_type(self) -> Option<u16> {
        match self {
            UdpMask::RtpVp8 => Some(STUN_BINDING_REQUEST),
            UdpMask::Stun => Some(STUN_DATA_INDICATION),
            UdpMask::None | UdpMask::Xor => None,
        }
    }

    #[inline]
    pub const fn as_str(self) -> &'static str {
        match self {
            UdpMask::None => "none",
            UdpMask::Xor => "xor",
            UdpMask::RtpVp8 => "rtp_vp8",
            UdpMask::Stun => "stun",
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
            "xor" => Ok(UdpMask::Xor),
            "rtp_vp8" | "rtp-vp8" | "rtp" | "vp8" => Ok(UdpMask::RtpVp8),
            "stun" => Ok(UdpMask::Stun),
            other => Err(anyhow!("unknown udp_mask '{other}'")),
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
    Stun = 4,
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
            4 => Self::Stun,
            _ => Self::Unknown,
        }
    }

    #[inline]
    pub const fn from_mask(mask: UdpMask) -> Self {
        match mask {
            UdpMask::None => Self::None,
            UdpMask::Xor => Self::Xor,
            UdpMask::RtpVp8 => Self::RtpVp8,
            UdpMask::Stun => Self::Stun,
        }
    }

    #[inline]
    pub const fn into_mask(self) -> Option<UdpMask> {
        match self {
            Self::Unknown => None,
            Self::None => Some(UdpMask::None),
            Self::Xor => Some(UdpMask::Xor),
            Self::RtpVp8 => Some(UdpMask::RtpVp8),
            Self::Stun => Some(UdpMask::Stun),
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

/// Формат обёртки входящего UDP-хендшейка (чтобы сервер отвечал тем же STUN/Plain-форматом).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum HandshakeWireMode {
    #[default]
    Plain,
    StunBinding([u8; STUN_TX_ID_LEN]),
    StunData([u8; STUN_TX_ID_LEN]),
}

impl HandshakeWireMode {
    pub fn wrap_response(self, resp: &[u8]) -> Bytes {
        match self {
            Self::Plain => Bytes::copy_from_slice(resp),
            Self::StunBinding(tx_id) => wrap_stun_packet(STUN_BINDING_RESPONSE, &tx_id, resp),
            Self::StunData(tx_id) => wrap_stun_packet(STUN_DATA_INDICATION, &tx_id, resp),
        }
    }
}

/// Потокобезопасные часы и счётчики RTP VP8 для одной стороны UDP-соединения.
#[derive(Debug)]
pub struct RtpClockState {
    seq: AtomicU16,
    pic_id: AtomicU16,
    initial_timestamp: u32,
    started_at: Instant,
}

impl RtpClockState {
    pub fn new() -> Self {
        let mut seed = [0u8; 8];
        OsRng.fill_bytes(&mut seed);
        let init_seq = u16::from_be_bytes([seed[0], seed[1]]);
        let init_pic_id = u16::from_be_bytes([seed[2], seed[3]]) & 0x007F;
        let initial_timestamp = u32::from_be_bytes([seed[4], seed[5], seed[6], seed[7]]);
        Self {
            seq: AtomicU16::new(init_seq),
            pic_id: AtomicU16::new(init_pic_id),
            initial_timestamp,
            started_at: Instant::now(),
        }
    }

    #[inline]
    pub fn next_header(&self, ssrc: &[u8; NONCE_PREFIX_LEN]) -> [u8; RTP_VP8_HEADER_LEN] {
        let seq = self.seq.fetch_add(1, Ordering::Relaxed);
        let pic_id = (self.pic_id.fetch_add(1, Ordering::Relaxed) & 0x007F) as u8;
        let elapsed_ms = self.started_at.elapsed().as_millis() as u64;
        let ts = self
            .initial_timestamp
            .wrapping_add(elapsed_ms.wrapping_mul(RTP_CLOCK_TICKS_PER_MS) as u32);

        let seq_be = seq.to_be_bytes();
        let ts_be = ts.to_be_bytes();

        [
            RTP_VERSION_FLAGS,
            RTP_PT_VP8,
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
            // VP8 Payload Descriptor (RFC 7741 §4.2): X=1, S=1; I=1; 7-bit PictureID (M=0)
            0x90,
            0x80,
            pic_id,
        ]
    }
}

impl Default for RtpClockState {
    fn default() -> Self {
        Self::new()
    }
}

/// Симметричное динамическое маскирование `seq` (байты `4..12`) первыми 8 байтами
/// тега Poly1305 (`len-16..len-8`). Работает на месте без аллокаций и хешей.
#[inline]
pub fn apply_seq_tag_xor(astp_packet: &mut [u8]) {
    if astp_packet.len() < TRANSPORT_ENVELOPE_OVERHEAD {
        return;
    }
    let tag_start = astp_packet.len() - 16;
    for i in 0..8 {
        astp_packet[NONCE_PREFIX_LEN + i] ^= astp_packet[tag_start + i];
    }
}

/// Генерирует случайный 12-байтный `Transaction ID` для STUN-пакета.
#[inline]
pub fn random_stun_tx_id() -> [u8; STUN_TX_ID_LEN] {
    let mut tx_id = [0u8; STUN_TX_ID_LEN];
    OsRng.fill_bytes(&mut tx_id);
    tx_id
}

/// Оборачивает произвольный `payload` в 20-байтный заголовок STUN (RFC 5389).
pub fn wrap_stun_packet(msg_type: u16, tx_id: &[u8; STUN_TX_ID_LEN], payload: &[u8]) -> Bytes {
    let msg_len = payload.len().min(usize::from(u16::MAX)) as u16;
    let mut buf = BytesMut::with_capacity(STUN_HEADER_LEN + usize::from(msg_len));
    buf.put_u16(msg_type);
    buf.put_u16(msg_len);
    buf.put_slice(&STUN_MAGIC_COOKIE);
    buf.put_slice(tx_id);
    buf.put_slice(&payload[..usize::from(msg_len)]);
    buf.freeze()
}

/// Проверяет наличие валидного 20-байтного заголовка STUN и возвращает `(msg_type, tx_id, payload)`.
#[inline]
pub fn parse_stun_packet(raw: &[u8]) -> Option<(u16, [u8; STUN_TX_ID_LEN], &[u8])> {
    if raw.len() < STUN_HEADER_LEN {
        return None;
    }
    if raw[4..8] != STUN_MAGIC_COOKIE {
        return None;
    }
    let msg_type = u16::from_be_bytes([raw[0], raw[1]]);
    let msg_len = usize::from(u16::from_be_bytes([raw[2], raw[3]]));
    if STUN_HEADER_LEN.checked_add(msg_len)? > raw.len() {
        return None;
    }
    let tx_id: [u8; STUN_TX_ID_LEN] = raw[8..STUN_HEADER_LEN].try_into().ok()?;
    Some((msg_type, tx_id, &raw[STUN_HEADER_LEN..STUN_HEADER_LEN + msg_len]))
}

/// Проверяет, начинается ли датаграмма с валидного заголовка RTP v2 VP8 (`PT = 96`).
#[inline]
pub fn is_rtp_vp8_datagram(raw: &[u8]) -> bool {
    raw.len() >= RTP_VP8_HEADER_LEN + TRANSPORT_ENVELOPE_OVERHEAD
        && (raw[0] & 0xC0) == RTP_VERSION_FLAGS
        && (raw[1] & 0x7F) == RTP_PT_VP8
}

/// Извлекает 4-байтный `SSRC` из заголовка RTP (соответствует `nonce_prefix` клиента).
#[inline]
pub fn extract_rtp_ssrc(raw: &[u8]) -> Option<[u8; NONCE_PREFIX_LEN]> {
    if raw.len() < RTP_HEADER_LEN {
        return None;
    }
    raw[8..12].try_into().ok()
}

/// Собирает короткий `STUN Binding Request` с 4-байтным `nonce_prefix` для прогрева
/// нового 5-tuple при Port Hopping в режиме `rtp_vp8`.
pub fn build_hop_stun_binding(nonce_prefix: &[u8; NONCE_PREFIX_LEN]) -> Bytes {
    let tx_id = random_stun_tx_id();
    wrap_stun_packet(STUN_BINDING_REQUEST, &tx_id, nonce_prefix)
}

/// Проверяет, является ли пакет пустым 20-байтным `STUN Binding Success Response`
/// (ответ сервера на прогревочный пакет при Port Hopping).
#[inline]
pub fn is_empty_stun_binding_response(raw: &[u8]) -> bool {
    matches!(
        parse_stun_packet(raw),
        Some((STUN_BINDING_RESPONSE, _, payload)) if payload.is_empty()
    )
}

/// Упаковывает, шифрует и маскирует датаграмму Data Plane за одну аллокацию `BytesMut`.
pub fn wrap_masked_datagram(
    mask: UdpMask,
    rtp: &RtpClockState,
    cipher: &Cipher,
    nonce_prefix: &[u8; NONCE_PREFIX_LEN],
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

    let astp_len = NONCE_LEN + 10 + payload_len + effective_padding + 16;
    let extra = mask.extra_overhead();

    let mut nonce = [0u8; NONCE_LEN];
    nonce[..NONCE_PREFIX_LEN].copy_from_slice(nonce_prefix);
    nonce[NONCE_PREFIX_LEN..].copy_from_slice(&sequence.to_be_bytes());

    let mut out = BytesMut::with_capacity(extra + astp_len);

    match mask {
        UdpMask::None | UdpMask::Xor => {}
        UdpMask::RtpVp8 => {
            let hdr = rtp.next_header(nonce_prefix);
            out.put_slice(&hdr);
        }
        UdpMask::Stun => {
            let tx_id = random_stun_tx_id();
            out.put_u16(STUN_DATA_INDICATION);
            out.put_u16(astp_len.min(usize::from(u16::MAX)) as u16);
            out.put_slice(&STUN_MAGIC_COOKIE);
            out.put_slice(&tx_id);
        }
    }

    out.put_slice(&nonce);
    out.put_u64(sequence);
    out.put_u16(header_len_field);
    out.put_slice(payload);
    if effective_padding > 0 {
        out.put_bytes(0, effective_padding);
    }

    let tag = {
        let plaintext = &mut out[extra + NONCE_LEN..];
        cipher.encrypt_in_place_detached(&nonce, plaintext)?
    };
    out.put_slice(&tag);

    if mask.uses_dynamic_seq_xor() {
        apply_seq_tag_xor(&mut out[extra..]);
    }

    Ok(out.freeze())
}

/// Снимает внешнюю маску и расшифровывает ASTP-датаграмму на месте без аллокаций.
pub fn unwrap_masked_datagram_in_place<'a>(
    mask: UdpMask,
    cipher: &Cipher,
    buf: &'a mut [u8],
) -> Result<&'a [u8]> {
    match mask {
        UdpMask::None => unwrap_packet_in_place(cipher, buf),
        UdpMask::Xor => {
            if buf.len() < TRANSPORT_ENVELOPE_OVERHEAD {
                return Err(anyhow!("XOR-masked packet too short"));
            }
            apply_seq_tag_xor(buf);
            unwrap_packet_in_place(cipher, buf)
        }
        UdpMask::RtpVp8 => {
            if !is_rtp_vp8_datagram(buf) {
                return Err(anyhow!("Invalid RTP VP8 header"));
            }
            let astp = &mut buf[RTP_VP8_HEADER_LEN..];
            apply_seq_tag_xor(astp);
            unwrap_packet_in_place(cipher, astp)
        }
        UdpMask::Stun => {
            if buf.len() < STUN_HEADER_LEN + TRANSPORT_ENVELOPE_OVERHEAD {
                return Err(anyhow!("STUN-masked packet too short"));
            }
            if buf[4..8] != STUN_MAGIC_COOKIE {
                return Err(anyhow!("Invalid STUN magic cookie"));
            }
            let msg_len = usize::from(u16::from_be_bytes([buf[2], buf[3]]));
            if STUN_HEADER_LEN + msg_len > buf.len() || msg_len < TRANSPORT_ENVELOPE_OVERHEAD {
                return Err(anyhow!("Invalid STUN payload length"));
            }
            let astp = &mut buf[STUN_HEADER_LEN..STUN_HEADER_LEN + msg_len];
            apply_seq_tag_xor(astp);
            unwrap_packet_in_place(cipher, astp)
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
        let rtp = RtpClockState::new();
        let payload = b"quic datagram payload for finalmask test";

        for mask in [UdpMask::None, UdpMask::Xor, UdpMask::RtpVp8, UdpMask::Stun] {
            let wire = wrap_masked_datagram(mask, &rtp, &cipher, &prefix, 17, payload, 12)
                .expect("wrap must succeed");

            assert_eq!(wire.len(), payload.len() + 12 + mask.total_overhead());

            let mut buf = wire.to_vec();
            let unpacked = unwrap_masked_datagram_in_place(mask, &cipher, &mut buf)
                .expect("unwrap must succeed");
            assert_eq!(unpacked, payload);
        }
    }

    #[test]
    fn dynamic_seq_xor_eliminates_static_zero_prefix() {
        let cipher = Cipher::new(&[0x11u8; 32]);
        let prefix = [1, 2, 3, 4];
        let rtp = RtpClockState::new();

        let p1 = wrap_masked_datagram(UdpMask::Xor, &rtp, &cipher, &prefix, 1, b"hello", 0).unwrap();
        let p2 = wrap_masked_datagram(UdpMask::Xor, &rtp, &cipher, &prefix, 2, b"hello", 0).unwrap();

        assert_eq!(&p1[..4], &prefix);
        assert_eq!(&p2[..4], &prefix);
        // Байты 4..8 НЕ должны быть статическими нулями (или одинаковыми между пакетами)
        assert_ne!(&p1[4..8], &[0, 0, 0, 0]);
        assert_ne!(&p1[4..8], &p2[4..8]);
    }

    #[test]
    fn rtp_vp8_header_has_valid_ssrc_and_incrementing_seq() {
        let cipher = Cipher::new(&[0x22u8; 32]);
        let prefix = [0xAA, 0xBB, 0xCC, 0xDD];
        let rtp = RtpClockState::new();

        let p1 = wrap_masked_datagram(UdpMask::RtpVp8, &rtp, &cipher, &prefix, 1, b"pkt1", 0).unwrap();
        let p2 = wrap_masked_datagram(UdpMask::RtpVp8, &rtp, &cipher, &prefix, 2, b"pkt2", 0).unwrap();

        assert!(is_rtp_vp8_datagram(&p1));
        assert_eq!(extract_rtp_ssrc(&p1), Some(prefix));
        let s1 = u16::from_be_bytes([p1[2], p1[3]]);
        let s2 = u16::from_be_bytes([p2[2], p2[3]]);
        assert_eq!(s2, s1.wrapping_add(1));
        assert_eq!(p1[12], 0x90);
        assert_eq!(p1[13], 0x80);
        assert_eq!(p1[14] & 0x80, 0x00);
    }

    #[test]
    fn stun_wrap_parse_and_hop_probe_work() {
        let prefix = [9, 8, 7, 6];
        let probe = build_hop_stun_binding(&prefix);
        let (msg_type, tx_id, payload) = parse_stun_packet(&probe).expect("valid stun probe");
        assert_eq!(msg_type, STUN_BINDING_REQUEST);
        assert_eq!(payload, &prefix);

        let ack = wrap_stun_packet(STUN_BINDING_RESPONSE, &tx_id, &[]);
        assert!(is_empty_stun_binding_response(&ack));
        let (ack_type, ack_tx, ack_payload) = parse_stun_packet(&ack).expect("valid stun ack");
        assert_eq!(ack_type, STUN_BINDING_RESPONSE);
        assert_eq!(ack_tx, tx_id);
        assert!(ack_payload.is_empty());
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
}
