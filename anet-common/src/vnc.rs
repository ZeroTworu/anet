use crate::consts::{normalize_vnc_password, MAX_PACKET_SIZE};
use anyhow::{anyhow, Context, Result};
use base64::prelude::*;
use bytes::{BufMut, Bytes, BytesMut};
use rand::{Rng, RngExt};
use sha2::{Digest, Sha256};
use std::io;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// Версия протокола RFB (3.8) для маскировки под стандартный VNC сервер.
pub const RFB_VERSION: &[u8; 12] = b"RFB 003.008\n";
/// Тип аутентификации RFB: 2 = VNC Authentication (RFC 6143 §7.2.2, DES-ECB challenge-response).
pub const SECURITY_TYPE_VNC_AUTH: u8 = 2;
/// Длина случайного challenge и ответа в VNC Authentication (16 байт).
pub const RFB_CHALLENGE_LEN: usize = 16;

/// Типы клиентских сообщений RFB 3.8 (RFC 6143 §7.5).
pub const SET_PIXEL_FORMAT: u8 = 0;
pub const SET_ENCODINGS: u8 = 2;
pub const FRAMEBUFFER_UPDATE_REQUEST: u8 = 3;
pub const KEY_EVENT: u8 = 4;
pub const POINTER_EVENT: u8 = 5;
pub const CLIENT_CUT_TEXT: u8 = 6;

/// Тип сообщения RFB от сервера: FramebufferUpdate (обновление области экрана для маскировки Data Plane).
pub const FRAMEBUFFER_UPDATE: u8 = 0;
/// Тип сообщения RFB от сервера: ServerCutText (буфер обмена / туннель данных).
pub const SERVER_CUT_TEXT: u8 = 3;

/// Поддерживаемые сервером типы аутентификации: 1 тип, SecurityType = 2 (VNC Authentication).
pub const RFB_SECURITY_TYPES: &[u8] = &[1, SECURITY_TYPE_VNC_AUTH];
/// Результат безопасности RFB: 4 нулевых байта (SecurityResult OK).
pub const RFB_SECURITY_OK: &[u8; 4] = &[0, 0, 0, 0];
/// Результат безопасности RFB: 1 (SecurityResult Failed).
pub const RFB_SECURITY_FAILED: u32 = 1;
/// Стандартная причина отказа VNC Authentication (RFC 6143 §7.1.3).
pub const RFB_AUTH_FAILED_REASON: &[u8] = b"Authentication failed";
/// Стандартная причина отказа при выборе неподдерживаемого SecurityType.
pub const RFB_SECURITY_UNSUPPORTED_REASON: &[u8] = b"Unsupported security type";

/// Виртуальное разрешение рабочего стола в `ServerInit`.
pub const RFB_DESKTOP_WIDTH: u16 = 1024;
pub const RFB_DESKTOP_HEIGHT: u16 = 768;

/// Инициализация сервера RFB (ServerInit):
/// Разрешение 1024x768, 32 bpp, глубина 24, little-endian, true-colour, имя десктопа "Xvnc".
pub const RFB_SERVER_INIT: &[u8] = &[
    0x04, 0x00, 0x03, 0x00, // 1024x768
    0x20, 0x18, 0x00, 0x01, // 32 bpp, depth 24, little-endian, true-colour
    0x00, 0xff, 0x00, 0xff, 0x00, 0xff, 0x10, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x04,
    b'X', b'v', b'n', b'c',
];

const CUT_TEXT_HEADER_LEN: usize = 8;
const FRAMEBUFFER_UPDATE_HEADER_LEN: usize = 16;
const MAX_CUT_TEXT_PAYLOAD: usize = MAX_PACKET_SIZE * 2;
/// Верхний предел числа кодировок в клиентском сообщении `SetEncodings` (защита от OOM).
const MAX_RFB_ENCODINGS: usize = 256;
/// Верхний предел длины строки причины отказа в `SecurityResult = 1`.
const MAX_SECURITY_REASON_LEN: usize = 1024;

// =========================================================================
// VNC Authentication (RFB 3.8 SecurityType = 2): детерминированный ключ и DES-ECB
// =========================================================================

/// Выводит 8-байтный DES-ключ VNC Authentication детерминированно из 32-байтного
/// публичного ключа сервера (`server_pub_key`) и опционального пароля `vnc_password`.
///
/// Формула без жёстко зашитых солей:
/// - если `vnc_password` задан и непустой: `SHA256(server_pub_key_32B || vnc_password)[0..8]`
/// - иначе: `SHA256(server_pub_key_32B)[0..8]`
pub fn derive_vnc_des_key(server_pub_key: &[u8; 32], password: Option<&str>) -> [u8; 8] {
    let mut hasher = Sha256::new();
    hasher.update(server_pub_key);
    if let Some(pw) = normalize_vnc_password(password) {
        hasher.update(pw.as_bytes());
    }
    let digest = hasher.finalize();
    let mut key = [0u8; 8];
    key.copy_from_slice(&digest[..8]);
    key
}

/// Декодирует Base64-представление `server_pub_key` и выводит 8-байтный DES-ключ VNC Auth.
pub fn derive_vnc_des_key_from_b64(
    server_pub_key_b64: &str,
    password: Option<&str>,
) -> Result<[u8; 8]> {
    let raw = BASE64_STANDARD
        .decode(server_pub_key_b64.trim())
        .context("failed to decode server_pub_key base64 for VNC auth")?;
    let pub_key: [u8; 32] = raw
        .try_into()
        .map_err(|v: Vec<u8>| anyhow!("invalid server_pub_key length for VNC auth: {} (expected 32)", v.len()))?;
    Ok(derive_vnc_des_key(&pub_key, password))
}

/// Шифрует 16-байтный RFB challenge по стандарту VNC Authentication (RFC 6143 §7.2.2):
/// два независимых 8-байтных блока DES-ECB с классическим для RFB побитовым разворотом
/// каждого байта 8-байтного ключа (`byte.reverse_bits()`).
pub fn vnc_des_encrypt_challenge(
    key: &[u8; 8],
    challenge: &[u8; RFB_CHALLENGE_LEN],
) -> [u8; RFB_CHALLENGE_LEN] {
    let mut rfb_key = [0u8; 8];
    for i in 0..8 {
        rfb_key[i] = key[i].reverse_bits();
    }
    let mut first = [0u8; 8];
    let mut second = [0u8; 8];
    first.copy_from_slice(&challenge[0..8]);
    second.copy_from_slice(&challenge[8..16]);

    let enc1 = des_encrypt_block(&rfb_key, &first);
    let enc2 = des_encrypt_block(&rfb_key, &second);

    let mut response = [0u8; RFB_CHALLENGE_LEN];
    response[0..8].copy_from_slice(&enc1);
    response[8..16].copy_from_slice(&enc2);
    response
}

/// Проверяет 16-байтный ответ клиента VNC Authentication за константное время.
pub fn verify_vnc_challenge_response(
    key: &[u8; 8],
    challenge: &[u8; RFB_CHALLENGE_LEN],
    response: &[u8; RFB_CHALLENGE_LEN],
) -> bool {
    let expected = vnc_des_encrypt_challenge(key, challenge);
    let mut diff = 0u8;
    for i in 0..RFB_CHALLENGE_LEN {
        diff |= expected[i] ^ response[i];
    }
    diff == 0
}

/// Кодирует ответ RFB 3.8 `SecurityResult = 1 (Failed)` с текстовой причиной отказа (RFC 6143 §7.1.3).
pub fn encode_security_failed(reason: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(8 + reason.len());
    out.extend_from_slice(&RFB_SECURITY_FAILED.to_be_bytes());
    out.extend_from_slice(&(reason.len() as u32).to_be_bytes());
    out.extend_from_slice(reason);
    out
}

/// Читает опциональную строку причины отказа после `SecurityResult != 0` (RFB 3.8).
pub async fn read_security_failure_reason<R>(reader: &mut R) -> String
where
    R: AsyncRead + Unpin,
{
    let Ok(reason_len) = reader.read_u32().await else {
        return String::new();
    };
    let len = (reason_len as usize).min(MAX_SECURITY_REASON_LEN);
    if len == 0 {
        return String::new();
    }
    let mut buf = vec![0u8; len];
    if reader.read_exact(&mut buf).await.is_err() {
        return String::new();
    }
    String::from_utf8_lossy(&buf).into_owned()
}

// =========================================================================
// FIPS 46-3 DES-ECB (1 блок = 64 бита, автономная реализация без внешних legacy-провайдеров)
// =========================================================================

const DES_IP: [u8; 64] = [
    58, 50, 42, 34, 26, 18, 10, 2, 60, 52, 44, 36, 28, 20, 12, 4, 62, 54, 46, 38, 30, 22, 14, 6,
    64, 56, 48, 40, 32, 24, 16, 8, 57, 49, 41, 33, 25, 17, 9, 1, 59, 51, 43, 35, 27, 19, 11, 3,
    61, 53, 45, 37, 29, 21, 13, 5, 63, 55, 47, 39, 31, 23, 15, 7,
];

const DES_FP: [u8; 64] = [
    40, 8, 48, 16, 56, 24, 64, 32, 39, 7, 47, 15, 55, 23, 63, 31, 38, 6, 46, 14, 54, 22, 62, 30,
    37, 5, 45, 13, 53, 21, 61, 29, 36, 4, 44, 12, 52, 20, 60, 28, 35, 3, 43, 11, 51, 19, 59, 27,
    34, 2, 42, 10, 50, 18, 58, 26, 33, 1, 41, 9, 49, 17, 57, 25,
];

const DES_E: [u8; 48] = [
    32, 1, 2, 3, 4, 5, 4, 5, 6, 7, 8, 9, 8, 9, 10, 11, 12, 13, 12, 13, 14, 15, 16, 17, 16, 17, 18,
    19, 20, 21, 20, 21, 22, 23, 24, 25, 24, 25, 26, 27, 28, 29, 28, 29, 30, 31, 32, 1,
];

const DES_P: [u8; 32] = [
    16, 7, 20, 21, 29, 12, 28, 17, 1, 15, 23, 26, 5, 18, 31, 10, 2, 8, 24, 14, 32, 27, 3, 9, 19,
    13, 30, 6, 22, 11, 4, 25,
];

const DES_PC1: [u8; 56] = [
    57, 49, 41, 33, 25, 17, 9, 1, 58, 50, 42, 34, 26, 18, 10, 2, 59, 51, 43, 35, 27, 19, 11, 3,
    60, 52, 44, 36, 63, 55, 47, 39, 31, 23, 15, 7, 62, 54, 46, 38, 30, 22, 14, 6, 61, 53, 45, 37,
    29, 21, 13, 5, 28, 20, 12, 4,
];

const DES_PC2: [u8; 48] = [
    14, 17, 11, 24, 1, 5, 3, 28, 15, 6, 21, 10, 23, 19, 12, 4, 26, 8, 16, 7, 27, 20, 13, 2, 41,
    52, 31, 37, 47, 55, 30, 40, 51, 45, 33, 48, 44, 49, 39, 56, 34, 53, 46, 42, 50, 36, 29, 32,
];

const DES_SHIFTS: [u32; 16] = [1, 1, 2, 2, 2, 2, 2, 2, 1, 2, 2, 2, 2, 2, 2, 1];

const DES_SBOX: [[u8; 64]; 8] = [
    [
        14, 4, 13, 1, 2, 15, 11, 8, 3, 10, 6, 12, 5, 9, 0, 7, 0, 15, 7, 4, 14, 2, 13, 1, 10, 6,
        12, 11, 9, 5, 3, 8, 4, 1, 14, 8, 13, 6, 2, 11, 15, 12, 9, 7, 3, 10, 5, 0, 15, 12, 8, 2, 4,
        9, 1, 7, 5, 11, 3, 14, 10, 0, 6, 13,
    ],
    [
        15, 1, 8, 14, 6, 11, 3, 4, 9, 7, 2, 13, 12, 0, 5, 10, 3, 13, 4, 7, 15, 2, 8, 14, 12, 0, 1,
        10, 6, 9, 11, 5, 0, 14, 7, 11, 10, 4, 13, 1, 5, 8, 12, 6, 9, 3, 2, 15, 13, 8, 10, 1, 3, 15,
        4, 2, 11, 6, 7, 12, 0, 5, 14, 9,
    ],
    [
        10, 0, 9, 14, 6, 3, 15, 5, 1, 13, 12, 7, 11, 4, 2, 8, 13, 7, 0, 9, 3, 4, 6, 10, 2, 8, 5,
        14, 12, 11, 15, 1, 13, 6, 4, 9, 8, 15, 3, 0, 11, 1, 2, 12, 5, 10, 14, 7, 1, 10, 13, 0, 6,
        9, 8, 7, 4, 15, 14, 3, 11, 5, 2, 12,
    ],
    [
        7, 13, 14, 3, 0, 6, 9, 10, 1, 2, 8, 5, 11, 12, 4, 15, 13, 8, 11, 5, 6, 15, 0, 3, 4, 7, 2,
        12, 1, 10, 14, 9, 10, 6, 9, 0, 12, 11, 7, 13, 15, 1, 3, 14, 5, 2, 8, 4, 3, 15, 0, 6, 10, 1,
        13, 8, 9, 4, 5, 11, 12, 7, 2, 14,
    ],
    [
        2, 12, 4, 1, 7, 10, 11, 6, 8, 5, 3, 15, 13, 0, 14, 9, 14, 11, 2, 12, 4, 7, 13, 1, 5, 0, 15,
        10, 3, 9, 8, 6, 4, 2, 1, 11, 10, 13, 7, 8, 15, 9, 12, 5, 6, 3, 0, 14, 11, 8, 12, 7, 1, 14,
        2, 13, 6, 15, 0, 9, 10, 4, 5, 3,
    ],
    [
        12, 1, 10, 15, 9, 2, 6, 8, 0, 13, 3, 4, 14, 7, 5, 11, 10, 15, 4, 2, 7, 12, 9, 5, 6, 1, 13,
        14, 0, 11, 3, 8, 9, 14, 15, 5, 2, 8, 12, 3, 7, 0, 4, 10, 1, 13, 11, 6, 4, 3, 2, 12, 9, 5,
        15, 10, 11, 14, 1, 7, 6, 0, 8, 13,
    ],
    [
        4, 11, 2, 14, 15, 0, 8, 13, 3, 12, 9, 7, 5, 10, 6, 1, 13, 0, 11, 7, 4, 9, 1, 10, 14, 3, 5,
        12, 2, 15, 8, 6, 1, 4, 11, 13, 12, 3, 7, 14, 10, 15, 6, 8, 0, 5, 9, 2, 6, 11, 13, 8, 1, 4,
        10, 7, 9, 5, 0, 15, 14, 2, 3, 12,
    ],
    [
        13, 2, 8, 4, 6, 15, 11, 1, 10, 9, 3, 14, 5, 0, 12, 7, 1, 15, 13, 8, 10, 3, 7, 4, 12, 5, 6,
        11, 0, 14, 9, 2, 7, 11, 4, 1, 9, 12, 14, 2, 0, 6, 10, 13, 15, 3, 5, 8, 2, 1, 14, 7, 4, 10,
        8, 13, 15, 12, 9, 0, 3, 5, 6, 11,
    ],
];

#[inline]
fn des_permute(val: u64, table: &[u8], in_bits: u32) -> u64 {
    let mut out = 0u64;
    for &pos in table {
        let bit = (val >> (in_bits - u32::from(pos))) & 1;
        out = (out << 1) | bit;
    }
    out
}

fn des_encrypt_block(key: &[u8; 8], block: &[u8; 8]) -> [u8; 8] {
    let key64 = u64::from_be_bytes(*key);
    let k56 = des_permute(key64, &DES_PC1, 64);
    let mut c = (k56 >> 28) & 0x0FFF_FFFF;
    let mut d = k56 & 0x0FFF_FFFF;

    let mut subkeys = [0u64; 16];
    for (round, &sh) in DES_SHIFTS.iter().enumerate() {
        c = ((c << sh) | (c >> (28 - sh))) & 0x0FFF_FFFF;
        d = ((d << sh) | (d >> (28 - sh))) & 0x0FFF_FFFF;
        subkeys[round] = des_permute((c << 28) | d, &DES_PC2, 56);
    }

    let ip = des_permute(u64::from_be_bytes(*block), &DES_IP, 64);
    let mut l = (ip >> 32) & 0xFFFF_FFFF;
    let mut r = ip & 0xFFFF_FFFF;

    for &k in &subkeys {
        let er = des_permute(r, &DES_E, 32) ^ k;
        let mut s_out = 0u64;
        for (i, sbox) in DES_SBOX.iter().enumerate() {
            let chunk = ((er >> (42 - 6 * i)) & 0x3F) as usize;
            let row = ((chunk & 0x20) >> 4) | (chunk & 0x01);
            let col = (chunk >> 1) & 0x0F;
            s_out = (s_out << 4) | u64::from(sbox[row * 16 + col]);
        }
        let f = des_permute(s_out, &DES_P, 32);
        let next_r = (l ^ f) & 0xFFFF_FFFF;
        l = r;
        r = next_r;
    }

    let preout = (r << 32) | l;
    des_permute(preout, &DES_FP, 64).to_be_bytes()
}

// =========================================================================
// Типизированный демультиплексор клиентских сообщений RFB 3.8 (RFC 6143 §7.5)
// =========================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum RfbClientMessageType {
    SetPixelFormat = SET_PIXEL_FORMAT,
    SetEncodings = SET_ENCODINGS,
    FramebufferUpdateRequest = FRAMEBUFFER_UPDATE_REQUEST,
    KeyEvent = KEY_EVENT,
    PointerEvent = POINTER_EVENT,
    ClientCutText = CLIENT_CUT_TEXT,
}

impl TryFrom<u8> for RfbClientMessageType {
    type Error = io::Error;

    fn try_from(value: u8) -> io::Result<Self> {
        match value {
            SET_PIXEL_FORMAT => Ok(Self::SetPixelFormat),
            SET_ENCODINGS => Ok(Self::SetEncodings),
            FRAMEBUFFER_UPDATE_REQUEST => Ok(Self::FramebufferUpdateRequest),
            KEY_EVENT => Ok(Self::KeyEvent),
            POINTER_EVENT => Ok(Self::PointerEvent),
            CLIENT_CUT_TEXT => Ok(Self::ClientCutText),
            other => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("unexpected RFB client message type: 0x{other:02x}"),
            )),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RfbClientMessage {
    SetPixelFormat,
    SetEncodings(usize),
    FramebufferUpdateRequest,
    KeyEvent,
    PointerEvent,
    ClientCutText(Bytes),
}

/// Читает одно типизированное клиентское сообщение RFB 3.8 со строгой проверкой размеров (OOM-safety).
/// Возвращает `Ok(None)` только при чистом EOF на границе сообщения.
pub async fn read_client_rfb_message<R>(reader: &mut R) -> io::Result<Option<RfbClientMessage>>
where
    R: AsyncRead + Unpin,
{
    let mut msg_type_buf = [0u8; 1];
    match reader.read_exact(&mut msg_type_buf).await {
        Ok(_) => {}
        Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(error) => return Err(error),
    }

    match RfbClientMessageType::try_from(msg_type_buf[0])? {
        RfbClientMessageType::SetPixelFormat => {
            // 3 байта padding + 16 байт PIXEL_FORMAT = 19 байт тела (итого 20 байт)
            let mut body = [0u8; 19];
            reader.read_exact(&mut body).await?;
            Ok(Some(RfbClientMessage::SetPixelFormat))
        }
        RfbClientMessageType::SetEncodings => {
            // 1 байт padding + u16 BE number-of-encodings + 4*N байт кодировок
            let mut hdr = [0u8; 3];
            reader.read_exact(&mut hdr).await?;
            let num_encodings = u16::from_be_bytes([hdr[1], hdr[2]]) as usize;
            if num_encodings > MAX_RFB_ENCODINGS {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!(
                        "RFB SetEncodings count exceeds limit: {num_encodings} > {MAX_RFB_ENCODINGS}"
                    ),
                ));
            }
            if num_encodings > 0 {
                let mut enc_buf = vec![0u8; num_encodings * 4];
                reader.read_exact(&mut enc_buf).await?;
            }
            Ok(Some(RfbClientMessage::SetEncodings(num_encodings)))
        }
        RfbClientMessageType::FramebufferUpdateRequest => {
            // incremental (1B) + x (2B) + y (2B) + width (2B) + height (2B) = 9 байт тела (итого 10 байт)
            let mut body = [0u8; 9];
            reader.read_exact(&mut body).await?;
            Ok(Some(RfbClientMessage::FramebufferUpdateRequest))
        }
        RfbClientMessageType::KeyEvent => {
            // down-flag (1B) + padding (2B) + keysym (4B) = 7 байт тела (итого 8 байт)
            let mut body = [0u8; 7];
            reader.read_exact(&mut body).await?;
            Ok(Some(RfbClientMessage::KeyEvent))
        }
        RfbClientMessageType::PointerEvent => {
            // button-mask (1B) + x (2B) + y (2B) = 5 байт тела (итого 6 байт)
            let mut body = [0u8; 5];
            reader.read_exact(&mut body).await?;
            Ok(Some(RfbClientMessage::PointerEvent))
        }
        RfbClientMessageType::ClientCutText => {
            // padding (3B) + length (4B BE) + payload
            let mut hdr = [0u8; CUT_TEXT_HEADER_LEN - 1];
            reader.read_exact(&mut hdr).await?;
            if hdr[0..3] != [0; 3] {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("non-zero RFB ClientCutText padding: {:?}", &hdr[0..3]),
                ));
            }
            let payload_len =
                u32::from_be_bytes(hdr[3..7].try_into().expect("fixed-size length")) as usize;
            if payload_len > MAX_CUT_TEXT_PAYLOAD {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!(
                        "RFB ClientCutText payload exceeds limit: {payload_len} > {MAX_CUT_TEXT_PAYLOAD}"
                    ),
                ));
            }
            let mut payload = vec![0u8; payload_len];
            reader.read_exact(&mut payload).await?;
            Ok(Some(RfbClientMessage::ClientCutText(Bytes::from(payload))))
        }
    }
}

/// Читает следующее полезное сообщение `ClientCutText (0x06)`, прозрачно потребляя
/// стандартные служебные и фоновые RFB-сообщения клиента (`SetPixelFormat`, `SetEncodings`,
/// `FramebufferUpdateRequest`, `KeyEvent`, `PointerEvent`).
pub async fn read_next_client_cut_text<R>(reader: &mut R) -> io::Result<Option<Bytes>>
where
    R: AsyncRead + Unpin,
{
    loop {
        match read_client_rfb_message(reader).await? {
            Some(RfbClientMessage::ClientCutText(payload)) => return Ok(Some(payload)),
            Some(_) => continue,
            None => return Ok(None),
        }
    }
}

// =========================================================================
// Генераторы стартовых RFB-сообщений и клиентских decoy-фреймов
// =========================================================================

/// Стандартный `SetPixelFormat (0x00)` (20 байт), совпадающий с параметрами `RFB_SERVER_INIT`.
pub fn encode_set_pixel_format() -> [u8; 20] {
    [
        SET_PIXEL_FORMAT,
        0x00,
        0x00,
        0x00, // padding
        0x20,
        0x18,
        0x00,
        0x01, // 32 bpp, depth 24, little-endian, true-colour
        0x00,
        0xff,
        0x00,
        0xff,
        0x00,
        0xff, // red/green/blue max = 255
        0x10,
        0x08,
        0x00, // shifts: R=16, G=8, B=0
        0x00,
        0x00,
        0x00, // pixel format padding
    ]
}

/// Стандартный `SetEncodings (0x02)` с набором популярных кодировок VNC-клиентов.
pub fn encode_set_encodings(encodings: &[i32]) -> Bytes {
    let mut buf = BytesMut::with_capacity(4 + encodings.len() * 4);
    buf.put_u8(SET_ENCODINGS);
    buf.put_u8(0);
    buf.put_u16(encodings.len() as u16);
    for &enc in encodings {
        buf.put_i32(enc);
    }
    buf.freeze()
}

/// Стандартный `FramebufferUpdateRequest (0x03)` (10 байт).
pub fn encode_framebuffer_update_request(
    incremental: bool,
    x: u16,
    y: u16,
    width: u16,
    height: u16,
) -> [u8; 10] {
    let mut out = [0u8; 10];
    out[0] = FRAMEBUFFER_UPDATE_REQUEST;
    out[1] = u8::from(incremental);
    out[2..4].copy_from_slice(&x.to_be_bytes());
    out[4..6].copy_from_slice(&y.to_be_bytes());
    out[6..8].copy_from_slice(&width.to_be_bytes());
    out[8..10].copy_from_slice(&height.to_be_bytes());
    out
}

/// Стандартный `KeyEvent (0x04)` (8 байт).
pub fn encode_key_event(down: bool, keysym: u32) -> [u8; 8] {
    let mut out = [0u8; 8];
    out[0] = KEY_EVENT;
    out[1] = u8::from(down);
    out[4..8].copy_from_slice(&keysym.to_be_bytes());
    out
}

/// Стандартный `PointerEvent (0x05)` (6 байт).
pub fn encode_pointer_event(button_mask: u8, x: u16, y: u16) -> [u8; 6] {
    let mut out = [0u8; 6];
    out[0] = POINTER_EVENT;
    out[1] = button_mask;
    out[2..4].copy_from_slice(&x.to_be_bytes());
    out[4..6].copy_from_slice(&y.to_be_bytes());
    out
}

/// Стартовая последовательность реального VNC-клиента сразу после `ServerInit`:
/// `SetPixelFormat` (20B) + `SetEncodings` (ZRLE, Tight, CopyRect, Raw, DesktopSize = 24B)
/// + `FramebufferUpdateRequest` (incremental=0, 1024x768 = 10B).
pub fn encode_client_startup_init() -> Bytes {
    let encodings = encode_set_encodings(&[16, 7, 1, 0, -223]);
    let mut buf = BytesMut::with_capacity(20 + encodings.len() + 10);
    buf.put_slice(&encode_set_pixel_format());
    buf.put_slice(&encodings);
    buf.put_slice(&encode_framebuffer_update_request(
        false,
        0,
        0,
        RFB_DESKTOP_WIDTH,
        RFB_DESKTOP_HEIGHT,
    ));
    buf.freeze()
}

/// Генерирует правдоподобное клиентское фоновое RFB-сообщение (`PointerEvent`,
/// `FramebufferUpdateRequest` или пару `KeyEvent` down/up) для разбавления uplink-потока.
pub fn build_random_decoy_frame<R: Rng + ?Sized>(rng: &mut R) -> Bytes {
    match rng.random_range(0u8..10) {
        0..=4 => {
            let x = rng.random_range(0..RFB_DESKTOP_WIDTH);
            let y = rng.random_range(0..RFB_DESKTOP_HEIGHT);
            Bytes::copy_from_slice(&encode_pointer_event(0, x, y))
        }
        5..=7 => {
            let (x, y, w, h) = if rng.random_bool(0.7) {
                (0, 0, RFB_DESKTOP_WIDTH, RFB_DESKTOP_HEIGHT)
            } else {
                let x = rng.random_range(0..(RFB_DESKTOP_WIDTH / 2));
                let y = rng.random_range(0..(RFB_DESKTOP_HEIGHT / 2));
                let w = rng.random_range(64..=(RFB_DESKTOP_WIDTH - x));
                let h = rng.random_range(64..=(RFB_DESKTOP_HEIGHT - y));
                (x, y, w, h)
            };
            Bytes::copy_from_slice(&encode_framebuffer_update_request(true, x, y, w, h))
        }
        _ => {
            const KEYS: [u32; 6] = [0xffe1, 0xffe3, 0xff09, 0x0020, 0xff52, 0xff54];
            let keysym = KEYS[rng.random_range(0..KEYS.len())];
            let mut buf = BytesMut::with_capacity(16);
            buf.put_slice(&encode_key_event(true, keysym));
            buf.put_slice(&encode_key_event(false, keysym));
            buf.freeze()
        }
    }
}

// =========================================================================
// Кодек туннельного Data Plane (`ClientCutText`, `ServerCutText`, `FramebufferUpdate`)
// =========================================================================

pub fn encode_cut_text(message_type: u8, payload: &[u8]) -> io::Result<Bytes> {
    if !matches!(message_type, CLIENT_CUT_TEXT | SERVER_CUT_TEXT) {
        return Err(invalid_data("unsupported RFB CutText message type"));
    }
    if payload.len() > MAX_CUT_TEXT_PAYLOAD {
        return Err(invalid_data(
            "RFB CutText payload exceeds the transport limit",
        ));
    }

    let mut frame = BytesMut::with_capacity(CUT_TEXT_HEADER_LEN + payload.len());
    frame.put_u8(message_type);
    frame.put_slice(&[0; 3]);
    frame.put_u32(payload.len() as u32);
    frame.put_slice(payload);
    Ok(frame.freeze())
}

/// Упаковывает зашифрованный пакет ASTP в кадр RFB `FramebufferUpdate` (`0x00`, Raw encoding = 0,
/// 1 прямоугольник `width = payload.len()`, `height = 1`) для маскировки трафика Server -> Client
/// под передачу пиксельных областей рабочего стола VNC.
pub fn encode_framebuffer_update(payload: &[u8]) -> io::Result<Bytes> {
    if payload.len() > MAX_CUT_TEXT_PAYLOAD || payload.len() > u16::MAX as usize {
        return Err(invalid_data(
            "RFB FramebufferUpdate payload exceeds the transport limit",
        ));
    }

    let mut frame = BytesMut::with_capacity(FRAMEBUFFER_UPDATE_HEADER_LEN + payload.len());
    frame.put_u8(FRAMEBUFFER_UPDATE);
    frame.put_u8(0); // padding
    frame.put_u16(1); // number-of-rectangles = 1
    frame.put_u16(0); // x-position = 0
    frame.put_u16(0); // y-position = 0
    frame.put_u16(payload.len() as u16); // width = payload_len
    frame.put_u16(1); // height = 1
    frame.put_i32(0); // encoding-type = 0 (Raw)
    frame.put_slice(payload);
    Ok(frame.freeze())
}

pub async fn write_cut_text<W>(writer: &mut W, message_type: u8, payload: &[u8]) -> io::Result<()>
where
    W: AsyncWrite + Unpin,
{
    writer
        .write_all(&encode_cut_text(message_type, payload)?)
        .await
}

pub async fn write_framebuffer_update<W>(writer: &mut W, payload: &[u8]) -> io::Result<()>
where
    W: AsyncWrite + Unpin,
{
    writer
        .write_all(&encode_framebuffer_update(payload)?)
        .await
}

pub async fn read_cut_text<R>(reader: &mut R, expected_type: u8) -> io::Result<Option<Bytes>>
where
    R: AsyncRead + Unpin,
{
    let mut header = [0u8; CUT_TEXT_HEADER_LEN];
    match reader.read_exact(&mut header[..1]).await {
        Ok(_) => {}
        Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(error) => return Err(error),
    }

    // При чтении потока от сервера прозрачно поддерживаем как FramebufferUpdate (0x00),
    // так и классический ServerCutText (0x03) для полной обратной совместимости.
    if expected_type == SERVER_CUT_TEXT && header[0] == FRAMEBUFFER_UPDATE {
        let mut fb_hdr = [0u8; FRAMEBUFFER_UPDATE_HEADER_LEN - 1];
        reader.read_exact(&mut fb_hdr).await?;
        if fb_hdr[0] != 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("non-zero RFB FramebufferUpdate padding: {}", fb_hdr[0]),
            ));
        }
        let rect_count = u16::from_be_bytes([fb_hdr[1], fb_hdr[2]]);
        let width = u16::from_be_bytes([fb_hdr[7], fb_hdr[8]]) as usize;
        let height = u16::from_be_bytes([fb_hdr[9], fb_hdr[10]]);
        let encoding = i32::from_be_bytes([fb_hdr[11], fb_hdr[12], fb_hdr[13], fb_hdr[14]]);
        if rect_count != 1 || height != 1 || encoding != 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "unexpected RFB FramebufferUpdate layout: rects={rect_count}, height={height}, encoding={encoding}"
                ),
            ));
        }
        if width > MAX_CUT_TEXT_PAYLOAD {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "RFB FramebufferUpdate payload exceeds limit: width={} > MAX={}",
                    width, MAX_CUT_TEXT_PAYLOAD
                ),
            ));
        }
        let mut payload = vec![0; width];
        reader.read_exact(&mut payload).await?;
        return Ok(Some(Bytes::from(payload)));
    }

    reader.read_exact(&mut header[1..]).await?;

    if header[0] != expected_type {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "unexpected RFB message type: {} (0x{:02x}), expected {} (0x{:02x})",
                header[0], header[0], expected_type, expected_type
            ),
        ));
    }
    if header[1..4] != [0; 3] {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("non-zero RFB CutText padding: {:?}", &header[1..4]),
        ));
    }

    let payload_len =
        u32::from_be_bytes(header[4..8].try_into().expect("fixed-size header")) as usize;
    if payload_len > MAX_CUT_TEXT_PAYLOAD {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "RFB CutText payload exceeds limit: payload_len={} > MAX={}",
                payload_len, MAX_CUT_TEXT_PAYLOAD
            ),
        ));
    }

    let mut payload = vec![0; payload_len];
    reader.read_exact(&mut payload).await?;
    Ok(Some(Bytes::from(payload)))
}

fn invalid_data(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::{rngs::StdRng, SeedableRng};

    #[test]
    fn des_nist_and_rfb_vectors() {
        // FIPS 46-3 / NIST standard DES ECB vectors
        assert_eq!(
            des_encrypt_block(
                &[0x13, 0x34, 0x57, 0x79, 0x9b, 0xbc, 0xdf, 0xf1],
                &[0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef],
            ),
            [0x85, 0xe8, 0x13, 0x54, 0x0f, 0x0a, 0xb4, 0x05]
        );
        assert_eq!(
            des_encrypt_block(
                &[0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef],
                &[0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef],
            ),
            [0x56, 0xcc, 0x09, 0xe7, 0xcf, 0xdc, 0x4c, 0xef]
        );
        assert_eq!(
            des_encrypt_block(
                &[0x0e, 0x32, 0x92, 0x32, 0xea, 0x6d, 0x0d, 0x73],
                &[0x87, 0x87, 0x87, 0x87, 0x87, 0x87, 0x87, 0x87],
            ),
            [0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]
        );

        // RFB VNC Authentication challenge-response with per-byte bit reversal ("secret\0\0")
        let key = *b"secret\0\0";
        let challenge = [
            0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd,
            0xee, 0xff,
        ];
        let resp = vnc_des_encrypt_challenge(&key, &challenge);
        assert_eq!(
            resp,
            [
                0xf1, 0x9b, 0x50, 0x47, 0x1f, 0x60, 0xf4, 0x22, 0x98, 0xe5, 0xc0, 0x14, 0x7d,
                0xb5, 0x0e, 0x1e,
            ]
        );
        assert!(verify_vnc_challenge_response(&key, &challenge, &resp));
        let mut wrong = resp;
        wrong[0] ^= 0x01;
        assert!(!verify_vnc_challenge_response(&key, &challenge, &wrong));
    }

    #[test]
    fn vnc_des_key_derivation_is_deterministic_and_password_sensitive() {
        let pub_a = [0x11u8; 32];
        let pub_b = [0x22u8; 32];

        let k_none_1 = derive_vnc_des_key(&pub_a, None);
        let k_none_2 = derive_vnc_des_key(&pub_a, Some("   "));
        let k_pw = derive_vnc_des_key(&pub_a, Some("my-vnc-pass"));
        let k_other = derive_vnc_des_key(&pub_b, None);

        assert_eq!(k_none_1, k_none_2);
        assert_ne!(k_none_1, k_pw);
        assert_ne!(k_none_1, k_other);

        let b64 = BASE64_STANDARD.encode(pub_a);
        assert_eq!(
            derive_vnc_des_key_from_b64(&b64, Some("my-vnc-pass")).unwrap(),
            k_pw
        );
    }

    #[tokio::test]
    async fn client_rfb_demux_skips_control_and_decoy_messages() {
        let mut wire = BytesMut::new();
        wire.extend_from_slice(&encode_client_startup_init());
        wire.extend_from_slice(&encode_pointer_event(0, 320, 240));
        wire.extend_from_slice(&encode_key_event(true, 0xffe1));
        wire.extend_from_slice(&encode_key_event(false, 0xffe1));
        let payload1 = Bytes::from_static(b"first astp packet");
        wire.extend_from_slice(&encode_cut_text(CLIENT_CUT_TEXT, &payload1).unwrap());
        wire.extend_from_slice(&encode_framebuffer_update_request(true, 0, 0, 1024, 768));
        let payload2 = Bytes::from_static(b"second astp packet");
        wire.extend_from_slice(&encode_cut_text(CLIENT_CUT_TEXT, &payload2).unwrap());

        let mut reader = std::io::Cursor::new(wire.freeze());
        assert_eq!(
            read_next_client_cut_text(&mut reader).await.unwrap(),
            Some(payload1)
        );
        assert_eq!(
            read_next_client_cut_text(&mut reader).await.unwrap(),
            Some(payload2)
        );
        assert_eq!(read_next_client_cut_text(&mut reader).await.unwrap(), None);
    }

    #[tokio::test]
    async fn client_rfb_demux_rejects_oversized_set_encodings_and_unknown_type() {
        let mut oversized = vec![SET_ENCODINGS, 0x00];
        oversized.extend_from_slice(&((MAX_RFB_ENCODINGS + 1) as u16).to_be_bytes());
        let mut reader = std::io::Cursor::new(oversized);
        let err = read_client_rfb_message(&mut reader).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);

        let mut unknown = std::io::Cursor::new(vec![0x7f, 0x00, 0x00]);
        let err = read_client_rfb_message(&mut unknown).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    }

    #[tokio::test]
    async fn random_decoy_frames_are_valid_rfb_client_messages() {
        let mut rng = StdRng::seed_from_u64(42);
        let mut wire = BytesMut::new();
        for _ in 0..32 {
            wire.extend_from_slice(&build_random_decoy_frame(&mut rng));
        }
        let payload = Bytes::from_static(b"after decoys");
        wire.extend_from_slice(&encode_cut_text(CLIENT_CUT_TEXT, &payload).unwrap());
        let mut reader = std::io::Cursor::new(wire.freeze());
        assert_eq!(
            read_next_client_cut_text(&mut reader).await.unwrap(),
            Some(payload)
        );
    }

    #[tokio::test]
    async fn cut_text_round_trip() {
        let payload = Bytes::from_static(b"astp packet");
        let frame = encode_cut_text(CLIENT_CUT_TEXT, &payload).unwrap();
        let mut reader = std::io::Cursor::new(frame);

        let decoded = read_cut_text(&mut reader, CLIENT_CUT_TEXT)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(decoded, payload);
    }

    #[tokio::test]
    async fn framebuffer_update_round_trip() {
        let payload = Bytes::from_static(b"encrypted astp downlink frame inside rfb raw rect");
        let frame = encode_framebuffer_update(&payload).unwrap();
        assert_eq!(frame[0], FRAMEBUFFER_UPDATE);
        let mut reader = std::io::Cursor::new(frame);

        let decoded = read_cut_text(&mut reader, SERVER_CUT_TEXT)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(decoded, payload);
    }

    #[tokio::test]
    async fn rejects_wrong_message_type() {
        let frame = encode_cut_text(SERVER_CUT_TEXT, b"packet").unwrap();
        let mut reader = std::io::Cursor::new(frame);

        let error = read_cut_text(&mut reader, CLIENT_CUT_TEXT)
            .await
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    }

    #[tokio::test]
    async fn rejects_oversized_payload_before_allocation() {
        let mut frame = vec![CLIENT_CUT_TEXT, 0, 0, 0];
        frame.extend_from_slice(&((MAX_CUT_TEXT_PAYLOAD + 1) as u32).to_be_bytes());
        let mut reader = std::io::Cursor::new(frame);

        let error = read_cut_text(&mut reader, CLIENT_CUT_TEXT)
            .await
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    }

    #[tokio::test]
    async fn truncated_header_is_not_treated_as_clean_eof() {
        let mut reader = std::io::Cursor::new(vec![CLIENT_CUT_TEXT, 0, 0]);

        let error = read_cut_text(&mut reader, CLIENT_CUT_TEXT)
            .await
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof);
    }

    #[test]
    fn rejects_oversized_payload_when_encoding() {
        let payload = vec![0; MAX_CUT_TEXT_PAYLOAD + 1];
        assert!(encode_cut_text(CLIENT_CUT_TEXT, &payload).is_err());
        assert!(encode_framebuffer_update(&payload).is_err());
    }
}
