use crate::consts::{TAG_UNTAGGED, VP8_HEADER_TAIL_MAGIC};
use anyhow::{Context, Result, anyhow};
use base64::prelude::*;
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::convert::Infallible;
use std::net::Ipv4Addr;
use std::str::FromStr;
use std::time::{Duration, Instant};

/// Проверяет, начинается ли полезная нагрузка VP8 с валидного заголовка ANet (Keyframe 16p/1080p или Interframe).
#[inline]
pub fn is_valid_vp8_frame_header(data: &[u8]) -> bool {
    data.len() >= 20
        && (data[0] == 0x30 || data[0] == 0x31)
        && data[1..6] == [0x01, 0x00, 0x9d, 0x01, 0x2a]
        && data[10..20] == VP8_HEADER_TAIL_MAGIC
}

/// Вычисляет уникальный 2-байтный тег клиента из строки с IPv4-адресом.
/// Для подсетей /16–/24 младшие два байта гарантируют уникальность каждого клиента в пуле.
pub fn client_tag_from_ip(ip: &str) -> u16 {
    if let Ok(ipv4) = ip.parse::<Ipv4Addr>() {
        client_tag_from_ipv4(ipv4)
    } else {
        TAG_UNTAGGED
    }
}

/// Вычисляет уникальный 2-байтный тег клиента из структуры Ipv4Addr.
pub fn client_tag_from_ipv4(ip: Ipv4Addr) -> u16 {
    let octets = ip.octets();
    u16::from_be_bytes([octets[2], octets[3]])
}

/// Формат JSON-схемы `ReceiverVideoConstraints`, ожидаемый конкретным JVB.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VideoConstraintsFormat {
    /// Гибридный формат (`selectedEndpoints`/`onStageEndpoints` + `selectedSources`/`onStageSources`
    /// и двойные ключи в `constraints`), совместимый со старыми форками JVB (Контур.Толк).
    HybridLegacyEndpointsAndSources,
    /// Строгая схема современного `jitsi-videobridge` (Colibri2 / JVB 2.3+):
    /// только `selectedSources`/`onStageSources` и ключи `<ep>-v0` в `constraints`, без устаревших
    /// полей `*Endpoints`, на которых падает Jackson-десериализатор JVB.
    StrictSourceNames,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VideoConstraint {
    #[serde(rename = "maxHeight")]
    pub max_height: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReceiverVideoConstraints {
    #[serde(rename = "colibriClass")]
    pub colibri_class: String,
    #[serde(rename = "lastN")]
    pub last_n: i32,
    #[serde(rename = "assumedBandwidthBps", skip_serializing_if = "Option::is_none")]
    pub assumed_bandwidth_bps: Option<i64>,
    #[serde(rename = "defaultConstraints")]
    pub default_constraints: VideoConstraint,
    #[serde(rename = "selectedEndpoints", skip_serializing_if = "Option::is_none")]
    pub selected_endpoints: Option<Vec<String>>,
    #[serde(rename = "onStageEndpoints", skip_serializing_if = "Option::is_none")]
    pub on_stage_endpoints: Option<Vec<String>>,
    #[serde(rename = "selectedSources", skip_serializing_if = "Option::is_none")]
    pub selected_sources: Option<Vec<String>>,
    #[serde(rename = "onStageSources", skip_serializing_if = "Option::is_none")]
    pub on_stage_sources: Option<Vec<String>>,
    #[serde(rename = "constraints", skip_serializing_if = "Option::is_none")]
    pub constraints: Option<HashMap<String, VideoConstraint>>,
}

impl ReceiverVideoConstraints {
    pub fn new_all(max_height: u32) -> Self {
        Self {
            colibri_class: "ReceiverVideoConstraints".to_string(),
            last_n: if max_height > 0 { -1 } else { 0 },
            assumed_bandwidth_bps: None,
            default_constraints: VideoConstraint { max_height },
            selected_endpoints: None,
            on_stage_endpoints: None,
            selected_sources: None,
            on_stage_sources: None,
            constraints: None,
        }
    }

    pub fn for_endpoint(endpoint: &str, max_height: u32) -> Self {
        Self::for_endpoints(&[endpoint.to_string()], max_height)
    }

    pub fn for_endpoints(endpoints: &[String], max_height: u32) -> Self {
        let mut map = HashMap::new();
        let mut sources = Vec::with_capacity(endpoints.len());
        let mut clean_eps = Vec::with_capacity(endpoints.len());
        for ep in endpoints {
            let clean_ep = ep.strip_suffix("-v0").unwrap_or(ep.as_str()).to_string();
            let src_name = format!("{clean_ep}-v0");
            map.insert(clean_ep.clone(), VideoConstraint { max_height });
            map.insert(src_name.clone(), VideoConstraint { max_height });
            if !clean_eps.contains(&clean_ep) {
                clean_eps.push(clean_ep);
            }
            if !sources.contains(&src_name) {
                sources.push(src_name);
            }
        }
        let active = max_height > 0 && !clean_eps.is_empty();
        Self {
            colibri_class: "ReceiverVideoConstraints".to_string(),
            last_n: if active { clean_eps.len() as i32 } else { 0 },
            assumed_bandwidth_bps: None,
            default_constraints: VideoConstraint { max_height: 0 },
            selected_endpoints: Some(clean_eps.clone()),
            on_stage_endpoints: Some(clean_eps),
            selected_sources: Some(sources.clone()),
            on_stage_sources: Some(sources),
            constraints: Some(map),
        }
    }

    /// Возвращает `true`, если ограничения запрашивают активный видеопоток (`lastN != 0`).
    pub fn is_active(&self) -> bool {
        self.last_n != 0
    }

    /// Применяет настроенное `assumedBandwidthBps` к активным ограничениям видео,
    /// сохраняя уже заданное явное значение и обнуляя поле при `lastN == 0` или `bps <= 0`.
    pub fn with_assumed_bandwidth_bps(mut self, bps: Option<i64>) -> Self {
        let effective_bps = bps.filter(|&v| v > 0);
        self.assumed_bandwidth_bps = if self.is_active() {
            self.assumed_bandwidth_bps.or(effective_bps)
        } else {
            None
        };
        self
    }

    /// Приводит ограничения видео к JSON-формату, ожидаемому целевым JVB.
    pub fn normalized_for(&self, format: VideoConstraintsFormat) -> Self {
        match format {
            VideoConstraintsFormat::HybridLegacyEndpointsAndSources => self.clone(),
            VideoConstraintsFormat::StrictSourceNames => {
                let normalized_constraints = self.constraints.as_ref().map(|map| {
                    let mut filtered = HashMap::with_capacity(map.len());
                    for (key, constraint) in map {
                        let is_video_source_name = key
                            .rsplit_once("-v")
                            .map(|(_, idx)| !idx.is_empty() && idx.bytes().all(|b| b.is_ascii_digit()))
                            .unwrap_or(false);
                        let src_key = if is_video_source_name {
                            key.clone()
                        } else {
                            format!("{key}-v0")
                        };
                        filtered.insert(src_key, constraint.clone());
                    }
                    filtered
                });

                Self {
                    colibri_class: self.colibri_class.clone(),
                    last_n: self.last_n,
                    assumed_bandwidth_bps: self.assumed_bandwidth_bps,
                    default_constraints: self.default_constraints.clone(),
                    selected_endpoints: None,
                    on_stage_endpoints: None,
                    selected_sources: self.selected_sources.clone(),
                    on_stage_sources: self.on_stage_sources.clone(),
                    constraints: normalized_constraints,
                }
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ColibriClass {
    #[serde(rename = "EndpointMessage")]
    EndpointMessage,
    #[serde(rename = "DominantSpeakerEndpointChangeEvent")]
    DominantSpeaker,
    #[serde(rename = "ReceiverVideoConstraints")]
    ReceiverVideoConstraints,
    #[serde(other)]
    Unknown,
}

impl Default for ColibriClass {
    fn default() -> Self {
        ColibriClass::EndpointMessage
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WrtcMode {
    Auto,
    P2pDirect,
    JvbDatachannel,
    Ws,
    MediaVideo,
}

impl Default for WrtcMode {
    fn default() -> Self {
        WrtcMode::Auto
    }
}

impl WrtcMode {
    pub const fn as_str(&self) -> &'static str {
        match self {
            WrtcMode::Auto => "auto",
            WrtcMode::P2pDirect => "p2p_direct",
            WrtcMode::JvbDatachannel => "jvb_datachannel",
            WrtcMode::Ws => "ws",
            WrtcMode::MediaVideo => "media_video",
        }
    }
}

impl FromStr for WrtcMode {
    type Err = Infallible;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Ok(match s.trim().to_lowercase().as_str() {
            "p2p" | "p2p_direct" | "direct" => WrtcMode::P2pDirect,
            "dc" | "datachannel" | "jvb_dc" | "jvb_datachannel" => WrtcMode::JvbDatachannel,
            "ws" | "websocket" | "colibri_ws" => WrtcMode::Ws,
            "media_video" | "video" | "vp8" | "media_rtp" | "media" => WrtcMode::MediaVideo,
            _ => WrtcMode::Auto,
        })
    }
}

/// Политика телеметрии RTCP и оценки пропускной способности (BWE / TWCC)
/// для WebRTC PeerConnection.
/// Режим работы видео-пейсера `media_video`:
/// - `Adaptive` (по умолчанию): адаптивный AIMD/BWE-пейсер с мягким стартом и разделением
///   реакции на ошибки сокета (`tx_errors`) и транзиентные паузы JVB (`ForwardedSources: []`);
/// - `Fixed`: чистый фиксированный EDT micro-pacer строго по `downlink_pacing_ns_per_byte` /
///   `uplink_pacing_ns_per_byte` без автоотката и старта с 32 Мбит/с.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WrtcPacingMode {
    #[default]
    Adaptive,
    #[serde(alias = "edt")]
    Fixed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WrtcBweMode {
    /// Без TWCC и RTCP-интерсепторов (`NoFeedback` + пустой `Registry`).
    /// Диагностический режим: без TWCC JVB может ограничивать downlink BWE до 30 кбит/с
    /// с периодическим 5-секундным переключением `ForwardedSources`.
    #[serde(alias = "none", alias = "disabled")]
    Off,
    /// Стандартные RTCP SR/RR-отчёты без согласования `transport-cc` (TWCC).
    /// Промежуточный режим совместимости; на JVB Контур.Толк без TWCC также возможны просадки BWE.
    #[serde(alias = "rtcp", alias = "sr_rr")]
    RtcpOnly,
    /// Полное двустороннее согласование `transport-cc` (TWCC) и RTCP SR/RR
    /// с маркировкой видеопотока как `desktop` (`allow-oversend-onstage`).
    /// Режим по умолчанию: удерживает BWE JVB открытым и исключает 5-секундные стопы.
    #[serde(alias = "auto", alias = "full", alias = "bwe", alias = "cc")]
    Twcc,
}

impl Default for WrtcBweMode {
    fn default() -> Self {
        WrtcBweMode::Twcc
    }
}

impl WrtcBweMode {
    pub const fn as_str(&self) -> &'static str {
        match self {
            WrtcBweMode::Off => "off",
            WrtcBweMode::RtcpOnly => "rtcp_only",
            WrtcBweMode::Twcc => "twcc",
        }
    }
}

impl FromStr for WrtcBweMode {
    type Err = Infallible;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Ok(match s.trim().to_lowercase().as_str() {
            "off" | "none" | "disabled" => WrtcBweMode::Off,
            "rtcp_only" | "rtcp" | "sr_rr" => WrtcBweMode::RtcpOnly,
            _ => WrtcBweMode::Twcc,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type")]
pub enum WrtcMessage {
    #[serde(rename = "e2ee-ping", alias = "anet_discover")]
    Discover {
        client_nonce: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        video_ssrc: Option<u32>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        mode: Option<String>,
    },
    #[serde(rename = "e2ee-ack", alias = "anet_beacon")]
    Beacon {
        server_id: String,
        client_nonce: String,
        signature: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        video_ssrc: Option<u32>,
    },
    #[serde(rename = "ReceiverAudioSubscription", alias = "astp")]
    Astp {
        data: String,
    },
    #[serde(rename = "dominant-speaker-stats", alias = "astp_batch")]
    AstpBatch {
        data: String,
    },
    #[serde(rename = "ice-offer", alias = "anet_p2p_offer")]
    P2pOffer {
        sdp: String,
        candidates: Vec<String>,
    },
    #[serde(rename = "ice-answer", alias = "anet_p2p_answer")]
    P2pAnswer {
        sdp: String,
        candidates: Vec<String>,
    },
    #[serde(rename = "ice-candidate", alias = "anet_p2p_candidate")]
    P2pCandidate {
        candidate: String,
    },
    #[serde(rename = "video-rx-stall", alias = "anet_video_stall")]
    VideoRxStall {
        stalled: bool,
    },
    #[serde(rename = "video-constraints-refresh", alias = "anet_constraints_refresh")]
    VideoConstraintsRefresh,
    #[serde(rename = "bwe-report", alias = "anet_bwe_report")]
    BweReport {
        estimated_dl_bps: u64,
    },
    #[serde(rename = "keepalive", alias = "anet_ping")]
    Ping,
    #[serde(rename = "keepalive-ack", alias = "anet_pong")]
    Pong,
    #[serde(other)]
    Unknown,
}

fn default_wrtc_message() -> WrtcMessage {
    WrtcMessage::Unknown
}

/// Вычисляет 2-байтный детерминированный суффикс (4 hex-символа) серверного MUC `endpoint_id`:
/// `SHA256(server_pub_key_bytes || conference_id)[0..2]`.
pub fn compute_server_endpoint_suffix(
    server_pub_key_bytes: &[u8; 32],
    conference_id: &str,
) -> String {
    let mut hasher = Sha256::new();
    hasher.update(server_pub_key_bytes);
    hasher.update(conference_id.as_bytes());
    let digest = hasher.finalize();
    format!("{:02x}{:02x}", digest[0], digest[1])
}

/// Вычисляет 2-байтный детерминированный суффикс (4 hex-символа) серверного MUC `endpoint_id`
/// из Base64-кодированного публичного ключа Ed25519 и `conference_id`.
pub fn compute_server_endpoint_suffix_from_b64(
    server_pub_key_b64: &str,
    conference_id: &str,
) -> Option<String> {
    let pub_bytes = BASE64_STANDARD.decode(server_pub_key_b64.trim()).ok()?;
    let pub_array: [u8; 32] = pub_bytes.as_slice().try_into().ok()?;
    Some(compute_server_endpoint_suffix(&pub_array, conference_id))
}

/// Генерирует 8-символьный hex `endpoint_id` сервера, в котором старшие 2 байта случайны,
/// а младшие 2 байта равны `SHA256(server_pub_key_bytes || conference_id)[0..2]`.
pub fn generate_server_endpoint_id(
    server_pub_key_bytes: &[u8; 32],
    conference_id: &str,
) -> String {
    let prefix: u16 = rand::random();
    let suffix = compute_server_endpoint_suffix(server_pub_key_bytes, conference_id);
    format!("{prefix:04x}{suffix}")
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ColibriMessage {
    #[serde(rename = "colibriClass")]
    pub colibri_class: ColibriClass,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub to: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub from: Option<String>,
    #[serde(rename = "msgPayload", default = "default_wrtc_message")]
    pub msg_payload: WrtcMessage,
}

impl ColibriMessage {
    pub fn new_endpoint_message(to: Option<String>, payload: WrtcMessage) -> Self {
        Self {
            colibri_class: ColibriClass::EndpointMessage,
            to,
            from: None,
            msg_payload: payload,
        }
    }

    pub fn discover(
        to: Option<String>,
        client_nonce: String,
        video_ssrc: Option<u32>,
        mode: Option<String>,
    ) -> Self {
        Self::new_endpoint_message(
            to,
            WrtcMessage::Discover {
                client_nonce,
                video_ssrc,
                mode,
            },
        )
    }

    pub fn beacon(
        to_client_endpoint: String,
        server_id: String,
        client_nonce: String,
        signature: String,
        video_ssrc: Option<u32>,
    ) -> Self {
        Self::new_endpoint_message(
            Some(to_client_endpoint),
            WrtcMessage::Beacon {
                server_id,
                client_nonce,
                signature,
                video_ssrc,
            },
        )
    }

    pub fn astp(to: String, base64_data: String) -> Self {
        Self::new_endpoint_message(
            Some(to),
            WrtcMessage::Astp { data: base64_data },
        )
    }

    pub fn astp_batch(to: String, base64_data: String) -> Self {
        Self::new_endpoint_message(
            Some(to),
            WrtcMessage::AstpBatch { data: base64_data },
        )
    }

    pub fn p2p_offer(to: String, sdp: String, candidates: Vec<String>) -> Self {
        Self::new_endpoint_message(
            Some(to),
            WrtcMessage::P2pOffer { sdp, candidates },
        )
    }

    pub fn p2p_answer(to: String, sdp: String, candidates: Vec<String>) -> Self {
        Self::new_endpoint_message(
            Some(to),
            WrtcMessage::P2pAnswer { sdp, candidates },
        )
    }

    pub fn p2p_candidate(to: String, candidate: String) -> Self {
        Self::new_endpoint_message(
            Some(to),
            WrtcMessage::P2pCandidate { candidate },
        )
    }

    pub fn video_rx_stall(to: String, stalled: bool) -> Self {
        Self::new_endpoint_message(
            Some(to),
            WrtcMessage::VideoRxStall { stalled },
        )
    }

    pub fn video_constraints_refresh(to: String) -> Self {
        Self::new_endpoint_message(
            Some(to),
            WrtcMessage::VideoConstraintsRefresh,
        )
    }

    pub fn bwe_report(to: String, estimated_dl_bps: u64) -> Self {
        Self::new_endpoint_message(
            Some(to),
            WrtcMessage::BweReport { estimated_dl_bps },
        )
    }

    pub fn ping(to: String) -> Self {
        Self::new_endpoint_message(
            Some(to),
            WrtcMessage::Ping,
        )
    }

    pub fn pong(to: String) -> Self {
        Self::new_endpoint_message(
            Some(to),
            WrtcMessage::Pong,
        )
    }
}

pub fn sign_beacon(
    signing_key_bytes: &[u8; 32],
    client_nonce: &str,
    server_id: &str,
) -> String {
    let signing_key = SigningKey::from_bytes(signing_key_bytes);
    let mut message = Vec::with_capacity(client_nonce.len() + server_id.len());
    message.extend_from_slice(client_nonce.as_bytes());
    message.extend_from_slice(server_id.as_bytes());

    let signature = signing_key.sign(&message);
    BASE64_STANDARD.encode(signature.to_bytes())
}

pub fn verify_beacon(
    server_pub_key_b64: &str,
    client_nonce: &str,
    server_id: &str,
    signature_b64: &str,
) -> Result<bool> {
    let pub_bytes = BASE64_STANDARD.decode(server_pub_key_b64.trim())
        .context("Failed to base64 decode server_pub_key")?;
    let pub_array: [u8; 32] = pub_bytes
        .as_slice()
        .try_into()
        .map_err(|_| anyhow!("Invalid server public key length (expected 32 bytes)"))?;

    let verifying_key = VerifyingKey::from_bytes(&pub_array)
        .map_err(|e| anyhow!("Invalid Ed25519 verifying key: {e}"))?;

    let sig_bytes = BASE64_STANDARD.decode(signature_b64.trim())
        .context("Failed to base64 decode beacon signature")?;
    let sig_array: [u8; 64] = sig_bytes
        .as_slice()
        .try_into()
        .map_err(|_| anyhow!("Invalid signature length (expected 64 bytes)"))?;

    let signature = Signature::from_bytes(&sig_array);

    let mut message = Vec::with_capacity(client_nonce.len() + server_id.len());
    message.extend_from_slice(client_nonce.as_bytes());
    message.extend_from_slice(server_id.as_bytes());

    Ok(verifying_key.verify(&message, &signature).is_ok())
}

/// Адаптивный/фиксированный микро-пейсер EDT для видеоканала WRTC: защищает штатный клиентский
/// `SO_RCVBUF` (416 KiB без `sysctl`) и очередь `CF WARP` от мгновенных бёрстов.
/// В режиме `WrtcPacingMode::Adaptive` разделяет реальные ошибки отправки (`tx_errors`) и
/// транзиентные 5-секундные отсечки JVB (`ForwardedSources: []`) без эффекта храповика до 2 Мбит/с;
/// в режиме `WrtcPacingMode::Fixed` работает строго с заданным `configured_ns_per_byte`.
#[derive(Debug, Clone)]
pub struct AdaptiveVideoPacer {
    mode: WrtcPacingMode,
    min_ns_per_byte: u64,
    max_ns_per_byte: u64,
    initial_ns_per_byte: u64,
    /// Потолок отката (~10 Мбит/с) при падении BWE или транзиентном stall *без* ошибок сокета.
    bwe_only_max_ns: u64,
    current_ns_per_byte: u64,
    /// Безопасный коридор при реальной деградации сокета/канала, постепенно ослабляемый на чистой серии.
    stall_ceiling_ns: Option<u64>,
    last_adjust_at: Instant,
    window_bytes: u64,
    clean_windows: u32,
    prev_tx_errors: u64,
    was_stalled: bool,
    prev_jvb_bwe_bps: Option<u64>,
}

impl AdaptiveVideoPacer {
    /// Создаёт новый адаптивный пейсер в режиме `WrtcPacingMode::Adaptive`.
    pub fn new(configured_ns_per_byte: u64) -> Self {
        Self::with_mode(configured_ns_per_byte, WrtcPacingMode::Adaptive)
    }

    /// Создаёт пейсер с явным выбором режима (`Adaptive` или `Fixed`).
    /// Если `configured_ns_per_byte == 0`, пейсинг отключён в любом режиме.
    pub fn with_mode(configured_ns_per_byte: u64, mode: WrtcPacingMode) -> Self {
        if configured_ns_per_byte == 0 {
            return Self {
                mode,
                min_ns_per_byte: 0,
                max_ns_per_byte: 0,
                initial_ns_per_byte: 0,
                bwe_only_max_ns: 0,
                current_ns_per_byte: 0,
                stall_ceiling_ns: None,
                last_adjust_at: Instant::now(),
                window_bytes: 0,
                clean_windows: 0,
                prev_tx_errors: 0,
                was_stalled: false,
                prev_jvb_bwe_bps: None,
            };
        }

        if mode == WrtcPacingMode::Fixed {
            return Self {
                mode,
                min_ns_per_byte: configured_ns_per_byte,
                max_ns_per_byte: configured_ns_per_byte,
                initial_ns_per_byte: configured_ns_per_byte,
                bwe_only_max_ns: configured_ns_per_byte,
                current_ns_per_byte: configured_ns_per_byte,
                stall_ceiling_ns: None,
                last_adjust_at: Instant::now(),
                window_bytes: 0,
                clean_windows: 0,
                prev_tx_errors: 0,
                was_stalled: false,
                prev_jvb_bwe_bps: None,
            };
        }

        // Уважаем явно заданный потолок `configured_ns_per_byte` без скрытого зажима.
        let min_ns = configured_ns_per_byte;
        // Полный диапазон отката до ~2 Мбит/с (4000 нс/Б) зарезервирован только под ошибки сокета (`tx_errors`).
        let max_ns = min_ns.max(4_000);
        // Мягкий старт ~40 Мбит/с (200 нс/Б) или медленнее, если конфигом задан более консервативный темп.
        let initial_ns = min_ns.max(200).min(max_ns);
        // При транзиентном stall / падении JVB BWE без ошибок сокета не душим поток глубже ~10 Мбит/с (800 нс/Б).
        let bwe_only_max_ns = min_ns.max(800).min(max_ns);
        Self {
            mode,
            min_ns_per_byte: min_ns,
            max_ns_per_byte: max_ns,
            initial_ns_per_byte: initial_ns,
            bwe_only_max_ns,
            current_ns_per_byte: initial_ns,
            stall_ceiling_ns: None,
            last_adjust_at: Instant::now(),
            window_bytes: 0,
            clean_windows: 0,
            prev_tx_errors: 0,
            was_stalled: false,
            prev_jvb_bwe_bps: None,
        }
    }

    #[inline]
    fn bps_to_ns_per_byte(&self, target_bps: u64) -> u64 {
        let clamped_bps = target_bps.max(500_000);
        (8_000_000_000u64 / clamped_bps)
            .max(self.min_ns_per_byte)
            .min(self.max_ns_per_byte)
    }

    #[inline]
    fn effective_floor_ns(&self) -> u64 {
        let mut floor_ns = self.min_ns_per_byte;
        if let Some(ceil_ns) = self.stall_ceiling_ns {
            floor_ns = floor_ns.max(ceil_ns);
        }
        floor_ns.min(self.max_ns_per_byte)
    }

    /// Фиксирует отправку кадра и обновляет AIMD/BWE-оценку (в `Fixed` — сразу возвращает `min_ns_per_byte`).
    /// Возвращает актуальный интервал пейсинга (нc/байт; `0` = отключён).
    pub fn update_and_get_ns_per_byte(
        &mut self,
        sent_bytes: u64,
        stalled: bool,
        sender_suppressed: bool,
        jvb_bwe_bps: Option<u64>,
        tx_errors: u64,
    ) -> u64 {
        if self.min_ns_per_byte == 0 || self.mode == WrtcPacingMode::Fixed {
            return self.min_ns_per_byte;
        }
        self.window_bytes = self.window_bytes.saturating_add(sent_bytes);

        let now = Instant::now();
        let new_tx_err = tx_errors > self.prev_tx_errors;
        if new_tx_err {
            self.prev_tx_errors = tx_errors;
        }
        let is_stalled_now = stalled || sender_suppressed;
        let entered_stall = is_stalled_now && !self.was_stalled;
        self.was_stalled = is_stalled_now;

        // Игнорируем артефактные значения BWE < 500 кбит/с (например 30 кбит/с при bwe=off).
        let valid_bwe = jvb_bwe_bps.filter(|&b| b >= 500_000);
        let mut sharp_bwe_drop = false;
        if let Some(bps) = valid_bwe {
            if let Some(prev) = self.prev_jvb_bwe_bps {
                // Резкое падение оценки JVB (>= 25%, например 19561 -> 3806 kbps).
                if bps < prev.saturating_mul(75) / 100 {
                    sharp_bwe_drop = true;
                }
            }
            self.prev_jvb_bwe_bps = Some(bps);
        }

        if new_tx_err {
            // Реальная ошибка сокета/переполнение буфера отправки: жёсткий откат и фиксация потолка.
            let pre_ns = self.current_ns_per_byte;
            let candidate_ceil = pre_ns
                .saturating_mul(115)
                .saturating_div(100)
                .max(pre_ns.saturating_add(24))
                .min(self.max_ns_per_byte);
            self.stall_ceiling_ns = Some(candidate_ceil);
            self.current_ns_per_byte = pre_ns
                .saturating_mul(150)
                .saturating_div(100)
                .max(pre_ns.saturating_add(40))
                .min(self.max_ns_per_byte);
            self.clean_windows = 0;
            self.window_bytes = 0;
            self.last_adjust_at = now;
        } else if entered_stall {
            // Транзиентная пауза на мосту JVB (например 5.00 с `ForwardedSources: []`) без ошибок сокета:
            // мягкий откат, ограниченный `bwe_only_max_ns` (~10 Мбит/с), без защёлкивания потолка на серии.
            let pre_ns = self.current_ns_per_byte;
            let soft_target = pre_ns
                .saturating_mul(125)
                .saturating_div(100)
                .max(pre_ns.saturating_add(25))
                .min(self.bwe_only_max_ns);
            if soft_target > self.current_ns_per_byte {
                self.current_ns_per_byte = soft_target;
            }
            self.clean_windows = 0;
            self.window_bytes = 0;
            self.last_adjust_at = now;
        } else if sharp_bwe_drop {
            // Резкое падение BWE *без* реального stall: умеренный откат, ограниченный
            // bwe_only_max_ns (~10 Мбит/с), чтобы ложный шум GCC не ронял поток.
            let mut target_ns = self
                .current_ns_per_byte
                .saturating_mul(125)
                .saturating_div(100)
                .max(self.current_ns_per_byte.saturating_add(25));
            if let Some(bps) = valid_bwe {
                let drop_ns = self.bps_to_ns_per_byte(bps.saturating_mul(90) / 100);
                if drop_ns > target_ns {
                    target_ns = drop_ns;
                }
            }
            let bounded = target_ns.min(self.bwe_only_max_ns);
            if bounded > self.current_ns_per_byte {
                self.current_ns_per_byte = bounded;
            }
            self.window_bytes = 0;
            self.last_adjust_at = now;
        } else if now.duration_since(self.last_adjust_at) >= Duration::from_millis(300) {
            let elapsed = now.duration_since(self.last_adjust_at);
            if is_stalled_now {
                // Во время затяжного JVB stall без `tx_errors` не проваливаемся глубже `bwe_only_max_ns`
                // (исключает деградацию 250 -> 4000 нс/Б за одну 5-секундную паузу `ForwardedSources: []`).
                let next_ns = self
                    .current_ns_per_byte
                    .saturating_mul(110)
                    .saturating_div(100)
                    .min(self.bwe_only_max_ns);
                if next_ns > self.current_ns_per_byte {
                    self.current_ns_per_byte = next_ns;
                }
                self.clean_windows = 0;
            } else {
                let prev_clean = self.clean_windows;
                let ticks = (elapsed.as_millis() / 300).clamp(1, 20) as u32;
                self.clean_windows = self.clean_windows.saturating_add(ticks);

                // Раз в 5 чистых 300-мс окон (~1.5 сек без stall) ослабляем потолок после ошибок сокета.
                if self.clean_windows / 5 > prev_clean / 5 {
                    if let Some(ceil_ns) = self.stall_ceiling_ns {
                        let relax_divisor = if valid_bwe.is_some_and(|b| b >= 19_000_000) {
                            7
                        } else {
                            10
                        };
                        let relaxed = ceil_ns.saturating_sub((ceil_ns / relax_divisor).max(4));
                        if relaxed <= self.min_ns_per_byte {
                            self.stall_ceiling_ns = None;
                        } else {
                            self.stall_ceiling_ns = Some(relaxed);
                        }
                    }
                }

                // Адаптивный порог пробинга: 25% от теоретического бюджета 300-мс окна текущей
                // скорости, зажатый в [4 KiB, 64 KiB]. Исключает дедлок на низких скоростях.
                let window_budget_bytes = 300_000_000u64 / self.current_ns_per_byte.max(1);
                let probe_threshold_bytes = (window_budget_bytes / 4).clamp(4 * 1024, 64 * 1024);
                let eff_floor_ns = self.effective_floor_ns();

                if self.window_bytes >= probe_threshold_bytes {
                    // Активный поток: плавный пробинг вверх (~10% за 300 мс) до eff_floor_ns.
                    let dec = (self.current_ns_per_byte / 10).max(2);
                    self.current_ns_per_byte = self
                        .current_ns_per_byte
                        .saturating_sub(dec)
                        .max(eff_floor_ns);
                } else if self.clean_windows >= 5 {
                    // Низкий трафик / простой (например, после TCP RTO или 5с JVB паузы): мягкий decay
                    // к безопасному стартовому темпу, чтобы пейсер не залипал на медленном темпе.
                    let decay_target = eff_floor_ns.max(self.initial_ns_per_byte);
                    if self.current_ns_per_byte > decay_target {
                        let dec = if elapsed >= Duration::from_secs(3) {
                            (self.current_ns_per_byte / 2).max(2)
                        } else {
                            (self.current_ns_per_byte / 16).max(2)
                        };
                        self.current_ns_per_byte = self
                            .current_ns_per_byte
                            .saturating_sub(dec)
                            .max(decay_target);
                    }
                }
            }
            self.window_bytes = 0;
            self.last_adjust_at = now;
        }

        self.current_ns_per_byte
    }

    #[inline]
    pub fn current_ns_per_byte(&self) -> u64 {
        self.current_ns_per_byte
    }
}

/// Лёгкий неблокирующий ограничитель темпа bulk-трафика для резервного `Colibri-WS/DC`
/// во время `video-rx-stall` или прогрева видеоканала.
/// Приоритетные пакеты (TCP ACK, DNS, управляющие кадры) всегда проходят без ограничений,
/// а bulk-трафик удерживается в безопасном коридоре (~2 Мбит/с с горизонтом 12 мс),
/// исключая многосекундную HOL-блокировку `video-rx-stall: false` и `bwe-report` в TCP-буфере WS.
#[derive(Debug, Clone)]
pub struct WsFallbackBulkLimiter {
    ns_per_byte: u64,
    max_burst_horizon: Duration,
    next_at: Instant,
}

impl WsFallbackBulkLimiter {
    pub fn new(ns_per_byte: u64, max_burst_horizon: Duration) -> Self {
        Self {
            ns_per_byte,
            max_burst_horizon,
            next_at: Instant::now(),
        }
    }

    /// Возвращает `true`, если bulk-пакет длиной `bytes` можно поставить в WS-батчер без раздувания буфера.
    #[inline]
    pub fn allow(&mut self, bytes: usize) -> bool {
        if self.ns_per_byte == 0 {
            return true;
        }
        let now = Instant::now();
        if self.next_at > now + self.max_burst_horizon {
            return false;
        }
        let start = self.next_at.max(now);
        self.next_at =
            start + Duration::from_nanos((bytes as u64).saturating_mul(self.ns_per_byte));
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn adaptive_pacer_respects_fixed_and_configured_floor() {
        let mut fixed = AdaptiveVideoPacer::with_mode(159, WrtcPacingMode::Fixed);
        assert_eq!(fixed.current_ns_per_byte(), 159);
        assert_eq!(
            fixed.update_and_get_ns_per_byte(10_000, true, true, Some(5_000_000), 10),
            159
        );

        let mut fast = AdaptiveVideoPacer::with_mode(50, WrtcPacingMode::Adaptive);
        assert_eq!(fast.min_ns_per_byte, 50);
        assert_eq!(fast.current_ns_per_byte(), 200);
        // Transient stall without tx_errors must not lock stall_ceiling_ns or drop below bwe_only_max_ns (800).
        let after_stall = fast.update_and_get_ns_per_byte(1200, true, false, Some(20_000_000), 0);
        assert!(after_stall <= 800 && after_stall >= 200);
        assert!(fast.stall_ceiling_ns.is_none());

        // Real socket tx_error sets stall_ceiling_ns and backs off harder.
        let after_err = fast.update_and_get_ns_per_byte(1200, false, false, Some(20_000_000), 1);
        assert!(after_err > after_stall);
        assert!(fast.stall_ceiling_ns.is_some());
    }
}
