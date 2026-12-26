use crate::boring_tls::{TlsClientConfig, TlsFingerprint, TlsFragConfig};
use crate::consts::{
    MAX_VIDEO_BATCH_BYTES, WRTC_BATCHER_MAX_BYTES, WRTC_BATCHER_MAX_DELAY_MS,
    WRTC_COLIBRI_WS_PING_INTERVAL_SECS, WRTC_COLIBRI_WS_READ_TIMEOUT_SECS,
    WRTC_DEFAULT_ASSUMED_BANDWIDTH_BPS, WRTC_DEFAULT_MAX_VIDEO_HEIGHT,
    WRTC_DOWNLINK_PACING_NS_PER_BYTE, WRTC_MIN_TUN_MTU, WRTC_PACING_HORIZON_NS,
    WRTC_TCP_PORT_HOP_ATTEMPTS, WRTC_TCP_PORT_HOP_TIMEOUT_MS, WRTC_UDP_ICE_SOCKET_COUNT,
    WRTC_UPLINK_BURST_MAX_PACKETS, WRTC_UPLINK_PACING_NS_PER_BYTE, WRTC_VIDEO_BATCH_MAX_PACKETS,
    WRTC_VIDEO_MTU_OVERHEAD,
};
use crate::padding_utils::PaddingSpec;
use crate::wrtc::colibri::{WrtcBweMode, WrtcPacingMode};
use serde::{Deserialize, Deserializer, Serialize};

fn default_tls_verify_peer() -> bool {
    true
}

fn default_verify_mtc_certs() -> bool {
    true
}

fn default_tls_frag_length() -> String {
    "10..20".to_string()
}

fn default_tls_frag_delay_ms() -> String {
    "0".to_string()
}

/// Политика гибридного (X25519 + ML-KEM-768) хендшейка ядра ANet.
///
/// - `auto` — клиент предлагает гибридный v1 и допускает fallback на legacy v0
///   для старых серверов; сервер принимает и v1, и legacy v0.
/// - `hybrid_only` — гибрид обязателен (защита от downgrade; несовместим со
///   старыми клиентами/серверами).
/// - `legacy_only` — принудительный legacy-хендшейк (аварийный откат).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum HandshakeMode {
    #[default]
    Auto,
    HybridOnly,
    LegacyOnly,
}

fn default_padding_step() -> String {
    "0".to_string()
}

/// Разбирает диапазон в стиле Xcore (`"10..20"`, `"10-20"`, `"16"`), возвращая `(min, max)`.
/// Некорректные или пустые значения откатываются к `(default_lo, default_hi)` с нижней границей `min_allowed`.
pub fn parse_range_pair(
    raw: &str,
    default_lo: u64,
    default_hi: u64,
    min_allowed: u64,
) -> (u64, u64) {
    let trimmed = raw.trim();
    let (def_lo, def_hi) = (
        default_lo.max(min_allowed),
        default_hi.max(default_lo).max(min_allowed),
    );
    if trimmed.is_empty() {
        return (def_lo, def_hi);
    }

    let parsed = if let Some((a, b)) = trimmed.split_once("..") {
        match (a.trim().parse::<u64>(), b.trim().parse::<u64>()) {
            (Ok(x), Ok(y)) => Some((x, y)),
            _ => None,
        }
    } else if let Some((a, b)) = trimmed.split_once('-') {
        match (a.trim().parse::<u64>(), b.trim().parse::<u64>()) {
            (Ok(x), Ok(y)) => Some((x, y)),
            _ => None,
        }
    } else if let Ok(v) = trimmed.parse::<u64>() {
        Some((v, v))
    } else {
        None
    };

    match parsed {
        Some((a, b)) => {
            let lo = a.min(b).max(min_allowed);
            let hi = a.max(b).max(lo);
            (lo, hi)
        }
        None => (def_lo, def_hi),
    }
}

fn deserialize_range_string<'de, D>(deserializer: D) -> Result<String, D::Error>
where
    D: Deserializer<'de>,
{
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum RangeOrInt {
        Str(String),
        Uint(u64),
        Int(i64),
    }
    match RangeOrInt::deserialize(deserializer)? {
        RangeOrInt::Str(s) => Ok(s),
        RangeOrInt::Uint(u) => Ok(u.to_string()),
        RangeOrInt::Int(i) => Ok(i.max(0).to_string()),
    }
}

fn deserialize_opt_range_string<'de, D>(deserializer: D) -> Result<Option<String>, D::Error>
where
    D: Deserializer<'de>,
{
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum OptRangeOrInt {
        Str(String),
        Uint(u64),
        Int(i64),
    }
    match Option::<OptRangeOrInt>::deserialize(deserializer)? {
        None => Ok(None),
        Some(OptRangeOrInt::Str(s)) => {
            let t = s.trim();
            if t.is_empty() {
                Ok(None)
            } else {
                Ok(Some(t.to_string()))
            }
        }
        Some(OptRangeOrInt::Uint(u)) => Ok(Some(u.to_string())),
        Some(OptRangeOrInt::Int(i)) => Ok(Some(i.max(0).to_string())),
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(default)]
pub struct StealthConfig {
    /// Диапазон задержки джиттера в наносекундах в формате `"X..Y"` или `"N"` (`"0"` — отключён).
    /// Поддерживает алиас `jitter`. Если задан — имеет приоритет над `min_jitter_ns` / `max_jitter_ns`.
    #[serde(
        default,
        alias = "jitter",
        deserialize_with = "deserialize_opt_range_string"
    )]
    pub jitter_ns: Option<String>,
    /// [Legacy] Минимальная задержка джиттера (наносекунды). Используйте `jitter_ns = "X..Y"`.
    pub min_jitter_ns: u64,
    /// [Legacy] Максимальная задержка джиттера (наносекунды). Используйте `jitter_ns = "X..Y"`.
    pub max_jitter_ns: u64,
    /// Паддинг пакетов в байтах (поддерживает алиас `padding`):
    /// - `"0"` / `0` — отключён;
    /// - `"X..Y"` (напр. `"0..96"`, `"16..64"`) — случайный анти-фингерпринт паддинг в диапазоне `[X..=Y]` Б;
    /// - `"N"` / `N` (напр. `"64"` / `64`) — классическое выравнивание длины до кратного `N` Б.
    #[serde(
        default = "default_padding_step",
        alias = "padding",
        deserialize_with = "deserialize_range_string"
    )]
    pub padding_step: String,

    /// Старая ASTP-фрагментация первого пакета рукопожатия (уровень L4 поверх UDP/TCP для QUIC и VNC).
    /// НЕ влияет на TLS ClientHello — для разрезки TLS рукопожатия используйте `tls_frag_enabled`.
    pub frag_enabled: bool,
    /// Минимальное число частей старой ASTP-фрагментации.
    pub frag_min_chunks: u8,
    /// Максимальное число частей старой ASTP-фрагментации.
    pub frag_max_chunks: u8,
    /// Диапазон числа частей старой ASTP-фрагментации в стиле Xcore (`"2..4"`).
    /// Если задан — имеет приоритет над `frag_min_chunks` / `frag_max_chunks`.
    #[serde(default, deserialize_with = "deserialize_opt_range_string")]
    pub frag_chunks: Option<String>,

    /// Включить L4 TCP-фрагментацию исходящего TLS `ClientHello` (`tlshello`) для обхода DPI/ТСПУ,
    /// режущего соединения по SNI или размеру первого TLS-рекорда (WSS, AHTTP, IMAPS, WRTC, TURNS).
    pub tls_frag_enabled: bool,
    /// Длина кусков TLS `ClientHello` в байтах в формате `"X..Y"` или `"N"` (по умолчанию `"10..20"`).
    #[serde(
        default = "default_tls_frag_length",
        deserialize_with = "deserialize_range_string"
    )]
    pub tls_frag_length: String,
    /// Межфрагментная пауза между кусками TLS `ClientHello` в миллисекундах (`"0"` или `"1..5"`).
    /// При `"0"` клиент всё равно сбрасывает и уступает управление планировщику, чтобы сегменты уходили раздельно.
    #[serde(
        default = "default_tls_frag_delay_ms",
        deserialize_with = "deserialize_range_string"
    )]
    pub tls_frag_delay_ms: String,

    /// Профиль TLS-отпечатка ClientHello и синхронизированных HTTP-заголовков:
    /// "auto" | "chrome" | "firefox" | "safari" | "randomized"
    pub tls_fingerprint: TlsFingerprint,

    /// Защита от активного спуфинга ТСПУ (MITM / подмены сертификата при TLS-рукопожатии).
    /// Строго опционально через конфиг, по умолчанию — включено (`true`).
    #[serde(default = "default_tls_verify_peer")]
    pub tls_verify_peer: bool,

    /// Включить верификацию Merkle Tree Certificates (MTC, `X509_V_FLAG_USE_MTC_DRAFT_PLANTS_07`)
    /// в BoringSSL X509StoreBuilder (по умолчанию — `true`).
    #[serde(default = "default_verify_mtc_certs")]
    pub verify_mtc_certs: bool,

    /// Опциональный SHA-256 пиннинг сертификата или публичного ключа (SPKI) сервера (Hex или Base64).
    pub tls_pin_sha256: Option<String>,

    /// Опциональный путь к PEM-файлу корневого/серверного сертификата или сам PEM-текст.
    pub tls_ca_cert: Option<String>,

    /// Политика хендшейка ядра ANet (`auto` по умолчанию, `hybrid_only`, `legacy_only`).
    #[serde(default)]
    pub handshake_mode: HandshakeMode,

    /// Опциональный PSK (строка, байты UTF-8), примешиваемый в HKDF гибридного
    /// хендшейка v1. Должен совпадать на клиенте и сервере.
    #[serde(default)]
    pub handshake_psk: Option<String>,
}

impl Default for StealthConfig {
    fn default() -> Self {
        Self {
            jitter_ns: None,
            min_jitter_ns: 0,
            max_jitter_ns: 0,
            padding_step: default_padding_step(),
            frag_enabled: false,
            frag_min_chunks: 2,
            frag_max_chunks: 3,
            frag_chunks: None,
            tls_frag_enabled: false,
            tls_frag_length: default_tls_frag_length(),
            tls_frag_delay_ms: default_tls_frag_delay_ms(),
            tls_fingerprint: TlsFingerprint::Auto,
            tls_verify_peer: true,
            verify_mtc_certs: true,
            tls_pin_sha256: None,
            tls_ca_cert: None,
            handshake_mode: HandshakeMode::Auto,
            handshake_psk: None,
        }
    }
}

impl StealthConfig {
    /// Возвращает эффективный диапазон джиттера `(min_ns, max_ns)`.
    /// Приоритет: `jitter_ns` (`"X..Y"` / `"N"`) -> устаревшие `min_jitter_ns` / `max_jitter_ns`.
    pub fn jitter_range_ns(&self) -> (u64, u64) {
        if let Some(ref raw) = self.jitter_ns {
            return parse_range_pair(raw, 0, 0, 0);
        }
        if self.max_jitter_ns > self.min_jitter_ns {
            (self.min_jitter_ns, self.max_jitter_ns)
        } else if self.max_jitter_ns > 0 {
            (self.max_jitter_ns, self.max_jitter_ns)
        } else {
            (0, 0)
        }
    }

    #[inline]
    pub fn is_jitter_enabled(&self) -> bool {
        self.jitter_range_ns().1 > 0
    }

    /// Возвращает разобранную спецификацию паддинга (`Disabled` | `Step(N)` | `Range { min, max }`).
    #[inline]
    pub fn padding_spec(&self) -> PaddingSpec {
        PaddingSpec::parse(&self.padding_step)
    }

    pub fn to_tls_frag_config(&self) -> TlsFragConfig {
        let (min_len, max_len) = parse_range_pair(&self.tls_frag_length, 10, 20, 1);
        let (min_delay_ms, max_delay_ms) = parse_range_pair(&self.tls_frag_delay_ms, 0, 0, 0);
        TlsFragConfig {
            enabled: self.tls_frag_enabled,
            min_len: min_len as usize,
            max_len: max_len as usize,
            min_delay_ms,
            max_delay_ms,
        }
    }

    pub fn to_tls_client_config(&self) -> TlsClientConfig {
        TlsClientConfig {
            fingerprint: self.tls_fingerprint,
            random_seed: rand::random(),
            verify_peer: self.tls_verify_peer,
            verify_mtc_certs: self.verify_mtc_certs,
            pin_sha256: self.tls_pin_sha256.clone(),
            ca_cert: self.tls_ca_cert.clone(),
            tls_frag: self.to_tls_frag_config(),
        }
    }
}

/// Тонкие настройки транспорта WebRTC (секции `[wrtc]` в `client.toml` и `server.toml`).
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(default)]
pub struct WrtcConfig {
    /// Таймаут установки TCP/TLS-соединения к HTTP API ВКС-провайдера (в секундах).
    pub http_connect_timeout_secs: u64,
    /// Общий таймаут выполнения HTTP-запросов авторизации и резолва комнаты (в секундах).
    pub http_request_timeout_secs: u64,
    /// Таймаут подключения и MUC-хендшейка сигналинга XMPP WebSocket (в секундах).
    pub xmpp_handshake_timeout_secs: u64,
    /// Таймаут отправки одного фрейма в WebSocket для Colibri-WS и XMPP-WS (в секундах).
    pub ws_write_timeout_secs: u64,
    /// Таймаут установки параллельного канала Colibri WebSocket до медиасервера JVB (в секундах).
    pub colibri_ws_connect_timeout_secs: u64,
    /// Таймаут чтения входящих кадров из Colibri WebSocket до его фонового переподключения (в секундах, по умолчанию 25 с).
    pub colibri_ws_read_timeout_secs: u64,

    /// Количество быстрых попыток смены эфемерного исходного TCP-порта (`src_port`) при обходе L4 ECMP / LAG фильтрации.
    pub tcp_port_hop_attempts: usize,
    /// Таймаут одной попытки `TcpStream::connect` при быстром переборе эфемерных TCP-портов (в миллисекундах).
    pub tcp_port_hop_timeout_ms: u64,
    /// Количество параллельных локальных UDP-сокетов (`0.0.0.0:0`) для сбора множественных ICE `host` кандидатов.
    pub udp_ice_socket_count: usize,

    /// Размер системных буферов приёма и отправки (`SO_RCVBUF` / `SO_SNDBUF`) UDP-сокета WebRTC (в байтах).
    pub udp_socket_buffer_size: usize,
    /// Количество потоков выделенного реактора обработки пакетов `webrtc-rs`.
    pub reactor_pool_size: usize,

    /// Таймаут перехода ICE-агента в состояние `Disconnected` при отсутствии пакетов (в миллисекундах).
    pub ice_disconnected_timeout_ms: u64,
    /// Таймаут окончательного разрыва ICE-соединения `Failed` (в миллисекундах).
    pub ice_failed_timeout_ms: u64,
    /// Интервал отправки STUN Consent Freshness / ICE keepalive запросов (в миллисекундах).
    pub ice_keepalive_interval_ms: u64,
    /// Максимальный интервал проактивного обновления TURN-аллокации и учётных данных (Refresh) (в секундах).
    pub turn_refresh_interval_secs: u64,
    /// Разрешить использование TURN и TURNS (`turns_proxy`) релеев для `PeerConnection` к медиасерверу JVB.
    /// При `false` для связи с JVB используются только прямые UDP кандидаты (`host` + STUN `srflx`),
    /// что исключает двойной релей через TURN/TCP-прокси и таймауты `TURN transaction timed out` при работе через WARP.
    pub jvb_use_turn: bool,
    /// Режим приоритета `TURNS Proxy` (TLS 1.3 поверх TCP:443, RFC 5766) для условий «БС» / жесткого бана UDP.
    /// При `true` автоматически поднимает локальный прокси TURNS TCP:443 в приоритетном `Tier 2` (вместо заслона `Tier 0: STUN`).
    pub turns_proxy_priority: bool,

    /// Максимальный размер буфера приёма SCTP DataChannel (в байтах).
    pub sctp_max_receive_buffer_size: u32,
    /// MTU для SCTP-фреймов внутри DTLS (в байтах).
    pub sctp_mtu: u32,
    /// Максимальный размер буфера приёма входящих UDP/RTP-пакетов в движке WebRTC (в байтах).
    pub receive_mtu: usize,

    /// Суммарный сетевой оверхед инкапсуляции `media_video` (IPv4 + UDP + SRTP + RTP + VP8 + Tag + ASTP, в байтах),
    /// вычитаемый из MTU сервера для предотвращения фрагментации и дропов на пограничных каналах.
    pub video_mtu_overhead: u16,
    /// Минимально допустимый MTU TUN-интерфейса после вычета `video_mtu_overhead` (в байтах).
    pub min_tun_mtu: u16,
    /// Верхний предел размера полезной нагрузки микро-батча для одного VP8 RTP кадра (в байтах).
    pub max_video_batch_bytes: usize,
    /// Максимальное количество IP-пакетов, склеиваемых в один VP8 RTP микро-батч (`1` отключает склейку).
    pub video_batch_max_packets: usize,
    /// Максимальное число пакетов, вычитываемых из TUN за один цикл отправки.
    pub uplink_burst_max_packets: usize,
    /// Максимальный размер пачки пакетов (в байтах) для `PacketBatcher` (Colibri-WS / DataChannel).
    pub ws_batcher_max_bytes: usize,
    /// Максимальная задержка накопления пачки (в миллисекундах) для `PacketBatcher`.
    pub ws_batcher_max_delay_ms: u64,
    /// Интервал отправки фоновых пустых ключевых кадров VP8 во время простоя туннеля (в миллисекундах).
    pub video_keepalive_interval_ms: u64,
    /// Глобальная политика RTCP / BWE для WebRTC (`"twcc" | "rtcp_only" | "off"`).
    /// По умолчанию `"twcc"` (двусторонний `transport-cc` + RTCP SR/RR — предотвращает просадки JVB BWE до 30 кбит/с и 5-секундные стопы).
    /// Может переопределяться индивидуально для каждого узла через `wrtc_bwe`.
    pub bwe_mode: WrtcBweMode,
    /// Значение `assumedBandwidthBps` в `ReceiverVideoConstraints` (бит/с).
    /// По умолчанию `100_000_000` (100 Мбит/с) для активного видеопотока (`lastN != 0`);
    /// задайте `0`, чтобы отключить отправку этого поля.
    pub video_assumed_bandwidth_bps: Option<i64>,
    /// Максимальная высота видео `maxHeight` в `ReceiverVideoConstraints` (по умолчанию `1080`).
    /// Влияет только на лимит принимаемого разрешения, запрашиваемый у JVB (можно поднять до `2160` под старый 4K-профиль).
    /// НЕ меняет заголовок VP8-кадров (`1920x1080`) и само по себе не увеличивает BWE/лимит полосы на JVB.
    pub video_max_height: u32,
    /// Режим работы видео-пейсера `media_video`: `"adaptive"` (по умолчанию) или `"fixed"` (чистый EDT без автоотката).
    pub pacing_mode: WrtcPacingMode,
    /// Пейсинг EDT micro-pacer на Downlink сервером (нc/байт; `80` = 100 Мбит/с, `0` — отключить pacing).
    pub downlink_pacing_ns_per_byte: u64,
    /// Пейсинг EDT micro-pacer на Uplink клиентом (нc/байт; `90` ≈ 89 Мбит/с, `0` — отключить pacing).
    pub uplink_pacing_ns_per_byte: u64,
    /// Горизонт накопления EDT micro-pacer в наносекундах (по умолчанию `1_500_000`, т.е. 1.5 мс).
    pub pacing_horizon_ns: u64,

    /// Время нахождения PeerConnection в состоянии `Disconnected` (в секундах),
    /// после которого сторожевой таймер принудительно пересоздаёт сессию.
    pub watchdog_disconnected_timeout_secs: u64,
    /// Льготный период на старте сессии (в секундах) для открытия хотя бы одного сигнального канала (DataChannel или Colibri-WS).
    pub watchdog_channel_grace_secs: u64,
    /// Таймаут корректного закрытия `PeerConnection` при завершении сессии (в секундах).
    pub peer_close_timeout_secs: u64,

    /// Интервал отправки внутритуннельных `anet_ping` сообщений от клиента к серверу (в секундах).
    pub tunnel_ping_interval_secs: u64,
    /// Таймаут ожидания `anet_pong` от сервера до разрыва и переподключения клиента (в секундах).
    pub tunnel_ping_timeout_secs: u64,
    /// Время ожидания клиентов в пустой комнате ВКС на сервере до плановой ротации сессии (в секундах).
    pub server_idle_room_rotation_secs: u64,

    /// Тип ключа DTLS-сертификата WebRTC (`"ecdsa_p256"` по умолчанию под Chrome, `"ecdsa_p384"`, `"ed25519"`, или `"default"` от библиотеки rtc).
    pub dtls_cert_key_type: String,
    /// Common Name (CN) DTLS-сертификата WebRTC (по умолчанию `"WebRTC"`, без DNS SAN).
    pub dtls_cert_common_name: String,
    /// Срок действия DTLS-сертификата WebRTC в днях (по умолчанию 30 дней, как в Chrome `generateCertificate`).
    pub dtls_cert_lifetime_days: u64,
    /// Включать ли RTCP Sender/Receiver Reports в режиме `WrtcMode::Ws` (`false` убирает 1.000s RTCP-бёрст в WS-режиме).
    pub rtcp_in_ws_mode: bool,
    /// RFC 3550 случайный джиттер интервалов RTCP SR/RR отчётов в процентах (`0..=50`, по умолчанию `50` -> `[0.5*T, 1.5*T]`).
    pub rtcp_report_jitter_percent: u8,
    /// Интервал keepalive WebSocket Ping на канале Colibri-WS (в секундах, по умолчанию 10).
    pub colibri_ws_ping_interval_secs: u64,
    /// Случайный джиттер таймеров WebSocket Ping (Colibri-WS и XMPP-WS) в процентах (`0..=50`, по умолчанию `25`).
    pub ws_ping_jitter_percent: u8,
    /// Случайный джиттер интервала `video_keepalive_interval_ms` в процентах (`0..=50`, по умолчанию `25`).
    pub video_keepalive_jitter_percent: u8,
    /// Случайный джиттер серверной ротации пустой комнаты `server_idle_room_rotation_secs` в процентах (`0..=50`, по умолчанию `30`).
    pub idle_room_rotation_jitter_percent: u8,
    /// Передавать ли ALPN `stun.turn` (RFC 7443) при TLS 1.3 хендшейке в `turns_proxy` (`false` — без ALPN под браузер).
    pub turns_alpn: bool,
    /// Ленивый запуск локального UDP<->TURNS прокси (`true` — поднимать `turns_proxy` только при переходе к эшелону с `turns:`/`stuns:`).
    pub turns_lazy_proxy: bool,
}

impl Default for WrtcConfig {
    fn default() -> Self {
        Self {
            http_connect_timeout_secs: 10,
            http_request_timeout_secs: 15,
            xmpp_handshake_timeout_secs: 15,
            ws_write_timeout_secs: 15,
            colibri_ws_connect_timeout_secs: 10,
            colibri_ws_read_timeout_secs: WRTC_COLIBRI_WS_READ_TIMEOUT_SECS,
            tcp_port_hop_attempts: WRTC_TCP_PORT_HOP_ATTEMPTS,
            tcp_port_hop_timeout_ms: WRTC_TCP_PORT_HOP_TIMEOUT_MS,
            udp_ice_socket_count: WRTC_UDP_ICE_SOCKET_COUNT,
            udp_socket_buffer_size: 8 * 1024 * 1024,
            reactor_pool_size: 4,
            ice_disconnected_timeout_ms: 10_000,
            ice_failed_timeout_ms: 25_000,
            ice_keepalive_interval_ms: 2_000,
            turn_refresh_interval_secs: 90,
            jvb_use_turn: false,
            turns_proxy_priority: false,
            sctp_max_receive_buffer_size: 8 * 1024 * 1024,
            sctp_mtu: 1200,
            receive_mtu: 1600,
            video_mtu_overhead: WRTC_VIDEO_MTU_OVERHEAD,
            min_tun_mtu: WRTC_MIN_TUN_MTU as u16,
            max_video_batch_bytes: MAX_VIDEO_BATCH_BYTES,
            video_batch_max_packets: WRTC_VIDEO_BATCH_MAX_PACKETS,
            uplink_burst_max_packets: WRTC_UPLINK_BURST_MAX_PACKETS,
            ws_batcher_max_bytes: WRTC_BATCHER_MAX_BYTES,
            ws_batcher_max_delay_ms: WRTC_BATCHER_MAX_DELAY_MS,
            video_keepalive_interval_ms: 1000,
            bwe_mode: WrtcBweMode::Twcc,
            video_assumed_bandwidth_bps: Some(WRTC_DEFAULT_ASSUMED_BANDWIDTH_BPS),
            video_max_height: WRTC_DEFAULT_MAX_VIDEO_HEIGHT,
            pacing_mode: WrtcPacingMode::Adaptive,
            downlink_pacing_ns_per_byte: WRTC_DOWNLINK_PACING_NS_PER_BYTE,
            uplink_pacing_ns_per_byte: WRTC_UPLINK_PACING_NS_PER_BYTE,
            pacing_horizon_ns: WRTC_PACING_HORIZON_NS,
            watchdog_disconnected_timeout_secs: 8,
            watchdog_channel_grace_secs: 12,
            peer_close_timeout_secs: 3,
            tunnel_ping_interval_secs: 15,
            tunnel_ping_timeout_secs: 45,
            server_idle_room_rotation_secs: 1800,
            dtls_cert_key_type: "ecdsa_p256".to_string(),
            dtls_cert_common_name: "WebRTC".to_string(),
            dtls_cert_lifetime_days: 30,
            rtcp_in_ws_mode: false,
            rtcp_report_jitter_percent: 50,
            colibri_ws_ping_interval_secs: WRTC_COLIBRI_WS_PING_INTERVAL_SECS,
            ws_ping_jitter_percent: 25,
            video_keepalive_jitter_percent: 25,
            idle_room_rotation_jitter_percent: 30,
            turns_alpn: false,
            turns_lazy_proxy: true,
        }
    }
}

/// Настройки фоновой диагностики сетевой связности и индикатора пульса (секция `[connectivity]`).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(default)]
pub struct ConnectivityConfig {
    /// Включить фоновый мониторинг состояния сети и контрольных точек (`true` / `false`).
    pub enabled: bool,

    /// Интервал отправки внутритуннельных ICMP-пингов для замера RTT при активном VPN (в секундах, рекомендуется 1–2 с).
    pub ping_interval_secs: u64,

    /// Интервал опроса глобальных и локальных контрольных точек для диагностики маршрутов (в секундах, рекомендуется 2–6 с).
    #[serde(alias = "interval_secs")]
    pub probe_interval_secs: u64,

    /// Таймаут ожидания ответа от одной контрольной точки (в миллисекундах).
    pub timeout_ms: u64,

    /// Глобальные контрольные точки для проверки доступности внешних международных маршрутов.
    pub global_targets: Vec<String>,

    /// Локальные контрольные точки для определения режима ограниченной внутренней связности.
    pub domestic_targets: Vec<String>,
}

impl Default for ConnectivityConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            ping_interval_secs: 2,
            probe_interval_secs: 4,
            timeout_ms: 2500,
            global_targets: vec![
                "https://www.google.com/generate_204".to_string(),
                "https://connectivitycheck.gstatic.com/generate_204".to_string(),
                "https://store.steampowered.com/favicon.ico".to_string(),
            ],
            domestic_targets: vec![
                "https://ya.ru".to_string(),
                "https://vk.com".to_string(),
                "https://dzen.ru".to_string(),
            ],
        }
    }
}

impl ConnectivityConfig {
    /// Извлекает `ConnectivityConfig` из произвольной строки TOML.
    /// Поддерживает как штатную секцию `[connectivity]`, так и резервный поиск `global_targets` / `domestic_targets`,
    /// если они случайно оказались в корне, в `[main]`, `[wrtc]`, `[routing]` или после `[[servers]]`.
    pub fn from_toml_str(raw_toml: &str) -> Self {
        let mut cfg = Self::default();
        cfg.apply_toml_fallbacks(raw_toml);
        cfg
    }

    pub fn apply_toml_fallbacks(&mut self, raw_toml: &str) {
        let Ok(root_val) = toml::from_str::<toml::Value>(raw_toml) else {
            return;
        };
        let Some(root_table) = root_val.as_table() else {
            return;
        };

        let mut has_explicit_global = false;
        let mut has_explicit_domestic = false;

        if let Some(conn_val) = root_table.get("connectivity") {
            if let Some(conn_table) = conn_val.as_table() {
                has_explicit_global = conn_table.contains_key("global_targets");
                has_explicit_domestic = conn_table.contains_key("domestic_targets");
            }
            if let Ok(parsed) = conn_val.clone().try_into::<ConnectivityConfig>() {
                *self = parsed;
            }
        }

        if !has_explicit_global {
            if let Some(targets) = find_string_array_in_toml(root_table, "global_targets") {
                if !targets.is_empty() {
                    self.global_targets = targets;
                }
            }
        }

        if !has_explicit_domestic {
            if let Some(targets) = find_string_array_in_toml(root_table, "domestic_targets") {
                if !targets.is_empty() {
                    self.domestic_targets = targets;
                }
            }
        }
    }
}

fn extract_non_empty_string_vec(val: &toml::Value) -> Option<Vec<String>> {
    let arr = val.as_array()?;
    let vec: Vec<String> = arr
        .iter()
        .filter_map(|v| v.as_str().map(str::trim))
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
        .collect();
    if vec.is_empty() { None } else { Some(vec) }
}

fn find_string_array_in_toml(
    root: &toml::map::Map<String, toml::Value>,
    key: &str,
) -> Option<Vec<String>> {
    if let Some(v) = root.get(key).and_then(extract_non_empty_string_vec) {
        return Some(v);
    }
    for (section_name, section_val) in root {
        if section_name == "connectivity" {
            continue;
        }
        if let Some(table) = section_val.as_table() {
            if let Some(v) = table.get(key).and_then(extract_non_empty_string_vec) {
                return Some(v);
            }
        } else if let Some(arr) = section_val.as_array() {
            for item in arr.iter().rev() {
                if let Some(table) = item.as_table() {
                    if let Some(v) = table.get(key).and_then(extract_non_empty_string_vec) {
                        return Some(v);
                    }
                }
            }
        }
    }
    None
}

/// Пользовательское описание или переопределение браузерного профиля (`[[browser_profiles]]` в `client.toml` и `server.toml`).
/// Позволяет переопределять параметры встроенных профилей (`Chrome`, `Firefox`, `Safari`) без пересборки бинарника.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(default)]
pub struct BrowserProfileConfig {
    /// Имя профиля ("Chrome", "Firefox", "Safari"). Сопоставляется без учёта регистра.
    pub name: String,
    /// Список шифров TLS 1.2 в формате BoringSSL (`SSL_CTX_set_cipher_list`).
    pub cipher_list: Option<String>,
    /// Список эллиптических кривых / групп (`SSL_CTX_set1_curves_list`).
    pub curves: Option<String>,
    /// Список алгоритмов подписи (`SSL_CTX_set1_sigalgs_list`).
    pub sigalgs: Option<String>,
    /// Включить TLS GREASE (`SSL_CTX_set_grease_enabled`).
    pub grease: Option<bool>,
    /// Включить случайную перестановку расширений ClientHello (`SSL_CTX_set_permute_extensions`).
    pub permute_extensions: Option<bool>,
    /// Включить поддержку TLS Session Ticket (`false` выставляет `SslOptions::NO_TICKET`).
    pub session_ticket: Option<bool>,
    /// Включить расширение `status_request` / OCSP Stapling (`0x0005`).
    pub ocsp_stapling: Option<bool>,
    /// Включить расширение `signed_certificate_timestamp` / SCT (`0x0012`).
    pub signed_cert_timestamps: Option<bool>,
    /// Флаг ECH GREASE (`0xfe0d`) в профиле браузера.
    pub ech_grease: Option<bool>,
    /// Флаг ALPS для `h2` (`0x4469`) в профиле браузера.
    pub alps_h2: Option<bool>,
    /// Список алгоритмов сжатия сертификатов (`0x001b`, например `["brotli"]` или `["zlib", "brotli"]`).
    pub cert_compression: Vec<String>,
    /// Пул строк `User-Agent`, из которых случайно выбирается одна на сессию.
    pub user_agents: Vec<String>,
    /// Дополнительные или переопределяемые HTTP-заголовки в формате `"Header-Name: Value"`.
    pub headers: Vec<String>,
    /// Порядок заголовков при формировании HTTP/1.1 WebSocket Upgrade запроса.
    pub ws_headers_order: Vec<String>,
    /// Начальный размер окна потока HTTP/2 (`SETTINGS_INITIAL_WINDOW_SIZE`).
    pub h2_initial_stream_window_size: Option<u32>,
    /// Начальный размер окна соединения HTTP/2 (`WINDOW_UPDATE`).
    pub h2_initial_connection_window_size: Option<u32>,
    /// Максимальный размер списка заголовков HTTP/2 (`SETTINGS_MAX_HEADER_LIST_SIZE`, id 6).
    /// `Some(0)` в конфиге означает не отправлять параметр (как Firefox 162).
    pub h2_max_header_list_size: Option<u32>,
    /// Отправлять ли устаревший заголовок `Pragma: no-cache` в Fetch/XHR запросах (`AHTTP`, по умолчанию `false`).
    pub send_pragma_no_cache: Option<bool>,
    /// Переопределение заголовка `Priority` (RFC 9218) в HTTP-запросах (`"none"`/`""` отключает его,
    /// например для Firefox `?fetch=no-priority`). Фиксированное значение; при непустом
    /// `priority_variants` игнорируется.
    pub priority_header: Option<String>,
    /// Набор вариантов заголовка `Priority` для случайного выбора на каждый HTTP-запрос.
    /// Для Chrome по умолчанию — реальные варианты Chrome 159 (`CHROME_PRIORITY_VARIANTS`),
    /// для Firefox — наблюдавшиеся варианты Firefox 162 (`FIREFOX_PRIORITY_VARIANTS`).
    pub priority_variants: Vec<String>,
    /// Включить расширение `TLSEXT_TYPE_trust_anchors` (`0xca34`) в ClientHello.
    pub trust_anchors: Option<bool>,
    /// Список Trust Anchor ID для `0xca34` (dotted relative OID `"44947.1"` или hex `"hex:82d53301"` / `"0x..."`).
    /// При `trust_anchors = true` и пустом списке отправляется пустой `0xca34` (retry-flow signaling).
    pub trust_anchor_ids: Vec<String>,
    /// Размер динамической таблицы HPACK (`SETTINGS_HEADER_TABLE_SIZE`, id 1; `0` не отправляет параметр).
    pub h2_header_table_size: Option<u32>,
    /// Максимальный размер HTTP/2 DATA-фрейма (`SETTINGS_MAX_FRAME_SIZE`, id 5; `0` или `None` опускает параметр).
    pub h2_max_frame_size: Option<u32>,
    /// Максимальное число одновременных HTTP/2 потоков (`SETTINGS_MAX_CONCURRENT_STREAMS`, id 3; `0` не отправляет параметр).
    pub h2_max_concurrent_streams: Option<u32>,
    /// Порядок HTTP/2 псевдозаголовков (`"m,a,s,p"`, `"m,p,a,s"`, `"m,s,p,a"`, `"m,s,a,p"`).
    pub h2_pseudo_headers_order: Option<String>,
    /// Порядок обычных HTTP/2 заголовков при HPACK-кодировании (`["sec-ch-ua", "user-agent", ...]`).
    pub h2_headers_order: Vec<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_range_pair_supports_xcore_syntax() {
        assert_eq!(parse_range_pair("10..20", 8, 16, 1), (10, 20));
        assert_eq!(parse_range_pair(" 20 .. 10 ", 8, 16, 1), (10, 20));
        assert_eq!(parse_range_pair("5-15", 8, 16, 1), (5, 15));
        assert_eq!(parse_range_pair("16", 8, 16, 1), (16, 16));
        assert_eq!(parse_range_pair("0", 10, 20, 1), (1, 1));
        assert_eq!(parse_range_pair("", 10, 20, 1), (10, 20));
        assert_eq!(parse_range_pair("bad", 10, 20, 1), (10, 20));
    }

    #[test]
    fn stealth_config_deserializes_tlshello_and_astp_ranges() {
        let raw = r#"
            frag_enabled = true
            frag_chunks = "3..6"
            tls_frag_enabled = true
            tls_frag_length = "12..24"
            tls_frag_delay_ms = "1..3"
        "#;
        let cfg: StealthConfig = toml::from_str(raw).unwrap();
        assert!(cfg.frag_enabled);
        assert_eq!(cfg.frag_chunks.as_deref(), Some("3..6"));
        assert!(cfg.tls_frag_enabled);
        let tls_frag = cfg.to_tls_frag_config();
        assert!(tls_frag.enabled);
        assert_eq!(tls_frag.min_len, 12);
        assert_eq!(tls_frag.max_len, 24);
        assert_eq!(tls_frag.min_delay_ms, 1);
        assert_eq!(tls_frag.max_delay_ms, 3);
    }

    #[test]
    fn stealth_config_supports_modern_and_legacy_jitter_and_padding() {
        let modern: StealthConfig = toml::from_str(
            r#"
                jitter_ns = "1000000..5000000"
                padding_step = "0..96"
            "#,
        )
        .unwrap();
        assert_eq!(modern.jitter_range_ns(), (1_000_000, 5_000_000));
        assert!(modern.is_jitter_enabled());
        assert_eq!(
            modern.padding_spec(),
            PaddingSpec::Range { min: 0, max: 96 }
        );

        let aliases: StealthConfig = toml::from_str(
            r#"
                jitter = "0"
                padding = "16..64"
            "#,
        )
        .unwrap();
        assert_eq!(aliases.jitter_range_ns(), (0, 0));
        assert!(!aliases.is_jitter_enabled());
        assert_eq!(
            aliases.padding_spec(),
            PaddingSpec::Range { min: 16, max: 64 }
        );

        let legacy: StealthConfig = toml::from_str(
            r#"
                min_jitter_ns = 500000
                max_jitter_ns = 2500000
                padding_step = 64
            "#,
        )
        .unwrap();
        assert_eq!(legacy.jitter_range_ns(), (500_000, 2_500_000));
        assert_eq!(legacy.padding_spec(), PaddingSpec::Step(64));

        let disabled: StealthConfig = toml::from_str(
            r#"
                min_jitter_ns = 0
                max_jitter_ns = 0
                padding_step = 0
            "#,
        )
        .unwrap();
        assert_eq!(disabled.jitter_range_ns(), (0, 0));
        assert!(!disabled.is_jitter_enabled());
        assert_eq!(disabled.padding_spec(), PaddingSpec::Disabled);
    }

    #[test]
    fn wrtc_and_browser_profile_wave1_defaults_and_overrides() {
        let def_wrtc = WrtcConfig::default();
        assert_eq!(def_wrtc.dtls_cert_key_type, "ecdsa_p256");
        assert_eq!(def_wrtc.dtls_cert_common_name, "WebRTC");
        assert_eq!(def_wrtc.dtls_cert_lifetime_days, 30);
        assert!(!def_wrtc.rtcp_in_ws_mode);
        assert_eq!(def_wrtc.rtcp_report_jitter_percent, 50);
        assert_eq!(def_wrtc.colibri_ws_ping_interval_secs, WRTC_COLIBRI_WS_PING_INTERVAL_SECS);
        assert_eq!(def_wrtc.ws_ping_jitter_percent, 25);
        assert_eq!(def_wrtc.video_keepalive_jitter_percent, 25);
        assert_eq!(def_wrtc.idle_room_rotation_jitter_percent, 30);
        assert!(!def_wrtc.turns_alpn);
        assert!(def_wrtc.turns_lazy_proxy);
        assert_eq!(def_wrtc.video_max_height, WRTC_DEFAULT_MAX_VIDEO_HEIGHT);
        assert_eq!(def_wrtc.pacing_mode, WrtcPacingMode::Adaptive);

        let custom_wrtc: WrtcConfig = toml::from_str(
            r#"
                dtls_cert_key_type = "ecdsa_p384"
                dtls_cert_common_name = "MediaPeer"
                dtls_cert_lifetime_days = 14
                rtcp_in_ws_mode = true
                rtcp_report_jitter_percent = 35
                colibri_ws_ping_interval_secs = 14
                ws_ping_jitter_percent = 15
                video_keepalive_jitter_percent = 10
                idle_room_rotation_jitter_percent = 20
                turns_alpn = true
                turns_lazy_proxy = false
                video_max_height = 2160
                pacing_mode = "fixed"
            "#,
        )
        .unwrap();
        assert_eq!(custom_wrtc.dtls_cert_key_type, "ecdsa_p384");
        assert_eq!(custom_wrtc.dtls_cert_common_name, "MediaPeer");
        assert_eq!(custom_wrtc.dtls_cert_lifetime_days, 14);
        assert!(custom_wrtc.rtcp_in_ws_mode);
        assert_eq!(custom_wrtc.rtcp_report_jitter_percent, 35);
        assert_eq!(custom_wrtc.colibri_ws_ping_interval_secs, 14);
        assert_eq!(custom_wrtc.ws_ping_jitter_percent, 15);
        assert_eq!(custom_wrtc.video_keepalive_jitter_percent, 10);
        assert_eq!(custom_wrtc.idle_room_rotation_jitter_percent, 20);
        assert!(custom_wrtc.turns_alpn);
        assert!(!custom_wrtc.turns_lazy_proxy);
        assert_eq!(custom_wrtc.video_max_height, 2160);
        assert_eq!(custom_wrtc.pacing_mode, WrtcPacingMode::Fixed);

        let bp: BrowserProfileConfig = toml::from_str(
            r#"
                name = "Chrome"
                send_pragma_no_cache = true
                priority_header = "u=0, i"
                priority_variants = ["u=1, i", "u=0, i"]
            "#,
        )
        .unwrap();
        assert_eq!(bp.send_pragma_no_cache, Some(true));
        assert_eq!(bp.priority_header.as_deref(), Some("u=0, i"));
        assert_eq!(bp.priority_variants, vec!["u=1, i", "u=0, i"]);

        let def_stealth: StealthConfig = toml::from_str("").unwrap();
        assert!(def_stealth.verify_mtc_certs);
        let no_mtc_stealth: StealthConfig = toml::from_str("verify_mtc_certs = false").unwrap();
        assert!(!no_mtc_stealth.verify_mtc_certs);
        assert!(!no_mtc_stealth.to_tls_client_config().verify_mtc_certs);

        let bp_h2: BrowserProfileConfig = toml::from_str(
            r#"
                name = "Firefox"
                trust_anchors = true
                trust_anchor_ids = ["44947.1", "hex:82d53301"]
                h2_header_table_size = 65536
                h2_max_frame_size = 0
                h2_max_concurrent_streams = 100
                h2_pseudo_headers_order = "m,p,a,s"
                h2_headers_order = ["user-agent", "accept", "cookie"]
            "#,
        )
        .unwrap();
        assert_eq!(bp_h2.trust_anchors, Some(true));
        assert_eq!(bp_h2.trust_anchor_ids, vec!["44947.1", "hex:82d53301"]);
        assert_eq!(bp_h2.h2_header_table_size, Some(65536));
        assert_eq!(bp_h2.h2_max_frame_size, Some(0));
        assert_eq!(bp_h2.h2_max_concurrent_streams, Some(100));
        assert_eq!(bp_h2.h2_pseudo_headers_order.as_deref(), Some("m,p,a,s"));
        assert_eq!(bp_h2.h2_headers_order, vec!["user-agent", "accept", "cookie"]);
    }
}
