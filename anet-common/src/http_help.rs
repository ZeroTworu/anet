use crate::boring_tls::{
    browser_profiles_generation, build_ssl_connector_with_config, connect_h2_ws_tls_with_config,
    connect_ws_tls_with_config, effective_client_key_shares, effective_tls_profile_extensions,
    get_browser_profile_override, get_default_tls_config, TlsClientConfig, TlsFingerprint,
};
use std::collections::HashMap;
use std::sync::{LazyLock, RwLock};
use http::{HeaderMap, HeaderName, HeaderValue, Request};
use rand::seq::IndexedRandom;
use rand::RngExt;
use reqwest::cookie::CookieStore;
use std::net::{IpAddr, SocketAddr};
use std::str::FromStr;
use std::sync::Arc;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;

/// Профиль браузера, жёстко синхронизирующий L7 (HTTP/1.1, HTTP/2 SETTINGS, WebSocket заголовки, сессионный Cookie Jar)
/// и L4 (TLS-отпечаток BoringSSL ClientHello и защиту от активного спуфинга ТСПУ).
#[derive(Debug, Clone)]
pub struct BrowserProfile {
    pub user_agent: String,
    pub sec_ch_ua: Option<String>,
    pub sec_ch_ua_mobile: String,
    pub sec_ch_ua_platform: String,
    pub accept_language: String,
    pub accept_encoding: String,
    pub custom_headers: Vec<(String, String)>,
    pub send_pragma_no_cache: bool,
    pub priority_header: Option<String>,
    /// Варианты заголовка RFC 9218 `Priority` для случайного выбора на каждый HTTP-запрос.
    /// Если список непуст, используется он (а `priority_header` игнорируется).
    pub priority_variants: Vec<String>,
    pub ws_headers_order: Vec<String>,
    pub h2_initial_stream_window_size: u32,
    pub h2_initial_connection_window_size: u32,
    /// `None` означает не отправлять `SETTINGS_MAX_HEADER_LIST_SIZE` (id 6), как Firefox 162.
    pub h2_max_header_list_size: Option<u32>,
    pub h2_header_table_size: Option<u32>,
    pub h2_max_frame_size: Option<u32>,
    pub h2_max_concurrent_streams: Option<u32>,
    pub h2_pseudo_order: h2::ext::PseudoHeaderOrder,
    pub h2_headers_order: Option<h2::ext::HeaderOrder>,
    pub h2_decoy_headers_order: Option<h2::ext::HeaderOrder>,
    pub h2_ws_headers_order: Option<h2::ext::HeaderOrder>,
    pub tls_config: TlsClientConfig,
    /// Общее сессионное хранилище Cookie (`Set-Cookie` из HTTP-запросов автоматически передаются в WebSocket Upgrade).
    pub cookie_jar: Arc<reqwest::cookie::Jar>,
}

/// Наблюдавшиеся в ClientHello/HEADERS Chrome 159 значения заголовка RFC 9218 `Priority`
/// (`u=1, i` для API/fetch, `u=0, i` для навигации и остальные варианты из живого захвата).
pub const CHROME_PRIORITY_VARIANTS: &[&str] = &[
    "u=1, i",
    "u=1",
    "u=0, i",
    "u=0",
    "i",
    "u=2",
    "u=4",
    "u=4, i",
];

/// Наблюдавшиеся в живом захвате Firefox 162 значения заголовка RFC 9218 `Priority`.
/// Firefox отправляет один из них на HTTP-запрос; для `?fetch=no-priority` заголовок отсутствует.
pub const FIREFOX_PRIORITY_VARIANTS: &[&str] = &[
    "u=0, i",
    "u=2",
    "u=4",
    "u=4, i",
    "u=5, i",
    "u=6",
];

#[derive(Debug, Clone, Copy)]
struct StaticBrowserTemplate {
    family: TlsFingerprint,
    user_agent: &'static str,
    sec_ch_ua: Option<&'static str>,
    sec_ch_ua_mobile: &'static str,
    sec_ch_ua_platform: &'static str,
    accept_language: &'static str,
    accept_encoding: &'static str,
}

#[cfg(target_os = "windows")]
const CHROME_TEMPLATES: &[StaticBrowserTemplate] = &[
    StaticBrowserTemplate {
        family: TlsFingerprint::Chrome,
        user_agent: "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36",
        sec_ch_ua: Some("\"Google Chrome\";v=\"159\", \"Chromium\";v=\"159\", \"Not:A-Brand\";v=\"99\""),
        sec_ch_ua_mobile: "?0",
        sec_ch_ua_platform: "\"Windows\"",
        accept_language: "ru-RU,ru;q=0.9,en-US;q=0.8,en;q=0.7",
        accept_encoding: "gzip, deflate, br, zstd",
    },
    StaticBrowserTemplate {
        family: TlsFingerprint::Chrome,
        user_agent: "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36 Edg/159.0.0.0",
        sec_ch_ua: Some("\"Microsoft Edge\";v=\"159\", \"Chromium\";v=\"159\", \"Not:A-Brand\";v=\"99\""),
        sec_ch_ua_mobile: "?0",
        sec_ch_ua_platform: "\"Windows\"",
        accept_language: "ru,en;q=0.9,en-GB;q=0.8,en-US;q=0.7",
        accept_encoding: "gzip, deflate, br, zstd",
    },
    StaticBrowserTemplate {
        family: TlsFingerprint::Chrome,
        user_agent: "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 YaBrowser/26.10.0.0 Safari/537.36",
        sec_ch_ua: Some("\"Chromium\";v=\"158\", \"Not:A-Brand\";v=\"24\", \"YaBrowser\";v=\"26.10\""),
        sec_ch_ua_mobile: "?0",
        sec_ch_ua_platform: "\"Windows\"",
        accept_language: "ru-RU,ru;q=0.9,en-US;q=0.8,en;q=0.7",
        accept_encoding: "gzip, deflate, br, zstd",
    },
];

#[cfg(target_os = "windows")]
const FIREFOX_TEMPLATES: &[StaticBrowserTemplate] = &[
    StaticBrowserTemplate {
        family: TlsFingerprint::Firefox,
        user_agent: "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:162.0) Gecko/20100101 Firefox/162.0",
        sec_ch_ua: None,
        sec_ch_ua_mobile: "?0",
        sec_ch_ua_platform: "\"Windows\"",
        accept_language: "ru-RU,ru;q=0.8,en-US;q=0.5,en;q=0.3",
        accept_encoding: "gzip, deflate, br, zstd",
    },
    StaticBrowserTemplate {
        family: TlsFingerprint::Firefox,
        user_agent: "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:161.0) Gecko/20100101 Firefox/161.0",
        sec_ch_ua: None,
        sec_ch_ua_mobile: "?0",
        sec_ch_ua_platform: "\"Windows\"",
        accept_language: "ru-RU,ru;q=0.8,en-US;q=0.5,en;q=0.3",
        accept_encoding: "gzip, deflate, br, zstd",
    },
];

#[cfg(target_os = "macos")]
const CHROME_TEMPLATES: &[StaticBrowserTemplate] = &[
    StaticBrowserTemplate {
        family: TlsFingerprint::Chrome,
        user_agent: "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36",
        sec_ch_ua: Some("\"Google Chrome\";v=\"159\", \"Chromium\";v=\"159\", \"Not:A-Brand\";v=\"99\""),
        sec_ch_ua_mobile: "?0",
        sec_ch_ua_platform: "\"macOS\"",
        accept_language: "ru-RU,ru;q=0.9,en-US;q=0.8,en;q=0.7",
        accept_encoding: "gzip, deflate, br, zstd",
    },
    StaticBrowserTemplate {
        family: TlsFingerprint::Chrome,
        user_agent: "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36",
        sec_ch_ua: Some("\"Chromium\";v=\"158\", \"Google Chrome\";v=\"158\", \"Not_A Brand\";v=\"24\""),
        sec_ch_ua_mobile: "?0",
        sec_ch_ua_platform: "\"macOS\"",
        accept_language: "ru-RU,ru;q=0.9,en;q=0.8",
        accept_encoding: "gzip, deflate, br, zstd",
    },
];

#[cfg(target_os = "macos")]
const FIREFOX_TEMPLATES: &[StaticBrowserTemplate] = &[
    StaticBrowserTemplate {
        family: TlsFingerprint::Firefox,
        user_agent: "Mozilla/5.0 (Macintosh; Intel Mac OS X 10.15; rv:162.0) Gecko/20100101 Firefox/162.0",
        sec_ch_ua: None,
        sec_ch_ua_mobile: "?0",
        sec_ch_ua_platform: "\"macOS\"",
        accept_language: "ru-RU,ru;q=0.8,en-US;q=0.5,en;q=0.3",
        accept_encoding: "gzip, deflate, br, zstd",
    },
];

#[cfg(target_os = "android")]
const CHROME_TEMPLATES: &[StaticBrowserTemplate] = &[
    StaticBrowserTemplate {
        family: TlsFingerprint::Chrome,
        user_agent: "Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Mobile Safari/537.36",
        sec_ch_ua: Some("\"Google Chrome\";v=\"159\", \"Chromium\";v=\"159\", \"Not:A-Brand\";v=\"99\""),
        sec_ch_ua_mobile: "?1",
        sec_ch_ua_platform: "\"Android\"",
        accept_language: "ru-RU,ru;q=0.9,en-US;q=0.8,en;q=0.7",
        accept_encoding: "gzip, deflate, br, zstd",
    },
    StaticBrowserTemplate {
        family: TlsFingerprint::Chrome,
        user_agent: "Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Mobile Safari/537.36",
        sec_ch_ua: Some("\"Chromium\";v=\"158\", \"Google Chrome\";v=\"158\", \"Not_A Brand\";v=\"24\""),
        sec_ch_ua_mobile: "?1",
        sec_ch_ua_platform: "\"Android\"",
        accept_language: "ru-RU,ru;q=0.9,en;q=0.8",
        accept_encoding: "gzip, deflate, br, zstd",
    },
];

#[cfg(target_os = "android")]
const FIREFOX_TEMPLATES: &[StaticBrowserTemplate] = &[
    StaticBrowserTemplate {
        family: TlsFingerprint::Firefox,
        user_agent: "Mozilla/5.0 (Android 16; Mobile; rv:162.0) Gecko/162.0 Firefox/162.0",
        sec_ch_ua: None,
        sec_ch_ua_mobile: "?1",
        sec_ch_ua_platform: "\"Android\"",
        accept_language: "ru-RU,ru;q=0.8,en-US;q=0.5,en;q=0.3",
        accept_encoding: "gzip, deflate, br, zstd",
    },
];

#[cfg(target_os = "ios")]
const CHROME_TEMPLATES: &[StaticBrowserTemplate] = &[
    StaticBrowserTemplate {
        family: TlsFingerprint::Safari,
        user_agent: "Mozilla/5.0 (iPhone; CPU iPhone OS 27_2 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) CriOS/159.0.0.0 Mobile/15E148 Safari/604.1",
        sec_ch_ua: None,
        sec_ch_ua_mobile: "?1",
        sec_ch_ua_platform: "\"iOS\"",
        accept_language: "ru-RU,ru;q=0.9,en-US;q=0.8,en;q=0.7",
        accept_encoding: "gzip, deflate, br",
    },
];

#[cfg(target_os = "ios")]
const FIREFOX_TEMPLATES: &[StaticBrowserTemplate] = &[
    StaticBrowserTemplate {
        family: TlsFingerprint::Safari,
        user_agent: "Mozilla/5.0 (iPhone; CPU iPhone OS 27_2 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) FxiOS/162.0 Mobile/15E148 Safari/605.1.15",
        sec_ch_ua: None,
        sec_ch_ua_mobile: "?1",
        sec_ch_ua_platform: "\"iOS\"",
        accept_language: "ru-RU,ru;q=0.9,en-US;q=0.8,en;q=0.7",
        accept_encoding: "gzip, deflate, br",
    },
];

#[cfg(not(any(
    target_os = "windows",
    target_os = "macos",
    target_os = "android",
    target_os = "ios"
)))]
const CHROME_TEMPLATES: &[StaticBrowserTemplate] = &[
    StaticBrowserTemplate {
        family: TlsFingerprint::Chrome,
        user_agent: "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36",
        sec_ch_ua: Some("\"Google Chrome\";v=\"159\", \"Chromium\";v=\"159\", \"Not:A-Brand\";v=\"99\""),
        sec_ch_ua_mobile: "?0",
        sec_ch_ua_platform: "\"Linux\"",
        accept_language: "ru-RU,ru;q=0.9,en-US;q=0.8,en;q=0.7",
        accept_encoding: "gzip, deflate, br, zstd",
    },
    StaticBrowserTemplate {
        family: TlsFingerprint::Chrome,
        user_agent: "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36",
        sec_ch_ua: Some("\"Chromium\";v=\"158\", \"Google Chrome\";v=\"158\", \"Not_A Brand\";v=\"24\""),
        sec_ch_ua_mobile: "?0",
        sec_ch_ua_platform: "\"Linux\"",
        accept_language: "ru,en-US;q=0.9,en;q=0.8",
        accept_encoding: "gzip, deflate, br, zstd",
    },
];

#[cfg(not(any(
    target_os = "windows",
    target_os = "macos",
    target_os = "android",
    target_os = "ios"
)))]
const FIREFOX_TEMPLATES: &[StaticBrowserTemplate] = &[
    StaticBrowserTemplate {
        family: TlsFingerprint::Firefox,
        user_agent: "Mozilla/5.0 (X11; Linux x86_64; rv:162.0) Gecko/20100101 Firefox/162.0",
        sec_ch_ua: None,
        sec_ch_ua_mobile: "?0",
        sec_ch_ua_platform: "\"Linux\"",
        accept_language: "ru-RU,ru;q=0.8,en-US;q=0.5,en;q=0.3",
        accept_encoding: "gzip, deflate, br, zstd",
    },
    StaticBrowserTemplate {
        family: TlsFingerprint::Firefox,
        user_agent: "Mozilla/5.0 (X11; Ubuntu; Linux x86_64; rv:161.0) Gecko/20100101 Firefox/161.0",
        sec_ch_ua: None,
        sec_ch_ua_mobile: "?0",
        sec_ch_ua_platform: "\"Linux\"",
        accept_language: "ru-RU,ru;q=0.8,en-US;q=0.5,en;q=0.3",
        accept_encoding: "gzip, deflate, br, zstd",
    },
];

const SAFARI_TEMPLATES: &[StaticBrowserTemplate] = &[
    #[cfg(target_os = "ios")]
    StaticBrowserTemplate {
        family: TlsFingerprint::Safari,
        user_agent: "Mozilla/5.0 (iPhone; CPU iPhone OS 27_2 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/27.2 Mobile/15E148 Safari/604.1",
        sec_ch_ua: None,
        sec_ch_ua_mobile: "?1",
        sec_ch_ua_platform: "\"iOS\"",
        accept_language: "ru-RU,ru;q=0.9,en-US;q=0.8,en;q=0.7",
        accept_encoding: "gzip, deflate, br",
    },
    #[cfg(not(target_os = "ios"))]
    StaticBrowserTemplate {
        family: TlsFingerprint::Safari,
        user_agent: "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/27.2 Safari/605.1.15",
        sec_ch_ua: None,
        sec_ch_ua_mobile: "?0",
        sec_ch_ua_platform: "\"macOS\"",
        accept_language: "ru-RU,ru;q=0.9,en-US;q=0.8,en;q=0.7",
        accept_encoding: "gzip, deflate, br",
    },
];

fn default_ws_headers_order(family: TlsFingerprint) -> Vec<String> {
    match family {
        TlsFingerprint::Firefox => vec![
            "Host".to_string(),
            "User-Agent".to_string(),
            "Accept".to_string(),
            "Accept-Language".to_string(),
            "Accept-Encoding".to_string(),
            "Sec-WebSocket-Version".to_string(),
            "Origin".to_string(),
            "Sec-WebSocket-Extensions".to_string(),
            "Sec-WebSocket-Key".to_string(),
            "Cookie".to_string(),
            "Connection".to_string(),
            "Pragma".to_string(),
            "Cache-Control".to_string(),
            "Upgrade".to_string(),
        ],
        TlsFingerprint::Safari => vec![
            "Host".to_string(),
            "Upgrade".to_string(),
            "Connection".to_string(),
            "Sec-WebSocket-Key".to_string(),
            "Origin".to_string(),
            "Sec-WebSocket-Version".to_string(),
            "User-Agent".to_string(),
            "Accept-Language".to_string(),
            "Accept-Encoding".to_string(),
            "Cookie".to_string(),
            "Sec-WebSocket-Extensions".to_string(),
        ],
        _ => vec![
            "Host".to_string(),
            "Connection".to_string(),
            "Pragma".to_string(),
            "Cache-Control".to_string(),
            "User-Agent".to_string(),
            "Upgrade".to_string(),
            "Origin".to_string(),
            "Sec-WebSocket-Version".to_string(),
            "Accept-Encoding".to_string(),
            "Accept-Language".to_string(),
            "Cookie".to_string(),
            "Sec-WebSocket-Key".to_string(),
            "Sec-WebSocket-Extensions".to_string(),
        ],
    }
}

fn default_h2_windows(family: TlsFingerprint) -> (u32, u32, Option<u32>) {
    match family {
        TlsFingerprint::Firefox => (131_072, 12_582_912, None),
        TlsFingerprint::Safari => (4_194_304, 10_485_760, Some(65_536)),
        _ => (6_291_456, 15_728_640, Some(262_144)),
    }
}

fn default_h2_settings(
    family: TlsFingerprint,
) -> (
    Option<u32>,
    Option<u32>,
    Option<u32>,
    h2::ext::PseudoHeaderOrder,
) {
    match family {
        TlsFingerprint::Firefox => (
            Some(65_536),
            Some(16_384),
            None,
            h2::ext::PseudoHeaderOrder::Mpas,
        ),
        TlsFingerprint::Safari => (
            None,
            None,
            Some(100),
            h2::ext::PseudoHeaderOrder::Mspa,
        ),
        _ => (
            Some(65_536),
            None,
            None,
            h2::ext::PseudoHeaderOrder::Masp,
        ),
    }
}

fn header_order_from_strs(names: &[&str]) -> Option<h2::ext::HeaderOrder> {
    let parsed: Vec<HeaderName> = names
        .iter()
        .filter_map(|s| HeaderName::from_str(s.trim()).ok())
        .collect();
    if parsed.is_empty() {
        None
    } else {
        Some(h2::ext::HeaderOrder::new(parsed))
    }
}

fn header_order_from_strings(names: &[String]) -> Option<h2::ext::HeaderOrder> {
    let parsed: Vec<HeaderName> = names
        .iter()
        .map(String::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .filter_map(|s| HeaderName::from_str(s).ok())
        .collect();
    if parsed.is_empty() {
        None
    } else {
        Some(h2::ext::HeaderOrder::new(parsed))
    }
}

fn default_h2_headers_order(family: TlsFingerprint) -> Option<h2::ext::HeaderOrder> {
    match family {
        TlsFingerprint::Firefox => header_order_from_strs(&[
            "user-agent",
            "accept",
            "accept-language",
            "accept-encoding",
            "content-type",
            "content-length",
            "origin",
            "sec-fetch-dest",
            "sec-fetch-mode",
            "sec-fetch-site",
            "referer",
            "cookie",
            "priority",
        ]),
        TlsFingerprint::Safari => header_order_from_strs(&[
            "accept",
            "content-type",
            "origin",
            "cookie",
            "content-length",
            "accept-encoding",
            "user-agent",
            "referer",
            "accept-language",
            "sec-fetch-dest",
            "sec-fetch-mode",
            "sec-fetch-site",
        ]),
        _ => header_order_from_strs(&[
            "content-length",
            "sec-ch-ua-platform",
            "user-agent",
            "sec-ch-ua",
            "content-type",
            "sec-ch-ua-mobile",
            "accept",
            "origin",
            "sec-fetch-site",
            "sec-fetch-mode",
            "sec-fetch-dest",
            "referer",
            "accept-encoding",
            "accept-language",
            "cookie",
            "priority",
        ]),
    }
}

fn default_h2_decoy_headers_order(family: TlsFingerprint) -> Option<h2::ext::HeaderOrder> {
    match family {
        TlsFingerprint::Firefox => header_order_from_strs(&[
            "user-agent",
            "accept",
            "accept-language",
            "accept-encoding",
            "upgrade-insecure-requests",
            "sec-fetch-dest",
            "sec-fetch-mode",
            "sec-fetch-site",
            "sec-fetch-user",
            "cookie",
        ]),
        TlsFingerprint::Safari => header_order_from_strs(&[
            "accept",
            "sec-fetch-site",
            "accept-encoding",
            "sec-fetch-mode",
            "user-agent",
            "accept-language",
            "sec-fetch-dest",
            "upgrade-insecure-requests",
            "cookie",
        ]),
        _ => header_order_from_strs(&[
            "sec-ch-ua",
            "sec-ch-ua-mobile",
            "sec-ch-ua-platform",
            "upgrade-insecure-requests",
            "user-agent",
            "accept",
            "sec-fetch-site",
            "sec-fetch-mode",
            "sec-fetch-user",
            "sec-fetch-dest",
            "accept-encoding",
            "accept-language",
            "cookie",
        ]),
    }
}

fn default_h2_ws_headers_order(family: TlsFingerprint) -> Option<h2::ext::HeaderOrder> {
    match family {
        TlsFingerprint::Firefox => header_order_from_strs(&[
            "user-agent",
            "accept-language",
            "accept-encoding",
            "sec-websocket-version",
            "origin",
            "sec-websocket-extensions",
            "cookie",
            "pragma",
            "cache-control",
            "sec-fetch-dest",
            "sec-fetch-mode",
            "sec-fetch-site",
        ]),
        TlsFingerprint::Safari => header_order_from_strs(&[
            "origin",
            "sec-websocket-version",
            "user-agent",
            "accept-language",
            "accept-encoding",
            "cookie",
            "sec-websocket-extensions",
        ]),
        _ => header_order_from_strs(&[
            "pragma",
            "cache-control",
            "user-agent",
            "sec-ch-ua",
            "sec-ch-ua-mobile",
            "sec-ch-ua-platform",
            "origin",
            "sec-websocket-version",
            "accept-encoding",
            "accept-language",
            "sec-fetch-dest",
            "sec-fetch-mode",
            "sec-fetch-site",
            "cookie",
            "sec-websocket-extensions",
        ]),
    }
}

impl BrowserProfile {
    /// Возвращает случайный профиль браузера, синхронизированный с текущей глобальной конфигурацией TLS (`[stealth]`).
    pub fn random() -> Self {
        let cfg = get_default_tls_config();
        Self::with_tls_config(cfg)
    }

    /// Создаёт профиль браузера с явно указанным режимом TLS-отпечатка и глобальными настройками верификации.
    pub fn for_fingerprint(fingerprint: TlsFingerprint) -> Self {
        let mut cfg = get_default_tls_config();
        cfg.fingerprint = fingerprint;
        Self::with_tls_config(cfg)
    }

    /// Создаёт профиль браузера с полной синхронизацией L4 (TLS ClientHello) и L7 (HTTP-заголовки и HTTP/2 SETTINGS)
    /// по переданному `TlsClientConfig` с учётом пользовательских переопределений `[[browser_profiles]]`.
    pub fn with_tls_config(mut tls_config: TlsClientConfig) -> Self {
        let mut rng = rand::rng();
        if tls_config.random_seed == 0 {
            tls_config.random_seed = rng.random();
        }

        let concrete = tls_config.fingerprint.resolve_for_os(tls_config.random_seed);
        let template = match concrete {
            TlsFingerprint::Chrome | TlsFingerprint::Auto => CHROME_TEMPLATES
                .choose(&mut rng)
                .copied()
                .unwrap_or(CHROME_TEMPLATES[0]),
            TlsFingerprint::Firefox => FIREFOX_TEMPLATES
                .choose(&mut rng)
                .copied()
                .unwrap_or(FIREFOX_TEMPLATES[0]),
            TlsFingerprint::Safari => SAFARI_TEMPLATES
                .choose(&mut rng)
                .copied()
                .unwrap_or(SAFARI_TEMPLATES[0]),
            TlsFingerprint::Randomized => {
                // В режиме Randomized выбираем между шаблонами Chrome и Firefox для текущей ОС,
                // сохраняя сам режим TLS как Randomized (полиморфный отпечаток).
                if (tls_config.random_seed & 1) == 0 {
                    CHROME_TEMPLATES
                        .choose(&mut rng)
                        .copied()
                        .unwrap_or(CHROME_TEMPLATES[0])
                } else {
                    FIREFOX_TEMPLATES
                        .choose(&mut rng)
                        .copied()
                        .unwrap_or(FIREFOX_TEMPLATES[0])
                }
            }
        };

        // Если был выбран Auto, фиксируем конкретный TLS-профиль шаблона (Chrome/Firefox/Safari или Randomized),
        // чтобы НЕ возникло рассинхрона между L7 User-Agent и L4 TLS ClientHello!
        if tls_config.fingerprint == TlsFingerprint::Auto {
            tls_config.fingerprint = if concrete == TlsFingerprint::Randomized {
                TlsFingerprint::Randomized
            } else {
                template.family
            };
        }

        let mut user_agent = template.user_agent.to_string();
        let mut sec_ch_ua = template.sec_ch_ua.map(str::to_string);
        let mut sec_ch_ua_mobile = template.sec_ch_ua_mobile.to_string();
        let mut sec_ch_ua_platform = template.sec_ch_ua_platform.to_string();
        let mut accept_language = template.accept_language.to_string();
        let mut accept_encoding = template.accept_encoding.to_string();
        let mut custom_headers = Vec::new();
        let mut ws_headers_order = default_ws_headers_order(template.family);
        let (mut h2_stream_win, mut h2_conn_win, mut h2_max_headers) =
            default_h2_windows(template.family);
        let (
            mut h2_header_table_size,
            mut h2_max_frame_size,
            mut h2_max_concurrent_streams,
            mut h2_pseudo_order,
        ) = default_h2_settings(template.family);
        let mut h2_headers_order = default_h2_headers_order(template.family);
        let mut h2_decoy_headers_order = default_h2_decoy_headers_order(template.family);
        let mut h2_ws_headers_order = default_h2_ws_headers_order(template.family);
        let mut send_pragma_no_cache = false;
        let (mut priority_variants, mut priority_header): (Vec<String>, Option<String>) =
            match template.family {
                TlsFingerprint::Chrome | TlsFingerprint::Auto => (
                    CHROME_PRIORITY_VARIANTS
                        .iter()
                        .map(|s| s.to_string())
                        .collect(),
                    Some("u=1, i".to_string()),
                ),
                // Firefox 162 по умолчанию шлёт один из наблюдавшихся вариантов Priority;
                // пустое значение/`"none"` отключает заголовок (как `?fetch=no-priority`).
                TlsFingerprint::Firefox => (
                    FIREFOX_PRIORITY_VARIANTS
                        .iter()
                        .map(|s| s.to_string())
                        .collect(),
                    None,
                ),
                _ => (Vec::new(), None),
            };

        if let Some(ov) = get_browser_profile_override(template.family) {
            let mut ua_overridden = false;
            let mut explicit_ch_ua = false;
            let mut explicit_ch_mobile = false;
            let mut explicit_ch_platform = false;

            let valid_uas: Vec<&str> = ov
                .user_agents
                .iter()
                .map(String::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .collect();
            if let Some(&chosen_ua) = valid_uas.choose(&mut rng) {
                user_agent = chosen_ua.to_string();
                ua_overridden = true;
            }

            for raw_hdr in &ov.headers {
                if let Some((raw_name, raw_val)) = raw_hdr.split_once(':') {
                    let name = raw_name.trim();
                    let val = raw_val.trim();
                    if name.is_empty() || val.is_empty() {
                        continue;
                    }
                    match name.to_ascii_lowercase().as_str() {
                        "sec-ch-ua" => {
                            sec_ch_ua = Some(val.to_string());
                            explicit_ch_ua = true;
                        }
                        "sec-ch-ua-mobile" => {
                            sec_ch_ua_mobile = val.to_string();
                            explicit_ch_mobile = true;
                        }
                        "sec-ch-ua-platform" => {
                            sec_ch_ua_platform = val.to_string();
                            explicit_ch_platform = true;
                        }
                        "accept-language" => accept_language = val.to_string(),
                        "accept-encoding" => accept_encoding = val.to_string(),
                        "user-agent" => {
                            user_agent = val.to_string();
                            ua_overridden = true;
                        }
                        _ => custom_headers.push((name.to_string(), val.to_string())),
                    }
                }
            }

            if ua_overridden && template.family == TlsFingerprint::Chrome {
                let (derived_ch_ua, derived_mobile, derived_platform) =
                    derive_client_hints_from_ua(&user_agent);
                if !explicit_ch_ua {
                    if let Some(ch_ua) = derived_ch_ua {
                        sec_ch_ua = Some(ch_ua);
                    }
                }
                if !explicit_ch_mobile {
                    if let Some(mob) = derived_mobile {
                        sec_ch_ua_mobile = mob.to_string();
                    }
                }
                if !explicit_ch_platform {
                    if let Some(plat) = derived_platform {
                        sec_ch_ua_platform = plat.to_string();
                    }
                }
            }

            if !ov.ws_headers_order.is_empty() {
                ws_headers_order = ov
                    .ws_headers_order
                    .into_iter()
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .collect();
            }

            if let Some(w) = ov.h2_initial_stream_window_size {
                h2_stream_win = w;
            }
            if let Some(w) = ov.h2_initial_connection_window_size {
                h2_conn_win = w;
            }
            if let Some(m) = ov.h2_max_header_list_size {
                h2_max_headers = if m == 0 { None } else { Some(m) };
            }
            if let Some(sz) = ov.h2_header_table_size {
                h2_header_table_size = if sz == 0 { None } else { Some(sz) };
            }
            if let Some(mf) = ov.h2_max_frame_size {
                h2_max_frame_size = if mf == 0 {
                    None
                } else {
                    Some(mf.clamp(16_384, 16_777_215))
                };
            }
            if let Some(mcs) = ov.h2_max_concurrent_streams {
                h2_max_concurrent_streams = if mcs == 0 { None } else { Some(mcs) };
            }
            if let Some(ref spec) = ov.h2_pseudo_headers_order {
                if let Some(parsed) = h2::ext::PseudoHeaderOrder::from_spec(spec) {
                    h2_pseudo_order = parsed;
                } else {
                    log::warn!("[HTTP/2] Ignoring invalid h2_pseudo_headers_order '{spec}'");
                }
            }
            if !ov.h2_headers_order.is_empty() {
                if let Some(custom_order) = header_order_from_strings(&ov.h2_headers_order) {
                    h2_headers_order = Some(custom_order.clone());
                    h2_decoy_headers_order = Some(custom_order.clone());
                    h2_ws_headers_order = Some(custom_order);
                }
            }
            if let Some(pragma) = ov.send_pragma_no_cache {
                send_pragma_no_cache = pragma;
            }
            if !ov.priority_variants.is_empty() {
                let variants: Vec<String> = ov
                    .priority_variants
                    .iter()
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("none"))
                    .collect();
                priority_variants = variants;
                priority_header = None;
            }
            if let Some(ref prio) = ov.priority_header {
                let trimmed = prio.trim();
                priority_variants.clear();
                if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("none") {
                    priority_header = None;
                } else {
                    priority_header = Some(trimmed.to_string());
                }
            }
        }

        // Профили Firefox и Safari никогда не отправляют заголовки Client Hints sec-ch-ua*
        if matches!(
            template.family,
            TlsFingerprint::Firefox | TlsFingerprint::Safari
        ) {
            sec_ch_ua = None;
        }

        Self {
            user_agent,
            sec_ch_ua,
            sec_ch_ua_mobile,
            sec_ch_ua_platform,
            accept_language,
            accept_encoding,
            custom_headers,
            send_pragma_no_cache,
            priority_header,
            priority_variants,
            ws_headers_order,
            h2_initial_stream_window_size: h2_stream_win,
            h2_initial_connection_window_size: h2_conn_win,
            h2_max_header_list_size: h2_max_headers,
            h2_header_table_size,
            h2_max_frame_size,
            h2_max_concurrent_streams,
            h2_pseudo_order,
            h2_headers_order,
            h2_decoy_headers_order,
            h2_ws_headers_order,
            tls_config,
            cookie_jar: Arc::new(reqwest::cookie::Jar::default()),
        }
    }

    /// Создает сконфигурированный `reqwest::ClientBuilder` со встроенным TLS-отпечатком BoringSSL,
    /// клиентским кэшем TLS-сессий (`NewSessionTicket`), синхронизированными окнами HTTP/2 `SETTINGS`,
    /// защитой от активного спуфинга и сессионным Cookie Jar.
    /// Это ЕДИНСТВЕННАЯ разрешенная точка создания HTTP-клиентов `reqwest` во всей системе.
    pub fn build_reqwest_builder(
        &self,
        cookie_jar: Arc<reqwest::cookie::Jar>,
    ) -> anyhow::Result<reqwest::ClientBuilder> {
        let prebuilt_tls = get_or_build_reqwest_tls(&self.tls_config)?;
        let tls_ext = effective_tls_profile_extensions(&self.tls_config);
        let verify_hostname = self.tls_config.verify_peer
            && self
                .tls_config
                .pin_sha256
                .as_ref()
                .is_none_or(|p| p.trim().is_empty());
        let mut builder = reqwest::Client::builder()
            .use_preconfigured_tls(prebuilt_tls)
            .tls_ech_grease(tls_ext.ech_grease)
            .tls_alps_h2(tls_ext.alps_h2)
            .tls_client_key_shares(effective_client_key_shares(&self.tls_config))
            .tls_danger_accept_invalid_certs(!self.tls_config.verify_peer)
            .tls_danger_accept_invalid_hostnames(!verify_hostname)
            .user_agent(&self.user_agent)
            .cookie_provider(cookie_jar)
            .http2_initial_stream_window_size(self.h2_initial_stream_window_size)
            .http2_initial_connection_window_size(self.h2_initial_connection_window_size)
            .http2_header_table_size(self.h2_header_table_size)
            .http2_max_frame_size(self.h2_max_frame_size)
            .http2_max_concurrent_streams(self.h2_max_concurrent_streams)
            .http2_max_header_list_size(self.h2_max_header_list_size)
            .http2_pseudo_header_order(self.h2_pseudo_order)
            .http2_headers_order(self.h2_headers_order.clone())
            .connect_timeout(std::time::Duration::from_secs(15))
            .tcp_nodelay(true);
        if self.tls_config.tls_frag.enabled {
            builder = builder.tls_hello_fragment(
                self.tls_config.tls_frag.min_len,
                self.tls_config.tls_frag.max_len,
                self.tls_config.tls_frag.min_delay_ms,
                self.tls_config.tls_frag.max_delay_ms,
            );
        }
        Ok(builder)
    }

    /// Выполняет асинхронный клиентский TLS-хендшейк для WebSocket (`ALPN: http/1.1`),
    /// используя профиль TLS и политику защиты от спуфинга данного `BrowserProfile`.
    pub async fn connect_ws_tls<S>(
        &self,
        domain: &str,
        stream: S,
    ) -> anyhow::Result<crate::boring_tls::AnetTlsStream<S>>
    where
        S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    {
        connect_ws_tls_with_config(domain, stream, &self.tls_config).await
    }

    /// Выполняет асинхронный клиентский TLS-хендшейк для WebSocket поверх HTTP/2 (`ALPN: h2, http/1.1`, RFC 8441),
    /// используя профиль TLS (`ech_grease`, `alps_h2`, `cert_compression`) и политику защиты от спуфинга данного `BrowserProfile`.
    pub async fn connect_h2_ws_tls<S>(
        &self,
        domain: &str,
        stream: S,
    ) -> anyhow::Result<crate::boring_tls::AnetTlsStream<S>>
    where
        S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    {
        connect_h2_ws_tls_with_config(domain, stream, &self.tls_config).await
    }

    /// Сохраняет заголовки `Set-Cookie` из HTTP/1.1 или HTTP/2 ответа в общий `self.cookie_jar`,
    /// чтобы последующие WebSocket/HTTP запросы подставляли `Cookie` строго в правильном месте `ws_headers_order`.
    pub fn store_response_cookies(&self, url: &str, headers: &HeaderMap) {
        let http_cookie_url = if let Some(rest) = url.strip_prefix("wss://") {
            format!("https://{rest}")
        } else if let Some(rest) = url.strip_prefix("ws://") {
            format!("http://{rest}")
        } else {
            url.to_string()
        };
        if let Ok(parsed_url) = reqwest::Url::parse(&http_cookie_url) {
            for cookie_header in headers.get_all(http::header::SET_COOKIE) {
                if let Ok(cookie_str) = cookie_header.to_str() {
                    self.cookie_jar.add_cookie_str(cookie_str, &parsed_url);
                }
            }
        }
    }

    /// Накладывает браузерные заголовки на HTTP-запрос `reqwest::RequestBuilder`.
    /// Для профилей Firefox и Safari заголовки `sec-ch-ua*` НЕ отправляются (так как эти браузеры не поддерживают Client Hints).
    /// Заголовки включают настоящий `Accept-Encoding` выбранного профиля браузера (`gzip, deflate, br, zstd`),
    /// что обеспечивает 100% браузерную мимикрию. Декомпрессия выполняется автоматически через
    /// фичи `reqwest` (`gzip`, `brotli`, `deflate`, `zstd`).
    pub fn apply_to_reqwest(
        &self,
        mut req: reqwest::RequestBuilder,
        origin: Option<&str>,
        referer: Option<&str>,
    ) -> reqwest::RequestBuilder {
        req = req
            .header("User-Agent", &self.user_agent)
            .header("Accept-Language", &self.accept_language)
            .header("Accept-Encoding", &self.accept_encoding)
            .header("Cache-Control", "no-cache")
            .header("Sec-Fetch-Dest", "empty")
            .header("Sec-Fetch-Mode", "cors")
            .header("Sec-Fetch-Site", "same-origin");

        if self.send_pragma_no_cache {
            req = req.header("Pragma", "no-cache");
        }
        let priority = if self.priority_variants.is_empty() {
            self.priority_header.as_deref()
        } else {
            let mut rng = rand::rng();
            self.priority_variants.choose(&mut rng).map(String::as_str)
        };
        if let Some(priority) = priority {
            req = req.header("Priority", priority);
        }

        if let Some(ref ch_ua) = self.sec_ch_ua {
            req = req
                .header("sec-ch-ua", ch_ua)
                .header("sec-ch-ua-mobile", &self.sec_ch_ua_mobile)
                .header("sec-ch-ua-platform", &self.sec_ch_ua_platform);
        }

        for (k, v) in &self.custom_headers {
            req = req.header(k.as_str(), v.as_str());
        }

        if let Some(orig) = origin {
            req = req.header("Origin", orig);
        }
        if let Some(refr) = referer {
            req = req.header("Referer", refr);
        }
        req
    }

    /// Строит WebSocket Upgrade-запрос с полным комплектом браузерных заголовков,
    /// сессионными Cookie из `self.cookie_jar` и порядком следования (`ws_headers_order`),
    /// строго соответствующим выбранному профилю браузера.
    pub fn build_ws_request(&self, url: &str, origin: Option<&str>) -> anyhow::Result<Request<()>> {
        let mut req = url.into_client_request()?;
        let uri = req.uri().clone();
        let target_host = uri.host();

        let effective_origin = origin.map(|s| s.to_string()).unwrap_or_else(|| {
            let scheme = match uri.scheme_str() {
                Some(s) if s.eq_ignore_ascii_case("ws") || s.eq_ignore_ascii_case("http") => "http",
                _ => "https",
            };
            match uri.port_u16() {
                Some(p) if p != 80 && p != 443 => {
                    format!("{scheme}://{}:{p}", target_host.unwrap_or("localhost"))
                }
                _ => format!("{scheme}://{}", target_host.unwrap_or("localhost")),
            }
        });

        let sec_fetch_site = compute_sec_fetch_site(target_host, &effective_origin);
        let headers = req.headers_mut();

        if let Ok(val) = HeaderValue::from_str(&self.user_agent) {
            headers.insert("User-Agent", val);
        }
        if let Ok(val) = HeaderValue::from_str(&self.accept_language) {
            headers.insert("Accept-Language", val);
        }
        if let Ok(val) = HeaderValue::from_str(&self.accept_encoding) {
            headers.insert("Accept-Encoding", val);
        }
        headers.insert("Cache-Control", HeaderValue::from_static("no-cache"));
        headers.insert("Pragma", HeaderValue::from_static("no-cache"));
        headers.insert("Sec-Fetch-Dest", HeaderValue::from_static("websocket"));
        headers.insert("Sec-Fetch-Mode", HeaderValue::from_static("websocket"));
        headers.insert("Sec-Fetch-Site", HeaderValue::from_static(sec_fetch_site));

        if let Some(ref ch_ua) = self.sec_ch_ua {
            if let Ok(val) = HeaderValue::from_str(ch_ua) {
                headers.insert("sec-ch-ua", val);
            }
            if let Ok(val) = HeaderValue::from_str(&self.sec_ch_ua_mobile) {
                headers.insert("sec-ch-ua-mobile", val);
            }
            if let Ok(val) = HeaderValue::from_str(&self.sec_ch_ua_platform) {
                headers.insert("sec-ch-ua-platform", val);
            }
        }

        headers.insert(
            "Sec-WebSocket-Extensions",
            HeaderValue::from_static("permessage-deflate; client_max_window_bits"),
        );

        for (k, v) in &self.custom_headers {
            if let (Ok(name), Ok(val)) = (HeaderName::from_str(k), HeaderValue::from_str(v)) {
                headers.insert(name, val);
            }
        }

        if let Ok(val) = HeaderValue::from_str(&effective_origin) {
            headers.insert("Origin", val);
        }

        if !headers.contains_key(http::header::COOKIE) {
            let http_cookie_url = if let Some(rest) = url.strip_prefix("wss://") {
                format!("https://{rest}")
            } else if let Some(rest) = url.strip_prefix("ws://") {
                format!("http://{rest}")
            } else {
                url.to_string()
            };
            if let Ok(parsed_url) = reqwest::Url::parse(&http_cookie_url) {
                if let Some(cookie_val) = self.cookie_jar.cookies(&parsed_url) {
                    headers.insert(http::header::COOKIE, cookie_val);
                }
            }
        }

        if !self.ws_headers_order.is_empty() {
            let mut old_headers = std::mem::take(headers);
            let mut ordered = HeaderMap::with_capacity(old_headers.len());
            for key_str in &self.ws_headers_order {
                if let Ok(name) = HeaderName::from_str(key_str) {
                    if let Some(val) = old_headers.remove(&name) {
                        ordered.insert(name, val);
                    }
                }
            }
            for (opt_name, val) in old_headers {
                if let Some(name) = opt_name {
                    ordered.insert(name, val);
                }
            }
            *headers = ordered;
        }

        Ok(req)
    }

    /// Строит RFC 8441 Extended CONNECT запрос для WebSocket поверх HTTP/2
    /// (`:method = CONNECT`, `:scheme = https`, `:authority`, `:path`, `sec-websocket-version: 13`,
    /// `sec-websocket-extensions`, `origin`, браузерные заголовки и `cookie` из `self.cookie_jar`).
    /// Вызывающий код должен прикрепить `h2::ext::Protocol::from_static("websocket")` в `req.extensions_mut()`.
    pub fn build_h2_ws_request(
        &self,
        url: &str,
        origin: Option<&str>,
    ) -> anyhow::Result<Request<()>> {
        let http_url = if let Some(rest) = url.strip_prefix("wss://") {
            format!("https://{rest}")
        } else if let Some(rest) = url.strip_prefix("ws://") {
            format!("http://{rest}")
        } else {
            url.to_string()
        };

        let uri: http::Uri = http_url.parse()?;
        let target_host = uri.host();

        let effective_origin = origin.map(|s| s.to_string()).unwrap_or_else(|| {
            let scheme = match uri.scheme_str() {
                Some(s) if s.eq_ignore_ascii_case("http") => "http",
                _ => "https",
            };
            match uri.port_u16() {
                Some(p) if p != 80 && p != 443 => {
                    format!("{scheme}://{}:{p}", target_host.unwrap_or("localhost"))
                }
                _ => format!("{scheme}://{}", target_host.unwrap_or("localhost")),
            }
        });

        let sec_fetch_site = compute_sec_fetch_site(target_host, &effective_origin);
        let mut req = Request::builder()
            .method(http::Method::CONNECT)
            .uri(uri)
            .body(())?;

        let headers = req.headers_mut();
        headers.insert("sec-websocket-version", HeaderValue::from_static("13"));
        headers.insert(
            "sec-websocket-extensions",
            HeaderValue::from_static("permessage-deflate; client_max_window_bits"),
        );
        if let Ok(val) = HeaderValue::from_str(&effective_origin) {
            headers.insert("origin", val);
        }
        if let Ok(val) = HeaderValue::from_str(&self.user_agent) {
            headers.insert("user-agent", val);
        }
        if let Ok(val) = HeaderValue::from_str(&self.accept_language) {
            headers.insert("accept-language", val);
        }
        if let Ok(val) = HeaderValue::from_str(&self.accept_encoding) {
            headers.insert("accept-encoding", val);
        }
        headers.insert("cache-control", HeaderValue::from_static("no-cache"));
        headers.insert("pragma", HeaderValue::from_static("no-cache"));
        headers.insert("sec-fetch-dest", HeaderValue::from_static("websocket"));
        headers.insert("sec-fetch-mode", HeaderValue::from_static("websocket"));
        headers.insert("sec-fetch-site", HeaderValue::from_static(sec_fetch_site));

        if let Some(ref ch_ua) = self.sec_ch_ua {
            if let Ok(val) = HeaderValue::from_str(ch_ua) {
                headers.insert("sec-ch-ua", val);
            }
            if let Ok(val) = HeaderValue::from_str(&self.sec_ch_ua_mobile) {
                headers.insert("sec-ch-ua-mobile", val);
            }
            if let Ok(val) = HeaderValue::from_str(&self.sec_ch_ua_platform) {
                headers.insert("sec-ch-ua-platform", val);
            }
        }

        for (k, v) in &self.custom_headers {
            let lower = k.to_ascii_lowercase();
            // Запрещённые в HTTP/2 connection-specific заголовки и HTTP/1.1 Upgrade-поля пропускаем
            if matches!(
                lower.as_str(),
                "connection"
                    | "upgrade"
                    | "keep-alive"
                    | "proxy-connection"
                    | "transfer-encoding"
                    | "host"
                    | "sec-websocket-key"
            ) {
                continue;
            }
            if let (Ok(name), Ok(val)) = (HeaderName::from_str(k), HeaderValue::from_str(v)) {
                headers.insert(name, val);
            }
        }

        if !headers.contains_key(http::header::COOKIE) {
            if let Ok(parsed_url) = reqwest::Url::parse(&http_url) {
                if let Some(cookie_val) = self.cookie_jar.cookies(&parsed_url) {
                    headers.insert(http::header::COOKIE, cookie_val);
                }
            }
        }

        req.extensions_mut().insert(self.h2_pseudo_order);
        if let Some(ref order) = self.h2_ws_headers_order {
            req.extensions_mut().insert(order.clone());
        }

        Ok(req)
    }
    /// Строит реалистичный браузерный HTTP/2 `GET /` (decoy / HTTP NOP) к тому же origin,
    /// когда сервер/CDN (например Gcore или Nginx) согласовал `h2`, но не поддерживает RFC 8441 Extended CONNECT.
    /// Позволяет избежать подозрительного «пустого» H2-соединения (`SETTINGS → FIN`), получить легитимные `Set-Cookie`
    /// и удерживать H2-сессию открытой в фоне параллельно с WebSocket, как реальный браузер.
    pub fn build_h2_decoy_get_request(&self, ws_url: &str) -> anyhow::Result<Request<()>> {
        let http_url = if let Some(rest) = ws_url.strip_prefix("wss://") {
            format!("https://{rest}")
        } else if let Some(rest) = ws_url.strip_prefix("ws://") {
            format!("http://{rest}")
        } else {
            ws_url.to_string()
        };
        let parsed: http::Uri = http_url.parse()?;
        let scheme = parsed.scheme_str().unwrap_or("https");
        let authority = parsed
            .authority()
            .map(|a| a.as_str())
            .ok_or_else(|| anyhow::anyhow!("Missing authority in URL: {ws_url}"))?;
        let root_url = format!("{scheme}://{authority}/");
        let root_uri: http::Uri = root_url.parse()?;

        let mut req = Request::builder()
            .method(http::Method::GET)
            .uri(root_uri)
            .body(())?;

        let headers = req.headers_mut();
        if let Some(ref ch_ua) = self.sec_ch_ua {
            if let Ok(val) = HeaderValue::from_str(ch_ua) {
                headers.insert("sec-ch-ua", val);
            }
            if let Ok(val) = HeaderValue::from_str(&self.sec_ch_ua_mobile) {
                headers.insert("sec-ch-ua-mobile", val);
            }
            if let Ok(val) = HeaderValue::from_str(&self.sec_ch_ua_platform) {
                headers.insert("sec-ch-ua-platform", val);
            }
        }
        headers.insert("upgrade-insecure-requests", HeaderValue::from_static("1"));
        if let Ok(val) = HeaderValue::from_str(&self.user_agent) {
            headers.insert("user-agent", val);
        }
        headers.insert(
            "accept",
            HeaderValue::from_static(
                "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8",
            ),
        );
        headers.insert("sec-fetch-site", HeaderValue::from_static("none"));
        headers.insert("sec-fetch-mode", HeaderValue::from_static("navigate"));
        headers.insert("sec-fetch-user", HeaderValue::from_static("?1"));
        headers.insert("sec-fetch-dest", HeaderValue::from_static("document"));
        if let Ok(val) = HeaderValue::from_str(&self.accept_encoding) {
            headers.insert("accept-encoding", val);
        }
        if let Ok(val) = HeaderValue::from_str(&self.accept_language) {
            headers.insert("accept-language", val);
        }
        if let Ok(parsed_url) = reqwest::Url::parse(&root_url) {
            if let Some(cookie_val) = self.cookie_jar.cookies(&parsed_url) {
                headers.insert(http::header::COOKIE, cookie_val);
            }
        }
        req.extensions_mut().insert(self.h2_pseudo_order);
        if let Some(ref order) = self.h2_decoy_headers_order {
            req.extensions_mut().insert(order.clone());
        }
        Ok(req)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct ReqwestTlsCacheKey {
    fingerprint: u8,
    random_seed: u64,
    verify_peer: bool,
    pin_sha256: Option<String>,
    ca_cert: Option<String>,
    verify_mtc_certs: bool,
    profile_gen: u64,
}

static REQWEST_TLS_CACHE: LazyLock<
    RwLock<HashMap<ReqwestTlsCacheKey, reqwest::tls::PrebuiltBoringTls>>,
> = LazyLock::new(|| RwLock::new(HashMap::new()));

fn get_or_build_reqwest_tls(
    cfg: &TlsClientConfig,
) -> anyhow::Result<reqwest::tls::PrebuiltBoringTls> {
    let fp_id = match cfg.fingerprint {
        TlsFingerprint::Auto => 0,
        TlsFingerprint::Chrome => 1,
        TlsFingerprint::Firefox => 2,
        TlsFingerprint::Safari => 3,
        TlsFingerprint::Randomized => 4,
    };
    let key = ReqwestTlsCacheKey {
        fingerprint: fp_id,
        random_seed: cfg.random_seed,
        verify_peer: cfg.verify_peer,
        pin_sha256: cfg.pin_sha256.clone(),
        ca_cert: cfg.ca_cert.clone(),
        verify_mtc_certs: cfg.verify_mtc_certs,
        profile_gen: browser_profiles_generation(),
    };
    if let Ok(cache) = REQWEST_TLS_CACHE.read() {
        if let Some(existing) = cache.get(&key) {
            return Ok(existing.clone());
        }
    }
    let ssl_builder = build_ssl_connector_with_config(cfg)?;
    let prebuilt = reqwest::tls::PrebuiltBoringTls::from_builder(ssl_builder)?;
    if let Ok(mut cache) = REQWEST_TLS_CACHE.write() {
        if cache.len() >= 32 {
            cache.clear();
        }
        cache.insert(key, prebuilt.clone());
    }
    Ok(prebuilt)
}

fn extract_ua_token_major<'a>(ua: &'a str, marker: &str) -> Option<&'a str> {
    let idx = ua.find(marker)?;
    let rest = &ua[idx + marker.len()..];
    let major = rest.split(['.', ' ', ';', ')']).next()?;
    if !major.is_empty() && major.bytes().all(|b| b.is_ascii_digit()) {
        Some(major)
    } else {
        None
    }
}

fn extract_ua_token_major_minor(ua: &str, marker: &str) -> Option<String> {
    let idx = ua.find(marker)?;
    let rest = &ua[idx + marker.len()..];
    let mut parts = rest.split(['.', ' ', ';', ')']);
    let maj = parts.next()?;
    let min = parts.next()?;
    if !maj.is_empty()
        && !min.is_empty()
        && maj.bytes().all(|b| b.is_ascii_digit())
        && min.bytes().all(|b| b.is_ascii_digit())
    {
        Some(format!("{maj}.{min}"))
    } else {
        None
    }
}

/// Автоматически синхронизирует Client Hints (`sec-ch-ua`, `sec-ch-ua-mobile`, `sec-ch-ua-platform`)
/// с переопределённым в `[[browser_profiles]]` `User-Agent`, чтобы смена версии браузера в `.toml`
/// не приводила к рассинхрону между `User-Agent` и `sec-ch-ua`.
fn derive_client_hints_from_ua(
    ua: &str,
) -> (Option<String>, Option<&'static str>, Option<&'static str>) {
    let ch_ua = extract_ua_token_major(ua, "Chrome/").map(|chrome_maj| {
        if let Some(edg_maj) = extract_ua_token_major(ua, "Edg/") {
            format!(
                "\"Microsoft Edge\";v=\"{edg_maj}\", \"Chromium\";v=\"{chrome_maj}\", \"Not:A-Brand\";v=\"99\""
            )
        } else if let Some(ya_ver) = extract_ua_token_major_minor(ua, "YaBrowser/") {
            format!(
                "\"Chromium\";v=\"{chrome_maj}\", \"Not:A-Brand\";v=\"24\", \"YaBrowser\";v=\"{ya_ver}\""
            )
        } else {
            format!(
                "\"Google Chrome\";v=\"{chrome_maj}\", \"Chromium\";v=\"{chrome_maj}\", \"Not:A-Brand\";v=\"99\""
            )
        }
    });

    let (mobile, platform) = if ua.contains("Android") {
        (Some("?1"), Some("\"Android\""))
    } else if ua.contains("Windows NT") {
        (Some("?0"), Some("\"Windows\""))
    } else if ua.contains("Macintosh") || ua.contains("Mac OS X") {
        (Some("?0"), Some("\"macOS\""))
    } else if ua.contains("Linux") {
        (Some("?0"), Some("\"Linux\""))
    } else {
        (None, None)
    };

    (ch_ua, mobile, platform)
}

/// Вычисляет корректное значение `Sec-Fetch-Site` (`same-origin`, `same-site` или `cross-site`)
/// при сопоставлении целевого хоста запроса и заголовка `Origin`.
pub fn compute_sec_fetch_site(target_host: Option<&str>, origin_url: &str) -> &'static str {
    let Some(target) = target_host else {
        return "same-origin";
    };
    let Ok(origin_uri) = origin_url.parse::<http::Uri>() else {
        return "same-origin";
    };
    let Some(orig_host) = origin_uri.host() else {
        return "same-origin";
    };
    if target.eq_ignore_ascii_case(orig_host) {
        return "same-origin";
    }
    if is_same_registrable_domain(target, orig_host) {
        return "same-site";
    }
    "cross-site"
}

fn is_same_registrable_domain(h1: &str, h2: &str) -> bool {
    if h1.parse::<IpAddr>().is_ok() || h2.parse::<IpAddr>().is_ok() {
        return false;
    }
    let mut p1 = h1.rsplit('.');
    let mut p2 = h2.rsplit('.');
    match (p1.next(), p1.next(), p2.next(), p2.next()) {
        (Some(tld1), Some(sld1), Some(tld2), Some(sld2)) => {
            tld1.eq_ignore_ascii_case(tld2) && sld1.eq_ignore_ascii_case(sld2)
        }
        _ => false,
    }
}

/// Извлекает реальный IP клиента из заголовков `X-Real-IP` или `X-Forwarded-For`,
/// выставленных обратным прокси (`nginx`), с откатом на `fallback` (адрес TCP-пира).
pub fn extract_real_ip(headers: &http::HeaderMap, fallback: SocketAddr) -> SocketAddr {
    for header_name in ["x-real-ip", "x-forwarded-for"] {
        if let Some(val) = headers.get(header_name) {
            if let Ok(ip_str) = val.to_str() {
                if let Some(ip) = parse_first_ip(ip_str) {
                    return SocketAddr::new(ip, fallback.port());
                }
            }
        }
    }
    fallback
}

/// Извлекает реальный IP клиента из сырых пар заголовков (например, `httparse::Header` в `http_stream.rs`).
pub fn extract_real_ip_from_raw<'a, I>(headers: I, fallback: SocketAddr) -> SocketAddr
where
    I: IntoIterator<Item = (&'a str, &'a [u8])>,
{
    for (name, value) in headers {
        if name.eq_ignore_ascii_case("x-real-ip") || name.eq_ignore_ascii_case("x-forwarded-for") {
            if let Ok(ip_str) = std::str::from_utf8(value) {
                if let Some(ip) = parse_first_ip(ip_str) {
                    return SocketAddr::new(ip, 0);
                }
            }
        }
    }
    SocketAddr::new(fallback.ip(), 0)
}

fn parse_first_ip(ip_str: &str) -> Option<IpAddr> {
    let first = ip_str.split(',').next()?.trim();
    first.parse::<IpAddr>().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_l4_l7_profile_synchronization_no_header_leaks() {
        // 1. Профиль Chrome обязан иметь sec-ch-ua* и TLS Chrome
        let chrome = BrowserProfile::for_fingerprint(TlsFingerprint::Chrome);
        assert_eq!(chrome.tls_config.fingerprint, TlsFingerprint::Chrome);
        assert!(chrome.user_agent.contains("Chrome/") || chrome.user_agent.contains("CriOS/"));
        let ws_req_chrome = chrome
            .build_ws_request("wss://vpn.example.com/socket", None)
            .unwrap();
        if chrome.sec_ch_ua.is_some() {
            assert!(ws_req_chrome.headers().contains_key("sec-ch-ua"));
            assert!(ws_req_chrome.headers().contains_key("sec-ch-ua-mobile"));
            assert!(ws_req_chrome.headers().contains_key("sec-ch-ua-platform"));
        }

        // 2. Профиль Firefox обязан иметь TLS Firefox и НЕ ДОЛЖЕН отправлять sec-ch-ua*
        let ff = BrowserProfile::for_fingerprint(TlsFingerprint::Firefox);
        assert_eq!(ff.tls_config.fingerprint, TlsFingerprint::Firefox);
        assert!(
            ff.sec_ch_ua.is_none(),
            "Firefox profile must never set sec_ch_ua"
        );
        let ws_req_ff = ff
            .build_ws_request("wss://vpn.example.com/socket", None)
            .unwrap();
        assert!(
            !ws_req_ff.headers().contains_key("sec-ch-ua"),
            "Firefox must not send sec-ch-ua"
        );
        assert!(
            !ws_req_ff.headers().contains_key("sec-ch-ua-mobile"),
            "Firefox must not leak sec-ch-ua-mobile"
        );
        assert!(
            !ws_req_ff.headers().contains_key("sec-ch-ua-platform"),
            "Firefox must not leak sec-ch-ua-platform"
        );

        // 3. Профиль Safari обязан иметь TLS Safari, Accept-Encoding без zstd и НЕ ДОЛЖЕН отправлять sec-ch-ua*
        let safari = BrowserProfile::for_fingerprint(TlsFingerprint::Safari);
        assert_eq!(safari.tls_config.fingerprint, TlsFingerprint::Safari);
        assert!(safari.sec_ch_ua.is_none());
        assert_eq!(safari.accept_encoding, "gzip, deflate, br");
        let ws_req_safari = safari
            .build_ws_request("wss://vpn.example.com/socket", None)
            .unwrap();
        assert!(!ws_req_safari.headers().contains_key("sec-ch-ua"));
        assert!(!ws_req_safari.headers().contains_key("sec-ch-ua-mobile"));
        assert!(!ws_req_safari.headers().contains_key("sec-ch-ua-platform"));

        // 4. Профиль Auto всегда разрешается в конкретный синхронизированный отпечаток (не остаётся Auto)
        for _ in 0..20 {
            let auto_prof = BrowserProfile::for_fingerprint(TlsFingerprint::Auto);
            assert_ne!(
                auto_prof.tls_config.fingerprint,
                TlsFingerprint::Auto,
                "Auto profile must resolve to a concrete TLS fingerprint matching L7 headers"
            );
            if auto_prof.tls_config.fingerprint == TlsFingerprint::Firefox {
                assert!(auto_prof.sec_ch_ua.is_none());
                assert!(auto_prof.user_agent.contains("Firefox") || auto_prof.user_agent.contains("FxiOS"));
            }
        }
    }

    #[test]
    fn real_ip_extraction_behind_nginx() {
        let fallback: SocketAddr = "127.0.0.1:45120".parse().unwrap();
        let mut headers = http::HeaderMap::new();
        headers.insert(
            "X-Forwarded-For",
            HeaderValue::from_static("203.0.113.42, 10.0.0.1"),
        );
        let extracted = extract_real_ip(&headers, fallback);
        assert_eq!(extracted.ip().to_string(), "203.0.113.42");
        assert_eq!(extracted.port(), 45120);

        let raw_headers = [("X-Real-IP", b"198.51.100.7" as &[u8])];
        let extracted_raw = extract_real_ip_from_raw(raw_headers, fallback);
        assert_eq!(extracted_raw.ip().to_string(), "198.51.100.7");
        assert_eq!(extracted_raw.port(), 0);
    }

    #[test]
    fn test_custom_browser_profiles_override_and_ws_header_order() {
        let _guard = crate::boring_tls::BROWSER_PROFILE_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        use crate::boring_tls::set_browser_profiles;
        use crate::config::BrowserProfileConfig;

        set_browser_profiles(vec![BrowserProfileConfig {
            name: "Chrome".to_string(),
            user_agents: vec!["CustomChrome/140.0.0.0".to_string()],
            headers: vec![
                "Accept-Language: ru-RU,ru;q=0.9".to_string(),
                "X-Custom-Stealth: 1".to_string(),
            ],
            ws_headers_order: vec![
                "Host".to_string(),
                "User-Agent".to_string(),
                "Upgrade".to_string(),
                "Connection".to_string(),
            ],
            h2_initial_stream_window_size: Some(8_388_608),
            h2_initial_connection_window_size: Some(16_777_216),
            h2_max_header_list_size: Some(524_288),
            ..Default::default()
        }]);

        let prof = BrowserProfile::for_fingerprint(TlsFingerprint::Chrome);
        assert_eq!(prof.user_agent, "CustomChrome/140.0.0.0");
        assert_eq!(prof.accept_language, "ru-RU,ru;q=0.9");
        assert_eq!(prof.h2_initial_stream_window_size, 8_388_608);
        assert_eq!(prof.h2_initial_connection_window_size, 16_777_216);
        assert_eq!(prof.h2_max_header_list_size, Some(524_288));

        let ws_req = prof
            .build_ws_request("wss://vpn.example.com/socket", None)
            .unwrap();
        let keys: Vec<&str> = ws_req.headers().keys().map(|k| k.as_str()).collect();
        assert_eq!(keys[0], "host");
        assert_eq!(keys[1], "user-agent");
        assert_eq!(keys[2], "upgrade");
        assert_eq!(keys[3], "connection");
        assert_eq!(
            ws_req
                .headers()
                .get("x-custom-stealth")
                .and_then(|v| v.to_str().ok()),
            Some("1")
        );

        assert_eq!(
            ws_req
                .headers()
                .get("sec-websocket-extensions")
                .and_then(|v| v.to_str().ok()),
            Some("permessage-deflate; client_max_window_bits")
        );

        // Проверяем синхронизацию sec-ch-ua и sec-ch-ua-platform при смене User-Agent в [[browser_profiles]]
        set_browser_profiles(vec![BrowserProfileConfig {
            name: "Chrome".to_string(),
            user_agents: vec![
                "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/165.0.0.0 Safari/537.36 Edg/165.0.0.0".to_string()
            ],
            ..Default::default()
        }]);
        let synced = BrowserProfile::for_fingerprint(TlsFingerprint::Chrome);
        assert_eq!(
            synced.sec_ch_ua.as_deref(),
            Some("\"Microsoft Edge\";v=\"165\", \"Chromium\";v=\"165\", \"Not:A-Brand\";v=\"99\"")
        );
        assert_eq!(synced.sec_ch_ua_platform, "\"Windows\"");
        assert_eq!(synced.sec_ch_ua_mobile, "?0");

        // Проверяем store_response_cookies -> Cookie вставляется в позицию из ws_headers_order и в H2 CONNECT
        let mut resp_headers = HeaderMap::new();
        resp_headers.insert(
            http::header::SET_COOKIE,
            HeaderValue::from_static("__cf_bm=abc123; Path=/; HttpOnly"),
        );
        synced.store_response_cookies("wss://vpn.example.com/socket", &resp_headers);
        let ws_with_cookie = synced
            .build_ws_request("wss://vpn.example.com/socket", None)
            .unwrap();
        let keys_c: Vec<&str> = ws_with_cookie.headers().keys().map(|k| k.as_str()).collect();
        let pos_cookie = keys_c.iter().position(|&k| k == "cookie").unwrap();
        let pos_ws_key = keys_c.iter().position(|&k| k == "sec-websocket-key").unwrap();
        assert!(
            pos_cookie < pos_ws_key,
            "Cookie header must be ordered according to ws_headers_order (before Sec-WebSocket-Key)"
        );

        let h2_req = synced
            .build_h2_ws_request("wss://vpn.example.com/socket", None)
            .unwrap();
        assert_eq!(h2_req.method(), http::Method::CONNECT);
        assert_eq!(h2_req.uri().scheme_str(), Some("https"));
        assert_eq!(
            h2_req
                .headers()
                .get("sec-websocket-version")
                .and_then(|v| v.to_str().ok()),
            Some("13")
        );
        assert_eq!(
            h2_req
                .headers()
                .get("sec-websocket-extensions")
                .and_then(|v| v.to_str().ok()),
            Some("permessage-deflate; client_max_window_bits")
        );
        assert!(h2_req.headers().contains_key(http::header::COOKIE));
        assert!(!h2_req.headers().contains_key("upgrade"));
        assert!(!h2_req.headers().contains_key("connection"));

        // Очищаем глобальный реестр после теста
        set_browser_profiles(Vec::new());
    }

    #[test]
    fn test_apply_to_reqwest_pragma_and_priority_per_profile() {
        let _guard = crate::boring_tls::BROWSER_PROFILE_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        use crate::boring_tls::set_browser_profiles;
        use crate::config::BrowserProfileConfig;

        set_browser_profiles(Vec::new());
        let client = reqwest::Client::new();

        let chrome = BrowserProfile::for_fingerprint(TlsFingerprint::Chrome);
        let mut observed_priorities = std::collections::HashSet::new();
        for _ in 0..128 {
            let chrome_req = chrome
                .apply_to_reqwest(client.post("https://example.com/traffic"), None, None)
                .build()
                .unwrap();
            assert!(!chrome_req.headers().contains_key("pragma"));
            let priority = chrome_req
                .headers()
                .get("priority")
                .and_then(|v| v.to_str().ok())
                .expect("Chrome profile must send Priority")
                .to_string();
            assert!(
                CHROME_PRIORITY_VARIANTS.contains(&priority.as_str()),
                "Unexpected Chrome Priority value: {priority}"
            );
            observed_priorities.insert(priority);
        }
        assert!(
            observed_priorities.len() >= 2,
            "Chrome Priority header must be variable across requests, observed: {observed_priorities:?}"
        );

        let safari = BrowserProfile::for_fingerprint(TlsFingerprint::Safari);
        let safari_req = safari
            .apply_to_reqwest(client.post("https://example.com/traffic"), None, None)
            .build()
            .unwrap();
        assert!(!safari_req.headers().contains_key("pragma"));
        assert!(!safari_req.headers().contains_key("priority"));

        let firefox = BrowserProfile::for_fingerprint(TlsFingerprint::Firefox);
        assert!(firefox.priority_header.is_none());
        assert_eq!(
            firefox.priority_variants,
            FIREFOX_PRIORITY_VARIANTS
                .iter()
                .map(|s| s.to_string())
                .collect::<Vec<_>>()
        );
        let mut firefox_observed = std::collections::HashSet::new();
        for _ in 0..256 {
            let ff_req = firefox
                .apply_to_reqwest(client.post("https://example.com/traffic"), None, None)
                .build()
                .unwrap();
            assert!(!ff_req.headers().contains_key("pragma"));
            let priority = ff_req
                .headers()
                .get("priority")
                .and_then(|v| v.to_str().ok())
                .expect("Firefox profile must send one of the observed Priority variants")
                .to_string();
            assert!(
                FIREFOX_PRIORITY_VARIANTS.contains(&priority.as_str()),
                "Unexpected Firefox Priority value: {priority}"
            );
            firefox_observed.insert(priority);
        }
        assert!(
            firefox_observed.len() >= 2,
            "Firefox Priority header must vary across requests, observed: {firefox_observed:?}"
        );

        set_browser_profiles(vec![BrowserProfileConfig {
            name: "Chrome".to_string(),
            send_pragma_no_cache: Some(true),
            priority_header: Some("none".to_string()),
            ..Default::default()
        }]);
        let custom_chrome = BrowserProfile::for_fingerprint(TlsFingerprint::Chrome);
        let custom_req = custom_chrome
            .apply_to_reqwest(client.post("https://example.com/traffic"), None, None)
            .build()
            .unwrap();
        assert_eq!(
            custom_req.headers().get("pragma").and_then(|v| v.to_str().ok()),
            Some("no-cache")
        );
        assert!(!custom_req.headers().contains_key("priority"));

        set_browser_profiles(vec![BrowserProfileConfig {
            name: "Chrome".to_string(),
            priority_variants: vec!["u=2".to_string(), "u=4, i".to_string()],
            ..Default::default()
        }]);
        let custom_variants = BrowserProfile::for_fingerprint(TlsFingerprint::Chrome);
        let mut custom_observed = std::collections::HashSet::new();
        for _ in 0..64 {
            let req = custom_variants
                .apply_to_reqwest(client.post("https://example.com/traffic"), None, None)
                .build()
                .unwrap();
            let priority = req
                .headers()
                .get("priority")
                .and_then(|v| v.to_str().ok())
                .expect("custom variants must be sent")
                .to_string();
            assert!(priority == "u=2" || priority == "u=4, i");
            custom_observed.insert(priority);
        }
        assert_eq!(custom_observed.len(), 2);

        // Firefox: пустой `priority_header` и variants=["none"] отключают Priority (?fetch=no-priority).
        set_browser_profiles(vec![BrowserProfileConfig {
            name: "Firefox".to_string(),
            priority_header: Some(String::new()),
            ..Default::default()
        }]);
        let ff_no_priority = BrowserProfile::for_fingerprint(TlsFingerprint::Firefox);
        let ff_no_priority_req = ff_no_priority
            .apply_to_reqwest(client.post("https://example.com/traffic"), None, None)
            .build()
            .unwrap();
        assert!(!ff_no_priority_req.headers().contains_key("priority"));

        set_browser_profiles(vec![BrowserProfileConfig {
            name: "Firefox".to_string(),
            priority_variants: vec!["none".to_string()],
            ..Default::default()
        }]);
        let ff_none_variant = BrowserProfile::for_fingerprint(TlsFingerprint::Firefox);
        let ff_none_variant_req = ff_none_variant
            .apply_to_reqwest(client.post("https://example.com/traffic"), None, None)
            .build()
            .unwrap();
        assert!(!ff_none_variant_req.headers().contains_key("priority"));

        set_browser_profiles(Vec::new());
    }

    async fn capture_h2_wire_settings(
        builder: reqwest::ClientBuilder,
    ) -> Vec<(u16, u32)> {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let srv = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut preface = [0u8; 24];
            sock.read_exact(&mut preface).await.unwrap();
            assert_eq!(&preface, b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n");

            let mut hdr = [0u8; 9];
            sock.read_exact(&mut hdr).await.unwrap();
            let len = ((hdr[0] as usize) << 16) | ((hdr[1] as usize) << 8) | (hdr[2] as usize);
            let ftype = hdr[3];
            assert_eq!(ftype, 0x04, "First HTTP/2 frame after preface must be SETTINGS");

            let mut payload = vec![0u8; len];
            sock.read_exact(&mut payload).await.unwrap();

            let mut settings = Vec::new();
            for chunk in payload.chunks_exact(6) {
                let id = u16::from_be_bytes([chunk[0], chunk[1]]);
                let val = u32::from_be_bytes([chunk[2], chunk[3], chunk[4], chunk[5]]);
                settings.push((id, val));
            }

            // Отправляем пустой SETTINGS + ACK, чтобы reqwest корректно завершил handshake
            let _ = sock
                .write_all(&[
                    0, 0, 0, 0x04, 0x00, 0, 0, 0, 0,
                    0, 0, 0, 0x04, 0x01, 0, 0, 0, 0,
                ])
                .await;
            settings
        });

        let client = builder.http2_prior_knowledge().build().unwrap();
        let url = format!("http://{}/probe", addr);
        let _ = tokio::time::timeout(
            std::time::Duration::from_millis(500),
            client.get(url).send(),
        )
        .await;

        srv.await.unwrap()
    }

    #[tokio::test]
    async fn test_h2_settings_and_orders_per_browser_and_overrides() {
        use crate::boring_tls::set_browser_profiles;
        use crate::config::BrowserProfileConfig;

        let (chrome, ff, safari, custom) = {
            let _guard = crate::boring_tls::BROWSER_PROFILE_TEST_LOCK
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            set_browser_profiles(Vec::new());
            let chrome = BrowserProfile::for_fingerprint(TlsFingerprint::Chrome);
            let ff = BrowserProfile::for_fingerprint(TlsFingerprint::Firefox);
            let safari = BrowserProfile::for_fingerprint(TlsFingerprint::Safari);

            set_browser_profiles(vec![BrowserProfileConfig {
                name: "Chrome".to_string(),
                h2_header_table_size: Some(0),
                h2_max_frame_size: Some(32_768),
                h2_max_concurrent_streams: Some(256),
                h2_pseudo_headers_order: Some("m,p,a,s".to_string()),
                h2_headers_order: vec!["x-custom".to_string(), "user-agent".to_string()],
                ..Default::default()
            }]);
            let custom = BrowserProfile::for_fingerprint(TlsFingerprint::Chrome);
            set_browser_profiles(Vec::new());
            (chrome, ff, safari, custom)
        };

        assert_eq!(chrome.h2_pseudo_order, h2::ext::PseudoHeaderOrder::Masp);
        assert_eq!(ff.h2_pseudo_order, h2::ext::PseudoHeaderOrder::Mpas);
        assert_eq!(ff.h2_max_header_list_size, None);
        assert_eq!(safari.h2_pseudo_order, h2::ext::PseudoHeaderOrder::Mspa);
        assert_eq!(custom.h2_pseudo_order, h2::ext::PseudoHeaderOrder::Mpas);
        assert_eq!(custom.h2_header_table_size, None);
        assert_eq!(custom.h2_max_frame_size, Some(32_768));
        assert_eq!(custom.h2_max_concurrent_streams, Some(256));
        assert_eq!(
            custom.h2_headers_order.as_ref().unwrap().as_slice(),
            &[
                HeaderName::from_static("x-custom"),
                HeaderName::from_static("user-agent"),
            ]
        );

        let ws_req = ff.build_h2_ws_request("wss://cdn.example.com/ws", None).unwrap();
        assert_eq!(
            ws_req.extensions().get::<h2::ext::PseudoHeaderOrder>(),
            Some(&h2::ext::PseudoHeaderOrder::Mpas)
        );
        assert!(ws_req.extensions().get::<h2::ext::HeaderOrder>().is_some());

        let decoy_req = safari.build_h2_decoy_get_request("wss://cdn.example.com/ws").unwrap();
        assert_eq!(
            decoy_req.extensions().get::<h2::ext::PseudoHeaderOrder>(),
            Some(&h2::ext::PseudoHeaderOrder::Mspa)
        );
        assert!(decoy_req.extensions().get::<h2::ext::HeaderOrder>().is_some());

        let chrome_settings = capture_h2_wire_settings(
            chrome
                .build_reqwest_builder(Arc::clone(&chrome.cookie_jar))
                .unwrap(),
        )
        .await;
        assert_eq!(
            chrome_settings,
            vec![(1, 65_536), (2, 0), (4, 6_291_456), (6, 262_144)]
        );

        let ff_settings = capture_h2_wire_settings(
            ff.build_reqwest_builder(Arc::clone(&ff.cookie_jar))
                .unwrap(),
        )
        .await;
        assert_eq!(
            ff_settings,
            vec![(1, 65_536), (2, 0), (4, 131_072), (5, 16_384)]
        );

        let safari_settings = capture_h2_wire_settings(
            safari
                .build_reqwest_builder(Arc::clone(&safari.cookie_jar))
                .unwrap(),
        )
        .await;
        assert_eq!(
            safari_settings,
            vec![(2, 0), (3, 100), (4, 4_194_304), (6, 65_536)]
        );

        let custom_settings = capture_h2_wire_settings(
            custom
                .build_reqwest_builder(Arc::clone(&custom.cookie_jar))
                .unwrap(),
        )
        .await;
        assert_eq!(
            custom_settings,
            vec![(2, 0), (3, 256), (4, 6_291_456), (5, 32_768), (6, 262_144)]
        );
    }

    #[test]
    fn browser_profile_random_produces_valid_ua_and_headers() {
        for _ in 0..8 {
            let p = BrowserProfile::random();
            assert!(!p.user_agent.is_empty());
            assert!(!p.accept_language.is_empty());
            assert!(!p.accept_encoding.is_empty());
            assert!(!p.ws_headers_order.is_empty());
        }
    }
}
