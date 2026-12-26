use base64::prelude::*;
use boring::ssl::{
    CertificateCompressionAlgorithm, CertificateCompressor, ConnectConfiguration, SslCipherId,
    SslConnector, SslConnectorBuilder, SslMethod, SslRef, SslVerifyMode, SslVersion,
    Tls13CipherList,
};
use foreign_types::ForeignTypeRef;
use boring::x509::store::X509StoreBuilder;
use boring::x509::X509;
use rand::RngExt;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::str::FromStr;
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, LazyLock, Mutex, RwLock};
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

/// Режим маскировки TLS-отпечатка (ClientHello JA3 / JA4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum TlsFingerprint {
    /// Автоматический выбор реалистичного профиля браузера под текущую ОС
    /// со 100% синхронизацией L4 (TLS ClientHello) и L7 (HTTP-заголовки).
    #[default]
    Auto,
    /// Google Chrome / Microsoft Edge / Chromium (v135–153+):
    /// GREASE включен, перестановка расширений (permute_extensions = true),
    /// кривые X25519MLKEM768/X25519:P-256:P-384, OCSP Stapling + SCT, шифры AES-128 -> AES-256 -> ChaCha20.
    Chrome,
    /// Mozilla Firefox (NSS v162+):
    /// GREASE выключен, фиксированный порядок расширений (permute_extensions = false),
    /// кривые X25519MLKEM768:X25519:P-256:P-384:P-521, три key_share (X25519MLKEM768, X25519, P-256),
    /// TLS 1.3 cipher order AES-128-GCM -> ChaCha20-Poly1305 -> AES-256-GCM,
    /// OCSP Stapling + SCT, ECH GREASE, cert_compression [zlib, brotli, zstd].
    Firefox,
    /// Apple Safari / WebKit (macOS / iOS 27.2+):
    /// GREASE включен, фиксированный порядок расширений (permute_extensions = false),
    /// кривые X25519MLKEM768:X25519:P-256:P-384:P-521, OCSP Stapling + SCT, cert_compression [zlib].
    Safari,
    /// Полиморфный браузерный отпечаток:
    /// Генерирует валидный браузерный ClientHello со случайной комбинацией GREASE,
    /// перестановки расширений, набора кривых (с P-521 или без), SCT и порядка шифров TLS 1.2
    /// для обхода сигнатурных блокировок статических JA3/JA4 хешей на ТСПУ.
    Randomized,
}

impl TlsFingerprint {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Chrome => "chrome",
            Self::Firefox => "firefox",
            Self::Safari => "safari",
            Self::Randomized => "randomized",
        }
    }

    /// Разрешает `Auto` в конкретное семейство браузера с учётом целевой ОС и случайного зерна.
    pub fn resolve_for_os(self, seed: u64) -> Self {
        match self {
            Self::Auto => {
                #[cfg(target_os = "ios")]
                {
                    let _ = seed;
                    Self::Safari
                }
                #[cfg(target_os = "macos")]
                {
                    match seed % 2 {
                        0 => Self::Chrome,
                        _ => Self::Safari,
                    }
                }
                #[cfg(target_os = "android")]
                {
                    let _ = seed;
                    Self::Chrome
                }
                #[cfg(not(any(target_os = "ios", target_os = "macos", target_os = "android")))]
                {
                    let _ = seed;
                    Self::Chrome
                }
            }
            concrete => concrete,
        }
    }
}

impl fmt::Display for TlsFingerprint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for TlsFingerprint {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "" | "auto" | "default" => Ok(Self::Auto),
            "chrome" | "chromium" | "edge" | "yabrowser" => Ok(Self::Chrome),
            "firefox" | "ff" | "mozilla" | "nss" => Ok(Self::Firefox),
            "safari" | "webkit" | "apple" | "ios" => Ok(Self::Safari),
            "randomized" | "random" | "polymorphic" | "shuffle" => Ok(Self::Randomized),
            other => anyhow::bail!(
                "Unknown tls_fingerprint '{other}' (expected: auto, chrome, firefox, safari, randomized)"
            ),
        }
    }
}

impl Serialize for TlsFingerprint {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for TlsFingerprint {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        Self::from_str(&s).map_err(serde::de::Error::custom)
    }
}

/// Настройки L4 TCP-фрагментации исходящего TLS `ClientHello` (`tlshello`).
/// Режет только первую TLS Handshake-запись (`0x16 0x03 ...`) на мелкие TCP-сегменты
/// (например `10..20` байт), после чего отключает перехват и работает с нулевым оверхедом.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TlsFragConfig {
    pub enabled: bool,
    pub min_len: usize,
    pub max_len: usize,
    pub min_delay_ms: u64,
    pub max_delay_ms: u64,
}

impl Default for TlsFragConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            min_len: 10,
            max_len: 20,
            min_delay_ms: 0,
            max_delay_ms: 0,
        }
    }
}

enum FragPhase {
    Armed {
        cfg: TlsFragConfig,
    },
    Fragmenting {
        cfg: TlsFragConfig,
        remaining: usize,
        chunk_rem: usize,
        sleep: Option<Pin<Box<tokio::time::Sleep>>>,
        yield_next: bool,
    },
    Done,
}

/// Прозрачная L4-обёртка над потоком перед `tokio_boring::connect` для фрагментации `TLS ClientHello`.
pub struct TlsHelloFragStream<S> {
    inner: S,
    phase: FragPhase,
}

impl<S> TlsHelloFragStream<S> {
    pub fn new(inner: S, cfg: TlsFragConfig) -> Self {
        let phase = if cfg.enabled {
            FragPhase::Armed { cfg }
        } else {
            FragPhase::Done
        };
        Self { inner, phase }
    }

    pub fn get_ref(&self) -> &S {
        &self.inner
    }

    pub fn get_mut(&mut self) -> &mut S {
        &mut self.inner
    }

    pub fn into_inner(self) -> S {
        self.inner
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for TlsHelloFragStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for TlsHelloFragStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let this = self.get_mut();
        if buf.is_empty() {
            return Pin::new(&mut this.inner).poll_write(cx, buf);
        }

        if let FragPhase::Armed { cfg } = this.phase {
            if cfg.enabled && buf.len() >= 5 && buf[0] == 0x16 && buf[1] == 0x03 {
                let record_len = u16::from_be_bytes([buf[3], buf[4]]) as usize;
                this.phase = FragPhase::Fragmenting {
                    cfg,
                    remaining: 5 + record_len,
                    chunk_rem: 0,
                    sleep: None,
                    yield_next: false,
                };
            } else {
                this.phase = FragPhase::Done;
            }
        }

        let mut finished = false;
        let res = match &mut this.phase {
            FragPhase::Done | FragPhase::Armed { .. } => {
                Pin::new(&mut this.inner).poll_write(cx, buf)
            }
            FragPhase::Fragmenting {
                cfg,
                remaining,
                chunk_rem,
                sleep,
                yield_next,
            } => {
                if let Some(s) = sleep.as_mut() {
                    match s.as_mut().poll(cx) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(()) => *sleep = None,
                    }
                }

                if *yield_next {
                    *yield_next = false;
                    cx.waker().wake_by_ref();
                    return Poll::Pending;
                }

                if *chunk_rem == 0 {
                    let lo = cfg.min_len.max(1);
                    let hi = cfg.max_len.max(lo);
                    *chunk_rem = if hi > lo {
                        rand::rng().random_range(lo..=hi)
                    } else {
                        lo
                    };
                }

                let to_write = buf.len().min(*remaining).min(*chunk_rem).max(1);
                match Pin::new(&mut this.inner).poll_write(cx, &buf[..to_write]) {
                    Poll::Pending => Poll::Pending,
                    Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
                    Poll::Ready(Ok(0)) => Poll::Ready(Ok(0)),
                    Poll::Ready(Ok(n)) => {
                        *remaining = remaining.saturating_sub(n);
                        *chunk_rem = chunk_rem.saturating_sub(n);
                        if *remaining == 0 {
                            finished = true;
                        } else if *chunk_rem == 0 {
                            let d_lo = cfg.min_delay_ms;
                            let d_hi = cfg.max_delay_ms.max(d_lo);
                            let delay = if d_hi > d_lo {
                                rand::rng().random_range(d_lo..=d_hi)
                            } else {
                                d_lo
                            };
                            if delay > 0 {
                                *sleep =
                                    Some(Box::pin(tokio::time::sleep(Duration::from_millis(delay))));
                            } else {
                                *yield_next = true;
                            }
                        }
                        Poll::Ready(Ok(n))
                    }
                }
            }
        };
        if finished {
            this.phase = FragPhase::Done;
        }
        res
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// Псевдоним TLS-потока BoringSSL поверх адаптера `TlsHelloFragStream`.
pub type AnetTlsStream<S> = tokio_boring::SslStream<TlsHelloFragStream<S>>;

/// Обёртка над `AnetTlsStream<S>`, позволяющая пропускать отправку TLS `close_notify`
/// при принудительном сбросе/таймауте/реконнекте соединения (без глобального `SSL_CTX_set_quiet_shutdown`).
pub struct AbortableTlsStream<S> {
    inner: AnetTlsStream<S>,
    suppress_close_notify: Arc<AtomicBool>,
}

impl<S> AbortableTlsStream<S> {
    pub fn new(inner: AnetTlsStream<S>, suppress_close_notify: Arc<AtomicBool>) -> Self {
        Self {
            inner,
            suppress_close_notify,
        }
    }

    pub fn suppress_flag(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.suppress_close_notify)
    }

    pub fn set_suppress_close_notify(&self, suppress: bool) {
        self.suppress_close_notify.store(suppress, Ordering::Release);
    }

    pub fn get_ref(&self) -> &AnetTlsStream<S> {
        &self.inner
    }

    pub fn get_mut(&mut self) -> &mut AnetTlsStream<S> {
        &mut self.inner
    }
}

impl<S> std::fmt::Debug for AbortableTlsStream<S> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AbortableTlsStream")
            .field("suppress_close_notify", &self.suppress_close_notify)
            .finish_non_exhaustive()
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for AbortableTlsStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncWrite for AbortableTlsStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[std::io::IoSlice<'_>],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        if self.suppress_close_notify.load(Ordering::Acquire) {
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// Конфигурация клиентского TLS-движка и защиты от активного спуфинга ТСПУ.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TlsClientConfig {
    /// Выбранный профиль TLS-отпечатка (`auto`, `chrome`, `firefox`, `safari`, `randomized`).
    pub fingerprint: TlsFingerprint,
    /// Зерно для детерминированной генерации параметров в рамках одного профиля `BrowserProfile`.
    pub random_seed: u64,
    /// Защита от активного спуфинга ТСПУ (MITM / подмены сертификата на этапе TLS Handshake).
    /// По умолчанию: `true` (включено).
    pub verify_peer: bool,
    /// Опциональный SHA-256 пиннинг сертификата или публичного ключа (SPKI) сервера (Hex или Base64).
    /// Позволяет защититься от активного спуфинга ТСПУ даже при использовании самоподписанного сертификата.
    pub pin_sha256: Option<String>,
    /// Опциональный пользовательский корневой/серверный сертификат (путь к PEM-файлу или inline PEM).
    pub ca_cert: Option<String>,
    /// Включить верификацию Merkle Tree Certificates (MTC, `X509_V_FLAG_USE_MTC_DRAFT_PLANTS_07`)
    /// и проверку цепочек с постквантовыми подписями ML-DSA в BoringSSL `X509StoreBuilder`.
    pub verify_mtc_certs: bool,
    /// Настройки L4-фрагментации TLS `ClientHello` (`tlshello`).
    pub tls_frag: TlsFragConfig,
}

impl Default for TlsClientConfig {
    fn default() -> Self {
        Self {
            fingerprint: TlsFingerprint::Auto,
            random_seed: rand::random(),
            verify_peer: true,
            pin_sha256: None,
            ca_cert: None,
            verify_mtc_certs: true,
            tls_frag: TlsFragConfig::default(),
        }
    }
}

impl TlsClientConfig {
    /// Возвращает копию конфигурации со свежим случайным зерном.
    pub fn with_fresh_seed(&self) -> Self {
        let mut cloned = self.clone();
        cloned.random_seed = rand::random();
        cloned
    }
}

/// Глобальная политика TLS по умолчанию (инициализируется из `[stealth]` и `[[servers]]` в `client.toml`).
static DEFAULT_TLS_CONFIG: LazyLock<RwLock<TlsClientConfig>> =
    LazyLock::new(|| RwLock::new(TlsClientConfig::default()));

/// Устанавливает глобальную конфигурацию TLS по умолчанию для новых профилей `BrowserProfile` и WS/TURNS коннекторов.
pub fn set_default_tls_config(config: TlsClientConfig) {
    if let Ok(mut guard) = DEFAULT_TLS_CONFIG.write() {
        *guard = config;
    }
}

/// Возвращает текущую глобальную конфигурацию TLS со свежим случайным зерном для новой сессии.
pub fn get_default_tls_config() -> TlsClientConfig {
    DEFAULT_TLS_CONFIG
        .read()
        .map(|g| g.with_fresh_seed())
        .unwrap_or_default()
}

/// Сериализация unit-тестов, модифицирующих глобальный реестр `CUSTOM_BROWSER_PROFILES`.
#[cfg(test)]
pub(crate) static BROWSER_PROFILE_TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// Глобальный реестр пользовательских переопределений профилей браузеров (`[[browser_profiles]]`).
static CUSTOM_BROWSER_PROFILES: LazyLock<RwLock<Vec<crate::config::BrowserProfileConfig>>> =
    LazyLock::new(|| RwLock::new(Vec::new()));

/// Устанавливает пользовательские переопределения профилей браузеров из `client.toml` или `server.toml`.
static BROWSER_PROFILES_GENERATION: AtomicU64 = AtomicU64::new(0);

/// Монотонный счётчик обновлений `[[browser_profiles]]` для инвалидации кэша `SslConnector`.
pub fn browser_profiles_generation() -> u64 {
    BROWSER_PROFILES_GENERATION.load(Ordering::Acquire)
}

pub fn set_browser_profiles(profiles: Vec<crate::config::BrowserProfileConfig>) {
    if let Ok(mut guard) = CUSTOM_BROWSER_PROFILES.write() {
        *guard = profiles;
    }
    BROWSER_PROFILES_GENERATION.fetch_add(1, Ordering::AcqRel);
    if let Ok(mut cache) = TLS_CONNECTOR_CACHE.write() {
        cache.clear();
    }
}

/// Возвращает пользовательское переопределение `[[browser_profiles]]` для указанного семейства браузера, если оно задано.
pub fn get_browser_profile_override(
    fp: TlsFingerprint,
) -> Option<crate::config::BrowserProfileConfig> {
    let target = match fp {
        TlsFingerprint::Chrome | TlsFingerprint::Auto => "chrome",
        TlsFingerprint::Firefox => "firefox",
        TlsFingerprint::Safari => "safari",
        TlsFingerprint::Randomized => return None,
    };
    let guard = CUSTOM_BROWSER_PROFILES.read().ok()?;
    guard
        .iter()
        .find(|p| {
            p.name.trim().eq_ignore_ascii_case(target)
                || p.name
                    .trim()
                    .parse::<TlsFingerprint>()
                    .ok()
                    .is_some_and(|parsed| parsed.as_str() == target)
        })
        .cloned()
}

/// Однократно загруженный кэш системных корневых сертификатов ОС (Linux, Windows, macOS, Android, iOS).
static SYSTEM_ROOT_CERTS: LazyLock<Vec<X509>> = LazyLock::new(load_platform_root_certs);

fn load_platform_root_certs() -> Vec<X509> {
    let mut certs = Vec::new();
    let mut seen_der = std::collections::HashSet::new();

    fn push_unique_der(
        certs: &mut Vec<X509>,
        seen_der: &mut std::collections::HashSet<Vec<u8>>,
        der_bytes: &[u8],
    ) {
        if seen_der.insert(der_bytes.to_vec()) {
            if let Ok(x509) = X509::from_der(der_bytes) {
                certs.push(x509);
            }
        }
    }

    fn push_unique_cert(
        certs: &mut Vec<X509>,
        seen_der: &mut std::collections::HashSet<Vec<u8>>,
        cert: X509,
    ) {
        if let Ok(der) = cert.to_der() {
            if seen_der.insert(der) {
                certs.push(cert);
            }
        }
    }

    // 1. Нативное хранилище ОС (Windows CryptoAPI/schannel, macOS/iOS Keychain, Linux openssl-probe)
    let native_result = rustls_native_certs::load_native_certs();
    for der in native_result.certs {
        push_unique_der(&mut certs, &mut seen_der, der.as_ref());
    }

    // 2. Встроенный бандл корневых сертификатов Mozilla WebPKI (CCADB).
    for root_der in webpki_root_certs::TLS_SERVER_ROOT_CERTS {
        push_unique_der(&mut certs, &mut seen_der, root_der.as_ref());
    }

    // 3. Стандартные пути к PEM-бандлам в Linux / BSD / macOS
    const BUNDLE_PATHS: &[&str] = &[
        "/etc/ssl/certs/ca-certificates.crt",
        "/etc/pki/tls/certs/ca-bundle.crt",
        "/etc/ssl/ca-bundle.pem",
        "/etc/pki/tls/cacert.pem",
        "/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem",
        "/etc/ssl/cert.pem",
    ];
    for path in BUNDLE_PATHS {
        if let Ok(pem_bytes) = std::fs::read(path) {
            if let Ok(stack) = X509::stack_from_pem(&pem_bytes) {
                for cert in stack {
                    push_unique_cert(&mut certs, &mut seen_der, cert);
                }
                break;
            }
        }
    }

    // 4. Системные директории корневых сертификатов Android (Android 8..16+)
    for android_dir in [
        "/system/etc/security/cacerts",
        "/apex/com.android.conscrypt/cacerts",
    ] {
        if let Ok(entries) = std::fs::read_dir(android_dir) {
            for entry in entries.flatten() {
                if let Ok(bytes) = std::fs::read(entry.path()) {
                    if let Ok(stack) = X509::stack_from_pem(&bytes) {
                        for cert in stack {
                            push_unique_cert(&mut certs, &mut seen_der, cert);
                        }
                    } else {
                        push_unique_der(&mut certs, &mut seen_der, &bytes);
                    }
                }
            }
        }
    }

    certs
}

fn parse_custom_certs(ca_input: &str) -> anyhow::Result<Vec<X509>> {
    let trimmed = ca_input.trim();
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }
    let raw_bytes = if trimmed.contains("-----BEGIN CERTIFICATE-----") {
        trimmed.as_bytes().to_vec()
    } else {
        std::fs::read(trimmed).map_err(|e| {
            anyhow::anyhow!("Failed to read custom CA certificate file '{trimmed}': {e}")
        })?
    };

    if let Ok(stack) = X509::stack_from_pem(&raw_bytes) {
        if !stack.is_empty() {
            return Ok(stack);
        }
    }
    if let Ok(single) = X509::from_der(&raw_bytes) {
        return Ok(vec![single]);
    }
    anyhow::bail!("No valid X509 certificates found in custom CA input")
}

/// Разбирает строку SHA-256 пина в формате Hex (с двоеточиями или без, с префиксом `sha256/` или без) или Base64.
pub fn parse_sha256_pin(pin_str: &str) -> anyhow::Result<[u8; 32]> {
    let mut s = pin_str.trim();
    for prefix in ["sha256/", "sha256:", "SHA256/", "SHA256:"] {
        if let Some(rest) = s.strip_prefix(prefix) {
            s = rest.trim();
            break;
        }
    }

    let hex_candidate: String = s.chars().filter(|c| *c != ':' && *c != '-').collect();
    if hex_candidate.len() == 64 && hex_candidate.chars().all(|c| c.is_ascii_hexdigit()) {
        let mut out = [0u8; 32];
        for i in 0..32 {
            out[i] = u8::from_str_radix(&hex_candidate[i * 2..i * 2 + 2], 16)?;
        }
        return Ok(out);
    }

    if let Ok(decoded) = BASE64_STANDARD
        .decode(s)
        .or_else(|_| BASE64_URL_SAFE_NO_PAD.decode(s))
    {
        if decoded.len() == 32 {
            let mut out = [0u8; 32];
            out.copy_from_slice(&decoded);
            return Ok(out);
        }
    }

    anyhow::bail!(
        "Invalid tls_pin_sha256 format '{}': expected 64-char hex or 32-byte base64 SHA-256 digest",
        pin_str
    )
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(&mut s, "{b:02x}");
    }
    s
}

/// Вычисляет SHA-256 дайджест DER-представления сертификата и его SPKI (SubjectPublicKeyInfo).
pub fn cert_and_spki_sha256(cert: &boring::x509::X509Ref) -> (Option<[u8; 32]>, Option<[u8; 32]>) {
    let cert_hash = cert.to_der().ok().map(|der| {
        let digest = Sha256::digest(&der);
        let mut arr = [0u8; 32];
        arr.copy_from_slice(&digest);
        arr
    });

    let spki_hash = cert
        .public_key()
        .ok()
        .and_then(|pk| pk.public_key_to_der().ok())
        .map(|spki_der| {
            let digest = Sha256::digest(&spki_der);
            let mut arr = [0u8; 32];
            arr.copy_from_slice(&digest);
            arr
        });

    (cert_hash, spki_hash)
}

fn splitmix64(mut x: u64) -> u64 {
    x = x.wrapping_add(0x9e3779b97f4a7c15);
    x = (x ^ (x >> 30)).wrapping_mul(0xbf58476d1ce4e5b9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94d049bb133111eb);
    x ^ (x >> 31)
}

const CHROME_CIPHERS: &str = "\
    ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:\
    ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:\
    ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305:\
    ECDHE-RSA-AES128-SHA:ECDHE-RSA-AES256-SHA:\
    AES128-GCM-SHA256:AES256-GCM-SHA384:AES128-SHA:AES256-SHA";

const FIREFOX_CIPHERS: &str = "\
    ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:\
    ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305:\
    ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:\
    ECDHE-RSA-AES128-SHA:ECDHE-RSA-AES256-SHA:\
    AES128-GCM-SHA256:AES256-GCM-SHA384:AES128-SHA:AES256-SHA";

const SAFARI_CIPHERS: &str = "\
    ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-ECDSA-AES128-GCM-SHA256:\
    ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-AES256-GCM-SHA384:\
    ECDHE-RSA-AES128-GCM-SHA256:ECDHE-RSA-CHACHA20-POLY1305:\
    ECDHE-ECDSA-AES256-SHA:ECDHE-ECDSA-AES128-SHA:\
    ECDHE-RSA-AES256-SHA:ECDHE-RSA-AES128-SHA:\
    AES256-GCM-SHA384:AES128-GCM-SHA256:AES256-SHA:AES128-SHA";

const CHACHA_FIRST_CIPHERS: &str = "\
    ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305:\
    ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:\
    ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:\
    ECDHE-RSA-AES128-SHA:ECDHE-RSA-AES256-SHA:\
    AES128-GCM-SHA256:AES256-GCM-SHA384";

const CHROME_SIGALGS: &str = "\
    mldsa44:mldsa65:mldsa87:\
    ecdsa_secp256r1_sha256:rsa_pss_rsae_sha256:rsa_pkcs1_sha256:\
    ecdsa_secp384r1_sha384:rsa_pss_rsae_sha384:rsa_pkcs1_sha384:\
    rsa_pss_rsae_sha512:rsa_pkcs1_sha512";

/// Реальные Trust Anchor ID из ClientHello Chrome 159 (расширение `0xca34`):
/// сериализованный список `00 b8` + 184 байта relative OID (28 идентификаторов).
const CHROME_TRUST_ANCHOR_IDS: &[&str] = &[
    "44947.2.1",
    "44947.2.6",
    "44947.2.13",
    "44947.2.14",
    "44947.2.15",
    "44947.2.18",
    "44947.2.19",
    "44947.2.20",
    "52580.200109.1.7",
    "52580.200109.1.8",
    "52580.200109.1.9",
    "52580.200109.1.10",
    "52580.200109.1.11",
    "52580.200109.1.12",
    "52580.200109.1.13",
    "52580.200109.1.18",
    "52580.200109.1.19",
    "11129.9.1",
    "11129.9.4",
    "11129.9.5",
    "11129.9.6",
    "11129.9.7",
    "11129.9.8",
    "11129.9.10",
    "11129.9.11",
    "11129.9.12",
    "11129.9.13",
    "11129.9.15",
];

const FIREFOX_SIGALGS: &str = "\
    ecdsa_secp256r1_sha256:ecdsa_secp384r1_sha384:ecdsa_secp521r1_sha512:\
    rsa_pss_rsae_sha256:rsa_pss_rsae_sha384:rsa_pss_rsae_sha512:\
    rsa_pkcs1_sha256:rsa_pkcs1_sha384:rsa_pkcs1_sha512:\
    ecdsa_sha1:rsa_pkcs1_sha1";

/// Порядок TLS 1.3 cipher suites из живого ClientHello Firefox 162.
const FIREFOX_TLS13_CIPHER_ORDER: &[SslCipherId] = &[
    SslCipherId::AES_128_GCM_SHA256,
    SslCipherId::CHACHA20_POLY1305_SHA256,
    SslCipherId::AES_256_GCM_SHA384,
];

/// Группы `key_share` из живого ClientHello Firefox 162:
/// `X25519MLKEM768` (1216 Б), `x25519` (32 Б), `secp256r1` (65 Б).
const FIREFOX_CLIENT_KEY_SHARES: &[u16] = &[0x11ec, 0x001d, 0x0017];

const SAFARI_SIGALGS: &str = "\
    ecdsa_secp256r1_sha256:rsa_pss_rsae_sha256:rsa_pkcs1_sha256:\
    ecdsa_secp384r1_sha384:ecdsa_secp521r1_sha512:\
    rsa_pss_rsae_sha384:rsa_pss_rsae_sha512:\
    rsa_pkcs1_sha384:rsa_pkcs1_sha512:\
    ecdsa_sha1:rsa_pkcs1_sha1";

const CERT_COMPRESSION_ZSTD_ID: u16 = 3;

struct BrotliCertDecompressor;

impl CertificateCompressor for BrotliCertDecompressor {
    const ALGORITHM: CertificateCompressionAlgorithm = CertificateCompressionAlgorithm::BROTLI;
    const CAN_COMPRESS: bool = false;
    const CAN_DECOMPRESS: bool = true;

    fn decompress<W>(&self, input: &[u8], output: &mut W) -> std::io::Result<()>
    where
        W: std::io::Write,
    {
        brotli::BrotliDecompress(&mut std::io::Cursor::new(input), output)
    }
}

struct ZlibCertDecompressor;

impl CertificateCompressor for ZlibCertDecompressor {
    const ALGORITHM: CertificateCompressionAlgorithm = CertificateCompressionAlgorithm::ZLIB;
    const CAN_COMPRESS: bool = false;
    const CAN_DECOMPRESS: bool = true;

    fn decompress<W>(&self, input: &[u8], output: &mut W) -> std::io::Result<()>
    where
        W: std::io::Write,
    {
        let mut decoder = flate2::read::ZlibDecoder::new(input);
        std::io::copy(&mut decoder, output)?;
        Ok(())
    }
}

unsafe extern "C" fn zstd_cert_decompress(
    _ssl: *mut boring_sys::SSL,
    out: *mut *mut boring_sys::CRYPTO_BUFFER,
    uncompressed_len: usize,
    input: *const u8,
    input_len: usize,
) -> std::os::raw::c_int {
    if out.is_null() {
        return 0;
    }
    let input_slice = if input.is_null() || input_len == 0 {
        &[]
    } else {
        unsafe { std::slice::from_raw_parts(input, input_len) }
    };
    let mut data: *mut u8 = std::ptr::null_mut();
    let buffer = unsafe { boring_sys::CRYPTO_BUFFER_alloc(&mut data, uncompressed_len) };
    if buffer.is_null() {
        return 0;
    }
    let out_slice = if uncompressed_len == 0 {
        &mut []
    } else {
        unsafe { std::slice::from_raw_parts_mut(data, uncompressed_len) }
    };
    let mut cursor = std::io::Cursor::new(out_slice);
    let ok = zstd::stream::copy_decode(std::io::Cursor::new(input_slice), &mut cursor).is_ok()
        && cursor.position() as usize == uncompressed_len;
    if !ok {
        unsafe { boring_sys::CRYPTO_BUFFER_free(buffer) };
        return 0;
    }
    unsafe { *out = buffer };
    1
}

fn register_zstd_cert_decompressor(builder: &mut SslConnectorBuilder) {
    // SAFETY: builder owns a valid SSL_CTX; callback obeys BoringSSL cert decompression contract.
    let rc = unsafe {
        boring_sys::SSL_CTX_add_cert_compression_alg(
            builder.as_ptr(),
            CERT_COMPRESSION_ZSTD_ID,
            None,
            Some(zstd_cert_decompress),
        )
    };
    if rc != 1 {
        log::debug!("[TLS] Failed to register zstd certificate decompression algorithm");
    }
}

fn apply_cert_compression(
    builder: &mut SslConnectorBuilder,
    configured: &[String],
    defaults: &[&str],
) {
    let active: Vec<&str> = if configured.is_empty() {
        defaults.to_vec()
    } else {
        configured
            .iter()
            .map(String::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .collect()
    };

    if active.iter().any(|a| {
        a.eq_ignore_ascii_case("none")
            || a.eq_ignore_ascii_case("off")
            || a.eq_ignore_ascii_case("disabled")
    }) {
        return;
    }

    let mut seen_zlib = false;
    let mut seen_brotli = false;
    let mut seen_zstd = false;

    for algo in active {
        match algo.to_ascii_lowercase().as_str() {
            "zlib" | "deflate" => {
                if !seen_zlib {
                    seen_zlib = true;
                    if let Err(e) = builder.add_certificate_compression_algorithm(ZlibCertDecompressor) {
                        log::debug!("[TLS] Failed to register zlib cert compression: {e}");
                    }
                }
            }
            "brotli" | "br" => {
                if !seen_brotli {
                    seen_brotli = true;
                    if let Err(e) = builder.add_certificate_compression_algorithm(BrotliCertDecompressor) {
                        log::debug!("[TLS] Failed to register brotli cert compression: {e}");
                    }
                }
            }
            "zstd" => {
                if !seen_zstd {
                    seen_zstd = true;
                    register_zstd_cert_decompressor(builder);
                }
            }
            other => {
                log::debug!("[TLS] Ignoring unknown cert_compression algorithm '{other}'");
            }
        }
    }
}

fn encode_asn1_oid_component(mut val: u64, out: &mut Vec<u8>) {
    let mut tmp = [0u8; 10];
    let mut len = 0usize;
    loop {
        tmp[len] = (val & 0x7f) as u8;
        len += 1;
        val >>= 7;
        if val == 0 {
            break;
        }
    }
    for i in (0..len).rev() {
        let mut b = tmp[i];
        if i != 0 {
            b |= 0x80;
        }
        out.push(b);
    }
}

/// Разбирает Trust Anchor ID (relative OID вроде `"44947.1"` / `"32473.1"` или hex `"hex:81fd5901"` / `"0x..."`).
pub fn parse_trust_anchor_id(spec: &str) -> anyhow::Result<Vec<u8>> {
    let s = spec.trim();
    anyhow::ensure!(!s.is_empty(), "Trust anchor ID cannot be empty");

    if let Some(hex_raw) = s
        .strip_prefix("hex:")
        .or_else(|| s.strip_prefix("HEX:"))
        .or_else(|| s.strip_prefix("0x"))
        .or_else(|| s.strip_prefix("0X"))
    {
        let clean: String = hex_raw
            .chars()
            .filter(|c| !matches!(c, ':' | '-' | ' ' | '\t'))
            .collect();
        anyhow::ensure!(
            !clean.is_empty() && clean.len() % 2 == 0,
            "Invalid hex trust anchor ID '{spec}'"
        );
        let mut bytes = Vec::with_capacity(clean.len() / 2);
        for chunk in clean.as_bytes().chunks_exact(2) {
            let pair = std::str::from_utf8(chunk)?;
            bytes.push(u8::from_str_radix(pair, 16)?);
        }
        anyhow::ensure!(
            bytes.len() <= u8::MAX as usize,
            "Trust anchor ID exceeds 255 bytes"
        );
        return Ok(bytes);
    }

    let mut out = Vec::new();
    for part in s.split('.') {
        let trimmed = part.trim();
        anyhow::ensure!(!trimmed.is_empty(), "Invalid relative OID '{spec}'");
        let comp: u64 = trimmed
            .parse()
            .map_err(|e| anyhow::anyhow!("Invalid relative OID component '{trimmed}': {e}"))?;
        encode_asn1_oid_component(comp, &mut out);
    }
    anyhow::ensure!(
        !out.is_empty() && out.len() <= u8::MAX as usize,
        "Trust anchor ID '{spec}' has invalid length"
    );
    Ok(out)
}

fn apply_trust_anchors(
    builder: &mut SslConnectorBuilder,
    ov: Option<&crate::config::BrowserProfileConfig>,
    family: TlsFingerprint,
) {
    let default_ids: &[&str] = match family {
        TlsFingerprint::Chrome | TlsFingerprint::Auto => CHROME_TRUST_ANCHOR_IDS,
        _ => &[],
    };
    let explicit_ids: Vec<&str> = ov
        .map(|o| {
            o.trust_anchor_ids
                .iter()
                .map(|s| s.trim())
                .filter(|s| !s.is_empty())
                .collect()
        })
        .unwrap_or_default();
    let requested = ov.and_then(|o| o.trust_anchors);
    let use_default = requested.is_none() && explicit_ids.is_empty() && !default_ids.is_empty();
    let send_empty_marker = requested == Some(true) && explicit_ids.is_empty() && !use_default;
    let enabled = match requested {
        Some(false) => false,
        _ => !explicit_ids.is_empty() || use_default || send_empty_marker,
    };
    if !enabled {
        return;
    }

    let ids: Vec<&str> = if !explicit_ids.is_empty() {
        explicit_ids
    } else if use_default {
        default_ids.to_vec()
    } else {
        Vec::new()
    };

    let mut parsed_ids = Vec::with_capacity(ids.len());
    for trimmed in ids {
        match parse_trust_anchor_id(trimmed) {
            Ok(bytes) => parsed_ids.push(bytes),
            Err(e) => {
                log::warn!("[TLS] Ignoring invalid trust_anchor_id '{trimmed}': {e}");
            }
        }
    }

    if parsed_ids.is_empty() {
        if let Err(e) = builder.set_requested_trust_anchors_bytes(&[]) {
            log::debug!("[TLS] Failed to enable empty TLSEXT_TYPE_trust_anchors (0xca34): {e}");
        }
        return;
    }

    match boring::ssl::TrustAnchorIdList::new(&parsed_ids) {
        Ok(list) => {
            if let Err(e) = builder.set_requested_trust_anchors(&list) {
                log::debug!("[TLS] Failed to set requested trust anchors (0xca34): {e}");
            }
        }
        Err(e) => {
            log::warn!("[TLS] Failed to serialize TrustAnchorIdList: {e}");
        }
    }
}

fn set_curves_with_pqc_fallback(
    builder: &mut SslConnectorBuilder,
    curves: &str,
) -> anyhow::Result<()> {
    if builder.set_curves_list(curves).is_err() && curves.contains("X25519MLKEM768:") {
        let fallback = curves.replace("X25519MLKEM768:", "");
        builder.set_curves_list(&fallback)?;
    }
    Ok(())
}

/// Разрешённые per-connection TLS-расширения (`ech_grease`, `alps_h2`) из профиля браузера и `[[browser_profiles]]`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EffectiveTlsProfileExtensions {
    pub ech_grease: bool,
    pub alps_h2: bool,
}

fn effective_base_family(cfg: &TlsClientConfig) -> TlsFingerprint {
    match cfg.fingerprint.resolve_for_os(cfg.random_seed) {
        TlsFingerprint::Randomized => {
            if (cfg.random_seed & 1) == 0 {
                TlsFingerprint::Chrome
            } else {
                TlsFingerprint::Firefox
            }
        }
        TlsFingerprint::Auto => TlsFingerprint::Chrome,
        other => other,
    }
}

/// Возвращает итоговые значения `ech_grease` и `alps_h2` для заданного `TlsClientConfig`
/// с учётом переопределений `[[browser_profiles]]`.
pub fn effective_tls_profile_extensions(cfg: &TlsClientConfig) -> EffectiveTlsProfileExtensions {
    let base_family = effective_base_family(cfg);
    let ov = get_browser_profile_override(base_family);
    let (default_ech, default_alps) = match base_family {
        TlsFingerprint::Chrome | TlsFingerprint::Auto => (true, true),
        TlsFingerprint::Firefox => (true, false),
        TlsFingerprint::Safari => (false, false),
        TlsFingerprint::Randomized => (true, false),
    };
    EffectiveTlsProfileExtensions {
        ech_grease: ov.as_ref().and_then(|o| o.ech_grease).unwrap_or(default_ech),
        alps_h2: ov.as_ref().and_then(|o| o.alps_h2).unwrap_or(default_alps),
    }
}

/// Возвращает группы `key_share` TLS 1.3 для заданного профиля браузера.
/// Firefox 162 отправляет три ключа (`X25519MLKEM768`, `x25519`, `secp256r1`);
/// для остальных профилей используется встроенный выбор BoringSSL (до двух групп).
pub fn effective_client_key_shares(cfg: &TlsClientConfig) -> Option<Vec<u16>> {
    match effective_base_family(cfg) {
        TlsFingerprint::Firefox => Some(FIREFOX_CLIENT_KEY_SHARES.to_vec()),
        _ => None,
    }
}

/// Применяет per-connection TLS-расширения (`ech_grease` `0xfe0d`, `alps_h2` и
/// `key_share` для Firefox) к объекту `ConnectConfiguration` перед выполнением хендшейка BoringSSL.
pub fn apply_ssl_profile_extensions(
    ssl_config: &mut ConnectConfiguration,
    cfg: &TlsClientConfig,
    include_h2_alpn: bool,
) {
    let ext = effective_tls_profile_extensions(cfg);
    if ext.ech_grease {
        ssl_config.set_enable_ech_grease(true);
    }
    if ext.alps_h2 && include_h2_alpn {
        let ssl_ref: &SslRef = &*ssl_config;
        // SAFETY: ssl_ref points to a valid BoringSSL SSL instance prior to handshake.
        let rc = unsafe {
            boring_sys::SSL_add_application_settings(
                ssl_ref.as_ptr(),
                b"h2".as_ptr(),
                2,
                b"".as_ptr(),
                0,
            )
        };
        if rc != 1 {
            log::debug!("[TLS] Failed to enable ALPS for h2");
        }
    }
    if let Some(shares) = effective_client_key_shares(cfg) {
        let ssl_ref: &SslRef = &*ssl_config;
        // SAFETY: ssl_ref points to a valid BoringSSL SSL instance prior to handshake,
        // and `shares` is a unique subsequence of the configured supported groups.
        let rc = unsafe {
            boring_sys::SSL_set1_client_key_shares(
                ssl_ref.as_ptr(),
                shares.as_ptr(),
                shares.len(),
            )
        };
        if rc != 1 {
            log::debug!("[TLS] Failed to configure Firefox client key shares");
        }
    }
}

/// Создает базовый `SslConnectorBuilder` по заданной конфигурации профиля и защиты от активного спуфинга.
pub fn build_ssl_connector_base_with_config(
    cfg: &TlsClientConfig,
) -> anyhow::Result<SslConnectorBuilder> {
    let mut builder = SslConnector::builder(SslMethod::tls())?;

    builder.set_min_proto_version(Some(SslVersion::TLS1_2))?;
    builder.set_max_proto_version(Some(SslVersion::TLS1_3))?;

    let concrete_fp = cfg.fingerprint.resolve_for_os(cfg.random_seed);
    match concrete_fp {
        TlsFingerprint::Chrome | TlsFingerprint::Auto => {
            let ov = get_browser_profile_override(TlsFingerprint::Chrome);
            builder.set_grease_enabled(ov.as_ref().and_then(|o| o.grease).unwrap_or(true));
            builder.set_permute_extensions(
                ov.as_ref()
                    .and_then(|o| o.permute_extensions)
                    .unwrap_or(true),
            );
            if ov.as_ref().and_then(|o| o.session_ticket) == Some(false) {
                builder.set_options(boring::ssl::SslOptions::NO_TICKET);
            }
            let curves = ov
                .as_ref()
                .and_then(|o| o.curves.as_deref())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("X25519MLKEM768:X25519:P-256:P-384");
            set_curves_with_pqc_fallback(&mut builder, curves)?;
            if ov.as_ref().and_then(|o| o.ocsp_stapling).unwrap_or(true) {
                builder.enable_ocsp_stapling();
            }
            if ov
                .as_ref()
                .and_then(|o| o.signed_cert_timestamps)
                .unwrap_or(true)
            {
                builder.enable_signed_cert_timestamps();
            }
            apply_cert_compression(
                &mut builder,
                ov.as_ref().map(|o| o.cert_compression.as_slice()).unwrap_or(&[]),
                &["brotli"],
            );
            let ciphers = ov
                .as_ref()
                .and_then(|o| o.cipher_list.as_deref())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or(CHROME_CIPHERS);
            builder.set_cipher_list(ciphers)?;
            let sigalgs = ov
                .as_ref()
                .and_then(|o| o.sigalgs.as_deref())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or(CHROME_SIGALGS);
            let _ = builder.set_sigalgs_list(sigalgs);
            apply_trust_anchors(&mut builder, ov.as_ref(), TlsFingerprint::Chrome);
        }
        TlsFingerprint::Firefox => {
            let ov = get_browser_profile_override(TlsFingerprint::Firefox);
            builder.set_grease_enabled(ov.as_ref().and_then(|o| o.grease).unwrap_or(false));
            builder.set_permute_extensions(
                ov.as_ref()
                    .and_then(|o| o.permute_extensions)
                    .unwrap_or(false),
            );
            if ov.as_ref().and_then(|o| o.session_ticket) == Some(false) {
                builder.set_options(boring::ssl::SslOptions::NO_TICKET);
            }
            let curves = ov
                .as_ref()
                .and_then(|o| o.curves.as_deref())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("X25519MLKEM768:X25519:P-256:P-384:P-521");
            set_curves_with_pqc_fallback(&mut builder, curves)?;
            if ov.as_ref().and_then(|o| o.ocsp_stapling).unwrap_or(true) {
                builder.enable_ocsp_stapling();
            }
            if ov
                .as_ref()
                .and_then(|o| o.signed_cert_timestamps)
                .unwrap_or(true)
            {
                builder.enable_signed_cert_timestamps();
            }
            apply_cert_compression(
                &mut builder,
                ov.as_ref().map(|o| o.cert_compression.as_slice()).unwrap_or(&[]),
                &["zlib", "brotli", "zstd"],
            );
            let ciphers = ov
                .as_ref()
                .and_then(|o| o.cipher_list.as_deref())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or(FIREFOX_CIPHERS);
            builder.set_cipher_list(ciphers)?;
            let tls13_order: Vec<&[SslCipherId]> = FIREFOX_TLS13_CIPHER_ORDER
                .iter()
                .map(std::slice::from_ref)
                .collect();
            builder.set_tls13_cipher_list(&Tls13CipherList::new(&tls13_order))?;
            let sigalgs = ov
                .as_ref()
                .and_then(|o| o.sigalgs.as_deref())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or(FIREFOX_SIGALGS);
            let _ = builder.set_sigalgs_list(sigalgs);
            apply_trust_anchors(&mut builder, ov.as_ref(), TlsFingerprint::Firefox);
        }
        TlsFingerprint::Safari => {
            let ov = get_browser_profile_override(TlsFingerprint::Safari);
            builder.set_grease_enabled(ov.as_ref().and_then(|o| o.grease).unwrap_or(true));
            builder.set_permute_extensions(
                ov.as_ref()
                    .and_then(|o| o.permute_extensions)
                    .unwrap_or(false),
            );
            if !ov.as_ref().and_then(|o| o.session_ticket).unwrap_or(false) {
                builder.set_options(boring::ssl::SslOptions::NO_TICKET);
            }
            let curves = ov
                .as_ref()
                .and_then(|o| o.curves.as_deref())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("X25519MLKEM768:X25519:P-256:P-384:P-521");
            set_curves_with_pqc_fallback(&mut builder, curves)?;
            if ov.as_ref().and_then(|o| o.ocsp_stapling).unwrap_or(true) {
                builder.enable_ocsp_stapling();
            }
            if ov
                .as_ref()
                .and_then(|o| o.signed_cert_timestamps)
                .unwrap_or(true)
            {
                builder.enable_signed_cert_timestamps();
            }
            apply_cert_compression(
                &mut builder,
                ov.as_ref().map(|o| o.cert_compression.as_slice()).unwrap_or(&[]),
                &["zlib"],
            );
            let ciphers = ov
                .as_ref()
                .and_then(|o| o.cipher_list.as_deref())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or(SAFARI_CIPHERS);
            builder.set_cipher_list(ciphers)?;
            let sigalgs = ov
                .as_ref()
                .and_then(|o| o.sigalgs.as_deref())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or(SAFARI_SIGALGS);
            let _ = builder.set_sigalgs_list(sigalgs);
            apply_trust_anchors(&mut builder, ov.as_ref(), TlsFingerprint::Safari);
        }
        TlsFingerprint::Randomized => {
            let base_family = effective_base_family(cfg);
            let ov = get_browser_profile_override(base_family);
            let h1 = splitmix64(cfg.random_seed);
            let h2 = splitmix64(h1);

            let enable_sct = ((h1 >> 3) & 1) == 1;

            builder.set_grease_enabled(ov.as_ref().and_then(|o| o.grease).unwrap_or(true));
            builder.set_permute_extensions(
                ov.as_ref()
                    .and_then(|o| o.permute_extensions)
                    .unwrap_or(true),
            );
            builder.enable_ocsp_stapling();
            if enable_sct {
                builder.enable_signed_cert_timestamps();
            }

            let default_cc: &[&str] = match base_family {
                TlsFingerprint::Firefox => &["zlib", "brotli", "zstd"],
                TlsFingerprint::Safari => &["zlib"],
                _ => &["brotli"],
            };
            apply_cert_compression(
                &mut builder,
                ov.as_ref().map(|o| o.cert_compression.as_slice()).unwrap_or(&[]),
                default_cc,
            );

            match (h1 >> 4) % 4 {
                0 | 1 => set_curves_with_pqc_fallback(
                    &mut builder,
                    "X25519MLKEM768:X25519:P-256:P-384",
                )?,
                2 => set_curves_with_pqc_fallback(
                    &mut builder,
                    "X25519MLKEM768:X25519:P-256:P-384:P-521",
                )?,
                _ => builder.set_curves_list("X25519:P-256:P-384")?,
            }

            #[cfg(target_vendor = "apple")]
            let ciphers = match h2 % 4 {
                0 => CHROME_CIPHERS,
                1 => FIREFOX_CIPHERS,
                2 => SAFARI_CIPHERS,
                _ => CHACHA_FIRST_CIPHERS,
            };
            #[cfg(not(target_vendor = "apple"))]
            let ciphers = match h2 % 3 {
                0 => CHROME_CIPHERS,
                1 => FIREFOX_CIPHERS,
                _ => CHACHA_FIRST_CIPHERS,
            };
            builder.set_cipher_list(ciphers)?;

            let sigalgs = match (h2 >> 3) % 3 {
                0 => CHROME_SIGALGS,
                1 => FIREFOX_SIGALGS,
                _ => SAFARI_SIGALGS,
            };
            let _ = builder.set_sigalgs_list(sigalgs);
            apply_trust_anchors(&mut builder, ov.as_ref(), base_family);
        }
    }

    configure_verification(&mut builder, cfg)?;

    Ok(builder)
}

/// Собирает BoringSSL `X509StoreBuilder` с системными корневыми сертификатами,
/// пользовательскими CA и включённым (при `cfg.verify_mtc_certs`) флагом верификации
/// Merkle Tree Certificates (`X509_V_FLAG_USE_MTC_DRAFT_PLANTS_07`).
pub fn build_x509_store(cfg: &TlsClientConfig) -> anyhow::Result<X509StoreBuilder> {
    let mut store = X509StoreBuilder::new()?;
    let _ = store.set_default_paths();

    if cfg.verify_mtc_certs {
        use boring::x509::verify::X509VerifyFlags;
        let mtc_flag =
            X509VerifyFlags::from_bits_retain(boring_sys::X509_V_FLAG_USE_MTC_DRAFT_PLANTS_07 as _);
        if let Err(e) = store.try_set_flags(mtc_flag) {
            log::debug!("[TLS] Failed to enable MTC certificate verification flag: {e}");
        }
    }

    for cert in SYSTEM_ROOT_CERTS.iter() {
        let _ = store.add_cert(cert.clone());
    }

    if let Some(ref ca_str) = cfg.ca_cert {
        if !ca_str.trim().is_empty() {
            let custom_certs = parse_custom_certs(ca_str)?;
            for cert in custom_certs {
                let _ = store.add_cert(cert);
            }
        }
    }

    Ok(store)
}

fn configure_verification(
    builder: &mut SslConnectorBuilder,
    cfg: &TlsClientConfig,
) -> anyhow::Result<()> {
    if !cfg.verify_peer {
        builder.set_verify_callback(SslVerifyMode::NONE, |_preverify_ok, _x509_ctx| true);
        return Ok(());
    }

    let expected_pin = match cfg.pin_sha256.as_deref() {
        Some(s) if !s.trim().is_empty() => Some(parse_sha256_pin(s)?),
        _ => None,
    };

    let store = build_x509_store(cfg)?;
    builder.set_cert_store_builder(store);

    builder.set_verify_callback(SslVerifyMode::PEER, move |preverify_ok, x509_ctx| {
        if let Some(ref pin) = expected_pin {
            if x509_ctx.error_depth() > 0 {
                return true;
            }
            let Some(cert) = x509_ctx.current_cert() else {
                log::warn!(
                    "[TLS Anti-Spoof] Missing peer certificate at depth 0; aborting TLS handshake"
                );
                return false;
            };
            let (cert_hash, spki_hash) = cert_and_spki_sha256(cert);
            let matched = cert_hash.as_ref() == Some(pin) || spki_hash.as_ref() == Some(pin);
            if !matched {
                log::warn!(
                    "[TLS Anti-Spoof] Certificate SHA-256 pin mismatch! Expected {}, got cert={:?} spki={:?}.",
                    hex_encode(pin),
                    cert_hash.map(|h| hex_encode(&h)),
                    spki_hash.map(|h| hex_encode(&h)),
                );
            }
            return matched;
        }

        if !preverify_ok {
            log::warn!(
                "[TLS Anti-Spoof] Peer certificate verification failed at depth {} ({:?})",
                x509_ctx.error_depth(),
                x509_ctx.verify_result()
            );
        }
        preverify_ok
    });

    Ok(())
}

/// Создает конфигурацию BoringSSL для HTTP-клиентов (`reqwest`) с заданным профилем TLS и политикой верификации.
/// Заявляет в ALPN поддержку `h2` (HTTP/2) и `http/1.1` (`\x02h2\x08http/1.1`).
pub fn build_ssl_connector_with_config(
    cfg: &TlsClientConfig,
) -> anyhow::Result<SslConnectorBuilder> {
    let mut builder = build_ssl_connector_base_with_config(cfg)?;
    builder.set_alpn_protos(b"\x02h2\x08http/1.1")?;
    Ok(builder)
}

/// Создает конфигурацию BoringSSL для WebSocket (`tokio-tungstenite`) и потоковых TLS-соединений (`TURNS`)
/// с заданным профилем TLS и политикой верификации.
/// Заявляет в ALPN строго `http/1.1` (`\x08http/1.1`).
pub fn build_ws_ssl_connector_with_config(
    cfg: &TlsClientConfig,
) -> anyhow::Result<SslConnectorBuilder> {
    let mut builder = build_ssl_connector_base_with_config(cfg)?;
    builder.set_alpn_protos(b"\x08http/1.1")?;
    Ok(builder)
}

/// Создает конфигурацию BoringSSL для HTTP-клиентов (`reqwest`) с текущими глобальными настройками по умолчанию.
pub fn build_chrome_ssl_connector() -> anyhow::Result<SslConnectorBuilder> {
    let cfg = get_default_tls_config();
    build_ssl_connector_with_config(&cfg)
}

/// Создает конфигурацию BoringSSL для WebSocket (`tokio-tungstenite`) и `TURNS` с текущими глобальными настройками.
pub fn build_chrome_ws_ssl_connector() -> anyhow::Result<SslConnectorBuilder> {
    let cfg = get_default_tls_config();
    build_ws_ssl_connector_with_config(&cfg)
}

const ALPN_KIND_RAW: u8 = 0;
const ALPN_KIND_HTTP1: u8 = 1;
const ALPN_KIND_H2_HTTP1: u8 = 2;
const ALPN_KIND_STUN_TURN: u8 = 3;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct TlsConnectorCacheKey {
    fingerprint: u8,
    random_seed: u64,
    verify_peer: bool,
    pin_sha256: Option<String>,
    ca_cert: Option<String>,
    verify_mtc_certs: bool,
    alpn_kind: u8,
    profile_gen: u64,
}

impl TlsConnectorCacheKey {
    fn from_config(cfg: &TlsClientConfig, alpn_kind: u8) -> Self {
        let fp_id = match cfg.fingerprint {
            TlsFingerprint::Auto => 0,
            TlsFingerprint::Chrome => 1,
            TlsFingerprint::Firefox => 2,
            TlsFingerprint::Safari => 3,
            TlsFingerprint::Randomized => 4,
        };
        Self {
            fingerprint: fp_id,
            random_seed: cfg.random_seed,
            verify_peer: cfg.verify_peer,
            pin_sha256: cfg.pin_sha256.clone(),
            ca_cert: cfg.ca_cert.clone(),
            verify_mtc_certs: cfg.verify_mtc_certs,
            alpn_kind,
            profile_gen: browser_profiles_generation(),
        }
    }
}

type DirectSessionKey = (String, u8);

fn direct_tls_session_index(
) -> Result<boring::ex_data::Index<boring::ssl::Ssl, DirectSessionKey>, boring::error::ErrorStack> {
    static INDEX: LazyLock<
        Result<boring::ex_data::Index<boring::ssl::Ssl, DirectSessionKey>, boring::error::ErrorStack>,
    > = LazyLock::new(boring::ssl::Ssl::new_ex_index);
    INDEX.clone()
}

struct CachedSslConnector {
    connector: SslConnector,
    sessions: Arc<Mutex<HashMap<DirectSessionKey, boring::ssl::SslSession>>>,
    session_ticket_enabled: bool,
}

static TLS_CONNECTOR_CACHE: LazyLock<RwLock<HashMap<TlsConnectorCacheKey, Arc<CachedSslConnector>>>> =
    LazyLock::new(|| RwLock::new(HashMap::new()));

fn effective_session_ticket_enabled(cfg: &TlsClientConfig) -> bool {
    let base_family = effective_base_family(cfg);
    let ov = get_browser_profile_override(base_family);
    let default_ticket = !matches!(base_family, TlsFingerprint::Safari);
    ov.as_ref()
        .and_then(|o| o.session_ticket)
        .unwrap_or(default_ticket)
}

fn get_or_build_cached_connector(
    cfg: &TlsClientConfig,
    alpn_kind: u8,
) -> anyhow::Result<Arc<CachedSslConnector>> {
    let key = TlsConnectorCacheKey::from_config(cfg, alpn_kind);
    if let Ok(cache) = TLS_CONNECTOR_CACHE.read() {
        if let Some(existing) = cache.get(&key) {
            return Ok(existing.clone());
        }
    }

    let mut builder = match alpn_kind {
        ALPN_KIND_H2_HTTP1 => build_ssl_connector_with_config(cfg)?,
        ALPN_KIND_HTTP1 => build_ws_ssl_connector_with_config(cfg)?,
        ALPN_KIND_STUN_TURN => build_turns_ssl_connector_with_config(cfg, true)?,
        _ => build_raw_ssl_connector_with_config(cfg)?,
    };

    let session_ticket_enabled = effective_session_ticket_enabled(cfg);
    let sessions: Arc<Mutex<HashMap<DirectSessionKey, boring::ssl::SslSession>>> =
        Arc::new(Mutex::new(HashMap::new()));
    if session_ticket_enabled {
        if let Ok(index) = direct_tls_session_index() {
            let cache_ref = sessions.clone();
            builder.set_session_cache_mode(boring::ssl::SslSessionCacheMode::CLIENT);
            builder.set_new_session_callback(move |ssl, session| {
                if let Some(skey) = ssl.ex_data(index) {
                    if let Ok(mut map) = cache_ref.lock() {
                        if map.len() >= 64 {
                            map.clear();
                        }
                        map.insert(skey.clone(), session);
                    }
                }
            });
        }
    }

    let entry = Arc::new(CachedSslConnector {
        connector: builder.build(),
        sessions,
        session_ticket_enabled,
    });

    if let Ok(mut cache) = TLS_CONNECTOR_CACHE.write() {
        if cache.len() >= 32 {
            cache.clear();
        }
        cache.insert(key, entry.clone());
    }
    Ok(entry)
}

fn configure_cached_ssl_for_domain(
    cached: &CachedSslConnector,
    domain: &str,
    cfg: &TlsClientConfig,
    alpn_kind: u8,
) -> anyhow::Result<ConnectConfiguration> {
    let mut ssl_config = cached.connector.configure()?;
    let is_ip = domain.parse::<std::net::IpAddr>().is_ok();
    if is_ip {
        ssl_config.set_use_server_name_indication(false);
    }
    let verify_hostname = !is_ip
        && cfg.verify_peer
        && cfg.pin_sha256.as_ref().is_none_or(|p| p.trim().is_empty());
    ssl_config.set_verify_hostname(verify_hostname);
    apply_ssl_profile_extensions(&mut ssl_config, cfg, alpn_kind == ALPN_KIND_H2_HTTP1);

    if cached.session_ticket_enabled {
        let skey = (domain.to_ascii_lowercase(), alpn_kind);
        if let Ok(map) = cached.sessions.lock() {
            if let Some(session) = map.get(&skey) {
                // SAFETY: session belongs to the same cached SslConnector, domain and ALPN.
                let _ = unsafe { ssl_config.set_session(session) };
            }
        }
        if let Ok(index) = direct_tls_session_index() {
            ssl_config.set_ex_data(index, skey);
        }
    }

    Ok(ssl_config)
}

/// Выполняет асинхронный клиентский TLS-хендшейк через `tokio-boring` (`ALPN: http/1.1`)
/// с кэшированным `SslConnector` (без повторной сборки X509Store на каждый сокет)
/// и общим TLS 1.3 `SessionCache` для PSK resumption между слотами пула.
pub async fn connect_ws_tls_with_config<S>(
    domain: &str,
    stream: S,
    cfg: &TlsClientConfig,
) -> anyhow::Result<AnetTlsStream<S>>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let cached = get_or_build_cached_connector(cfg, ALPN_KIND_HTTP1)?;
    let ssl_config = configure_cached_ssl_for_domain(&cached, domain, cfg, ALPN_KIND_HTTP1)?;
    let wrapped = TlsHelloFragStream::new(stream, cfg.tls_frag);
    tokio_boring::connect(ssl_config, domain, wrapped)
        .await
        .map_err(|e| anyhow::anyhow!("BoringSSL TLS handshake failed: {e}"))
}

/// Выполняет асинхронный клиентский TLS-хендшейк через `tokio-boring` (`ALPN: h2, http/1.1`)
/// для WebSocket поверх HTTP/2 (RFC 8441 Extended CONNECT) с кэшированным `SslConnector`
/// и общим TLS 1.3 `SessionCache`.
pub async fn connect_h2_ws_tls_with_config<S>(
    domain: &str,
    stream: S,
    cfg: &TlsClientConfig,
) -> anyhow::Result<AnetTlsStream<S>>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let cached = get_or_build_cached_connector(cfg, ALPN_KIND_H2_HTTP1)?;
    let ssl_config = configure_cached_ssl_for_domain(&cached, domain, cfg, ALPN_KIND_H2_HTTP1)?;
    let wrapped = TlsHelloFragStream::new(stream, cfg.tls_frag);
    tokio_boring::connect(ssl_config, domain, wrapped)
        .await
        .map_err(|e| anyhow::anyhow!("BoringSSL H2/WS TLS handshake failed: {e}"))
}

/// Выполняет асинхронный клиентский TLS-хендшейк через `tokio-boring` (`ALPN: http/1.1`)
/// с использованием глобальной конфигурации TLS.
pub async fn connect_chrome_ws_tls<S>(
    domain: &str,
    stream: S,
) -> anyhow::Result<AnetTlsStream<S>>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let cfg = get_default_tls_config();
    connect_ws_tls_with_config(domain, stream, &cfg).await
}

/// Создает конфигурацию BoringSSL для сырых TLS-потоков (например, `TURNS` RFC 5766 поверх TCP:443)
/// с текущим браузерным профилем TLS, но без HTTP ALPN (`h2`/`http/1.1`).
pub fn build_raw_ssl_connector_with_config(
    cfg: &TlsClientConfig,
) -> anyhow::Result<SslConnectorBuilder> {
    build_ssl_connector_base_with_config(cfg)
}

/// Создает конфигурацию BoringSSL для TURNS-потоков (RFC 5766 / RFC 7443) с опциональным `ALPN: stun.turn`.
pub fn build_turns_ssl_connector_with_config(
    cfg: &TlsClientConfig,
    stun_turn_alpn: bool,
) -> anyhow::Result<SslConnectorBuilder> {
    let mut builder = build_ssl_connector_base_with_config(cfg)?;
    if stun_turn_alpn {
        builder.set_alpn_protos(b"\x09stun.turn")?;
    }
    Ok(builder)
}

/// Выполняет клиентский TLS-хендшейк через `tokio-boring` для TURNS-потока с переданным `TlsClientConfig`
/// и опциональным ALPN `stun.turn`.
pub async fn connect_turns_tls_with_config<S>(
    domain: &str,
    stream: S,
    cfg: &TlsClientConfig,
    stun_turn_alpn: bool,
) -> anyhow::Result<AnetTlsStream<S>>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let alpn_kind = if stun_turn_alpn {
        ALPN_KIND_STUN_TURN
    } else {
        ALPN_KIND_RAW
    };
    let cached = get_or_build_cached_connector(cfg, alpn_kind)?;
    let ssl_config = configure_cached_ssl_for_domain(&cached, domain, cfg, alpn_kind)?;
    let wrapped = TlsHelloFragStream::new(stream, cfg.tls_frag);
    tokio_boring::connect(ssl_config, domain, wrapped)
        .await
        .map_err(|e| anyhow::anyhow!("BoringSSL TURNS TLS handshake failed: {e}"))
}

/// Выполняет асинхронный клиентский TLS-хендшейк через `tokio-boring` без HTTP ALPN
/// с явно заданной конфигурацией профиля и защиты от активного спуфинга.
pub async fn connect_raw_tls_with_config<S>(
    domain: &str,
    stream: S,
    cfg: &TlsClientConfig,
) -> anyhow::Result<AnetTlsStream<S>>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let cached = get_or_build_cached_connector(cfg, ALPN_KIND_RAW)?;
    let ssl_config = configure_cached_ssl_for_domain(&cached, domain, cfg, ALPN_KIND_RAW)?;
    let wrapped = TlsHelloFragStream::new(stream, cfg.tls_frag);
    tokio_boring::connect(ssl_config, domain, wrapped)
        .await
        .map_err(|e| anyhow::anyhow!("BoringSSL raw TLS handshake failed: {e}"))
}

/// Выполняет асинхронный клиентский TLS-хендшейк через `tokio-boring` без HTTP ALPN
/// с использованием глобальной конфигурации TLS.
pub async fn connect_raw_tls<S>(
    domain: &str,
    stream: S,
) -> anyhow::Result<AnetTlsStream<S>>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let cfg = get_default_tls_config();
    connect_raw_tls_with_config(domain, stream, &cfg).await
}

// =========================================================================
// ЭТАЛОННЫЙ EMAIL TLS-КОННЕКТОР (IMAPS:993, KMail / OpenSSL 3.x)
// =========================================================================

/// Список шифров OpenSSL 3.x с приоритетом TLS 1.3 AES-256 для почтовых клиентов
const EMAIL_CIPHERS: &str = "\
    TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256:TLS_AES_128_GCM_SHA256:\
    ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:\
    DHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-CHACHA20-POLY1305:\
    ECDHE-RSA-CHACHA20-POLY1305:ECDHE-ECDSA-AES128-GCM-SHA256:\
    ECDHE-RSA-AES128-GCM-SHA256";

/// Создает конфигуратор BoringSSL с идеальной мимикрией под почтовый клиент (KMail / OpenSSL 3.x):
/// - Строго отключены GREASE и случайная перестановка расширений (Permutation);
/// - На 993 порту НЕ отправляется ALPN (никаких h2 или http/1.1);
/// - Выставлен приоритет AES-256-GCM в TLS 1.3 и поддержка X25519MLKEM768;
/// - Настроена WebPKI и анти-спуфинг валидация сертификатов.
pub fn build_email_ssl_connector_with_config(
    cfg: &TlsClientConfig,
) -> anyhow::Result<SslConnectorBuilder> {
    let mut builder = SslConnector::builder(SslMethod::tls())?;

    builder.set_min_proto_version(Some(SslVersion::TLS1_2))?;
    builder.set_max_proto_version(Some(SslVersion::TLS1_3))?;

    // Отключаем браузерный GREASE и случайную перестановку расширений
    builder.set_grease_enabled(false);
    builder.set_permute_extensions(false);

    // ВАЖНО: На 993 порту расширение ALPN НЕ отправляется вовсе!
    // (Не вызываем builder.set_alpn_protos)

    // Приоритет AES-256 в TLS 1.3 и классический OpenSSL стек
    builder.set_cipher_list(EMAIL_CIPHERS)?;

    // Пост-квантовые группы обмена ключами
    if builder
        .set_curves_list("X25519MLKEM768:X25519:P-256:P-384")
        .is_err()
    {
        let _ = builder.set_curves_list("X25519:P-256:P-384");
    }

    configure_verification(&mut builder, cfg)?;

    Ok(builder)
}

/// Выполняет асинхронный клиентский TLS-хендшейк для IMAPS (порт 993)
/// с профилем почтового клиента (KMail / OpenSSL 3.x) через `tokio-boring`.
pub async fn connect_email_tls_with_config<S>(
    domain: &str,
    stream: S,
    cfg: &TlsClientConfig,
) -> anyhow::Result<AnetTlsStream<S>>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let ssl_connector = build_email_ssl_connector_with_config(cfg)?.build();
    let mut ssl_config = ssl_connector.configure()?;

    let is_ip = domain.parse::<std::net::IpAddr>().is_ok();
    if is_ip {
        ssl_config.set_use_server_name_indication(false);
    }

    let verify_hostname = !is_ip
        && cfg.verify_peer
        && cfg.pin_sha256.as_ref().is_none_or(|p| p.trim().is_empty());
    ssl_config.set_verify_hostname(verify_hostname);

    let wrapped = TlsHelloFragStream::new(stream, cfg.tls_frag);
    tokio_boring::connect(ssl_config, domain, wrapped)
        .await
        .map_err(|e| anyhow::anyhow!("BoringSSL Email IMAPS TLS handshake failed for {domain}: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use boring::asn1::Asn1Time;
    use boring::bn::{BigNum, MsbOption};
    use boring::hash::MessageDigest;
    use boring::nid::Nid;
    use boring::pkey::{PKey, Private};
    use boring::rsa::Rsa;
    use boring::ssl::{SslAcceptor, SslMethod};
    use boring::x509::extension::{BasicConstraints, KeyUsage, SubjectAlternativeName};
    use boring::x509::{X509Builder, X509NameBuilder};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};

    #[derive(Debug, Clone)]
    struct ParsedClientHello {
        cipher_suites: Vec<u16>,
        extensions: Vec<u16>,
        alpn_protocols: Vec<String>,
        supported_groups: Vec<u16>,
        signature_algorithms: Vec<u16>,
        key_shares: Vec<u16>,
        sni: Option<String>,
        trust_anchors_data: Option<Vec<u8>>,
    }

    fn is_grease_u16(val: u16) -> bool {
        let hi = (val >> 8) as u8;
        let lo = (val & 0xff) as u8;
        hi == lo && (lo & 0x0f) == 0x0a
    }

    /// Парсит сырой TLS Record с ClientHello для проверки реальных байтов на проводе.
    fn parse_client_hello_record(buf: &[u8]) -> anyhow::Result<ParsedClientHello> {
        anyhow::ensure!(buf.len() >= 9, "Buffer too short for TLS record");
        anyhow::ensure!(buf[0] == 0x16, "Not a TLS Handshake record");
        let record_len = u16::from_be_bytes([buf[3], buf[4]]) as usize;
        anyhow::ensure!(buf.len() >= 5 + record_len, "Incomplete TLS record");

        let hs = &buf[5..5 + record_len];
        anyhow::ensure!(hs[0] == 0x01, "Not a ClientHello handshake message");
        let ch_len = ((hs[1] as usize) << 16) | ((hs[2] as usize) << 8) | (hs[3] as usize);
        anyhow::ensure!(hs.len() >= 4 + ch_len, "Incomplete ClientHello body");

        let body = &hs[4..4 + ch_len];
        // client_version (2) + random (32)
        let mut pos = 34;
        anyhow::ensure!(body.len() > pos, "Truncated at session_id");
        let session_id_len = body[pos] as usize;
        pos += 1 + session_id_len;

        anyhow::ensure!(body.len() >= pos + 2, "Truncated at cipher_suites");
        let cs_len = u16::from_be_bytes([body[pos], body[pos + 1]]) as usize;
        pos += 2;
        anyhow::ensure!(body.len() >= pos + cs_len, "Truncated inside cipher_suites");
        let mut cipher_suites = Vec::with_capacity(cs_len / 2);
        for chunk in body[pos..pos + cs_len].chunks_exact(2) {
            cipher_suites.push(u16::from_be_bytes([chunk[0], chunk[1]]));
        }
        pos += cs_len;

        anyhow::ensure!(body.len() > pos, "Truncated at compression_methods");
        let comp_len = body[pos] as usize;
        pos += 1 + comp_len;

        let mut extensions = Vec::new();
        let mut alpn_protocols = Vec::new();
        let mut supported_groups = Vec::new();
        let mut signature_algorithms = Vec::new();
        let mut key_shares = Vec::new();
        let mut sni = None;
        let mut trust_anchors_data = None;

        if body.len() >= pos + 2 {
            let ext_total_len = u16::from_be_bytes([body[pos], body[pos + 1]]) as usize;
            pos += 2;
            let ext_end = (pos + ext_total_len).min(body.len());
            while pos + 4 <= ext_end {
                let ext_type = u16::from_be_bytes([body[pos], body[pos + 1]]);
                let ext_len = u16::from_be_bytes([body[pos + 2], body[pos + 3]]) as usize;
                pos += 4;
                if pos + ext_len > ext_end {
                    break;
                }
                let ext_data = &body[pos..pos + ext_len];
                extensions.push(ext_type);

                match ext_type {
                    // server_name (SNI)
                    0x0000 if ext_data.len() >= 5 => {
                        let name_len = u16::from_be_bytes([ext_data[3], ext_data[4]]) as usize;
                        if ext_data.len() >= 5 + name_len {
                            sni = std::str::from_utf8(&ext_data[5..5 + name_len])
                                .ok()
                                .map(str::to_string);
                        }
                    }
                    // supported_groups (elliptic_curves)
                    0x000a if ext_data.len() >= 2 => {
                        let list_len = u16::from_be_bytes([ext_data[0], ext_data[1]]) as usize;
                        let groups_raw = &ext_data[2..(2 + list_len).min(ext_data.len())];
                        for g in groups_raw.chunks_exact(2) {
                            supported_groups.push(u16::from_be_bytes([g[0], g[1]]));
                        }
                    }
                    // application_layer_protocol_negotiation (ALPN)
                    0x0010 if ext_data.len() >= 2 => {
                        let list_len = u16::from_be_bytes([ext_data[0], ext_data[1]]) as usize;
                        let mut p = 2;
                        let end = (2 + list_len).min(ext_data.len());
                        while p < end {
                            let proto_len = ext_data[p] as usize;
                            p += 1;
                            if p + proto_len <= end {
                                if let Ok(proto) = std::str::from_utf8(&ext_data[p..p + proto_len])
                                {
                                    alpn_protocols.push(proto.to_string());
                                }
                                p += proto_len;
                            } else {
                                break;
                            }
                        }
                    }
                    // signature_algorithms
                    0x000d if ext_data.len() >= 2 => {
                        let list_len = u16::from_be_bytes([ext_data[0], ext_data[1]]) as usize;
                        let sigs_raw = &ext_data[2..(2 + list_len).min(ext_data.len())];
                        for s in sigs_raw.chunks_exact(2) {
                            signature_algorithms.push(u16::from_be_bytes([s[0], s[1]]));
                        }
                    }
                    // key_share (0x0033)
                    0x0033 if ext_data.len() >= 2 => {
                        let list_len = u16::from_be_bytes([ext_data[0], ext_data[1]]) as usize;
                        let mut p = 2;
                        let end = (2 + list_len).min(ext_data.len());
                        while p + 4 <= end {
                            let group = u16::from_be_bytes([ext_data[p], ext_data[p + 1]]);
                            let key_len =
                                u16::from_be_bytes([ext_data[p + 2], ext_data[p + 3]]) as usize;
                            p += 4;
                            if p + key_len > end {
                                break;
                            }
                            key_shares.push(group);
                            p += key_len;
                        }
                    }
                    // trust_anchors (0xca34)
                    0xca34 => {
                        trust_anchors_data = Some(ext_data.to_vec());
                    }
                    _ => {}
                }

                pos += ext_len;
            }
        }

        Ok(ParsedClientHello {
            cipher_suites,
            extensions,
            alpn_protocols,
            supported_groups,
            signature_algorithms,
            key_shares,
            sni,
            trust_anchors_data,
        })
    }

    async fn capture_client_hello(
        connector_builder: SslConnectorBuilder,
        sni_domain: &str,
    ) -> ParsedClientHello {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server_task = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = vec![0u8; 4096];
            let n = sock.read(&mut buf).await.unwrap();
            buf.truncate(n);
            buf
        });

        let domain = sni_domain.to_string();
        let _ = tokio::spawn(async move {
            let tcp = TcpStream::connect(addr).await.unwrap();
            let ssl_cfg = connector_builder.build().configure().unwrap();
            let _ = tokio_boring::connect(ssl_cfg, &domain, tcp).await;
        })
        .await;

        let raw_bytes = server_task.await.unwrap();
        parse_client_hello_record(&raw_bytes).expect("Failed to parse captured ClientHello")
    }

    fn generate_test_cert(domain: &str) -> (X509, PKey<Private>, String) {
        let rsa = Rsa::generate(2048).unwrap();
        let pkey = PKey::from_rsa(rsa).unwrap();

        let mut name_builder = X509NameBuilder::new().unwrap();
        name_builder.append_entry_by_nid(Nid::COMMONNAME, domain).unwrap();
        let name = name_builder.build();

        let mut builder = X509Builder::new().unwrap();
        builder.set_version(2).unwrap();
        let mut serial = BigNum::new().unwrap();
        serial.rand(64, MsbOption::MAYBE_ZERO, false).unwrap();
        let serial_asn1 = serial.to_asn1_integer().unwrap();
        builder.set_serial_number(&serial_asn1).unwrap();
        builder.set_subject_name(&name).unwrap();
        builder.set_issuer_name(&name).unwrap();
        builder.set_pubkey(&pkey).unwrap();

        let not_before = Asn1Time::days_from_now(0).unwrap();
        let not_after = Asn1Time::days_from_now(30).unwrap();
        builder.set_not_before(&not_before).unwrap();
        builder.set_not_after(&not_after).unwrap();

        let bc = BasicConstraints::new().critical().ca().build().unwrap();
        builder.append_extension(&bc).unwrap();

        let ku = KeyUsage::new()
            .critical()
            .digital_signature()
            .key_encipherment()
            .key_cert_sign()
            .build()
            .unwrap();
        builder.append_extension(&ku).unwrap();

        let san = SubjectAlternativeName::new()
            .dns(domain)
            .build(&builder.x509v3_context(None, None))
            .unwrap();
        builder.append_extension(&san).unwrap();

        builder.sign(&pkey, MessageDigest::sha256()).unwrap();
        let cert = builder.build();
        let pem = String::from_utf8(cert.to_pem().unwrap()).unwrap();
        (cert, pkey, pem)
    }

    #[tokio::test]
    async fn test_chrome_firefox_safari_randomized_client_hello_wire_format() {
        // 1. Профиль Chrome (HTTP/2 + HTTP/1.1): GREASE есть, SCT (0x0012) есть, AES256 (0xc02c) перед ChaCha20 (0xcca9)
        let chrome_cfg = TlsClientConfig {
            fingerprint: TlsFingerprint::Chrome,
            random_seed: 42,
            verify_peer: false,
            pin_sha256: None,
            ca_cert: None,
            verify_mtc_certs: true,
            tls_frag: TlsFragConfig::default(),
        };
        let ch_chrome = capture_client_hello(
            build_ssl_connector_with_config(&chrome_cfg).unwrap(),
            "cdn.example.com",
        )
        .await;

        assert_eq!(ch_chrome.sni.as_deref(), Some("cdn.example.com"));
        assert_eq!(ch_chrome.alpn_protocols, vec!["h2", "http/1.1"]);
        assert!(
            ch_chrome.cipher_suites.iter().any(|&c| is_grease_u16(c)),
            "Chrome profile must include GREASE cipher suite"
        );
        assert!(
            ch_chrome.extensions.iter().any(|&e| is_grease_u16(e)),
            "Chrome profile must include GREASE extensions"
        );
        assert!(
            ch_chrome.extensions.contains(&0x0005),
            "Chrome profile must include status_request (OCSP)"
        );
        assert!(
            ch_chrome.extensions.contains(&0x0012),
            "Chrome profile must include signed_certificate_timestamp (SCT)"
        );
        for mldsa_code in [0x0904u16, 0x0905, 0x0906] {
            assert!(
                ch_chrome.signature_algorithms.contains(&mldsa_code),
                "Chrome profile must offer ML-DSA signature scheme 0x{mldsa_code:04x}"
            );
        }
        let pos_mldsa87 = ch_chrome
            .signature_algorithms
            .iter()
            .position(|&s| s == 0x0906)
            .unwrap();
        let pos_ecdsa256 = ch_chrome
            .signature_algorithms
            .iter()
            .position(|&s| s == 0x0403)
            .unwrap();
        assert!(
            pos_mldsa87 < pos_ecdsa256,
            "Chrome must place mldsa44/mldsa65/mldsa87 before classic ECDSA/RSA schemes"
        );
        let pos_aes256_c = ch_chrome
            .cipher_suites
            .iter()
            .position(|&c| c == 0xc02c)
            .expect("Chrome must have ECDHE_ECDSA_WITH_AES_256_GCM_SHA384");
        let pos_chacha_c = ch_chrome
            .cipher_suites
            .iter()
            .position(|&c| c == 0xcca9)
            .expect("Chrome must have ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256");
        assert!(
            pos_aes256_c < pos_chacha_c,
            "Chrome must place AES_256_GCM before CHACHA20_POLY1305"
        );

        // 2. Профиль Firefox (WebSocket http/1.1): GREASE отсутствует, SCT присутствует, P-521 (0x0019) присутствует, ChaCha20 перед AES256
        let ff_cfg = TlsClientConfig {
            fingerprint: TlsFingerprint::Firefox,
            random_seed: 42,
            verify_peer: false,
            pin_sha256: None,
            ca_cert: None,
            verify_mtc_certs: true,
            tls_frag: TlsFragConfig::default(),
        };
        let mut ssl_ff = build_ws_ssl_connector_with_config(&ff_cfg)
            .unwrap()
            .build()
            .configure()
            .unwrap();
        apply_ssl_profile_extensions(&mut ssl_ff, &ff_cfg, false);
        let ch_ff = capture_client_hello_from_config(ssl_ff, "ws.example.com").await;

        assert_eq!(ch_ff.sni.as_deref(), Some("ws.example.com"));
        assert_eq!(ch_ff.alpn_protocols, vec!["http/1.1"]);
        assert!(
            !ch_ff.cipher_suites.iter().any(|&c| is_grease_u16(c)),
            "Firefox NSS profile must NOT contain GREASE cipher suites"
        );
        assert!(
            !ch_ff.extensions.iter().any(|&e| is_grease_u16(e)),
            "Firefox NSS profile must NOT contain GREASE extensions"
        );
        assert!(
            ch_ff.extensions.contains(&0x0012),
            "Firefox 162 profile must include SCT extension (0x0012)"
        );
        assert!(
            !ch_ff.cipher_suites.contains(&0xc00a)
                && !ch_ff.cipher_suites.contains(&0xc009),
            "Firefox 162 profile must not emit ECDHE_ECDSA CBC SHA ciphers (0xc00a/0xc009)"
        );
        let pos_tls13_aes128 = ch_ff
            .cipher_suites
            .iter()
            .position(|&c| c == 0x1301)
            .expect("Firefox TLS 1.3 AES-128-GCM must be offered");
        let pos_tls13_chacha = ch_ff
            .cipher_suites
            .iter()
            .position(|&c| c == 0x1303)
            .expect("Firefox TLS 1.3 ChaCha20-Poly1305 must be offered");
        let pos_tls13_aes256 = ch_ff
            .cipher_suites
            .iter()
            .position(|&c| c == 0x1302)
            .expect("Firefox TLS 1.3 AES-256-GCM must be offered");
        assert!(
            pos_tls13_aes128 < pos_tls13_chacha && pos_tls13_chacha < pos_tls13_aes256,
            "Firefox TLS 1.3 cipher order must be AES-128-GCM, ChaCha20-Poly1305, AES-256-GCM"
        );
        assert!(
            ch_ff.supported_groups.contains(&0x0019),
            "Firefox profile must include secp521r1 (P-521 = 0x0019) in supported_groups"
        );
        assert_eq!(
            ch_ff.key_shares,
            vec![0x11ec, 0x001d, 0x0017],
            "Firefox 162 must send three key shares: X25519MLKEM768, x25519, secp256r1"
        );
        assert!(
            ch_ff.signature_algorithms.ends_with(&[0x0203, 0x0201]),
            "Firefox 162 sigalgs must include ecdsa_sha1 and rsa_pkcs1_sha1 at the end"
        );
        let pos_aes256_ff = ch_ff.cipher_suites.iter().position(|&c| c == 0xc02c).unwrap();
        let pos_chacha_ff = ch_ff.cipher_suites.iter().position(|&c| c == 0xcca9).unwrap();
        assert!(
            pos_chacha_ff < pos_aes256_ff,
            "Firefox must place CHACHA20_POLY1305 before AES_256_GCM"
        );

        // 3. Профиль Safari: GREASE есть, P-521 (0x0019) есть, AES256 (0xc02c) перед AES128 (0xc02b)
        let safari_cfg = TlsClientConfig {
            fingerprint: TlsFingerprint::Safari,
            random_seed: 42,
            verify_peer: false,
            pin_sha256: None,
            ca_cert: None,
            verify_mtc_certs: true,
            tls_frag: TlsFragConfig::default(),
        };
        let ch_safari = capture_client_hello(
            build_ssl_connector_with_config(&safari_cfg).unwrap(),
            "apple.example.com",
        )
        .await;

        assert!(
            ch_safari.cipher_suites.iter().any(|&c| is_grease_u16(c)),
            "Safari profile must include GREASE"
        );
        assert!(
            ch_safari.supported_groups.contains(&0x0019),
            "Safari profile must include P-521 (0x0019)"
        );
        let pos_aes256_saf = ch_safari
            .cipher_suites
            .iter()
            .position(|&c| c == 0xc02c)
            .unwrap();
        let pos_aes128_saf = ch_safari
            .cipher_suites
            .iter()
            .position(|&c| c == 0xc02b)
            .unwrap();
        assert!(
            pos_aes256_saf < pos_aes128_saf,
            "Safari must place ECDHE_ECDSA_AES256_GCM before ECDHE_ECDSA_AES128_GCM"
        );

        // 4. Профиль Randomized: разные seed дают валидные, но различающиеся отпечатки
        let mut distinct_signatures = std::collections::HashSet::new();
        for seed in 1..=12 {
            let rand_cfg = TlsClientConfig {
                fingerprint: TlsFingerprint::Randomized,
                random_seed: seed * 10007,
                verify_peer: false,
                pin_sha256: None,
                ca_cert: None,
                verify_mtc_certs: true,
                tls_frag: TlsFragConfig::default(),
            };
            let ch = capture_client_hello(
                build_ssl_connector_with_config(&rand_cfg).unwrap(),
                "poly.example.com",
            )
            .await;
            let non_grease_cs: Vec<u16> = ch
                .cipher_suites
                .into_iter()
                .filter(|&c| !is_grease_u16(c))
                .collect();
            let non_grease_groups: Vec<u16> = ch
                .supported_groups
                .into_iter()
                .filter(|&g| !is_grease_u16(g))
                .collect();
            distinct_signatures.insert((non_grease_cs, non_grease_groups));
        }
        assert!(
            distinct_signatures.len() >= 3,
            "Randomized TLS profile must produce multiple distinct cipher/curve combinations across seeds"
        );
    }

    #[tokio::test]
    async fn test_active_spoofing_protection_blocks_mitm_before_payload() {
        let (real_cert, real_key, real_pem) = generate_test_cert("secure.example.com");
        let (spoof_cert, spoof_key, _spoof_pem) = generate_test_cert("secure.example.com");

        let (real_cert_sha256, real_spki_sha256) = cert_and_spki_sha256(&real_cert);
        let real_spki_hex = hex_encode(&real_spki_sha256.unwrap());
        let real_cert_b64 = BASE64_STANDARD.encode(real_cert_sha256.unwrap());

        // Поднимаем локальный TLS-сервер, имитирующий активный спуфинг ТСПУ (поддельный сертификат)
        let spoof_payload_bytes = Arc::new(AtomicUsize::new(0));
        let spoof_bytes_clone = spoof_payload_bytes.clone();

        let mut spoof_acceptor_builder = SslAcceptor::mozilla_intermediate(SslMethod::tls()).unwrap();
        spoof_acceptor_builder.set_private_key(&spoof_key).unwrap();
        spoof_acceptor_builder.set_certificate(&spoof_cert).unwrap();
        let spoof_acceptor = Arc::new(spoof_acceptor_builder.build());

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let spoof_addr = listener.local_addr().unwrap();

        tokio::spawn(async move {
            while let Ok((tcp, _)) = listener.accept().await {
                let acc = spoof_acceptor.clone();
                let counter = spoof_bytes_clone.clone();
                tokio::spawn(async move {
                    if let Ok(mut tls) = tokio_boring::accept(&acc, tcp).await {
                        let mut buf = [0u8; 1024];
                        if let Ok(n) = tls.read(&mut buf).await {
                            counter.fetch_add(n, Ordering::SeqCst);
                        }
                    }
                });
            }
        });

        // Сценарий 1: Защита по умолчанию включена (verify_peer = true) -> поддельный сертификат ТСПУ отвергается на этапе TLS Handshake, 0 байт отправлено!
        let default_cfg = TlsClientConfig {
            fingerprint: TlsFingerprint::Chrome,
            random_seed: 1,
            verify_peer: true,
            pin_sha256: None,
            ca_cert: None,
            verify_mtc_certs: true,
            tls_frag: TlsFragConfig::default(),
        };
        let tcp = TcpStream::connect(spoof_addr).await.unwrap();
        let res = connect_ws_tls_with_config("secure.example.com", tcp, &default_cfg).await;
        assert!(
            res.is_err(),
            "Default verify_peer=true MUST reject untrusted/spoofed certificate during handshake"
        );
        assert_eq!(
            spoof_payload_bytes.load(Ordering::SeqCst),
            0,
            "Zero application payload bytes may be transmitted to active spoofer"
        );

        // Сценарий 2: Задан SHA-256 пин настоящего сервера, но ТСПУ подсовывает свой сертификат -> отказ!
        let pinned_cfg = TlsClientConfig {
            fingerprint: TlsFingerprint::Firefox,
            random_seed: 2,
            verify_peer: true,
            pin_sha256: Some(real_spki_hex.clone()),
            ca_cert: None,
            verify_mtc_certs: true,
            tls_frag: TlsFragConfig::default(),
        };
        let tcp = TcpStream::connect(spoof_addr).await.unwrap();
        let res = connect_ws_tls_with_config("secure.example.com", tcp, &pinned_cfg).await;
        assert!(
            res.is_err(),
            "Pinned verify_peer=true MUST reject spoofed certificate with non-matching SPKI SHA-256"
        );
        assert_eq!(spoof_payload_bytes.load(Ordering::SeqCst), 0);

        // Сценарий 3: Настоящий сервер с валидным сертификатом: проверяем и SPKI pin, и CA + SNI hostname!
        let mut real_acceptor_builder = SslAcceptor::mozilla_intermediate(SslMethod::tls()).unwrap();
        real_acceptor_builder.set_private_key(&real_key).unwrap();
        real_acceptor_builder.set_certificate(&real_cert).unwrap();
        real_acceptor_builder.set_alpn_select_callback(|_ssl, client_protos| {
            boring::ssl::select_next_proto(b"\x08http/1.1", client_protos)
                .ok_or(boring::ssl::AlpnError::NOACK)
        });
        let real_acceptor = Arc::new(real_acceptor_builder.build());

        let real_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let real_addr = real_listener.local_addr().unwrap();

        tokio::spawn(async move {
            while let Ok((tcp, _)) = real_listener.accept().await {
                let acc = real_acceptor.clone();
                tokio::spawn(async move {
                    if let Ok(mut tls) = tokio_boring::accept(&acc, tcp).await {
                        let mut buf = [0u8; 4];
                        if tls.read_exact(&mut buf).await.is_ok() && &buf == b"PING" {
                            let _ = tls.write_all(b"PONG").await;
                        }
                    }
                });
            }
        });

        // 3a. Подключение к настоящему серверу по SPKI SHA-256 пину (Hex)
        let tcp = TcpStream::connect(real_addr).await.unwrap();
        let mut tls_stream = connect_ws_tls_with_config("secure.example.com", tcp, &pinned_cfg)
            .await
            .expect("Handshake with matching SPKI SHA-256 pin must succeed");
        tls_stream.write_all(b"PING").await.unwrap();
        let mut pong = [0u8; 4];
        tls_stream.read_exact(&mut pong).await.unwrap();
        assert_eq!(&pong, b"PONG");

        // 3b. Подключение к настоящему серверу по Cert SHA-256 пину (Base64)
        let pinned_b64_cfg = TlsClientConfig {
            pin_sha256: Some(real_cert_b64),
            ..pinned_cfg.clone()
        };
        let tcp = TcpStream::connect(real_addr).await.unwrap();
        let _ = connect_ws_tls_with_config("secure.example.com", tcp, &pinned_b64_cfg)
            .await
            .expect("Handshake with matching Base64 cert SHA-256 pin must succeed");

        // 3c. Подключение к настоящему серверу по доверенному CA и совпадающему SNI (secure.example.com)
        let ca_cfg = TlsClientConfig {
            fingerprint: TlsFingerprint::Safari,
            random_seed: 3,
            verify_peer: true,
            pin_sha256: None,
            ca_cert: Some(real_pem),
            verify_mtc_certs: true,
            tls_frag: TlsFragConfig::default(),
        };
        let tcp = TcpStream::connect(real_addr).await.unwrap();
        let _ = connect_ws_tls_with_config("secure.example.com", tcp, &ca_cfg)
            .await
            .expect("Handshake with trusted CA and matching SNI hostname must succeed");

        // 3d. Подключение к тому же серверу, но с чужим SNI (имитация подстановки ТСПУ чужого валидного сертификата от другого домена) -> ОТКАЗ по HOSTNAME_MISMATCH!
        let tcp = TcpStream::connect(real_addr).await.unwrap();
        let wrong_sni_res = connect_ws_tls_with_config("another-domain.example.org", tcp, &ca_cfg).await;
        assert!(
            wrong_sni_res.is_err(),
            "verify_peer=true MUST reject certificate when SNI hostname does not match SAN"
        );

        // 3e. Явное отключение проверки в конфиге (verify_peer = false) -> пропускает самоподписанный сертификат
        let disabled_verify_cfg = TlsClientConfig {
            verify_peer: false,
            pin_sha256: None,
            ca_cert: None,
            ..default_cfg
        };
        let tcp = TcpStream::connect(real_addr).await.unwrap();
        let _ = connect_ws_tls_with_config("unverified.local", tcp, &disabled_verify_cfg)
            .await
            .expect("verify_peer=false must allow self-signed certificate when explicitly disabled");
    }

    #[tokio::test]
    async fn test_email_kmail_client_hello_wire_format() {
        // Проверяем, что профиль почтового клиента (разделы 7.1.1 и 7.1.2)
        // генерирует строго детерминированный KMail / OpenSSL 3.x ClientHello на 993 порту
        // независимо от того, какой браузерный tls_fingerprint задан в [stealth] (Chrome/Firefox/Safari/Randomized).
        let mut baseline_ext: Option<Vec<u16>> = None;
        let mut baseline_cs: Option<Vec<u16>> = None;
        let mut baseline_groups: Option<Vec<u16>> = None;

        for (fp, seed) in [
            (TlsFingerprint::Chrome, 101),
            (TlsFingerprint::Firefox, 202),
            (TlsFingerprint::Safari, 303),
            (TlsFingerprint::Randomized, 404),
        ] {
            let cfg = TlsClientConfig {
                fingerprint: fp,
                random_seed: seed,
                verify_peer: false,
                pin_sha256: None,
                ca_cert: None,
                verify_mtc_certs: true,
                tls_frag: TlsFragConfig::default(),
            };
            let ch = capture_client_hello(
                build_email_ssl_connector_with_config(&cfg).unwrap(),
                "imap.mail.ru",
            )
            .await;

            assert_eq!(ch.sni.as_deref(), Some("imap.mail.ru"));
            assert!(
                ch.alpn_protocols.is_empty() && !ch.extensions.contains(&0x0010),
                "Email IMAPS profile on port 993 MUST NOT include ALPN (0x0010)"
            );
            assert!(
                !ch.cipher_suites.iter().any(|&c| is_grease_u16(c)),
                "Email IMAPS profile MUST NOT include GREASE cipher suites"
            );
            assert!(
                !ch.extensions.iter().any(|&e| is_grease_u16(e)),
                "Email IMAPS profile MUST NOT include GREASE extensions"
            );
            assert!(
                !ch.supported_groups.iter().any(|&g| is_grease_u16(g)),
                "Email IMAPS profile MUST NOT include GREASE supported_groups"
            );
            assert!(
                !ch.extensions.contains(&0x0015),
                "Email IMAPS profile MUST NOT include Chromium Padding extension (0x0015)"
            );
            assert!(
                !ch.extensions.contains(&0x0005) && !ch.extensions.contains(&0x0012),
                "Email IMAPS profile MUST NOT include browser OCSP (0x0005) or SCT (0x0012)"
            );

            // Пост-квантовая группа X25519MLKEM768 (0x11ec) должна быть первой, если поддерживается сборкой BoringSSL
            assert!(
                ch.supported_groups.first().copied() == Some(0x11ec)
                    || ch.supported_groups.first().copied() == Some(0x001d),
                "Email IMAPS profile must place X25519MLKEM768 (0x11ec) or X25519 (0x001d) first"
            );

            // Приоритет AES-256-GCM (0xc02c) перед ChaCha20-Poly1305 (0xcca9) и AES-128-GCM (0xc02b)
            let pos_aes256 = ch.cipher_suites.iter().position(|&c| c == 0xc02c).unwrap();
            let pos_chacha = ch.cipher_suites.iter().position(|&c| c == 0xcca9).unwrap();
            let pos_aes128 = ch.cipher_suites.iter().position(|&c| c == 0xc02b).unwrap();
            assert!(
                pos_aes256 < pos_chacha && pos_chacha < pos_aes128,
                "Email IMAPS profile must prioritize AES-256 before ChaCha20 before AES-128"
            );

            // Строгая детерминированность (нулевая перестановка расширений и независимость от [stealth].tls_fingerprint)
            if let Some(ref ext) = baseline_ext {
                assert_eq!(&ch.extensions, ext, "Extension order must be 100% deterministic");
            } else {
                baseline_ext = Some(ch.extensions);
            }
            if let Some(ref cs) = baseline_cs {
                assert_eq!(&ch.cipher_suites, cs, "Cipher suite order must be 100% deterministic");
            } else {
                baseline_cs = Some(ch.cipher_suites);
            }
            if let Some(ref grp) = baseline_groups {
                assert_eq!(&ch.supported_groups, grp, "Supported groups order must be 100% deterministic");
            } else {
                baseline_groups = Some(ch.supported_groups);
            }
        }
    }

    async fn capture_client_hello_from_config(
        ssl_cfg: ConnectConfiguration,
        sni_domain: &str,
    ) -> ParsedClientHello {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server_task = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = vec![0u8; 4096];
            let n = sock.read(&mut buf).await.unwrap();
            buf.truncate(n);
            buf
        });

        let domain = sni_domain.to_string();
        let _ = tokio::spawn(async move {
            let tcp = TcpStream::connect(addr).await.unwrap();
            let _ = tokio_boring::connect(ssl_cfg, &domain, tcp).await;
        })
        .await;

        let raw_bytes = server_task.await.unwrap();
        parse_client_hello_record(&raw_bytes).expect("Failed to parse captured ClientHello")
    }

    #[tokio::test]
    async fn test_browser_profile_ech_alps_cert_compression_wire_format() {
        let chrome_cfg = TlsClientConfig {
            fingerprint: TlsFingerprint::Chrome,
            random_seed: 101,
            verify_peer: false,
            pin_sha256: None,
            ca_cert: None,
            verify_mtc_certs: true,
            tls_frag: TlsFragConfig::default(),
        };
        let ff_cfg = TlsClientConfig {
            fingerprint: TlsFingerprint::Firefox,
            random_seed: 202,
            verify_peer: false,
            pin_sha256: None,
            ca_cert: None,
            verify_mtc_certs: true,
            tls_frag: TlsFragConfig::default(),
        };

        // Собираем ConnectConfiguration под синхронным мьютексом, чтобы не держать MutexGuard через .await
        let (ssl_chrome, ssl_overridden, ssl_ff) = {
            let _guard = BROWSER_PROFILE_TEST_LOCK
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            set_browser_profiles(Vec::new());

            let mut ssl_chrome = build_ssl_connector_with_config(&chrome_cfg)
                .unwrap()
                .build()
                .configure()
                .unwrap();
            apply_ssl_profile_extensions(&mut ssl_chrome, &chrome_cfg, true);

            set_browser_profiles(vec![crate::config::BrowserProfileConfig {
                name: "Chrome".to_string(),
                ech_grease: Some(false),
                alps_h2: Some(false),
                cert_compression: vec!["none".to_string()],
                ..Default::default()
            }]);
            let mut ssl_overridden = build_ssl_connector_with_config(&chrome_cfg)
                .unwrap()
                .build()
                .configure()
                .unwrap();
            apply_ssl_profile_extensions(&mut ssl_overridden, &chrome_cfg, true);

            set_browser_profiles(Vec::new());
            let mut ssl_ff = build_ssl_connector_with_config(&ff_cfg)
                .unwrap()
                .build()
                .configure()
                .unwrap();
            apply_ssl_profile_extensions(&mut ssl_ff, &ff_cfg, true);

            (ssl_chrome, ssl_overridden, ssl_ff)
        };

        // 1. Chrome (ALPN h2+http/1.1): ECH GREASE (0xfe0d), ALPS (0x44cd/0x4469), compress_certificate (0x001b)
        let ch_chrome =
            capture_client_hello_from_config(ssl_chrome, "chrome-ext.example.com").await;
        assert!(
            ch_chrome.extensions.contains(&0xfe0d),
            "Chrome profile must include ECH GREASE (0xfe0d)"
        );
        assert!(
            ch_chrome.extensions.contains(&0x44cd) || ch_chrome.extensions.contains(&0x4469),
            "Chrome H2 profile must include ALPS extension (0x44cd or 0x4469)"
        );
        assert!(
            ch_chrome.extensions.contains(&0x001b),
            "Chrome profile must include compress_certificate (0x001b)"
        );

        // 2. Override via [[browser_profiles]]: disable ech_grease, alps_h2, cert_compression=["none"]
        let ch_overridden =
            capture_client_hello_from_config(ssl_overridden, "chrome-override.example.com").await;
        assert!(
            !ch_overridden.extensions.contains(&0xfe0d),
            "Overridden ech_grease=false must suppress ECH GREASE (0xfe0d)"
        );
        assert!(
            !ch_overridden.extensions.contains(&0x44cd)
                && !ch_overridden.extensions.contains(&0x4469),
            "Overridden alps_h2=false must suppress ALPS"
        );
        assert!(
            !ch_overridden.extensions.contains(&0x001b),
            "Overridden cert_compression=['none'] must suppress compress_certificate (0x001b)"
        );

        // 3. Firefox default: ECH GREASE present, ALPS absent, compress_certificate present, X25519MLKEM768 supported
        let ch_ff = capture_client_hello_from_config(ssl_ff, "ff-ext.example.com").await;
        assert!(
            ch_ff.extensions.contains(&0xfe0d),
            "Firefox profile must include ECH GREASE (0xfe0d)"
        );
        assert!(
            !ch_ff.extensions.contains(&0x44cd) && !ch_ff.extensions.contains(&0x4469),
            "Firefox profile must NOT include ALPS"
        );
        assert!(
            ch_ff.extensions.contains(&0x001b),
            "Firefox profile must include compress_certificate (0x001b)"
        );
    }

    #[tokio::test]
    async fn test_tls_hello_frag_stream_splits_client_hello_cleanly() {
        let (_cert, key, pem) = generate_test_cert("frag.example.com");
        let cert_obj = X509::from_pem(pem.as_bytes()).unwrap();

        let mut acc_builder = SslAcceptor::mozilla_intermediate(SslMethod::tls()).unwrap();
        acc_builder.set_private_key(&key).unwrap();
        acc_builder.set_certificate(&cert_obj).unwrap();
        acc_builder.set_alpn_select_callback(|_ssl, client_protos| {
            boring::ssl::select_next_proto(b"\x08http/1.1", client_protos)
                .ok_or(boring::ssl::AlpnError::NOACK)
        });
        let acceptor = Arc::new(acc_builder.build());

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        tokio::spawn(async move {
            if let Ok((tcp, _)) = listener.accept().await {
                if let Ok(mut tls) = tokio_boring::accept(&acceptor, tcp).await {
                    let mut buf = [0u8; 4];
                    if tls.read_exact(&mut buf).await.is_ok() {
                        let _ = tls.write_all(&buf).await;
                    }
                }
            }
        });

        let cfg = TlsClientConfig {
            fingerprint: TlsFingerprint::Chrome,
            random_seed: 777,
            verify_peer: true,
            pin_sha256: None,
            ca_cert: Some(pem),
            verify_mtc_certs: true,
            tls_frag: TlsFragConfig {
                enabled: true,
                min_len: 10,
                max_len: 20,
                min_delay_ms: 0,
                max_delay_ms: 0,
            },
        };

        let tcp = TcpStream::connect(addr).await.unwrap();
        let _ = tcp.set_nodelay(true);
        let mut tls = connect_ws_tls_with_config("frag.example.com", tcp, &cfg)
            .await
            .expect("TLS handshake with tlshello fragmentation must succeed");
        tls.write_all(b"ECHO").await.unwrap();
        let mut out = [0u8; 4];
        tls.read_exact(&mut out).await.unwrap();
        assert_eq!(&out, b"ECHO");
    }

    #[tokio::test]
    async fn turns_tls_alpn_and_abortable_close_notify() {
        let cfg = TlsClientConfig {
            fingerprint: TlsFingerprint::Chrome,
            random_seed: 7,
            verify_peer: false,
            pin_sha256: None,
            ca_cert: None,
            verify_mtc_certs: true,
            tls_frag: TlsFragConfig::default(),
        };
        let ch_no_alpn = capture_client_hello(
            build_turns_ssl_connector_with_config(&cfg, false).unwrap(),
            "turn.example.com",
        )
        .await;
        assert!(ch_no_alpn.alpn_protocols.is_empty(), "TURNS without stun_turn_alpn must omit ALPN");

        let ch_with_alpn = capture_client_hello(
            build_turns_ssl_connector_with_config(&cfg, true).unwrap(),
            "turn.example.com",
        )
        .await;
        assert_eq!(ch_with_alpn.alpn_protocols, vec!["stun.turn".to_string()]);

        let (cert, key, _pem) = generate_test_cert("abort.example.com");
        let mut acceptor_b = SslAcceptor::mozilla_intermediate(SslMethod::tls()).unwrap();
        acceptor_b.set_private_key(&key).unwrap();
        acceptor_b.set_certificate(&cert).unwrap();
        let acceptor = acceptor_b.build();

        struct SpyTcp {
            inner: TcpStream,
            written: Arc<Mutex<Vec<u8>>>,
        }
        impl AsyncRead for SpyTcp {
            fn poll_read(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
                buf: &mut ReadBuf<'_>,
            ) -> Poll<std::io::Result<()>> {
                Pin::new(&mut self.inner).poll_read(cx, buf)
            }
        }
        impl AsyncWrite for SpyTcp {
            fn poll_write(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
                buf: &[u8],
            ) -> Poll<std::io::Result<usize>> {
                let res = Pin::new(&mut self.inner).poll_write(cx, buf);
                if let Poll::Ready(Ok(n)) = &res {
                    self.written.lock().unwrap().extend_from_slice(&buf[..*n]);
                }
                res
            }
            fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
                Pin::new(&mut self.inner).poll_flush(cx)
            }
            fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
                Pin::new(&mut self.inner).poll_shutdown(cx)
            }
        }

        for suppress in [true, false] {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let acceptor_c = acceptor.clone();
            let srv = tokio::spawn(async move {
                let (tcp, _) = listener.accept().await.unwrap();
                let mut tls = tokio_boring::accept(&acceptor_c, tcp).await.unwrap();
                let mut buf = [0u8; 4];
                tls.read_exact(&mut buf).await.unwrap();
                let mut eof_buf = [0u8; 4];
                let _ = tls.read(&mut eof_buf).await;
            });

            let client_tcp = TcpStream::connect(addr).await.unwrap();
            let written = Arc::new(Mutex::new(Vec::new()));
            let spy = SpyTcp {
                inner: client_tcp,
                written: Arc::clone(&written),
            };
            let tls = connect_raw_tls_with_config("abort.example.com", spy, &cfg)
                .await
                .unwrap();
            let suppress_flag = Arc::new(AtomicBool::new(suppress));
            let mut abortable = AbortableTlsStream::new(tls, suppress_flag);
            abortable.write_all(b"ping").await.unwrap();
            abortable.flush().await.unwrap();
            written.lock().unwrap().clear();
            abortable.shutdown().await.unwrap();
            drop(abortable);
            srv.await.unwrap();

            let shutdown_bytes = written.lock().unwrap().clone();
            if suppress {
                assert!(
                    shutdown_bytes.is_empty(),
                    "Suppressed close_notify must emit 0 bytes on shutdown, got {} bytes",
                    shutdown_bytes.len()
                );
            } else {
                assert!(
                    !shutdown_bytes.is_empty() && matches!(shutdown_bytes[0], 0x15 | 0x17),
                    "Normal shutdown must emit TLS close_notify record, got {:?}",
                    shutdown_bytes
                );
            }
        }
    }

    #[tokio::test]
    async fn test_trust_anchors_extension_wire_format() {
        const CHROME159_TRUST_ANCHORS_HEX: &str = "\
            00b80582df1302010582df1302060582df13020d0582df13020e0582df13020f\
            0582df1302120582df1302130582df13021408839a648c9b2d010708839a648c\
            9b2d010808839a648c9b2d010908839a648c9b2d010a08839a648c9b2d010b08\
            839a648c9b2d010c08839a648c9b2d010d08839a648c9b2d011208839a648c9b\
            2d011304d679090104d679090404d679090504d679090604d679090704d67909\
            0804d679090a04d679090b04d679090c04d679090d04d679090f";
        fn decode_hex(s: &str) -> Vec<u8> {
            let clean: String = s.chars().filter(|c| !c.is_whitespace()).collect();
            clean
                .as_bytes()
                .chunks_exact(2)
                .map(|pair| {
                    u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap()
                })
                .collect()
        }

        let chrome_cfg = TlsClientConfig {
            fingerprint: TlsFingerprint::Chrome,
            random_seed: 31337,
            verify_peer: false,
            pin_sha256: None,
            ca_cert: None,
            verify_mtc_certs: true,
            tls_frag: TlsFragConfig::default(),
        };
        let firefox_cfg = TlsClientConfig {
            fingerprint: TlsFingerprint::Firefox,
            ..chrome_cfg.clone()
        };

        let (
            ssl_default_chrome,
            ssl_default_firefox,
            ssl_disabled,
            ssl_empty_ta,
            ssl_with_ids,
        ) = {
            let _guard = BROWSER_PROFILE_TEST_LOCK
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            set_browser_profiles(Vec::new());
            let ssl_default_chrome = build_ssl_connector_with_config(&chrome_cfg)
                .unwrap()
                .build()
                .configure()
                .unwrap();
            let ssl_default_firefox = build_ssl_connector_with_config(&firefox_cfg)
                .unwrap()
                .build()
                .configure()
                .unwrap();

            set_browser_profiles(vec![crate::config::BrowserProfileConfig {
                name: "Chrome".to_string(),
                trust_anchors: Some(false),
                ..Default::default()
            }]);
            let ssl_disabled = build_ssl_connector_with_config(&chrome_cfg)
                .unwrap()
                .build()
                .configure()
                .unwrap();

            set_browser_profiles(vec![crate::config::BrowserProfileConfig {
                name: "Chrome".to_string(),
                trust_anchors: Some(true),
                trust_anchor_ids: Vec::new(),
                ..Default::default()
            }]);
            let ssl_empty_ta = build_ssl_connector_with_config(&chrome_cfg)
                .unwrap()
                .build()
                .configure()
                .unwrap();

            set_browser_profiles(vec![crate::config::BrowserProfileConfig {
                name: "Chrome".to_string(),
                trust_anchors: Some(true),
                trust_anchor_ids: vec!["32473.1".to_string(), "hex:82df1301".to_string()],
                ..Default::default()
            }]);
            let ssl_with_ids = build_ssl_connector_with_config(&chrome_cfg)
                .unwrap()
                .build()
                .configure()
                .unwrap();

            set_browser_profiles(Vec::new());
            (
                ssl_default_chrome,
                ssl_default_firefox,
                ssl_disabled,
                ssl_empty_ta,
                ssl_with_ids,
            )
        };

        let ch_default =
            capture_client_hello_from_config(ssl_default_chrome, "ta-default.example.com").await;
        assert_eq!(CHROME_TRUST_ANCHOR_IDS.len(), 28);
        assert_eq!(
            ch_default.trust_anchors_data.as_deref(),
            Some(decode_hex(CHROME159_TRUST_ANCHORS_HEX).as_slice()),
            "Chrome default profile must emit 0xca34 with the real Chrome 159 TrustAnchorIdList"
        );

        let ch_firefox =
            capture_client_hello_from_config(ssl_default_firefox, "ta-ff.example.com").await;
        assert!(
            ch_firefox.trust_anchors_data.is_none(),
            "Firefox default profile must NOT emit 0xca34"
        );

        let ch_disabled =
            capture_client_hello_from_config(ssl_disabled, "ta-disabled.example.com").await;
        assert!(
            ch_disabled.trust_anchors_data.is_none(),
            "trust_anchors=false must disable 0xca34 for Chrome"
        );

        let ch_empty = capture_client_hello_from_config(ssl_empty_ta, "ta-empty.example.com").await;
        assert!(
            ch_empty.extensions.contains(&0xca34),
            "trust_anchors=true must emit TLSEXT_TYPE_trust_anchors (0xca34)"
        );
        assert_eq!(ch_empty.trust_anchors_data.as_deref(), Some(&[0x00, 0x00][..]));

        let ch_ids = capture_client_hello_from_config(ssl_with_ids, "ta-ids.example.com").await;
        assert!(ch_ids.extensions.contains(&0xca34));
        assert_eq!(
            ch_ids.trust_anchors_data.as_deref(),
            Some(&[0x00, 0x0a, 0x04, 0x81, 0xfd, 0x59, 0x01, 0x04, 0x82, 0xdf, 0x13, 0x01][..])
        );
    }

    #[test]
    fn test_mtc_and_mldsa_verifier_readiness() {
        let mut cfg = TlsClientConfig::default();
        assert!(cfg.verify_mtc_certs);

        let mut store_enabled = build_x509_store(&cfg).unwrap();
        let mtc_bit = boring_sys::X509_V_FLAG_USE_MTC_DRAFT_PLANTS_07 as u64;
        assert_ne!(
            (store_enabled.verify_param_mut().flags().bits() as u64) & mtc_bit,
            0,
            "verify_mtc_certs=true must set X509_V_FLAG_USE_MTC_DRAFT_PLANTS_07 on X509Store"
        );

        cfg.verify_mtc_certs = false;
        let mut store_disabled = build_x509_store(&cfg).unwrap();
        assert_eq!(
            (store_disabled.verify_param_mut().flags().bits() as u64) & mtc_bit,
            0,
            "verify_mtc_certs=false must NOT set X509_V_FLAG_USE_MTC_DRAFT_PLANTS_07"
        );

        let (pub_key, priv_key) =
            boring::mldsa::MlDsaPrivateKey::generate(boring::mldsa::Algorithm::MlDsa65).unwrap();
        let msg = b"anet-mtc-mldsa-readiness";
        let sig = priv_key.sign(msg).unwrap();
        assert!(pub_key.verify(msg, &sig).is_ok());
        assert!(pub_key.verify(b"tampered", &sig).is_err());
    }
}
