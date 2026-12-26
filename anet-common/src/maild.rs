use crate::boring_tls::TlsClientConfig;
use crate::consts::TRANSPORT_ENVELOPE_OVERHEAD;
use anyhow::{Context, Result};
use bytes::{BufMut, Bytes, BytesMut};
use log::{debug, error, info, warn};
use rand::rngs::OsRng;
use rand::RngCore;
use reqwest::{Client, StatusCode};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeSet, HashMap};
use std::fmt::Write as _;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU8, AtomicUsize, Ordering};
use std::sync::{Arc, RwLock as StdRwLock};
use std::time::{Duration, Instant};
use tokio::sync::Mutex;

pub const MAILD_OAUTH_TOKEN_URL: &str = "https://o2.mail.ru/token";
pub const MAILD_DISPATCHER_BASE: &str = "https://dispatcher.cloud.mail.ru";
pub const MAILD_DEFAULT_META_BASE: &str = "https://cloud.mail.ru/api/m1/";
pub const MAILD_OAUTH_CLIENT_ID: &str = "cloud-win";
pub const MAILD_SHARD_USER_AGENT: &str = "rclone/v1.68.0";
pub const MAILD_SHARD_CACHE_TTL_SECS: u64 = 3600;

pub const DEFAULT_MAILD_ROOT_DIR: &str = "/Archive/Sync";
pub const DEFAULT_MAILD_DOMAIN_SEP: &str = "anet-v1";
pub const DEFAULT_MAILD_SLOT_TEMPLATE: &str = "part_{index:02}.bin";
pub const DEFAULT_MAILD_HS_TEMPLATE: &str = "sync_{tag}.dat";
pub const DEFAULT_MAILD_DIR_TEMPLATE: &str = "{tag}";

pub const RING_FLAG_BIND_ONLY: u8 = 0x01;
pub const RING_FLAG_ACK_ONLY: u8 = 0x02;
pub const RING_FLAG_HAS_POLL_HINT: u8 = 0x04;
pub const RING_ENVELOPE_HEADER_LEN: usize = 24;
pub const RING_ENVELOPE_VERSION: u8 = 1;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MaildAccount {
    pub email: String,
    pub app_password: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MaildPathNaming {
    pub root_dir: String,
    pub path_domain_sep: String,
    pub slot_name_template: String,
    pub hs_name_template: String,
    pub dir_name_template: String,
}

impl Default for MaildPathNaming {
    fn default() -> Self {
        Self {
            root_dir: DEFAULT_MAILD_ROOT_DIR.to_string(),
            path_domain_sep: DEFAULT_MAILD_DOMAIN_SEP.to_string(),
            slot_name_template: DEFAULT_MAILD_SLOT_TEMPLATE.to_string(),
            hs_name_template: DEFAULT_MAILD_HS_TEMPLATE.to_string(),
            dir_name_template: DEFAULT_MAILD_DIR_TEMPLATE.to_string(),
        }
    }
}

impl MaildPathNaming {
    pub fn normalized_root_dir(&self) -> String {
        let trimmed = self.root_dir.trim().trim_end_matches('/');
        if trimmed.is_empty() || trimmed == "/" {
            DEFAULT_MAILD_ROOT_DIR.to_string()
        } else if trimmed.starts_with('/') {
            trimmed.to_string()
        } else {
            format!("/{trimmed}")
        }
    }

    pub fn join_root(&self, child: &str) -> String {
        let root = self.normalized_root_dir();
        let clean = child.trim().trim_start_matches('/');
        if clean.is_empty() {
            root
        } else {
            format!("{root}/{clean}")
        }
    }
}

/// Computes RFC 2104 HMAC-SHA256 using `sha2::Sha256`.
pub fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    const BLOCK_LEN: usize = 64;
    let mut k_block = [0u8; BLOCK_LEN];
    if key.len() > BLOCK_LEN {
        let hashed: [u8; 32] = Sha256::digest(key).into();
        k_block[..32].copy_from_slice(&hashed);
    } else {
        k_block[..key.len()].copy_from_slice(key);
    }

    let mut ipad = [0x36u8; BLOCK_LEN];
    let mut opad = [0x5cu8; BLOCK_LEN];
    for i in 0..BLOCK_LEN {
        ipad[i] ^= k_block[i];
        opad[i] ^= k_block[i];
    }

    let mut inner = Sha256::new();
    inner.update(ipad);
    inner.update(data);
    let inner_digest: [u8; 32] = inner.finalize().into();

    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_digest);
    outer.finalize().into()
}

pub fn hex_encode_lower(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        let _ = write!(&mut s, "{b:02x}");
    }
    s
}

fn apply_tag_template(template: &str, tag: &str) -> String {
    let tpl = template.trim();
    if tpl.is_empty() {
        tag.to_string()
    } else if tpl.contains("{tag}") {
        tpl.replace("{tag}", tag)
    } else {
        format!("{tpl}_{tag}")
    }
}

/// Formats a slot file name strictly from `slot_name_template` (e.g., `part_{index:02}.bin`).
pub fn format_slot_filename(naming: &MaildPathNaming, slot_idx: usize) -> String {
    let tpl = naming.slot_name_template.trim();
    if tpl.is_empty() {
        return format!("part_{slot_idx:02}.bin");
    }
    let two = format!("{slot_idx:02}");
    let plain = slot_idx.to_string();
    if tpl.contains("{index:02}") || tpl.contains("{index}") {
        tpl.replace("{index:02}", &two).replace("{index}", &plain)
    } else {
        format!("{tpl}_{two}.bin")
    }
}

/// Generates an unlinkable random filename for Handshake Phase 1 (`Rand(12B)` + `hs_name_template`).
pub fn random_hs_filename(naming: &MaildPathNaming) -> String {
    let mut rnd = [0u8; 12];
    OsRng.fill_bytes(&mut rnd);
    let tag = hex_encode_lower(&rnd);
    apply_tag_template(&naming.hs_name_template, &tag)
}

/// Derives blind ephemeral secret token shared only by the initiating client and server.
pub fn derive_handshake_eph_secret(client_dh_pub: &[u8; 32], phase1_nonce: &[u8]) -> [u8; 32] {
    hmac_sha256(client_dh_pub, phase1_nonce)
}

/// Derives blind rendezvous filename for Handshake Phases 2..4 without exposing any ID.
pub fn derive_hs_filename(
    eph_secret: &[u8; 32],
    naming: &MaildPathNaming,
    phase_tag: &[u8],
) -> String {
    let mut msg = Vec::with_capacity(naming.path_domain_sep.len() + 1 + phase_tag.len());
    msg.extend_from_slice(naming.path_domain_sep.as_bytes());
    msg.push(b'|');
    msg.extend_from_slice(phase_tag);
    let mac = hmac_sha256(eph_secret, &msg);
    let tag = hex_encode_lower(&mac[..12]);
    apply_tag_template(&naming.hs_name_template, &tag)
}

/// Derives an unlinkable, session-isolated directory name for `(shared_key, account_email, direction)`.
/// Avoids any plaintext session IDs, client IDs, or cross-account correlation.
pub fn derive_ring_dir_name(
    shared_key: &[u8; 32],
    naming: &MaildPathNaming,
    account_email: &str,
    direction: &str,
) -> String {
    let canonical_email = account_email.trim().to_ascii_lowercase();
    let mut msg = Vec::with_capacity(
        naming.path_domain_sep.len() + canonical_email.len() + direction.len() + 8,
    );
    msg.extend_from_slice(naming.path_domain_sep.as_bytes());
    msg.extend_from_slice(b"|dir|");
    msg.extend_from_slice(canonical_email.as_bytes());
    msg.push(b'|');
    msg.extend_from_slice(direction.as_bytes());
    let mac = hmac_sha256(shared_key, &msg);
    let tag = hex_encode_lower(&mac[..12]);
    apply_tag_template(&naming.dir_name_template, &tag)
}

/// Deterministic virtual `SocketAddr` derived from a 32-byte key/token for `ServerAuthHandler`.
pub fn virtual_addr_from_token(token: &[u8], base_ip: std::net::Ipv4Addr) -> std::net::SocketAddr {
    let hash: [u8; 32] = Sha256::digest(token).into();
    let octets = base_ip.octets();
    let ip = std::net::Ipv4Addr::new(octets[0], octets[1], hash[0], hash[1]);
    let port = u16::from_be_bytes([hash[2], hash[3]]).max(1024);
    std::net::SocketAddr::new(std::net::IpAddr::V4(ip), port)
}

/// Sliding-window transmit slot allocator (`ring_slots` capacity, `max_inflight` unacked limit).
#[derive(Debug, Clone)]
pub struct TxRingWindow {
    ring_slots: usize,
    max_inflight: usize,
    pub next_seq: u64,
    pub ack_seq: u64,
}

impl TxRingWindow {
    pub fn new(ring_slots: usize, max_inflight: usize) -> Self {
        let slots = ring_slots.clamp(4, 128);
        let inflight = max_inflight.clamp(1, slots);
        Self {
            ring_slots: slots,
            max_inflight: inflight,
            next_seq: 0,
            ack_seq: 0,
        }
    }

    #[inline]
    pub fn inflight_count(&self) -> u64 {
        self.next_seq.saturating_sub(self.ack_seq)
    }

    #[inline]
    pub fn can_send(&self) -> bool {
        self.inflight_count() < self.max_inflight as u64
    }

    pub fn allocate_slot(&mut self) -> Option<(u64, usize)> {
        if !self.can_send() {
            return None;
        }
        let seq = self.next_seq;
        let slot_idx = (seq % self.ring_slots as u64) as usize;
        self.next_seq = self.next_seq.saturating_add(1);
        Some((seq, slot_idx))
    }

    pub fn on_ack(&mut self, remote_ack: u64) -> bool {
        let bounded = remote_ack.min(self.next_seq);
        if bounded > self.ack_seq {
            self.ack_seq = bounded;
            true
        } else {
            false
        }
    }
}

/// Out-of-order safe receiver sequence tracker advancing cumulative `contiguous_seq`.
#[derive(Debug, Clone, Default)]
pub struct RxRingWindow {
    pub contiguous_seq: u64,
    seen_ooo: BTreeSet<u64>,
}

impl RxRingWindow {
    pub fn new() -> Self {
        Self {
            contiguous_seq: 0,
            seen_ooo: BTreeSet::new(),
        }
    }

    #[inline]
    pub fn already_seen(&self, seq: u64) -> bool {
        seq < self.contiguous_seq || self.seen_ooo.contains(&seq)
    }

    /// Marks `seq` received. Returns `true` if newly seen, updating `contiguous_seq` monotonically.
    pub fn on_recv(&mut self, seq: u64) -> bool {
        if self.already_seen(seq) {
            return false;
        }
        // Guard against unbounded memory growth on malicious jumps
        if seq.saturating_sub(self.contiguous_seq) > 4096 {
            return false;
        }
        self.seen_ooo.insert(seq);
        while let Some(&first) = self.seen_ooo.first() {
            if first == self.contiguous_seq {
                self.seen_ooo.pop_first();
                self.contiguous_seq = self.contiguous_seq.saturating_add(1);
            } else {
                break;
            }
        }
        true
    }
}

/// Internal ring metadata stored strictly INSIDE the AEAD ciphertext (zero plaintext headers on disk).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RingEnvelope {
    pub flags: u8,
    pub poll_hint_ms: u16,
    pub ring_seq: u64,
    pub ring_ack: u64,
    pub batch_payload: Bytes,
}

impl RingEnvelope {
    pub fn encode_padded(&self, padding_buckets: &[usize]) -> Bytes {
        let batch_len = self.batch_payload.len();
        let unpadded_len = RING_ENVELOPE_HEADER_LEN + batch_len;
        let wire_unpadded = unpadded_len + TRANSPORT_ENVELOPE_OVERHEAD;
        let target_wire = padding_buckets
            .iter()
            .copied()
            .filter(|&b| b >= wire_unpadded)
            .min();
        let pad_len = target_wire
            .map(|b| b.saturating_sub(wire_unpadded))
            .unwrap_or(0);

        let mut buf = BytesMut::with_capacity(unpadded_len + pad_len);
        buf.put_u8(self.flags);
        buf.put_u8(RING_ENVELOPE_VERSION);
        buf.put_u16(self.poll_hint_ms);
        buf.put_u64(self.ring_seq);
        buf.put_u64(self.ring_ack);
        buf.put_u32(batch_len as u32);
        buf.put_slice(&self.batch_payload);
        if pad_len > 0 {
            buf.put_bytes(0, pad_len);
        }
        buf.freeze()
    }

    pub fn decode(raw: &[u8]) -> Result<Self> {
        if raw.len() < RING_ENVELOPE_HEADER_LEN {
            anyhow::bail!("RingEnvelope too short: {} bytes", raw.len());
        }
        let flags = raw[0];
        let version = raw[1];
        if version != RING_ENVELOPE_VERSION {
            anyhow::bail!("Unsupported RingEnvelope version: {version}");
        }
        let poll_hint_ms = u16::from_be_bytes([raw[2], raw[3]]);
        let ring_seq = u64::from_be_bytes(raw[4..12].try_into().unwrap());
        let ring_ack = u64::from_be_bytes(raw[12..20].try_into().unwrap());
        let batch_len = u32::from_be_bytes(raw[20..24].try_into().unwrap()) as usize;
        if RING_ENVELOPE_HEADER_LEN + batch_len > raw.len() {
            anyhow::bail!(
                "Truncated RingEnvelope payload: expected {} bytes, got {}",
                RING_ENVELOPE_HEADER_LEN + batch_len,
                raw.len()
            );
        }
        let batch_payload =
            Bytes::copy_from_slice(&raw[RING_ENVELOPE_HEADER_LEN..RING_ENVELOPE_HEADER_LEN + batch_len]);
        Ok(Self {
            flags,
            poll_hint_ms,
            ring_seq,
            ring_ack,
            batch_payload,
        })
    }

    #[inline]
    pub fn is_bind_only(&self) -> bool {
        (self.flags & RING_FLAG_BIND_ONLY) != 0
    }

    #[inline]
    pub fn is_ack_only(&self) -> bool {
        (self.flags & RING_FLAG_ACK_ONLY) != 0
    }

    #[inline]
    pub fn has_poll_hint(&self) -> bool {
        (self.flags & RING_FLAG_HAS_POLL_HINT) != 0
    }
}

/// Parses stepped padding buckets CSV string (e.g., `"32768,131072,262144"`).
pub fn parse_padding_buckets(spec: &str) -> Vec<usize> {
    let mut out: Vec<usize> = spec
        .split([',', ';', ' '])
        .filter_map(|part| {
            let trimmed = part.trim();
            if trimmed.is_empty() {
                None
            } else {
                trimmed.parse::<usize>().ok().filter(|&v| v > 0)
            }
        })
        .collect();
    out.sort_unstable();
    out.dedup();
    out
}

pub fn percent_decode_str(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(h), Some(l)) = (
                (bytes[i + 1] as char).to_digit(16),
                (bytes[i + 2] as char).to_digit(16),
            ) {
                out.push(((h << 4) | l) as u8);
                i += 3;
                continue;
            }
        } else if bytes[i] == b'+' {
            out.push(b' ');
            i += 1;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

pub fn encode_form_pairs(pairs: &[(&str, &str)]) -> String {
    fn push_enc(out: &mut String, s: &str) {
        for b in s.bytes() {
            let safe = b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'*');
            if safe {
                out.push(b as char);
            } else if b == b' ' {
                out.push('+');
            } else {
                let _ = write!(out, "%{b:02X}");
            }
        }
    }
    let mut out = String::new();
    for (idx, (k, v)) in pairs.iter().enumerate() {
        if idx > 0 {
            out.push('&');
        }
        push_enc(&mut out, k);
        out.push('=');
        push_enc(&mut out, v);
    }
    out
}

pub fn percent_encode_path_segments(path: &str) -> String {
    let trimmed = path.trim_start_matches('/');
    let mut out = String::with_capacity(trimmed.len());
    for b in trimmed.bytes() {
        let safe = b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~' | b'/');
        if safe {
            out.push(b as char);
        } else {
            let _ = write!(&mut out, "%{b:02X}");
        }
    }
    out
}

pub fn percent_encode_path_flat(path: &str) -> String {
    let trimmed = path.trim_start_matches('/');
    let mut out = String::with_capacity(trimmed.len() + 8);
    for b in trimmed.bytes() {
        let safe = b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~');
        if safe {
            out.push(b as char);
        } else {
            let _ = write!(&mut out, "%{b:02X}");
        }
    }
    out
}

pub fn parse_dsn_query_pairs(dsn: &str) -> Vec<(String, String)> {
    let Ok(parsed) = url::Url::parse(dsn) else {
        return Vec::new();
    };
    parsed
        .query_pairs()
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect()
}

/// Parses one or more Mail.ru accounts from DSN (`maild://user:pass@cloud.mail.ru?acc=u2:p2`).
pub fn parse_maild_accounts_from_dsn(dsn: &str) -> Result<Vec<MaildAccount>> {
    let mut accounts = Vec::new();
    let parsed = url::Url::parse(dsn).with_context(|| format!("Invalid Mail.ru DSN: {dsn}"))?;

    for (k, v) in parsed.query_pairs() {
        if k.eq_ignore_ascii_case("acc") {
            let raw = v.trim();
            if let Some((email, pass)) = raw.split_once(':') {
                let email = email.trim();
                let pass = pass.trim();
                if !email.is_empty() && !pass.is_empty() {
                    accounts.push(MaildAccount {
                        email: email.to_string(),
                        app_password: pass.to_string(),
                    });
                }
            }
        }
    }

    if accounts.is_empty() {
        let user = percent_decode_str(parsed.username());
        let pass = parsed
            .password()
            .map(percent_decode_str)
            .unwrap_or_default();
        if !user.trim().is_empty() && !pass.trim().is_empty() {
            accounts.push(MaildAccount {
                email: user.trim().to_string(),
                app_password: pass.trim().to_string(),
            });
        }
    }

    anyhow::ensure!(
        !accounts.is_empty(),
        "No Mail.ru accounts found in DSN (expected maild://user:app_password@... or ?acc=email:app_password)"
    );
    Ok(accounts)
}

#[derive(Debug, Clone)]
pub struct CloudEntry {
    pub name: String,
    pub home: String,
    pub is_dir: bool,
    pub hash: String,
    pub size: u64,
    pub mtime: i64,
}

#[derive(Debug)]
pub enum MaildApiError {
    RateLimited {
        status: u16,
        is_captcha: bool,
        message: String,
    },
    AuthFailed(String),
    NotFound(String),
    AlreadyExists(String),
    ShardError(String),
    Network(String),
    Other(String),
}

impl std::fmt::Display for MaildApiError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            MaildApiError::RateLimited {
                status,
                is_captcha,
                message,
            } => write!(
                f,
                "Mail.ru rate-limited (status={status}, captcha={is_captcha}): {message}"
            ),
            MaildApiError::AuthFailed(m) => write!(f, "Mail.ru auth failed: {m}"),
            MaildApiError::NotFound(m) => write!(f, "Mail.ru path not found: {m}"),
            MaildApiError::AlreadyExists(m) => write!(f, "Mail.ru path already exists: {m}"),
            MaildApiError::ShardError(m) => write!(f, "Mail.ru shard error: {m}"),
            MaildApiError::Network(m) => write!(f, "Mail.ru network error: {m}"),
            MaildApiError::Other(m) => write!(f, "Mail.ru API error: {m}"),
        }
    }
}

impl std::error::Error for MaildApiError {}

impl MaildApiError {
    #[inline]
    pub fn is_rate_limit_or_captcha(&self) -> bool {
        matches!(self, MaildApiError::RateLimited { .. })
    }

    #[inline]
    pub fn should_invalidate_shards(&self) -> bool {
        matches!(
            self,
            MaildApiError::ShardError(_) | MaildApiError::Network(_)
        )
    }

    #[inline]
    pub fn is_not_found(&self) -> bool {
        matches!(self, MaildApiError::NotFound(_))
    }
}

#[derive(Debug, Clone)]
struct OAuthTokenCache {
    access_token: String,
    refresh_token: Option<String>,
    expires_at: Instant,
}

#[derive(Debug, Clone)]
struct ShardEndpoints {
    meta_base: String,
    upload_base: String,
    download_base: String,
    fetched_at: Instant,
}

#[derive(Debug, Deserialize)]
struct TokenResponseJson {
    access_token: Option<String>,
    refresh_token: Option<String>,
    expires_in: Option<u64>,
    error: Option<String>,
    error_description: Option<String>,
}

const UPLOAD_MODE_BEARER: u8 = 0;
const UPLOAD_MODE_QUERY_TOKEN: u8 = 1;
const UPLOAD_MODE_QUERY_ACCESS_TOKEN: u8 = 2;
const UPLOAD_MODE_PLAIN: u8 = 3;

const DOWNLOAD_MODE_QUERY_CLIENT_TOKEN: u8 = 0;
const DOWNLOAD_MODE_QUERY_CLIENT_TOKEN_FLAT: u8 = 1;
const DOWNLOAD_MODE_QUERY_ACCESS_TOKEN: u8 = 2;
const DOWNLOAD_MODE_BEARER: u8 = 3;
const DOWNLOAD_MODE_BEARER_FLAT: u8 = 4;
const DOWNLOAD_MODE_QUERY_TOKEN: u8 = 5;
const DOWNLOAD_MODE_COUNT: u8 = 6;

/// In-memory DNS pin cache for Mail.ru Cloud endpoints (`o2`, `cloud`, `dispatcher`, `uploader`, `cloclo*`).
/// Prevents `reqwest` from calling `getaddrinfo` (to 1.1.1.1/8.8.8.8 through the TUN) once the tunnel is up.
#[derive(Debug, Default)]
pub struct MaildDnsResolver {
    pinned: StdRwLock<HashMap<String, Vec<IpAddr>>>,
}

impl MaildDnsResolver {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn pin_host_ips(&self, host: &str, ips: &[IpAddr]) {
        let host_key = host.trim().to_ascii_lowercase();
        if host_key.is_empty() || ips.is_empty() {
            return;
        }
        let has_v4 = ips.iter().any(|ip| ip.is_ipv4() && !ip.is_loopback());
        let filtered: Vec<IpAddr> = ips
            .iter()
            .copied()
            .filter(|ip| !ip.is_loopback() && (!has_v4 || ip.is_ipv4()))
            .collect();
        if filtered.is_empty() {
            return;
        }
        let mut guard = self.pinned.write().unwrap();
        let entry = guard.entry(host_key).or_default();
        for ip in filtered {
            if !entry.contains(&ip) {
                entry.push(ip);
            }
        }
    }

    pub fn get_host_ips(&self, host: &str) -> Vec<IpAddr> {
        let host_key = host.trim().to_ascii_lowercase();
        self.pinned
            .read()
            .unwrap()
            .get(&host_key)
            .cloned()
            .unwrap_or_default()
    }

    pub fn all_pinned_ips(&self) -> Vec<IpAddr> {
        let guard = self.pinned.read().unwrap();
        let mut out: Vec<IpAddr> = guard.values().flat_map(|v| v.iter().copied()).collect();
        out.sort_unstable();
        out.dedup();
        out
    }
}

impl reqwest::dns::Resolve for MaildDnsResolver {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        let host = name.as_str().to_ascii_lowercase();
        if let Some(ips) = self.pinned.read().unwrap().get(&host).cloned() {
            if !ips.is_empty() {
                let addrs: Vec<SocketAddr> =
                    ips.into_iter().map(|ip| SocketAddr::new(ip, 0)).collect();
                let iter: reqwest::dns::Addrs = Box::new(addrs.into_iter());
                return Box::pin(std::future::ready(Ok(iter)));
            }
        }
        Box::pin(async move {
            let addrs = tokio::net::lookup_host((host, 0u16)).await?;
            let mut v4 = Vec::new();
            let mut any = Vec::new();
            for mut a in addrs {
                a.set_port(0);
                if a.ip().is_ipv4() {
                    v4.push(a);
                }
                any.push(a);
            }
            let chosen = if !v4.is_empty() { v4 } else { any };
            let iter: reqwest::dns::Addrs = Box::new(chosen.into_iter());
            Ok(iter)
        })
    }
}

#[derive(Debug)]
struct MaildMetaLimiterState {
    next_slot_at: Instant,
    cooldown_until: Instant,
    last_rate_limit_at: Option<Instant>,
    captcha_streak: u32,
}

/// Shared per-process / per-egress-IP rate limiter and SmartCaptcha WAF cooldown coordinator
/// across all Mail.ru Cloud accounts used by a single client or server instance.
#[derive(Debug)]
pub struct MaildMetaLimiter {
    min_gap: Duration,
    state: Mutex<MaildMetaLimiterState>,
}

impl MaildMetaLimiter {
    pub fn new(max_rps: usize) -> Self {
        let rps = max_rps.clamp(1, 30) as u64;
        let gap_ms = (1000 / rps).max(33);
        let now = Instant::now();
        Self {
            min_gap: Duration::from_millis(gap_ms),
            state: Mutex::new(MaildMetaLimiterState {
                next_slot_at: now,
                cooldown_until: now,
                last_rate_limit_at: None,
                captcha_streak: 0,
            }),
        }
    }

    pub fn min_gap(&self) -> Duration {
        self.min_gap
    }

    pub async fn remaining_cooldown(&self) -> Duration {
        let st = self.state.lock().await;
        st.cooldown_until.saturating_duration_since(Instant::now())
    }

    /// Acquires a staggered `/api/m1/` (or auth/dispatcher) request slot, waiting out any active WAF cooldown.
    pub async fn acquire(&self) {
        loop {
            let wait_dur = {
                let mut st = self.state.lock().await;
                let now = Instant::now();
                let base = st.next_slot_at.max(st.cooldown_until);
                let slot_at = if base > now { base } else { now };
                st.next_slot_at = slot_at + self.min_gap;
                slot_at.saturating_duration_since(now)
            };
            if !wait_dur.is_zero() {
                tokio::time::sleep(wait_dur).await;
            }
            if self.remaining_cooldown().await.is_zero() {
                return;
            }
        }
    }

    /// Waits out any active WAF cooldown without consuming a `/api/m1/` RPS slot (used for shard PUT/GET).
    pub async fn wait_cooldown_only(&self) {
        loop {
            let rem = self.remaining_cooldown().await;
            if rem.is_zero() {
                return;
            }
            tokio::time::sleep(rem).await;
        }
    }

    /// Records a 429 / HTML SmartCaptcha response with 2s wave deduplication, exponential backoff, and jitter.
    pub async fn on_rate_limited(&self, is_captcha: bool) -> Duration {
        let mut st = self.state.lock().await;
        let now = Instant::now();
        let same_wave = st
            .last_rate_limit_at
            .is_some_and(|t| now.saturating_duration_since(t) < Duration::from_secs(2));
        if !same_wave {
            st.last_rate_limit_at = Some(now);
            st.captcha_streak = st.captcha_streak.saturating_add(1);
            let exp = st.captcha_streak.saturating_sub(1).min(4);
            let base_ms = if is_captcha { 4_000u64 } else { 2_000u64 };
            let raw_ms = base_ms.saturating_mul(1u64 << exp).min(60_000);
            let jitter_span = (raw_ms * 30 / 100).max(1);
            let jitter_ms = (OsRng.next_u32() as u64) % jitter_span;
            let target = now + Duration::from_millis((raw_ms + jitter_ms).min(75_000));
            if target > st.cooldown_until {
                st.cooldown_until = target;
            }
        } else {
            let min_target = now + Duration::from_millis(if is_captcha { 4_000 } else { 2_000 });
            if min_target > st.cooldown_until {
                st.cooldown_until = min_target;
            }
        }
        if st.cooldown_until > st.next_slot_at {
            st.next_slot_at = st.cooldown_until;
        }
        st.cooldown_until.saturating_duration_since(now)
    }

    /// Clears backoff streak on a clean API response once any prior cooldown window has elapsed.
    pub async fn record_success(&self) {
        let mut st = self.state.lock().await;
        if Instant::now() >= st.cooldown_until && st.captcha_streak > 0 {
            st.captcha_streak = 0;
        }
    }
}

#[derive(Clone)]
pub struct MaildCloudClient {
    account: MaildAccount,
    http: Client,
    dns_resolver: Arc<MaildDnsResolver>,
    meta_limiter: Arc<MaildMetaLimiter>,
    token_state: Arc<Mutex<Option<OAuthTokenCache>>>,
    shard_state: Arc<Mutex<Option<ShardEndpoints>>>,
    prewarmed_download_bases: Arc<StdRwLock<Vec<String>>>,
    fallback_dl_idx: Arc<AtomicUsize>,
    upload_mode: Arc<AtomicU8>,
    download_mode: Arc<AtomicU8>,
}

impl MaildCloudClient {
    pub fn new(
        account: MaildAccount,
        tls_config: TlsClientConfig,
        request_timeout: Duration,
        pool_max_idle: usize,
    ) -> Result<Self> {
        Self::new_with_resolver(
            account,
            tls_config,
            request_timeout,
            pool_max_idle,
            Arc::new(MaildDnsResolver::new()),
        )
    }

    pub fn new_with_resolver(
        account: MaildAccount,
        tls_config: TlsClientConfig,
        request_timeout: Duration,
        pool_max_idle: usize,
        dns_resolver: Arc<MaildDnsResolver>,
    ) -> Result<Self> {
        Self::new_with_shared(
            account,
            tls_config,
            request_timeout,
            pool_max_idle,
            dns_resolver,
            Arc::new(MaildMetaLimiter::new(10)),
        )
    }

    pub fn new_with_shared(
        account: MaildAccount,
        tls_config: TlsClientConfig,
        request_timeout: Duration,
        pool_max_idle: usize,
        dns_resolver: Arc<MaildDnsResolver>,
        meta_limiter: Arc<MaildMetaLimiter>,
    ) -> Result<Self> {
        // Use plain HTTP/1.1 BoringSSL TLS without BrowserProfile's Chrome/Firefox JA3 or h2 ALPN,
        // avoiding a JA3 vs `rclone/v1.68.0` User-Agent mismatch at Mail.ru SmartCaptcha WAF.
        let mut builder = Client::builder()
            .cookie_store(false)
            .http1_only()
            .tls_alps_h2(false)
            .tls_ech_grease(false)
            .tls_danger_accept_invalid_certs(!tls_config.verify_peer)
            .tls_danger_accept_invalid_hostnames(!tls_config.verify_peer)
            .dns_resolver(dns_resolver.clone())
            .user_agent(MAILD_SHARD_USER_AGENT)
            .timeout(request_timeout)
            .connect_timeout(Duration::from_secs(12))
            .pool_max_idle_per_host(pool_max_idle.max(4))
            .pool_idle_timeout(Some(Duration::from_secs(90)))
            .tcp_nodelay(true);
        if tls_config.tls_frag.enabled {
            builder = builder.tls_hello_fragment(
                tls_config.tls_frag.min_len,
                tls_config.tls_frag.max_len,
                tls_config.tls_frag.min_delay_ms,
                tls_config.tls_frag.max_delay_ms,
            );
        }
        let http = builder
            .build()
            .context("Failed to build MaildCloudClient reqwest client")?;

        Ok(Self {
            account,
            http,
            dns_resolver,
            meta_limiter,
            token_state: Arc::new(Mutex::new(None)),
            shard_state: Arc::new(Mutex::new(None)),
            prewarmed_download_bases: Arc::new(StdRwLock::new(Vec::new())),
            fallback_dl_idx: Arc::new(AtomicUsize::new(0)),
            upload_mode: Arc::new(AtomicU8::new(UPLOAD_MODE_QUERY_TOKEN)),
            download_mode: Arc::new(AtomicU8::new(DOWNLOAD_MODE_BEARER)),
        })
    }

    pub fn meta_limiter(&self) -> &Arc<MaildMetaLimiter> {
        &self.meta_limiter
    }

    pub fn email(&self) -> &str {
        &self.account.email
    }

    pub fn dns_resolver(&self) -> Arc<MaildDnsResolver> {
        self.dns_resolver.clone()
    }

    pub fn upload_mode(&self) -> u8 {
        self.upload_mode.load(Ordering::Relaxed)
    }

    pub fn set_upload_mode(&self, mode: u8) {
        self.upload_mode.store(mode % 4, Ordering::Relaxed);
    }

    pub fn download_mode(&self) -> u8 {
        self.download_mode.load(Ordering::Relaxed)
    }

    pub fn set_download_mode(&self, mode: u8) {
        self.download_mode.store(mode % DOWNLOAD_MODE_COUNT, Ordering::Relaxed);
    }

    async fn resolve_and_pin_host(&self, host: &str) -> Vec<IpAddr> {
        if let Ok(ip) = host.parse::<IpAddr>() {
            return vec![ip];
        }
        let mut ips = self.dns_resolver.get_host_ips(host);
        if let Ok(Ok(addrs)) = tokio::time::timeout(
            Duration::from_secs(3),
            tokio::net::lookup_host((host, 443u16)),
        )
        .await
        {
            for addr in addrs {
                let ip = addr.ip();
                if !ip.is_loopback() && !ips.contains(&ip) {
                    ips.push(ip);
                }
            }
        }
        self.dns_resolver.pin_host_ips(host, &ips);
        self.dns_resolver.get_host_ips(host)
    }

    fn record_prewarmed_download_base(&self, base: &str) {
        let mut guard = self.prewarmed_download_bases.write().unwrap();
        if !guard.iter().any(|existing| existing == base) {
            guard.push(base.to_string());
        }
    }

    /// Pre-warms dispatcher shard endpoints (`m`, `u`, `d`) and pins every Mail.ru host IP
    /// into `dns_resolver` BEFORE the TUN default route is activated.
    pub async fn prewarm_for_bypass(&self, shard_samples: usize) -> Vec<IpAddr> {
        let mut hosts = vec![
            "o2.mail.ru".to_string(),
            "dispatcher.cloud.mail.ru".to_string(),
            "cloud.mail.ru".to_string(),
        ];
        if let Ok((m, u, d)) = self.get_shards(false).await {
            self.record_prewarmed_download_base(&d);
            for raw_url in [m, u, d] {
                if let Ok(parsed) = url::Url::parse(&raw_url) {
                    if let Some(h) = parsed.host_str() {
                        hosts.push(h.to_string());
                    }
                }
            }
        }
        for _ in 0..shard_samples.min(6) {
            if let Ok(d) = self.fetch_single_shard("d").await {
                self.record_prewarmed_download_base(&d);
                if let Ok(parsed) = url::Url::parse(&d) {
                    if let Some(h) = parsed.host_str() {
                        hosts.push(h.to_string());
                    }
                }
            }
            if let Ok(u) = self.fetch_single_shard("u").await {
                if let Ok(parsed) = url::Url::parse(&u) {
                    if let Some(h) = parsed.host_str() {
                        hosts.push(h.to_string());
                    }
                }
            }
        }
        hosts.sort_unstable();
        hosts.dedup();
        let mut ips = Vec::new();
        for host in hosts {
            for ip in self.resolve_and_pin_host(&host).await {
                if !ips.contains(&ip) {
                    ips.push(ip);
                }
            }
        }
        for ip in self.dns_resolver.all_pinned_ips() {
            if !ips.contains(&ip) {
                ips.push(ip);
            }
        }
        ips.sort_unstable();
        ips.dedup();
        let dl_list = self.prewarmed_download_bases.read().unwrap().clone();
        info!(
            "[MaildCloudClient][{}] Prewarmed shards (dl_bases={:?}) -> bypass IPs: {:?}",
            self.account.email, dl_list, ips
        );
        ips
    }

    pub async fn current_bypass_ips(&self) -> Vec<IpAddr> {
        self.prewarm_for_bypass(1).await
    }

    fn apply_api_headers(&self, req: reqwest::RequestBuilder) -> reqwest::RequestBuilder {
        // Mail.ru Cloud API (/api/m1/, o2, dispatcher, uploader, cloclo*) behaves cleanly with a
        // non-browser User-Agent and without Origin/Referer/Sec-Fetch-* or cookies that trigger web SmartCaptcha WAF.
        req.header("User-Agent", MAILD_SHARD_USER_AGENT)
    }

    fn detect_html_captcha(headers: &reqwest::header::HeaderMap, body: &[u8]) -> bool {
        let ctype = headers
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_ascii_lowercase();
        if ctype.contains("text/html") {
            return true;
        }
        let first_non_ws = body.iter().copied().find(|b| !b.is_ascii_whitespace());
        first_non_ws == Some(b'<')
    }

    fn detect_html_challenge(
        status: StatusCode,
        headers: &reqwest::header::HeaderMap,
        body: &[u8],
    ) -> bool {
        if !Self::detect_html_captcha(headers, body) {
            return false;
        }
        if status == StatusCode::NOT_FOUND {
            let sample = String::from_utf8_lossy(&body[..body.len().min(2048)]).to_ascii_lowercase();
            return sample.contains("captcha")
                || sample.contains("challenge")
                || sample.contains("smartcaptcha")
                || sample.contains("recaptcha")
                || sample.contains("hcaptcha")
                || sample.contains("showcaptcha");
        }
        true
    }

    fn html_preview(body: &[u8]) -> String {
        let raw = String::from_utf8_lossy(&body[..body.len().min(240)]);
        raw.split_whitespace()
            .collect::<Vec<_>>()
            .join(" ")
            .chars()
            .take(140)
            .collect()
    }

    pub async fn get_access_token(&self, force_refresh: bool) -> std::result::Result<String, MaildApiError> {
        let mut guard = self.token_state.lock().await;
        if !force_refresh {
            if let Some(ref cached) = *guard {
                if Instant::now() + Duration::from_secs(45) < cached.expires_at {
                    return Ok(cached.access_token.clone());
                }
            }
        }

        let existing_refresh = guard.as_ref().and_then(|c| c.refresh_token.clone());
        if let Some(ref rtok) = existing_refresh {
            match self.request_oauth_refresh(rtok).await {
                Ok(new_cache) => {
                    let tok = new_cache.access_token.clone();
                    *guard = Some(new_cache);
                    return Ok(tok);
                }
                Err(e) => {
                    debug!(
                        "[MaildOAuth] Refresh token fallback to password grant for {}: {}",
                        self.account.email, e
                    );
                }
            }
        }

        let new_cache = self.request_oauth_password().await?;
        let tok = new_cache.access_token.clone();
        *guard = Some(new_cache);
        Ok(tok)
    }

    async fn request_oauth_password(&self) -> std::result::Result<OAuthTokenCache, MaildApiError> {
        let form = encode_form_pairs(&[
            ("client_id", MAILD_OAUTH_CLIENT_ID),
            ("grant_type", "password"),
            ("username", &self.account.email),
            ("password", &self.account.app_password),
        ]);
        self.execute_oauth_request(form).await
    }

    async fn request_oauth_refresh(
        &self,
        refresh_token: &str,
    ) -> std::result::Result<OAuthTokenCache, MaildApiError> {
        let form = encode_form_pairs(&[
            ("client_id", MAILD_OAUTH_CLIENT_ID),
            ("grant_type", "refresh_token"),
            ("refresh_token", refresh_token),
        ]);
        self.execute_oauth_request(form).await
    }

    async fn execute_oauth_request(&self, body: String) -> std::result::Result<OAuthTokenCache, MaildApiError> {
        self.meta_limiter.acquire().await;
        let req = self
            .apply_api_headers(self.http.post(MAILD_OAUTH_TOKEN_URL))
            .header("Content-Type", "application/x-www-form-urlencoded")
            .header("Accept", "application/json")
            .body(body);
        let resp = req
            .send()
            .await
            .map_err(|e| MaildApiError::Network(format!("o2.mail.ru/token: {e:#}")))?;
        let status = resp.status();
        let headers = resp.headers().clone();
        let raw = resp
            .bytes()
            .await
            .map_err(|e| MaildApiError::Network(format!("o2.mail.ru/token read: {e:#}")))?;

        if Self::detect_html_captcha(&headers, &raw) {
            self.meta_limiter.on_rate_limited(true).await;
            return Err(MaildApiError::RateLimited {
                status: status.as_u16(),
                is_captcha: true,
                message: format!(
                    "HTML challenge returned by OAuth endpoint ({})",
                    Self::html_preview(&raw)
                ),
            });
        }
        if status == StatusCode::TOO_MANY_REQUESTS {
            self.meta_limiter.on_rate_limited(false).await;
            return Err(MaildApiError::RateLimited {
                status: 429,
                is_captcha: false,
                message: "HTTP 429 from o2.mail.ru/token".to_string(),
            });
        }
        let parsed: TokenResponseJson = serde_json::from_slice(&raw).map_err(|e| {
            let preview = String::from_utf8_lossy(&raw[..raw.len().min(180)]);
            error!(
                "[MaildOAuth][{}] Invalid OAuth JSON ({status}): {e:#} | {preview}",
                self.account.email
            );
            MaildApiError::AuthFailed(format!("Invalid OAuth JSON ({status}): {e:#} | {preview}"))
        })?;
        let Some(access_token) = parsed.access_token.filter(|s| !s.is_empty()) else {
            let err_desc = parsed
                .error_description
                .or(parsed.error)
                .unwrap_or_else(|| format!("HTTP {status} without access_token"));
            return Err(MaildApiError::AuthFailed(err_desc));
        };
        self.meta_limiter.record_success().await;
        let ttl_secs = parsed.expires_in.unwrap_or(3600).max(120);
        Ok(OAuthTokenCache {
            access_token,
            refresh_token: parsed.refresh_token,
            expires_at: Instant::now() + Duration::from_secs(ttl_secs),
        })
    }

    pub async fn invalidate_shards(&self) {
        let mut guard = self.shard_state.lock().await;
        *guard = None;
    }

    async fn get_shards(&self, force: bool) -> std::result::Result<(String, String, String), MaildApiError> {
        let mut guard = self.shard_state.lock().await;
        if !force {
            if let Some(ref s) = *guard {
                if s.fetched_at.elapsed() < Duration::from_secs(MAILD_SHARD_CACHE_TTL_SECS) {
                    return Ok((
                        s.meta_base.clone(),
                        s.upload_base.clone(),
                        s.download_base.clone(),
                    ));
                }
            }
        }

        let prewarmed_dl = {
            let guard = self.prewarmed_download_bases.read().unwrap();
            if guard.is_empty() {
                None
            } else {
                let idx = self.fallback_dl_idx.fetch_add(1, Ordering::Relaxed) % guard.len();
                Some(guard[idx].clone())
            }
        };
        let upload_base = self.fetch_single_shard("u").await?;
        let download_base = match prewarmed_dl {
            Some(base) => base,
            None => self.fetch_single_shard("d").await?,
        };
        let meta_base = match self.fetch_single_shard("m").await {
            Ok(m) if m.contains("/api/") => m,
            _ => MAILD_DEFAULT_META_BASE.to_string(),
        };

        let cached = ShardEndpoints {
            meta_base: meta_base.clone(),
            upload_base: upload_base.clone(),
            download_base: download_base.clone(),
            fetched_at: Instant::now(),
        };
        *guard = Some(cached);
        Ok((meta_base, upload_base, download_base))
    }

    async fn fetch_single_shard(&self, endpoint: &str) -> std::result::Result<String, MaildApiError> {
        self.meta_limiter.acquire().await;
        let url = format!("{MAILD_DISPATCHER_BASE}/{endpoint}");
        let req = self.apply_api_headers(self.http.get(&url));
        let resp = req
            .send()
            .await
            .map_err(|e| MaildApiError::Network(format!("dispatcher/{endpoint}: {e:#}")))?;
        let status = resp.status();
        let headers = resp.headers().clone();
        let raw = resp
            .bytes()
            .await
            .map_err(|e| MaildApiError::Network(format!("dispatcher/{endpoint} read: {e:#}")))?;
        if Self::detect_html_captcha(&headers, &raw) {
            self.meta_limiter.on_rate_limited(true).await;
            return Err(MaildApiError::RateLimited {
                status: status.as_u16(),
                is_captcha: true,
                message: format!(
                    "dispatcher/{endpoint} HTML challenge ({})",
                    Self::html_preview(&raw)
                ),
            });
        }
        if status == StatusCode::TOO_MANY_REQUESTS {
            self.meta_limiter.on_rate_limited(false).await;
            return Err(MaildApiError::RateLimited {
                status: 429,
                is_captcha: false,
                message: format!("dispatcher/{endpoint} HTTP 429"),
            });
        }
        if !status.is_success() {
            return Err(MaildApiError::ShardError(format!(
                "dispatcher/{endpoint} returned HTTP {status}"
            )));
        }
        let text = String::from_utf8_lossy(&raw);
        let mut tokens = text.split_whitespace();
        let url_part = tokens
            .find(|tok| tok.starts_with("http://") || tok.starts_with("https://"))
            .ok_or_else(|| {
                MaildApiError::ShardError(format!(
                    "dispatcher/{endpoint} unexpected payload: {}",
                    text.chars().take(160).collect::<String>()
                ))
            })?;
        let trimmed = url_part.trim_matches(|c| c == '"' || c == '\'');
        if let Some(ip) = tokens
            .next()
            .and_then(|tok| tok.parse::<IpAddr>().ok())
            .filter(|ip| !ip.is_loopback())
        {
            if let Ok(parsed) = url::Url::parse(trimmed) {
                if let Some(host) = parsed.host_str() {
                    self.dns_resolver.pin_host_ips(host, &[ip]);
                }
            }
        }
        self.meta_limiter.record_success().await;
        if trimmed.ends_with('/') {
            Ok(trimmed.to_string())
        } else {
            Ok(format!("{trimmed}/"))
        }
    }

    async fn m1_post(
        &self,
        method: &str,
        params: &[(&str, &str)],
        allow_exists: bool,
        allow_not_exists: bool,
    ) -> std::result::Result<serde_json::Value, MaildApiError> {
        let (meta_base, _, _) = self.get_shards(false).await?;
        let mut token = self.get_access_token(false).await?;
        let form_body = encode_form_pairs(params);

        for attempt in 0..2u8 {
            self.meta_limiter.acquire().await;
            let query = encode_form_pairs(&[("access_token", &token)]);
            let url = format!("{meta_base}{method}?{query}");
            let req = self
                .apply_api_headers(self.http.post(&url))
                .header("Content-Type", "application/x-www-form-urlencoded")
                .header("Accept", "application/json")
                .body(form_body.clone());
            let resp = req
                .send()
                .await
                .map_err(|e| MaildApiError::Network(format!("{method}: {e:#}")))?;
            let status = resp.status();
            let headers = resp.headers().clone();
            let raw = resp
                .bytes()
                .await
                .map_err(|e| MaildApiError::Network(format!("{method} read: {e:#}")))?;

            if status == StatusCode::UNAUTHORIZED && attempt == 0 {
                token = self.get_access_token(true).await?;
                continue;
            }
            if Self::detect_html_captcha(&headers, &raw) {
                self.meta_limiter.on_rate_limited(true).await;
                return Err(MaildApiError::RateLimited {
                    status: status.as_u16(),
                    is_captcha: true,
                    message: format!("{method} HTML challenge ({})", Self::html_preview(&raw)),
                });
            }
            if status == StatusCode::TOO_MANY_REQUESTS {
                self.meta_limiter.on_rate_limited(false).await;
                return Err(MaildApiError::RateLimited {
                    status: 429,
                    is_captcha: false,
                    message: format!("{method} HTTP 429"),
                });
            }
            if status.is_server_error() {
                self.invalidate_shards().await;
                return Err(MaildApiError::ShardError(format!(
                    "{method} HTTP {status}"
                )));
            }

            let txt = String::from_utf8_lossy(&raw);
            let txt_lower = txt.to_ascii_lowercase();
            if allow_exists && (status == StatusCode::OK || status == StatusCode::BAD_REQUEST) && txt_lower.contains("exists") {
                self.meta_limiter.record_success().await;
                return Ok(serde_json::json!({ "status": 200 }));
            }
            if allow_not_exists
                && (status == StatusCode::BAD_REQUEST || status == StatusCode::NOT_FOUND)
                && (txt_lower.contains("not_exists") || txt_lower.contains("notexists"))
            {
                self.meta_limiter.record_success().await;
                return Ok(serde_json::json!({ "status": 200 }));
            }

            let val: serde_json::Value = serde_json::from_slice(&raw).map_err(|e| {
                MaildApiError::Other(format!(
                    "{method} invalid JSON ({status}): {e} | {}",
                    txt.chars().take(180).collect::<String>()
                ))
            })?;

            let api_status = val
                .get("status")
                .and_then(|v| v.as_u64())
                .unwrap_or(status.as_u16() as u64);

            if api_status == 401 && attempt == 0 {
                token = self.get_access_token(true).await?;
                continue;
            }
            if api_status == 429 {
                self.meta_limiter.on_rate_limited(false).await;
                return Err(MaildApiError::RateLimited {
                    status: 429,
                    is_captcha: false,
                    message: format!("{method} API status 429"),
                });
            }
            if api_status < 500 {
                self.meta_limiter.record_success().await;
            }
            if allow_exists && api_status >= 400 && txt_lower.contains("exists") {
                return Ok(serde_json::json!({ "status": 200 }));
            }
            if allow_not_exists
                && api_status >= 400
                && (txt_lower.contains("not_exists") || txt_lower.contains("notexists"))
            {
                return Err(MaildApiError::NotFound(format!("{method}: {txt}")));
            }
            if api_status >= 500 {
                self.invalidate_shards().await;
                return Err(MaildApiError::ShardError(format!(
                    "{method} API status {api_status}: {}",
                    txt.chars().take(180).collect::<String>()
                )));
            }
            if api_status >= 400 {
                if txt_lower.contains("not_exists") || txt_lower.contains("notexists") {
                    return Err(MaildApiError::NotFound(format!(
                        "{method}: {}",
                        txt.chars().take(160).collect::<String>()
                    )));
                }
                if txt_lower.contains("exists") {
                    return Err(MaildApiError::AlreadyExists(format!(
                        "{method}: {}",
                        txt.chars().take(160).collect::<String>()
                    )));
                }
                return Err(MaildApiError::Other(format!(
                    "{method} failed ({api_status}): {}",
                    txt.chars().take(180).collect::<String>()
                )));
            }
            return Ok(val);
        }

        Err(MaildApiError::AuthFailed(format!(
            "{method}: exhausted auth retry"
        )))
    }

    pub async fn ensure_dir(&self, remote_path: &str) -> std::result::Result<(), MaildApiError> {
        let res = self
            .m1_post(
                "folder/add",
                &[("home", remote_path), ("conflict", "strict")],
                true,
                false,
            )
            .await;
        match res {
            Ok(_) | Err(MaildApiError::AlreadyExists(_)) => Ok(()),
            Err(e) => Err(e),
        }
    }

    pub async fn ensure_dir_recursive(&self, remote_path: &str) -> std::result::Result<(), MaildApiError> {
        let parts: Vec<&str> = remote_path
            .trim_matches('/')
            .split('/')
            .filter(|s| !s.is_empty())
            .collect();
        let mut cur = String::new();
        for part in parts {
            cur.push('/');
            cur.push_str(part);
            self.ensure_dir(&cur).await?;
        }
        Ok(())
    }

    pub async fn remove_path(&self, remote_path: &str) -> std::result::Result<(), MaildApiError> {
        match self
            .m1_post("file/remove", &[("home", remote_path)], false, true)
            .await
        {
            Ok(_) | Err(MaildApiError::NotFound(_)) => Ok(()),
            Err(e) => Err(e),
        }
    }

    pub async fn list_folder(&self, remote_path: &str) -> std::result::Result<Vec<CloudEntry>, MaildApiError> {
        let val = self
            .m1_post(
                "folder",
                &[("home", remote_path), ("offset", "0"), ("limit", "500")],
                false,
                false,
            )
            .await?;
        let Some(items) = val
            .get("body")
            .and_then(|b| b.get("list"))
            .and_then(|l| l.as_array())
        else {
            return Ok(Vec::new());
        };

        let mut entries = Vec::with_capacity(items.len());
        for it in items {
            let Some(name) = it.get("name").and_then(|v| v.as_str()) else {
                continue;
            };
            let home = it
                .get("home")
                .and_then(|v| v.as_str())
                .map(|s| s.to_string())
                .unwrap_or_else(|| format!("{}/{}", remote_path.trim_end_matches('/'), name));
            let kind = it
                .get("kind")
                .or_else(|| it.get("type"))
                .and_then(|v| v.as_str())
                .unwrap_or("file");
            let is_dir = kind.eq_ignore_ascii_case("folder");
            let hash = it
                .get("hash")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let size = it.get("size").and_then(|v| v.as_u64()).unwrap_or(0);
            let mtime = it.get("mtime").and_then(|v| v.as_i64()).unwrap_or(0);
            entries.push(CloudEntry {
                name: name.to_string(),
                home,
                is_dir,
                hash,
                size,
                mtime,
            });
        }
        Ok(entries)
    }

    fn extract_40_hex_hash(text: &str) -> Option<String> {
        let bytes = text.as_bytes();
        if bytes.len() < 40 {
            return None;
        }
        let mut run = 0usize;
        for (idx, &b) in bytes.iter().enumerate() {
            if b.is_ascii_hexdigit() {
                run += 1;
                if run == 40 {
                    let next_is_hex = bytes.get(idx + 1).is_some_and(|n| n.is_ascii_hexdigit());
                    if !next_is_hex {
                        let start = idx + 1 - 40;
                        return Some(text[start..=idx].to_ascii_uppercase());
                    }
                }
            } else {
                run = 0;
            }
        }
        None
    }

    async fn put_upload_raw(
        &self,
        upload_base: &str,
        payload: Bytes,
        mode: u8,
        token: &str,
    ) -> std::result::Result<(StatusCode, reqwest::header::HeaderMap, Bytes), MaildApiError> {
        let mut req = match mode {
            UPLOAD_MODE_QUERY_TOKEN => {
                let q = encode_form_pairs(&[("client_id", MAILD_OAUTH_CLIENT_ID), ("token", token)]);
                self.http.put(format!("{upload_base}?{q}"))
            }
            UPLOAD_MODE_QUERY_ACCESS_TOKEN => {
                let q = encode_form_pairs(&[("access_token", token)]);
                self.http.put(format!("{upload_base}?{q}"))
            }
            UPLOAD_MODE_PLAIN => self.http.put(upload_base),
            UPLOAD_MODE_BEARER | _ => {
                let q = encode_form_pairs(&[("client_id", MAILD_OAUTH_CLIENT_ID)]);
                self.http
                    .put(format!("{upload_base}?{q}"))
                    .header("Authorization", format!("Bearer {token}"))
            }
        };
        req = self
            .apply_api_headers(req)
            .header("Accept", "*/*")
            .header("Content-Type", "application/octet-stream")
            .body(payload);
        let resp = req
            .send()
            .await
            .map_err(|e| MaildApiError::Network(format!("upload PUT: {e:#}")))?;
        let status = resp.status();
        let headers = resp.headers().clone();
        let raw = resp
            .bytes()
            .await
            .map_err(|e| MaildApiError::Network(format!("upload read: {e:#}")))?;
        Ok((status, headers, raw))
    }

    pub async fn upload_chunk(
        &self,
        remote_path: &str,
        payload: Bytes,
    ) -> std::result::Result<String, MaildApiError> {
        let payload_len = payload.len();
        let (_, upload_base, _) = self.get_shards(false).await?;
        let mut token = self.get_access_token(false).await?;
        let mut cur_mode = self.upload_mode.load(Ordering::Relaxed);
        let mut refreshed = false;
        let mut attempts = 0u8;

        let file_hash = loop {
            attempts += 1;
            self.meta_limiter.wait_cooldown_only().await;
            let (status, headers, raw) = self
                .put_upload_raw(&upload_base, payload.clone(), cur_mode, &token)
                .await?;

            if Self::detect_html_captcha(&headers, &raw) {
                self.meta_limiter.on_rate_limited(true).await;
                return Err(MaildApiError::RateLimited {
                    status: status.as_u16(),
                    is_captcha: true,
                    message: format!("upload shard HTML challenge ({})", Self::html_preview(&raw)),
                });
            }
            if status == StatusCode::TOO_MANY_REQUESTS {
                self.meta_limiter.on_rate_limited(false).await;
                return Err(MaildApiError::RateLimited {
                    status: 429,
                    is_captcha: false,
                    message: "upload shard HTTP 429".to_string(),
                });
            }
            if status.is_server_error() {
                warn!(
                    "[MaildCloudClient][{}] Upload shard HTTP {status} ({}), invalidating shard cache: {}",
                    self.account.email, upload_base, Self::html_preview(&raw)
                );
                self.invalidate_shards().await;
                return Err(MaildApiError::ShardError(format!(
                    "upload shard HTTP {status}"
                )));
            }
            if matches!(
                status,
                StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN | StatusCode::BAD_REQUEST
            ) && attempts < 5
            {
                if status == StatusCode::UNAUTHORIZED && !refreshed {
                    refreshed = true;
                    token = self.get_access_token(true).await?;
                } else {
                    cur_mode = (cur_mode + 1) % 4;
                    self.upload_mode.store(cur_mode, Ordering::Relaxed);
                }
                continue;
            }
            if !status.is_success() {
                let preview = String::from_utf8_lossy(&raw[..raw.len().min(160)]);
                return Err(MaildApiError::Other(format!(
                    "upload shard HTTP {status}: {preview}"
                )));
            }
            let text = String::from_utf8_lossy(&raw);
            let hash = Self::extract_40_hex_hash(&text).ok_or_else(|| {
                MaildApiError::ShardError(format!(
                    "upload shard did not return 40-hex hash (HTTP {status}): {}",
                    text.chars().take(160).collect::<String>()
                ))
            })?;
            break hash;
        };

        let size_str = payload_len.to_string();
        self.m1_post(
            "file/add",
            &[
                ("home", remote_path),
                ("hash", &file_hash),
                ("size", &size_str),
                ("conflict", "rewrite"),
            ],
            false,
            false,
        )
        .await?;

        Ok(file_hash)
    }

    async fn get_download_raw(
        &self,
        download_base: &str,
        rel_segments: &str,
        rel_flat: &str,
        mode: u8,
        token: &str,
    ) -> std::result::Result<(StatusCode, reqwest::header::HeaderMap, Bytes), MaildApiError> {
        let req = match mode {
            DOWNLOAD_MODE_QUERY_CLIENT_TOKEN => {
                let q = encode_form_pairs(&[("client_id", MAILD_OAUTH_CLIENT_ID), ("token", token)]);
                self.http.get(format!("{download_base}{rel_segments}?{q}"))
            }
            DOWNLOAD_MODE_QUERY_CLIENT_TOKEN_FLAT => {
                let q = encode_form_pairs(&[("client_id", MAILD_OAUTH_CLIENT_ID), ("token", token)]);
                self.http.get(format!("{download_base}{rel_flat}?{q}"))
            }
            DOWNLOAD_MODE_QUERY_ACCESS_TOKEN => {
                let q = encode_form_pairs(&[("access_token", token)]);
                self.http.get(format!("{download_base}{rel_segments}?{q}"))
            }
            DOWNLOAD_MODE_QUERY_TOKEN => {
                let q = encode_form_pairs(&[("token", token)]);
                self.http.get(format!("{download_base}{rel_segments}?{q}"))
            }
            DOWNLOAD_MODE_BEARER_FLAT => self
                .http
                .get(format!("{download_base}{rel_flat}"))
                .header("Authorization", format!("Bearer {token}")),
            DOWNLOAD_MODE_BEARER | _ => self
                .http
                .get(format!("{download_base}{rel_segments}"))
                .header("Authorization", format!("Bearer {token}")),
        };
        let req = self
            .apply_api_headers(req)
            .header("Accept", "*/*")
            .header("Content-Type", "application/octet-stream");
        let resp = req
            .send()
            .await
            .map_err(|e| MaildApiError::Network(format!("download GET: {e:#}")))?;
        let status = resp.status();
        let headers = resp.headers().clone();
        let raw = resp
            .bytes()
            .await
            .map_err(|e| MaildApiError::Network(format!("download read: {e:#}")))?;
        Ok((status, headers, raw))
    }

    pub async fn download_chunk(&self, remote_path: &str) -> std::result::Result<Bytes, MaildApiError> {
        let (_, _, download_base) = self.get_shards(false).await?;
        let rel_segments = percent_encode_path_segments(remote_path);
        let rel_flat = percent_encode_path_flat(remote_path);
        let mut token = self.get_access_token(false).await?;
        let start_mode = self.download_mode.load(Ordering::Relaxed);
        let mut cur_mode = start_mode;
        let mut refreshed = false;
        let mut last_not_found_preview = String::new();
        for attempt in 0..=DOWNLOAD_MODE_COUNT {
            self.meta_limiter.wait_cooldown_only().await;
            let (status, headers, raw) = self
                .get_download_raw(&download_base, &rel_segments, &rel_flat, cur_mode, &token)
                .await?;
            if Self::detect_html_challenge(status, &headers, &raw) {
                self.meta_limiter.on_rate_limited(true).await;
                return Err(MaildApiError::RateLimited {
                    status: status.as_u16(),
                    is_captcha: true,
                    message: format!("download shard HTML challenge ({})", Self::html_preview(&raw)),
                });
            }
            if status == StatusCode::TOO_MANY_REQUESTS {
                self.meta_limiter.on_rate_limited(false).await;
                return Err(MaildApiError::RateLimited {
                    status: 429,
                    is_captcha: false,
                    message: "download shard HTTP 429".to_string(),
                });
            }
            if status.is_server_error() {
                warn!(
                    "[MaildCloudClient][{}] Download shard HTTP {status} ({}), invalidating shard cache: {}",
                    self.account.email, download_base, Self::html_preview(&raw)
                );
                self.invalidate_shards().await;
                return Err(MaildApiError::ShardError(format!(
                    "download shard HTTP {status}"
                )));
            }
            if matches!(
                status,
                StatusCode::UNAUTHORIZED
                    | StatusCode::FORBIDDEN
                    | StatusCode::BAD_REQUEST
                    | StatusCode::NOT_FOUND
            ) {
                if status == StatusCode::NOT_FOUND {
                    last_not_found_preview = Self::html_preview(&raw);
                }
                if attempt < DOWNLOAD_MODE_COUNT {
                    if status == StatusCode::UNAUTHORIZED && !refreshed {
                        refreshed = true;
                        token = self.get_access_token(true).await?;
                    } else {
                        cur_mode = (cur_mode + 1) % DOWNLOAD_MODE_COUNT;
                    }
                    continue;
                }
                if status == StatusCode::NOT_FOUND {
                    return Err(MaildApiError::NotFound(format!(
                        "{remote_path} (last_mode={cur_mode}, body={last_not_found_preview})"
                    )));
                }
                return Err(MaildApiError::AuthFailed(format!(
                    "download shard HTTP {status} (mode={cur_mode}): {}",
                    Self::html_preview(&raw)
                )));
            }
            if !status.is_success() {
                return Err(MaildApiError::Other(format!(
                    "download shard HTTP {status}: {}",
                    Self::html_preview(&raw)
                )));
            }
            if cur_mode != start_mode {
                info!(
                    "[MaildCloudClient][{}] Switched download_mode {} -> {} on {}",
                    self.account.email, start_mode, cur_mode, download_base
                );
                self.download_mode.store(cur_mode, Ordering::Relaxed);
            }
            return Ok(raw);
        }
        warn!("[MaildCloudClient] Download exhausted retries for {remote_path}");
        Err(MaildApiError::AuthFailed(format!(
            "download exhausted retries for {remote_path}"
        )))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::encryption::Cipher;
    use crate::transport::{unwrap_packet_with_seq, wrap_packet_slice};

    #[test]
    fn hmac_sha256_matches_rfc4231_case1() {
        let key = [0x0bu8; 20];
        let data = b"Hi There";
        let mac = hmac_sha256(&key, data);
        assert_eq!(
            hex_encode_lower(&mac),
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
        );
    }

    #[test]
    fn zero_metadata_naming_has_no_leaks_and_depends_on_domain_sep() {
        let shared_key = [0x42u8; 32];
        let naming_a = MaildPathNaming::default();
        let mut naming_b = MaildPathNaming::default();
        naming_b.path_domain_sep = "custom-sep-v2".to_string();

        let dir_up_1 = derive_ring_dir_name(&shared_key, &naming_a, "User1@Mail.RU", "up");
        let dir_up_2 = derive_ring_dir_name(&shared_key, &naming_a, "user1@mail.ru ", "up");
        let dir_dn = derive_ring_dir_name(&shared_key, &naming_a, "user1@mail.ru", "dn");
        let dir_other_acc = derive_ring_dir_name(&shared_key, &naming_a, "user2@mail.ru", "up");
        let dir_other_sep = derive_ring_dir_name(&shared_key, &naming_b, "user1@mail.ru", "up");

        assert_eq!(dir_up_1, dir_up_2);
        assert_ne!(dir_up_1, dir_dn);
        assert_ne!(dir_up_1, dir_other_acc);
        assert_ne!(dir_up_1, dir_other_sep);
        assert!(!dir_up_1.to_lowercase().contains("user"));
        assert!(!dir_up_1.to_lowercase().contains("up"));

        assert_eq!(format_slot_filename(&naming_a, 0), "part_00.bin");
        assert_eq!(format_slot_filename(&naming_a, 16), "part_16.bin");
    }

    #[test]
    fn ring_window_enforces_max_inflight_and_ooo_safety() {
        let mut tx = TxRingWindow::new(16, 4);
        assert_eq!(tx.allocate_slot(), Some((0, 0)));
        assert_eq!(tx.allocate_slot(), Some((1, 1)));
        assert_eq!(tx.allocate_slot(), Some((2, 2)));
        assert_eq!(tx.allocate_slot(), Some((3, 3)));
        assert_eq!(tx.allocate_slot(), None);

        let mut rx = RxRingWindow::new();
        assert!(rx.on_recv(2));
        assert!(!rx.on_recv(2));
        assert_eq!(rx.contiguous_seq, 0);
        assert!(rx.on_recv(0));
        assert_eq!(rx.contiguous_seq, 1);
        assert!(rx.on_recv(1));
        assert_eq!(rx.contiguous_seq, 3);

        assert!(tx.on_ack(rx.contiguous_seq));
        assert_eq!(tx.ack_seq, 3);
        assert_eq!(tx.allocate_slot(), Some((4, 4)));
    }

    #[test]
    fn ring_envelope_with_stepped_padding_and_large_sentinel_round_trips() {
        let cipher = Cipher::new(&[0x77u8; 32]);
        let nonce_prefix = [1, 2, 3, 4];
        let buckets = parse_padding_buckets("32768,131072,262144");
        assert_eq!(buckets, vec![32768, 131072, 262144]);

        // Small batch -> padded to exact 32768 bytes on wire
        let small = RingEnvelope {
            flags: RING_FLAG_HAS_POLL_HINT,
            poll_hint_ms: 250,
            ring_seq: 9,
            ring_ack: 4,
            batch_payload: Bytes::from_static(b"small_tun_batch"),
        };
        let encoded_small = small.encode_padded(&buckets);
        let encrypted_small =
            wrap_packet_slice(&cipher, &nonce_prefix, 1u64 << 63, &encoded_small, 0).unwrap();
        assert_eq!(encrypted_small.len(), 32768);
        let (seq, dec) = unwrap_packet_with_seq(&cipher, &encrypted_small).unwrap();
        assert_eq!(seq, 1u64 << 63);
        assert_eq!(RingEnvelope::decode(&dec).unwrap(), small);

        // Large batch (> 64 KiB) -> LARGE_PACKET_LEN_SENTINEL + padded to 262144 bytes
        let big_payload = Bytes::from(vec![0xABu8; 190_000]);
        let big = RingEnvelope {
            flags: 0,
            poll_hint_ms: 0,
            ring_seq: 10,
            ring_ack: 5,
            batch_payload: big_payload,
        };
        let encoded_big = big.encode_padded(&buckets);
        let encrypted_big =
            wrap_packet_slice(&cipher, &nonce_prefix, (1u64 << 63) + 1, &encoded_big, 0).unwrap();
        assert_eq!(encrypted_big.len(), 262144);
        let (_, dec_big) = unwrap_packet_with_seq(&cipher, &encrypted_big).unwrap();
        assert_eq!(RingEnvelope::decode(&dec_big).unwrap(), big);
    }

    #[test]
    fn parse_maild_dsn_supports_single_and_multi_account() {
        let multi = parse_maild_accounts_from_dsn(
            "maild://cloud.mail.ru:443?acc=first%40mail.ru:app1&acc=second%40bk.ru:app2",
        )
        .unwrap();
        assert_eq!(multi.len(), 2);
        assert_eq!(multi[0].email, "first@mail.ru");
        assert_eq!(multi[0].app_password, "app1");
        assert_eq!(multi[1].email, "second@bk.ru");
        assert_eq!(multi[1].app_password, "app2");

        let single =
            parse_maild_accounts_from_dsn("mailds://alice%40inbox.ru:secret@cloud.mail.ru")
                .unwrap();
        assert_eq!(single.len(), 1);
        assert_eq!(single[0].email, "alice@inbox.ru");
        assert_eq!(single[0].app_password, "secret");
    }

    #[test]
    fn path_encoding_and_html_challenge_distinguish_plain_404() {
        assert_eq!(
            percent_encode_path_segments("/Archive/Sync/file 1.dat"),
            "Archive/Sync/file%201.dat"
        );
        assert_eq!(
            percent_encode_path_flat("/Archive/Sync/file 1.dat"),
            "Archive%2FSync%2Ffile%201.dat"
        );
        let mut headers = reqwest::header::HeaderMap::new();
        headers.insert(
            reqwest::header::CONTENT_TYPE,
            reqwest::header::HeaderValue::from_static("text/html"),
        );
        let nginx_404 = b"<html><head><title>404 Not Found</title></head></html>";
        assert!(!MaildCloudClient::detect_html_challenge(
            StatusCode::NOT_FOUND,
            &headers,
            nginx_404
        ));
        assert!(MaildCloudClient::detect_html_challenge(
            StatusCode::OK,
            &headers,
            b"<html><body>captcha required</body></html>"
        ));
        assert!(MaildCloudClient::detect_html_challenge(
            StatusCode::NOT_FOUND,
            &headers,
            b"<html><body>showcaptcha</body></html>"
        ));
        assert!(!MAILD_SHARD_USER_AGENT.starts_with("Mozilla/"));
    }

    #[test]
    fn dns_resolver_pins_and_prefers_ipv4() {
        use reqwest::dns::Resolve;
        let resolver = MaildDnsResolver::new();
        let v4: IpAddr = "95.163.51.47".parse().unwrap();
        let v6: IpAddr = "2a00:1148:db00::1".parse().unwrap();
        resolver.pin_host_ips("CloClo50.datacloudmail.ru", &[v6, v4]);

        let pinned = resolver.get_host_ips("cloclo50.datacloudmail.ru");
        assert_eq!(pinned, vec![v4]);

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let resolved: Vec<SocketAddr> = rt.block_on(async {
            let name: reqwest::dns::Name = "cloclo50.datacloudmail.ru".parse().unwrap();
            resolver.resolve(name).await.unwrap().collect()
        });
        assert_eq!(resolved, vec![SocketAddr::new(v4, 0)]);
    }

    #[test]
    fn meta_limiter_enforces_shared_pacing_and_wave_deduplicated_backoff() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let limiter = Arc::new(MaildMetaLimiter::new(10));
            assert_eq!(limiter.min_gap(), Duration::from_millis(100));

            let started = Instant::now();
            let mut futs = Vec::new();
            for _ in 0..4 {
                let l = limiter.clone();
                futs.push(tokio::spawn(async move { l.acquire().await }));
            }
            for f in futs {
                f.await.unwrap();
            }
            // 4 staggered acquires at 100ms min_gap must span >= ~250ms (3 gaps)
            assert!(started.elapsed() >= Duration::from_millis(240));

            // Parallel wave of rate limits within 2s must not multiply streak past 1 (base 4s + <=30% jitter)
            let d1 = limiter.on_rate_limited(true).await;
            let d2 = limiter.on_rate_limited(true).await;
            assert!(d1 >= Duration::from_millis(3800) && d1 <= Duration::from_millis(5500));
            assert!(d2 >= Duration::from_millis(3800) && d2 <= Duration::from_millis(5500));
            assert!(limiter.remaining_cooldown().await > Duration::from_secs(3));

            // record_success during active cooldown must NOT clear streak/cooldown
            limiter.record_success().await;
            assert!(limiter.remaining_cooldown().await > Duration::from_secs(3));
        });
    }
}
