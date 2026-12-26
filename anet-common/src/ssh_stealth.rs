//! Стелс-примитивы для SSH-транспорта (`russh`):
//!
//! 1. Детерминированный Ed25519-ключ транспортного `publickey`-шлюза на базе
//!    `server_pub_key` (+ опциональный `ssh_auth_secret`) без жёстко вшитых солей.
//! 2. Профили `KEXINIT` (`russh::Preferred`), выровненные под штатный OpenSSH 10.x
//!    (HASSH / HASSH Server, `mlkem768x25519-sha256` первым) вместо дефолтного
//!    отпечатка `russh` (`dh-g15/17`, SHA-1 MAC в конце, ранний `zlib`).
//! 3. `SshHandshakeFragStream` — прозрачная L4-обёртка над `TcpStream`, фрагментирующая
//!    начальные открытые сообщения SSH-рукопожатия (`SSH-2.0-...\r\n` и `SSH_MSG_KEXINIT`)
//!    на случайные TCP-сегменты при `stealth.frag_enabled = true`, после чего переходящая
//!    в нулевой оверхед (прямой pass-through).

use crate::consts::normalize_ssh_auth_secret;
use crate::handshake_fragmentation::FragmentConfig;
use anyhow::{ensure, Context, Result};
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use base64::Engine;
use log::debug;
use rand::RngExt;
use russh::keys::ssh_key::private::Ed25519Keypair;
use russh::keys::{Algorithm, EcdsaCurve, HashAlg, PrivateKey, PublicKey};
use russh::{cipher, compression, kex, mac, Preferred};
use sha2::{Digest, Sha256};
use std::borrow::Cow;
use std::collections::VecDeque;
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::task::{Context as TaskContext, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

// ============================================================================
// 1. Детерминированный ключ SSH publickey-шлюза (анти-зондирование)
// ============================================================================

/// Вычисляет 32-байтный Ed25519 seed из публичного ключа сервера и опционального `ssh_auth_secret`
/// без каких-либо жёстко вшитых строковых солей:
/// - с секретом: `SHA256(server_pub_key_32B || secret.as_bytes())`
/// - без секрета: `SHA256(server_pub_key_32B)`
fn derive_ssh_gate_seed(server_pub_key_32: &[u8; 32], secret: Option<&str>) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(server_pub_key_32);
    if let Some(sec) = normalize_ssh_auth_secret(secret) {
        hasher.update(sec.as_bytes());
    }
    hasher.finalize().into()
}

/// Детерминированно строит приватный Ed25519-ключ клиента для SSH `publickey`-шлюза.
pub fn derive_ssh_gate_private_key(
    server_pub_key_32: &[u8; 32],
    secret: Option<&str>,
) -> PrivateKey {
    let seed = derive_ssh_gate_seed(server_pub_key_32, secret);
    let keypair = Ed25519Keypair::from_seed(&seed);
    PrivateKey::from(keypair)
}

/// Детерминированно строит приватный Ed25519-ключ клиента из Base64-строки `server_pub_key`
/// и опционального `ssh_auth_secret`.
pub fn derive_ssh_gate_private_key_from_b64(
    server_pub_key_b64: &str,
    secret: Option<&str>,
) -> Result<PrivateKey> {
    let raw = BASE64_STANDARD
        .decode(server_pub_key_b64.trim())
        .context("failed to decode server_pub_key base64 for SSH publickey gate")?;
    ensure!(
        raw.len() == 32,
        "server_pub_key must be 32 bytes (Ed25519), got {} bytes",
        raw.len()
    );
    let mut key_bytes = [0u8; 32];
    key_bytes.copy_from_slice(&raw);
    Ok(derive_ssh_gate_private_key(&key_bytes, secret))
}

/// Детерминированно вычисляет ожидаемый публичный Ed25519-ключ клиента на стороне сервера.
/// Сервер хранит только возвращённый `PublicKey` и проверяет `key_data()` в `auth_publickey_offered`
/// и `auth_publickey`.
pub fn derive_ssh_gate_public_key(
    server_pub_key_32: &[u8; 32],
    secret: Option<&str>,
) -> PublicKey {
    derive_ssh_gate_private_key(server_pub_key_32, secret)
        .public_key()
        .clone()
}

// ============================================================================
// 2. Профили KEXINIT (HASSH / HASSH Server) в стиле OpenSSH 10.x
// ============================================================================

/// Набор KEX-алгоритмов в порядке штатного OpenSSH 10.x (10.6p2):
/// `mlkem768x25519-sha256` первым, без `dh-g15`, `dh-g17` и legacy SHA-1 DH.
/// Неподдерживаемый `russh` `sntrup761x25519-sha512` опущен; остальные позиции
/// совпадают с дефолтным `ssh -G` OpenSSH 10.6p2.
const OPENSSH_CLIENT_KEX_ORDER: &[kex::Name] = &[
    kex::MLKEM768X25519_SHA256,
    kex::CURVE25519,
    kex::CURVE25519_PRE_RFC_8731,
    kex::ECDH_SHA2_NISTP256,
    kex::ECDH_SHA2_NISTP384,
    kex::ECDH_SHA2_NISTP521,
    kex::DH_GEX_SHA256,
    kex::DH_G16_SHA512,
    kex::DH_G18_SHA512,
    kex::DH_G14_SHA256,
    kex::EXTENSION_SUPPORT_AS_CLIENT,
    kex::EXTENSION_OPENSSH_STRICT_KEX_AS_CLIENT,
];

const OPENSSH_SERVER_KEX_ORDER: &[kex::Name] = &[
    kex::MLKEM768X25519_SHA256,
    kex::CURVE25519,
    kex::CURVE25519_PRE_RFC_8731,
    kex::ECDH_SHA2_NISTP256,
    kex::ECDH_SHA2_NISTP384,
    kex::ECDH_SHA2_NISTP521,
    kex::DH_GEX_SHA256,
    kex::DH_G16_SHA512,
    kex::DH_G18_SHA512,
    kex::DH_G14_SHA256,
    kex::EXTENSION_SUPPORT_AS_SERVER,
    kex::EXTENSION_OPENSSH_STRICT_KEX_AS_SERVER,
];

/// Алгоритмы ключей хоста OpenSSH 10.x (10.6p2) в порядке приоритета:
/// Ed25519/ECDSA/SK, RSA SHA-2 и композитный `ssh-mldsa44-ed25519` в конце
/// (без устаревшего SHA-1 `ssh-rsa`).
const OPENSSH_HOST_KEY_ORDER: &[Algorithm] = &[
    Algorithm::Ed25519,
    Algorithm::Ecdsa {
        curve: EcdsaCurve::NistP256,
    },
    Algorithm::Ecdsa {
        curve: EcdsaCurve::NistP384,
    },
    Algorithm::Ecdsa {
        curve: EcdsaCurve::NistP521,
    },
    Algorithm::SkEd25519,
    Algorithm::SkEcdsaSha2NistP256,
    Algorithm::Rsa {
        hash: Some(HashAlg::Sha512),
    },
    Algorithm::Rsa {
        hash: Some(HashAlg::Sha256),
    },
    Algorithm::MlDsa44Ed25519,
];

/// Точный порядок шифров штатного OpenSSH 10.x:
/// `chacha20`, `aes128/256-gcm`, `aes128/192/256-ctr`.
const OPENSSH_CIPHER_ORDER: &[cipher::Name] = &[
    cipher::CHACHA20_POLY1305,
    cipher::AES_128_GCM,
    cipher::AES_256_GCM,
    cipher::AES_128_CTR,
    cipher::AES_192_CTR,
    cipher::AES_256_CTR,
];

/// Порядок MAC штатного OpenSSH 10.x (поддерживаемые `russh` HMAC в порядке
/// OpenSSH: ETM-варианты, затем обычные; UMAC-имена `russh` не поддерживает).
const OPENSSH_MAC_ORDER: &[mac::Name] = &[
    mac::HMAC_SHA256_ETM,
    mac::HMAC_SHA512_ETM,
    mac::HMAC_SHA1_ETM,
    mac::HMAC_SHA256,
    mac::HMAC_SHA512,
    mac::HMAC_SHA1,
];

/// Порядок сжатия штатного OpenSSH 10.x (`none,zlib@openssh.com` — без раннего `zlib`).
const OPENSSH_COMPRESSION_ORDER: &[compression::Name] = &[
    compression::NONE,
    compression::ZLIB_LEGACY,
];

/// Возвращает `russh::Preferred`, формирующий клиентский `SSH_MSG_KEXINIT` в стиле OpenSSH 10.x.
pub fn openssh_preferred_client() -> Preferred {
    Preferred {
        kex: Cow::Borrowed(OPENSSH_CLIENT_KEX_ORDER),
        host_key_certificates: Cow::Borrowed(&[]),
        key: Cow::Borrowed(OPENSSH_HOST_KEY_ORDER),
        cipher: Cow::Borrowed(OPENSSH_CIPHER_ORDER),
        mac: Cow::Borrowed(OPENSSH_MAC_ORDER),
        compression: Cow::Borrowed(OPENSSH_COMPRESSION_ORDER),
    }
}

/// Возвращает `russh::Preferred`, формирующий серверный `SSH_MSG_KEXINIT` в стиле OpenSSH 10.x.
pub fn openssh_preferred_server() -> Preferred {
    Preferred {
        kex: Cow::Borrowed(OPENSSH_SERVER_KEX_ORDER),
        host_key_certificates: Cow::Borrowed(&[]),
        key: Cow::Borrowed(OPENSSH_HOST_KEY_ORDER),
        cipher: Cow::Borrowed(OPENSSH_CIPHER_ORDER),
        mac: Cow::Borrowed(OPENSSH_MAC_ORDER),
        compression: Cow::Borrowed(OPENSSH_COMPRESSION_ORDER),
    }
}

// ============================================================================
// 3. L4 TCP-фрагментация открытых сообщений SSH-рукопожатия (Banner + KEXINIT)
// ============================================================================

/// Тип SSH-сообщения `SSH_MSG_KEXINIT` (RFC 4253 §7.1).
const SSH_MSG_KEXINIT: u8 = 20;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SshFragStage {
    Banner,
    KexInit,
}

enum SshFragPhase {
    AwaitBanner {
        cfg: FragmentConfig,
    },
    Fragmenting {
        cfg: FragmentConfig,
        stage: SshFragStage,
        remaining: usize,
        chunks: VecDeque<usize>,
        current_chunk_rem: usize,
        sleep: Option<Pin<Box<tokio::time::Sleep>>>,
        yield_next: bool,
    },
    AwaitKexInit {
        cfg: FragmentConfig,
    },
    Done,
}

/// Выбирает случайные размеры фрагментов для буфера длины `total_len` в соответствии с `cfg`.
fn plan_ssh_chunks(total_len: usize, cfg: &FragmentConfig) -> VecDeque<usize> {
    let mut out = VecDeque::new();
    if total_len < 2 {
        if total_len > 0 {
            out.push_back(total_len);
        }
        return out;
    }

    let mut rng = rand::rng();
    let lo = cfg.min_chunks.max(2);
    let hi = cfg.max_chunks.max(lo);
    let n_chunks = if hi > lo {
        rng.random_range(lo..=hi)
    } else {
        lo
    } as usize;

    let n_cuts = n_chunks.saturating_sub(1).min(total_len.saturating_sub(1));
    if n_cuts == 0 {
        out.push_back(total_len);
        return out;
    }

    let mut cuts = Vec::with_capacity(n_cuts);
    while cuts.len() < n_cuts {
        let p = rng.random_range(1..total_len);
        if !cuts.contains(&p) {
            cuts.push(p);
        }
    }
    cuts.sort_unstable();

    let mut prev = 0usize;
    for p in cuts {
        out.push_back(p - prev);
        prev = p;
    }
    out.push_back(total_len - prev);
    out
}

fn next_frag_delay_ns(cfg: &FragmentConfig) -> u64 {
    let lo = cfg.min_delay_ns.min(cfg.max_delay_ns);
    let hi = cfg.max_delay_ns.max(cfg.min_delay_ns);
    if hi > lo {
        rand::rng().random_range(lo..=hi)
    } else {
        lo
    }
}

/// Прозрачная L4-обёртка над `TcpStream` (или любым `AsyncRead + AsyncWrite + Unpin`),
/// устанавливаемая перед `russh::client::connect_stream` и `russh::server::run_stream`.
///
/// При `cfg.enabled == true` разбивает на случайные TCP-сегменты два начальных открытых
/// сообщения SSH-рукопожатия:
/// 1. Идентификационный баннер `SSH-2.0-...\r\n`;
/// 2. Первый бинарный пакет `SSH_MSG_KEXINIT` (байт типа `20` на смещении 5).
///
/// После завершения `SSH_MSG_KEXINIT` переходит в состояние `Done` и больше не вмешивается
/// в поток данных (нулевой оверхед на всём протяжении VPN-сессии).
pub struct SshHandshakeFragStream<S> {
    inner: S,
    phase: SshFragPhase,
}

impl<S> SshHandshakeFragStream<S> {
    pub fn new(inner: S, cfg: FragmentConfig) -> Self {
        let phase = if cfg.enabled {
            SshFragPhase::AwaitBanner { cfg }
        } else {
            SshFragPhase::Done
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

impl<S: AsyncRead + Unpin> AsyncRead for SshHandshakeFragStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for SshHandshakeFragStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if buf.is_empty() {
            return Pin::new(&mut this.inner).poll_write(cx, buf);
        }

        // Проверяем переходы из состояний ожидания (Banner / KEXINIT)
        match &this.phase {
            SshFragPhase::AwaitBanner { cfg } => {
                if cfg.enabled && buf.starts_with(b"SSH-") {
                    let record_len = buf
                        .iter()
                        .position(|&b| b == b'\n')
                        .map(|pos| pos + 1)
                        .unwrap_or(buf.len());
                    let cfg_owned = cfg.clone();
                    if record_len >= 2 {
                        let chunks = plan_ssh_chunks(record_len, &cfg_owned);
                        debug!(
                            "[SSH Frag] Fragmenting SSH banner ({} bytes) into {} chunk(s): {:?}",
                            record_len,
                            chunks.len(),
                            chunks
                        );
                        this.phase = SshFragPhase::Fragmenting {
                            cfg: cfg_owned,
                            stage: SshFragStage::Banner,
                            remaining: record_len,
                            chunks,
                            current_chunk_rem: 0,
                            sleep: None,
                            yield_next: false,
                        };
                    } else {
                        this.phase = SshFragPhase::AwaitKexInit { cfg: cfg_owned };
                    }
                } else {
                    this.phase = SshFragPhase::Done;
                }
            }
            SshFragPhase::AwaitKexInit { cfg } => {
                if cfg.enabled && buf.len() >= 6 && buf[5] == SSH_MSG_KEXINIT {
                    let pkt_len = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
                    let total_len = 4usize.saturating_add(pkt_len);
                    let cfg_owned = cfg.clone();
                    if pkt_len >= 2 && total_len <= 65_536 {
                        let chunks = plan_ssh_chunks(total_len, &cfg_owned);
                        debug!(
                            "[SSH Frag] Fragmenting SSH_MSG_KEXINIT ({} bytes) into {} chunk(s): {:?}",
                            total_len,
                            chunks.len(),
                            chunks
                        );
                        this.phase = SshFragPhase::Fragmenting {
                            cfg: cfg_owned,
                            stage: SshFragStage::KexInit,
                            remaining: total_len,
                            chunks,
                            current_chunk_rem: 0,
                            sleep: None,
                            yield_next: false,
                        };
                    } else {
                        this.phase = SshFragPhase::Done;
                    }
                } else {
                    this.phase = SshFragPhase::Done;
                }
            }
            SshFragPhase::Fragmenting { .. } | SshFragPhase::Done => {}
        }

        let mut next_phase: Option<SshFragPhase> = None;
        let res = match &mut this.phase {
            SshFragPhase::Done
            | SshFragPhase::AwaitBanner { .. }
            | SshFragPhase::AwaitKexInit { .. } => {
                Pin::new(&mut this.inner).poll_write(cx, buf)
            }
            SshFragPhase::Fragmenting {
                cfg,
                stage,
                remaining,
                chunks,
                current_chunk_rem,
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

                if *current_chunk_rem == 0 {
                    *current_chunk_rem = chunks.pop_front().unwrap_or(*remaining).max(1);
                }

                let to_write = buf.len().min(*remaining).min(*current_chunk_rem).max(1);
                match Pin::new(&mut this.inner).poll_write(cx, &buf[..to_write]) {
                    Poll::Pending => Poll::Pending,
                    Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
                    Poll::Ready(Ok(0)) => Poll::Ready(Ok(0)),
                    Poll::Ready(Ok(n)) => {
                        *remaining = remaining.saturating_sub(n);
                        *current_chunk_rem = current_chunk_rem.saturating_sub(n);
                        if *remaining == 0 {
                            next_phase = Some(match *stage {
                                SshFragStage::Banner => {
                                    SshFragPhase::AwaitKexInit { cfg: cfg.clone() }
                                }
                                SshFragStage::KexInit => SshFragPhase::Done,
                            });
                        } else if *current_chunk_rem == 0 {
                            let delay_ns = next_frag_delay_ns(cfg);
                            if delay_ns > 0 {
                                *sleep = Some(Box::pin(tokio::time::sleep(Duration::from_nanos(
                                    delay_ns,
                                ))));
                            } else {
                                *yield_next = true;
                            }
                        }
                        Poll::Ready(Ok(n))
                    }
                }
            }
        };

        if let Some(np) = next_phase {
            this.phase = np;
        }
        res
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::consts::{normalize_ssh_exec_command, DEFAULT_SSH_EXEC_COMMAND};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[test]
    fn gate_key_derivation_is_deterministic_and_secret_sensitive() {
        let server_pub = [0x42u8; 32];
        let server_pub_b64 = BASE64_STANDARD.encode(server_pub);

        let client_priv_no_sec =
            derive_ssh_gate_private_key_from_b64(&server_pub_b64, None).unwrap();
        let client_priv_empty_sec =
            derive_ssh_gate_private_key_from_b64(&server_pub_b64, Some("   ")).unwrap();
        let server_expected_no_sec = derive_ssh_gate_public_key(&server_pub, None);

        assert_eq!(
            client_priv_no_sec.public_key().key_data(),
            server_expected_no_sec.key_data()
        );
        assert_eq!(
            client_priv_empty_sec.public_key().key_data(),
            server_expected_no_sec.key_data()
        );

        let client_priv_with_sec =
            derive_ssh_gate_private_key_from_b64(&server_pub_b64, Some("my-secret-pass")).unwrap();
        let server_expected_with_sec =
            derive_ssh_gate_public_key(&server_pub, Some("  my-secret-pass  "));
        assert_eq!(
            client_priv_with_sec.public_key().key_data(),
            server_expected_with_sec.key_data()
        );
        assert_ne!(
            client_priv_with_sec.public_key().key_data(),
            server_expected_no_sec.key_data()
        );

        let other_pub = [0x43u8; 32];
        let other_expected = derive_ssh_gate_public_key(&other_pub, Some("my-secret-pass"));
        assert_ne!(
            client_priv_with_sec.public_key().key_data(),
            other_expected.key_data()
        );
    }

    #[test]
    fn normalize_exec_command_fallback() {
        assert_eq!(normalize_ssh_exec_command(None), DEFAULT_SSH_EXEC_COMMAND);
        assert_eq!(
            normalize_ssh_exec_command(Some("  \r\n ")),
            DEFAULT_SSH_EXEC_COMMAND
        );
        assert_eq!(
            normalize_ssh_exec_command(Some("  /usr/bin/rsync --server  \n")),
            "/usr/bin/rsync --server"
        );
    }

    #[test]
    fn openssh_preferred_matches_openssh10_profile() {
        let client = openssh_preferred_client();
        let server = openssh_preferred_server();
        assert_eq!(client.kex[0], kex::MLKEM768X25519_SHA256);
        assert_eq!(server.kex[0], kex::MLKEM768X25519_SHA256);
        assert!(client.kex.contains(&kex::ECDH_SHA2_NISTP256));
        assert!(server.kex.contains(&kex::ECDH_SHA2_NISTP256));
        assert_eq!(
            client.key.as_ref(),
            &[
                Algorithm::Ed25519,
                Algorithm::Ecdsa {
                    curve: EcdsaCurve::NistP256,
                },
                Algorithm::Ecdsa {
                    curve: EcdsaCurve::NistP384,
                },
                Algorithm::Ecdsa {
                    curve: EcdsaCurve::NistP521,
                },
                Algorithm::SkEd25519,
                Algorithm::SkEcdsaSha2NistP256,
                Algorithm::Rsa {
                    hash: Some(HashAlg::Sha512),
                },
                Algorithm::Rsa {
                    hash: Some(HashAlg::Sha256),
                },
                Algorithm::MlDsa44Ed25519,
            ]
        );
        assert_eq!(
            client.cipher.as_ref(),
            &[
                cipher::CHACHA20_POLY1305,
                cipher::AES_128_GCM,
                cipher::AES_256_GCM,
                cipher::AES_128_CTR,
                cipher::AES_192_CTR,
                cipher::AES_256_CTR,
            ]
        );
        assert_eq!(
            client.mac.as_ref(),
            &[
                mac::HMAC_SHA256_ETM,
                mac::HMAC_SHA512_ETM,
                mac::HMAC_SHA1_ETM,
                mac::HMAC_SHA256,
                mac::HMAC_SHA512,
                mac::HMAC_SHA1,
            ]
        );
        assert_eq!(
            client.compression.as_ref(),
            &[compression::NONE, compression::ZLIB_LEGACY]
        );
        assert!(crate::consts::DEFAULT_SSH_BANNER.starts_with("SSH-2.0-OpenSSH_10."));
    }

    struct RecordingWriter {
        chunks: Vec<Vec<u8>>,
    }

    impl AsyncWrite for RecordingWriter {
        fn poll_write(
            mut self: Pin<&mut Self>,
            _cx: &mut TaskContext<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            self.chunks.push(buf.to_vec());
            Poll::Ready(Ok(buf.len()))
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    #[tokio::test]
    async fn ssh_frag_stream_splits_banner_and_kexinit_then_passthrough() {
        let cfg = FragmentConfig {
            enabled: true,
            min_chunks: 3,
            max_chunks: 4,
            min_delay_ns: 0,
            max_delay_ns: 0,
        };
        let mut frag = SshHandshakeFragStream::new(RecordingWriter { chunks: Vec::new() }, cfg);

        let banner = b"SSH-2.0-OpenSSH_10.6p2\r\n";
        frag.write_all(banner).await.unwrap();

        let after_banner_chunks = frag.get_ref().chunks.len();
        assert!(
            (3..=4).contains(&after_banner_chunks),
            "expected 3..=4 banner chunks, got {}",
            after_banner_chunks
        );

        // Формируем валидный пакет SSH_MSG_KEXINIT длиной 120 байт (+ 4 байта префикса)
        let mut kexinit = Vec::with_capacity(124);
        kexinit.extend_from_slice(&(120u32).to_be_bytes());
        kexinit.push(8); // padding_len
        kexinit.push(SSH_MSG_KEXINIT);
        kexinit.resize(124, 0xAB);
        frag.write_all(&kexinit).await.unwrap();

        let kex_chunks = frag.get_ref().chunks.len() - after_banner_chunks;
        assert!(
            (3..=4).contains(&kex_chunks),
            "expected 3..=4 KEXINIT chunks, got {}",
            kex_chunks
        );

        // Третий пакет должен пройти одним куском (режим Done / pass-through)
        let after_kex_chunks = frag.get_ref().chunks.len();
        let data = b"encrypted-session-payload-must-not-be-fragmented";
        frag.write_all(data).await.unwrap();
        assert_eq!(frag.get_ref().chunks.len(), after_kex_chunks + 1);
        assert_eq!(frag.get_ref().chunks.last().unwrap().as_slice(), data);

        // Проверяем целостность склеенного потока байт-в-байт
        let mut reassembled = Vec::new();
        for c in &frag.get_ref().chunks {
            reassembled.extend_from_slice(c);
        }
        let mut expected = Vec::new();
        expected.extend_from_slice(banner);
        expected.extend_from_slice(&kexinit);
        expected.extend_from_slice(data);
        assert_eq!(reassembled, expected);
    }

    #[tokio::test]
    async fn ssh_frag_stream_duplex_roundtrip() {
        let cfg = FragmentConfig {
            enabled: true,
            min_chunks: 2,
            max_chunks: 4,
            min_delay_ns: 0,
            max_delay_ns: 0,
        };
        let (client_raw, mut server_raw) = tokio::io::duplex(4096);
        let mut client = SshHandshakeFragStream::new(client_raw, cfg);

        let banner = b"SSH-2.0-OpenSSH_10.6p2\r\n";
        let writer = tokio::spawn(async move {
            client.write_all(banner).await.unwrap();
            client.flush().await.unwrap();
        });

        let mut received = vec![0u8; banner.len()];
        server_raw.read_exact(&mut received).await.unwrap();
        writer.await.unwrap();
        assert_eq!(received.as_slice(), banner);
    }
}
