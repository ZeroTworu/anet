use crate::config::CoreConfig;
use crate::events::{status, warn};
use anet_common::consts::{MAX_PACKET_SIZE, NONCE_LEN, PROTO_PAD_FIELD_OVERHEAD};
use anet_common::crypto_utils::{self, derive_shared_key, generate_key_fingerprint, sign_data};
use anet_common::encryption::Cipher;
use anet_common::handshake_fragmentation::{FragmentConfig, send_fragmented_datagrams};
use anet_common::padding_utils::{PaddingSpec, generate_random_padding};
use anet_common::protocol::{
    AuthRequest, AuthResponse, DhClientExchange, EncryptedAuthRequest, EncryptedAuthResponse,
    Message as AnetMessage, message::Content,
};
use anet_common::stream_framing::{frame_packet, read_next_packet};
use anet_common::udp_finalmask::{
    UdpMask, build_stun_binding_request, is_stun_binding_response, parse_dtls_handshake_record,
    wrap_dtls_handshake_record,
};
use anyhow::{Context, Result};
use async_trait::async_trait;
use base64::prelude::*;
use bytes::{BufMut, Bytes, BytesMut};
use ed25519_dalek::{SigningKey, VerifyingKey};
use log::{info, warn};
use prost::Message;
use rand::rngs::OsRng;
use rand::{Rng, RngCore};
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use tokio::net::UdpSocket;
use tokio::sync::Mutex;
use tokio::time::sleep;
use x25519_dalek::{PublicKey, StaticSecret};

const MAX_RETRIES: u32 = 10;
const INITIAL_DELAY: u64 = 6;
const MAX_DELAY: u64 = 60;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthDenyError {
    pub message: String,
}

impl AuthDenyError {
    pub fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }

    pub fn is_node_transient(&self) -> bool {
        self.message.contains("Node is not accepting new connections")
            || self.message.contains("Все сервера авторизации недоступны")
    }
}

impl std::fmt::Display for AuthDenyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.message)
    }
}

impl std::error::Error for AuthDenyError {}

#[async_trait]
pub trait AuthChannel: Send + Sync {
    async fn send(&self, data: Bytes, frag: &FragmentConfig) -> Result<()>;
    async fn recv(&self, timeout: Duration) -> Result<Bytes>;
}

pub struct UdpAuthChannel {
    socket: Arc<UdpSocket>,
    target: SocketAddr,
    udp_mask: UdpMask,
    dtls_seq: AtomicU64,
    stun_warmed_up: AtomicBool,
}

impl UdpAuthChannel {
    pub fn new(socket: Arc<UdpSocket>, target: SocketAddr) -> Self {
        Self {
            socket,
            target,
            udp_mask: UdpMask::None,
            dtls_seq: AtomicU64::new(0),
            stun_warmed_up: AtomicBool::new(false),
        }
    }

    pub fn with_udp_mask(mut self, udp_mask: UdpMask) -> Self {
        self.udp_mask = udp_mask;
        self
    }
}

#[async_trait]
impl AuthChannel for UdpAuthChannel {
    async fn send(&self, data: Bytes, frag: &FragmentConfig) -> Result<()> {
        if self.udp_mask.uses_dtls_handshake() {
            // Каноничный WebRTC ICE-прогрев: отправляем RFC 5389 STUN Binding Request и ждём
            // STUN Binding Response от сервера (до 250 мс с 1 повтором), прежде чем слать первый DTLS.
            if !self.stun_warmed_up.swap(true, Ordering::AcqRel) {
                let mut stun_buf = [0u8; 256];
                let mut got_response = false;
                for attempt in 0..2u8 {
                    let (req, _) = build_stun_binding_request();
                    let _ = self.socket.send_to(&req, self.target).await;
                    let wait_ms = if attempt == 0 { 140 } else { 110 };
                    let deadline = tokio::time::Instant::now() + Duration::from_millis(wait_ms);
                    loop {
                        let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
                        if rem.is_zero() {
                            break;
                        }
                        match tokio::time::timeout(rem, self.socket.recv_from(&mut stun_buf)).await {
                            Ok(Ok((n, addr)))
                                if addr == self.target && is_stun_binding_response(&stun_buf[..n]) =>
                            {
                                got_response = true;
                                break;
                            }
                            Ok(Ok(_)) => continue,
                            _ => break,
                        }
                    }
                    if got_response {
                        break;
                    }
                }
                let post_stun_ms = OsRng.gen_range(3u64..=15u64);
                sleep(Duration::from_millis(post_stun_ms)).await;
            }
            // Для фрагментов хендшейка в DTLS гарантируем нелинейный разброс задержек 4..35 мс,
            // исключая роботизированные интервалы ~1.1 мс.
            let mut dtls_frag = frag.clone();
            if dtls_frag.enabled && dtls_frag.max_delay_ns < 4_000_000 {
                dtls_frag.min_delay_ns = 4_000_000;
                dtls_frag.max_delay_ns = 35_000_000;
            }

            send_fragmented_datagrams(&data, &dtls_frag, |chunk| async move {
                let seq = self.dtls_seq.fetch_add(1, Ordering::Relaxed);
                let wire = wrap_dtls_handshake_record(0, seq, &chunk);
                self.socket.send_to(&wire, self.target).await.map(|_| ())
            })
            .await?;
            return Ok(());
        }

        send_fragmented_datagrams(&data, frag, |chunk| async move {
            self.socket.send_to(&chunk, self.target).await.map(|_| ())
        })
        .await?;
        Ok(())
    }

    async fn recv(&self, timeout: Duration) -> Result<Bytes> {
        let mut buf = vec![0u8; MAX_PACKET_SIZE];
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                return Err(anyhow::anyhow!("UDP recv timeout"));
            }
            let (len, addr) = tokio::time::timeout(remaining, self.socket.recv_from(&mut buf))
                .await
                .context("UDP recv timeout")??;

            if addr != self.target {
                log::debug!("[AUTH] Ignored UDP packet from unexpected address {}", addr);
                continue;
            }

            let raw = &buf[..len];
            if self.udp_mask.uses_dtls_handshake() {
                if is_stun_binding_response(raw) {
                    continue;
                }
                if let Some((_epoch, _seq, payload)) = parse_dtls_handshake_record(raw) {
                    return Ok(Bytes::copy_from_slice(payload));
                }
                log::debug!("[AUTH] Ignored non-DTLS UDP packet during WebRTC handshake");
                continue;
            }

            return Ok(Bytes::copy_from_slice(raw));
        }
    }
}

pub struct StreamAuthChannel<S> {
    stream: Arc<Mutex<S>>,
}

impl<S> StreamAuthChannel<S> {
    pub fn new(stream: Arc<Mutex<S>>) -> Self {
        Self { stream }
    }
}

#[async_trait]
impl<S: AsyncRead + AsyncWrite + Unpin + Send> AuthChannel for StreamAuthChannel<S> {
    async fn send(&self, data: Bytes, _frag: &FragmentConfig) -> Result<()> {
        let mut stream = self.stream.lock().await;
        let framed = frame_packet(data);
        // Поверх уже зашифрованного SSH-канала (russh) L4-фрагментация на проводе не видна;
        // для реального обхода DPI используются write_fragmented в VncAuthChannel / QUIC и tlshello для TLS.
        stream.write_all(&framed).await?;
        stream.flush().await?;
        Ok(())
    }

    async fn recv(&self, timeout: Duration) -> Result<Bytes> {
        let stream_clone = self.stream.clone();

        let read_future = async move {
            let mut stream = stream_clone.lock().await;
            match read_next_packet(&mut *stream).await? {
                Some(packet) => Ok(packet),
                None => Err(anyhow::anyhow!("Stream closed (EOF)")),
            }
        };

        tokio::time::timeout(timeout, read_future)
            .await
            .context("Stream recv timeout")?
    }
}

pub struct AuthHandler {
    server_pub_key_bytes: Vec<u8>,
    server_public_key: VerifyingKey,
    ephemeral_secret: StaticSecret,
    signing_key: SigningKey,
    client_public_key: VerifyingKey,
    client_id: String,
    padding_spec: PaddingSpec,
    frag_cfg: FragmentConfig,
    resume_session_id: Option<String>,
}

impl AuthHandler {
    pub fn new(cfg: &CoreConfig, server_pub_key_override: Option<&str>) -> Result<Self> {
        Self::new_with_resume(cfg, server_pub_key_override, None)
    }

    pub fn new_with_resume(
        cfg: &CoreConfig,
        server_pub_key_override: Option<&str>,
        resume_session_id: Option<String>,
    ) -> Result<Self> {
        let ephemeral_secret = StaticSecret::random_from_rng(OsRng);

        let private_key_bytes = BASE64_STANDARD
            .decode(&cfg.keys.private_key)
            .context("Failed to decode client private key")?;
        let signing_key = SigningKey::from_bytes(
            &private_key_bytes
                .try_into()
                .map_err(|_| anyhow::anyhow!("Invalid private key length"))?,
        );

        let client_public_key = signing_key.verifying_key();
        let client_id = generate_key_fingerprint(&client_public_key);

        // Если есть переопределенный ключ сервера — берем его, иначе глобальный
        let key_str = server_pub_key_override.unwrap_or(&cfg.keys.server_pub_key);
        if key_str.is_empty() {
            anyhow::bail!("Публичный ключ сервера (server_pub_key) не настроен!");
        }

        let server_pub_bytes = BASE64_STANDARD
            .decode(key_str)
            .context("Failed to decode server public key")?;

        let server_public_key = VerifyingKey::from_bytes(
            &server_pub_bytes
                .as_slice()
                .try_into()
                .map_err(|_| anyhow::anyhow!("Invalid server public key length"))?,
        )?;

        Ok(Self {
            server_public_key,
            server_pub_key_bytes: server_pub_bytes,
            ephemeral_secret,
            signing_key,
            client_public_key,
            client_id,
            padding_spec: cfg.stealth.padding_spec(),
            frag_cfg: FragmentConfig::from_stealth(&cfg.stealth),
            resume_session_id,
        })
    }

    pub async fn authenticate(
        &self,
        channel: &dyn AuthChannel,
    ) -> Result<(AuthResponse, [u8; 32])> {
        let mut delay = INITIAL_DELAY;

        for attempt in 1..=MAX_RETRIES {
            match self.attempt_handshake(channel, delay).await {
                Ok(result) => return Ok(result),
                Err(e) => {
                    if e.downcast_ref::<AuthDenyError>().is_some() {
                        return Err(e);
                    }
                    warn!(
                        "[AUTH] Handshake attempt {} failed: {}. Retrying...",
                        attempt, e
                    );
                    warn(format!(
                        "[AUTH] Handshake attempt {} failed: {}",
                        attempt, e
                    ));
                    delay = (delay + 1).min(MAX_DELAY);
                    sleep(Duration::from_millis(600)).await;
                }
            }
        }
        Err(anyhow::anyhow!(
            "Authentication failed after {} retries.",
            MAX_RETRIES
        ))
    }

    /// Performs one handshake attempt on a stream transport.
    ///
    /// TCP/SSH/WebSocket/VNC cannot recover after the peer closes the stream:
    /// retrying on the same channel only delays failover and can turn the real
    /// connection error into an outer handshake timeout.
    pub async fn authenticate_once(
        &self,
        channel: &dyn AuthChannel,
    ) -> Result<(AuthResponse, [u8; 32])> {
        self.attempt_handshake(channel, INITIAL_DELAY).await
    }

    async fn attempt_handshake(
        &self,
        channel: &dyn AuthChannel,
        delay: u64,
    ) -> Result<(AuthResponse, [u8; 32])> {
        let client_pub_key = PublicKey::from(&self.ephemeral_secret);
        let mut signed_handshake = client_pub_key.as_bytes().to_vec();
        if let Some(session_id) = &self.resume_session_id {
            signed_handshake.extend_from_slice(session_id.as_bytes());
        }
        let client_signed_dh_key = sign_data(&self.signing_key, &signed_handshake);

        let mut dh_init_msg = AnetMessage {
            content: Some(Content::DhClientExchange(DhClientExchange {
                public_key: client_pub_key.as_bytes().to_vec(),
                client_signed_dh_key,
                client_public_key: self.client_public_key.to_bytes().to_vec(),
                resume_session_id: self.resume_session_id.clone().unwrap_or_default(),
            })),
            padding: vec![],
        };

        let current_wire_len = dh_init_msg.encoded_len() + NONCE_LEN + PROTO_PAD_FIELD_OVERHEAD;
        let needed = self.padding_spec.calculate_unbounded(current_wire_len);
        dh_init_msg.padding = generate_random_padding(needed);

        let request_packet = self.create_handshake_packet(&dh_init_msg)?;

        info!("[AUTH] Phase I: Sending DH exchange request (Obfuscated).");
        status("[AUTH] Phase I: Sending DH exchange request.");

        channel
            .send(request_packet, &self.frag_cfg)
            .await
            .context("Failed Phase I send")?;

        // Цикл ожидания Фазы II (игнорирует нерасшифровываемый мусор)
        let start_ii = std::time::Instant::now();
        let timeout_ii = Duration::from_secs(delay);
        let shared_key = loop {
            let elapsed = start_ii.elapsed();
            if elapsed >= timeout_ii {
                anyhow::bail!("Phase II timeout (no valid response)");
            }

            let response_buf = channel.recv(timeout_ii - elapsed).await?;
            match self.handle_phase_ii_response(&response_buf) {
                Ok(key) => break key,
                Err(e) => {
                    if e.downcast_ref::<AuthDenyError>().is_some() {
                        return Err(e);
                    }
                    log::warn!("[AUTH] Ignored packet during Phase II (likely noise): {}", e);
                    continue;
                }
            }
        };

        info!("[AUTH] Phase II complete. Shared secret derived.");
        status("[AUTH] Phase II complete. Shared secret derived.");

        self.perform_phase_iii_iv(channel, shared_key, delay).await
    }

    fn create_handshake_packet(&self, message: &AnetMessage) -> Result<Bytes> {
        let mut request_data = Vec::new();
        message.encode(&mut request_data)?;

        let cipher = crypto_utils::create_handshake_cipher(&self.server_pub_key_bytes);

        let mut nonce = [0u8; NONCE_LEN];
        OsRng.fill_bytes(&mut nonce);

        let ciphertext = cipher.encrypt(&nonce, Bytes::from(request_data))?;

        let mut packet = BytesMut::with_capacity(NONCE_LEN + ciphertext.len());
        packet.put_slice(&nonce);
        packet.put(ciphertext);

        Ok(packet.freeze())
    }

    fn handle_phase_ii_response(&self, response_buf: &[u8]) -> Result<[u8; 32]> {
        let cipher = crypto_utils::create_handshake_cipher(&self.server_pub_key_bytes);

        if response_buf.len() < NONCE_LEN + 16 {
            return Err(anyhow::anyhow!("Response too short"));
        }

        let (nonce, ciphertext) = response_buf.split_at(NONCE_LEN);
        let plaintext = cipher
            .decrypt(nonce, Bytes::copy_from_slice(ciphertext))
            .context("Failed to decrypt Phase II response")?;

        let response_message: AnetMessage = Message::decode(plaintext)?;

        let (server_pub_key_bytes, server_signature) = match response_message.content {
            Some(Content::DhServerExchange(dh)) if dh.public_key.len() == 32 => {
                (dh.public_key, dh.server_signed_dh_key)
            }
            // Если сервер прислал ошибку вместо ключей DH
            Some(Content::AuthError(err)) => {
                warn!("[AUTH] Server rejected handshake in Phase II: {}", err.message);
                warn(format!("[CORE AUTH] {}", err.message));
                return Err(AuthDenyError::new(err.message).into());
            }
            _ => {
                return Err(anyhow::anyhow!(
                "Unexpected or invalid response in Phase II"
            ));
            }
        };

        crypto_utils::verify_signature(
            &self.server_public_key,
            &server_pub_key_bytes,
            &server_signature,
        )
            .context("Server signature verification failed")?;

        let server_key_array: [u8; 32] = server_pub_key_bytes
            .as_slice()
            .try_into()
            .context("Failed to convert server DH key")?;

        let server_pub_key = PublicKey::from(server_key_array);
        let shared_secret = self.ephemeral_secret.diffie_hellman(&server_pub_key);
        Ok(derive_shared_key(&shared_secret))
    }

    async fn perform_phase_iii_iv(
        &self,
        channel: &dyn AuthChannel,
        shared_key: [u8; 32],
        delay: u64,
    ) -> Result<(AuthResponse, [u8; 32])> {
        let (request_packet, cipher) = self.create_encrypted_auth_request(&shared_key)?;
        info!("[AUTH] Phase III: Sending Encrypted Auth Request ({} bytes).", request_packet.len());

        channel
            .send(request_packet, &self.frag_cfg)
            .await
            .context("Failed Phase III send")?;

        let handshake_cipher = crypto_utils::create_handshake_cipher(&self.server_pub_key_bytes);

        // ИСПРАВЛЕНИЕ: Цикл ожидания Фазы IV (игнорирует нерасшифровываемый мусор)
        let start_iv = std::time::Instant::now();
        let timeout_iv = Duration::from_secs(delay);

        loop {
            let elapsed = start_iv.elapsed();
            if elapsed >= timeout_iv {
                return Err(anyhow::anyhow!("Phase IV timeout (no valid response received)"));
            }

            let response_buf = channel.recv(timeout_iv - elapsed).await?;

            if response_buf.len() < NONCE_LEN {
                log::debug!("[AUTH] Ignored short packet in Phase IV");
                continue;
            }

            let (nonce, ciphertext) = response_buf.split_at(NONCE_LEN);

            let plaintext_outer = match handshake_cipher.decrypt(nonce, Bytes::copy_from_slice(ciphertext)) {
                Ok(pt) => pt,
                Err(e) => {
                    log::debug!("[AUTH] Ignored invalid packet in Phase IV (decryption failed): {}", e);
                    continue;
                }
            };

            let outer_msg: AnetMessage = match Message::decode(plaintext_outer) {
                Ok(msg) => msg,
                Err(e) => {
                    log::debug!("[AUTH] Ignored invalid packet in Phase IV (decode failed): {}", e);
                    continue;
                }
            };

            match outer_msg.content {
                Some(Content::EncryptedAuthResponse(enc_res)) => {
                    let auth_response = self.decrypt_auth_response(enc_res, &cipher)?;
                    info!("[AUTH] Phase IV complete.");
                    status("[AUTH] Phase IV complete.");
                    return Ok((auth_response, shared_key));
                }
                Some(Content::AuthError(err)) => {
                    warn!("[AUTH] Server rejected authentication in Phase IV: {}", err.message);
                    warn(format!("[CORE AUTH] {}", err.message));
                    return Err(AuthDenyError::new(err.message).into());
                }
                _ => {
                    log::debug!("[AUTH] Ignored unexpected Phase IV content");
                    continue;
                }
            }
        }
    }

    fn create_encrypted_auth_request(&self, shared_key: &[u8; 32]) -> Result<(Bytes, Cipher)> {
        let mut auth_payload = AnetMessage {
            content: Some(Content::AuthRequest(AuthRequest {
                client_id: self.client_id.clone(),
                resume_session_id: self.resume_session_id.clone().unwrap_or_default(),
            })),
            padding: vec![],
        };

        let current_wire_len = auth_payload.encoded_len() + PROTO_PAD_FIELD_OVERHEAD;
        let needed = self.padding_spec.calculate_unbounded(current_wire_len);
        auth_payload.padding = generate_random_padding(needed);

        let mut raw_auth_request = Vec::new();
        auth_payload.encode(&mut raw_auth_request)?;

        let req_cipher = Cipher::new(shared_key);
        let mut nonce_bytes = [0u8; NONCE_LEN];
        OsRng.fill_bytes(&mut nonce_bytes);
        let ciphertext = req_cipher.encrypt(&nonce_bytes, Bytes::from(raw_auth_request))?;

        let encrypted_req = EncryptedAuthRequest {
            ciphertext: ciphertext.to_vec(),
            nonce: nonce_bytes.to_vec(),
        };
        let mut wrapped_msg = AnetMessage {
            content: Some(Content::EncryptedAuthRequest(encrypted_req)),
            padding: vec![],
        };

        let outer_len = wrapped_msg.encoded_len() + NONCE_LEN + PROTO_PAD_FIELD_OVERHEAD;
        let needed = self.padding_spec.calculate_unbounded(outer_len);
        wrapped_msg.padding = generate_random_padding(needed);

        let handshake_cipher = crypto_utils::create_handshake_cipher(&self.server_pub_key_bytes);

        let mut raw_wrapped = Vec::new();
        wrapped_msg.encode(&mut raw_wrapped)?;

        let mut obf_nonce = [0u8; NONCE_LEN];
        OsRng.fill_bytes(&mut obf_nonce);

        let obf_ciphertext = handshake_cipher.encrypt(&obf_nonce, Bytes::from(raw_wrapped))?;

        let mut final_packet = BytesMut::with_capacity(NONCE_LEN + obf_ciphertext.len());
        final_packet.put_slice(&obf_nonce);
        final_packet.put(obf_ciphertext);

        Ok((final_packet.freeze(), req_cipher))
    }

    fn decrypt_auth_response(
        &self,
        enc_res: EncryptedAuthResponse,
        req_cipher: &Cipher,
    ) -> Result<AuthResponse> {
        if enc_res.nonce.len() != NONCE_LEN {
            return Err(anyhow::anyhow!("Invalid nonce length"));
        }

        let plaintext =
            req_cipher.decrypt(enc_res.nonce.as_slice(), Bytes::from(enc_res.ciphertext))?;
        let response_message: AnetMessage = Message::decode(plaintext)?;

        match response_message.content {
            Some(Content::AuthResponse(auth)) if !auth.quic_cert.is_empty() => Ok(auth),
            _ => Err(anyhow::anyhow!("Unexpected or invalid decrypted content")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use anet_common::protocol::{AuthDenyNotification, DhServerExchange};
    use std::collections::VecDeque;
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct MockAuthChannel {
        responses: Mutex<VecDeque<Bytes>>,
        send_count: AtomicUsize,
    }

    impl MockAuthChannel {
        fn new(responses: Vec<Bytes>) -> Self {
            Self {
                responses: Mutex::new(VecDeque::from(responses)),
                send_count: AtomicUsize::new(0),
            }
        }
    }

    #[async_trait]
    impl AuthChannel for MockAuthChannel {
        async fn send(&self, _data: Bytes, _frag: &FragmentConfig) -> Result<()> {
            self.send_count.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }

        async fn recv(&self, _timeout: Duration) -> Result<Bytes> {
            let mut q = self.responses.lock().await;
            q.pop_front()
                .ok_or_else(|| anyhow::anyhow!("No more mock responses"))
        }
    }

    fn make_test_handler_and_server_key() -> (AuthHandler, SigningKey, Vec<u8>) {
        let client_signing = SigningKey::from_bytes(&[11u8; 32]);
        let server_signing = SigningKey::from_bytes(&[22u8; 32]);
        let server_pub_bytes = server_signing.verifying_key().to_bytes().to_vec();

        let mut cfg = CoreConfig::default();
        cfg.keys.private_key = BASE64_STANDARD.encode(client_signing.to_bytes());
        cfg.keys.server_pub_key = BASE64_STANDARD.encode(&server_pub_bytes);

        let handler = AuthHandler::new(&cfg, None).expect("Failed to create AuthHandler");
        (handler, server_signing, server_pub_bytes)
    }

    fn encrypt_handshake_msg(server_pub_bytes: &[u8], msg: &AnetMessage) -> Bytes {
        let mut raw = Vec::new();
        msg.encode(&mut raw).unwrap();
        let cipher = crypto_utils::create_handshake_cipher(server_pub_bytes);
        let nonce = [7u8; NONCE_LEN];
        let ct = cipher.encrypt(&nonce, Bytes::from(raw)).unwrap();
        let mut out = BytesMut::with_capacity(NONCE_LEN + ct.len());
        out.put_slice(&nonce);
        out.put(ct);
        out.freeze()
    }

    #[test]
    fn test_auth_deny_error_classification() {
        let session_limit = AuthDenyError::new("Достигнут лимит одновременных подключений");
        assert!(!session_limit.is_node_transient());

        let banned = AuthDenyError::new("Учетная запись заблокирована");
        assert!(!banned.is_node_transient());

        let expired = AuthDenyError::new("Время действия подписки истекло");
        assert!(!expired.is_node_transient());

        let traffic = AuthDenyError::new("Лимит трафика на этот период исчерпан");
        assert!(!traffic.is_node_transient());

        let not_found = AuthDenyError::new("Not found");
        assert!(!not_found.is_node_transient());

        let draining = AuthDenyError::new("Node is not accepting new connections");
        assert!(draining.is_node_transient());

        let backends_down = AuthDenyError::new("Все сервера авторизации недоступны");
        assert!(backends_down.is_node_transient());
    }

    #[tokio::test]
    async fn test_phase_ii_auth_error_stops_immediately_without_retries() {
        let (handler, _server_signing, server_pub_bytes) = make_test_handler_and_server_key();
        let deny_msg = AnetMessage {
            content: Some(Content::AuthError(AuthDenyNotification {
                message: "Достигнут лимит одновременных подключений".to_string(),
            })),
            padding: vec![],
        };
        let pkt = encrypt_handshake_msg(&server_pub_bytes, &deny_msg);
        let channel = MockAuthChannel::new(vec![pkt]);

        let err = handler
            .authenticate(&channel)
            .await
            .expect_err("Expected Phase II AuthError");

        // Должна быть ровно 1 отправка (Phase I) без 10 повторов MAX_RETRIES
        assert_eq!(channel.send_count.load(Ordering::SeqCst), 1);
        let auth_err = err
            .downcast_ref::<AuthDenyError>()
            .expect("Error must downcast to AuthDenyError");
        assert_eq!(
            auth_err.message,
            "Достигнут лимит одновременных подключений"
        );
        assert!(!auth_err.is_node_transient());
    }

    #[tokio::test]
    async fn test_phase_iv_auth_error_stops_immediately_without_retries() {
        let (handler, server_signing, server_pub_bytes) = make_test_handler_and_server_key();

        let server_dh_secret = StaticSecret::random_from_rng(OsRng);
        let server_dh_pub = PublicKey::from(&server_dh_secret);
        let sig = sign_data(&server_signing, server_dh_pub.as_bytes());

        let phase_ii_msg = AnetMessage {
            content: Some(Content::DhServerExchange(DhServerExchange {
                public_key: server_dh_pub.as_bytes().to_vec(),
                server_signed_dh_key: sig,
            })),
            padding: vec![],
        };
        let pkt_ii = encrypt_handshake_msg(&server_pub_bytes, &phase_ii_msg);

        let deny_msg = AnetMessage {
            content: Some(Content::AuthError(AuthDenyNotification {
                message: "Учетная запись заблокирована".to_string(),
            })),
            padding: vec![],
        };
        let pkt_iv = encrypt_handshake_msg(&server_pub_bytes, &deny_msg);

        let channel = MockAuthChannel::new(vec![pkt_ii, pkt_iv]);

        let err = handler
            .authenticate(&channel)
            .await
            .expect_err("Expected Phase IV AuthError");

        // Ровно 2 отправки (Phase I и Phase III) — цикл authenticate() не делает 10 ретраев
        assert_eq!(channel.send_count.load(Ordering::SeqCst), 2);
        let auth_err = err
            .downcast_ref::<AuthDenyError>()
            .expect("Error must downcast to AuthDenyError");
        assert_eq!(auth_err.message, "Учетная запись заблокирована");
        assert!(!auth_err.is_node_transient());
    }

    struct ScriptedServerChannel {
        server_signing: SigningKey,
        server_pub_bytes: Vec<u8>,
        server_dh_secret: StaticSecret,
        shared_key: Mutex<Option<[u8; 32]>>,
        outgoing: Mutex<VecDeque<Bytes>>,
        fail_first_recv: AtomicBool,
        inject_noise: bool,
        auth_response: AuthResponse,
        send_count: AtomicUsize,
    }

    impl ScriptedServerChannel {
        fn new(
            server_signing: SigningKey,
            auth_response: AuthResponse,
            fail_first_recv: bool,
            inject_noise: bool,
        ) -> Self {
            let server_pub_bytes = server_signing.verifying_key().to_bytes().to_vec();
            Self {
                server_signing,
                server_pub_bytes,
                server_dh_secret: StaticSecret::from([0x31u8; 32]),
                shared_key: Mutex::new(None),
                outgoing: Mutex::new(VecDeque::new()),
                fail_first_recv: AtomicBool::new(fail_first_recv),
                inject_noise,
                auth_response,
                send_count: AtomicUsize::new(0),
            }
        }
    }

    #[async_trait]
    impl AuthChannel for ScriptedServerChannel {
        async fn send(&self, data: Bytes, _frag: &FragmentConfig) -> Result<()> {
            self.send_count.fetch_add(1, Ordering::SeqCst);
            let hs_cipher = crypto_utils::create_handshake_cipher(&self.server_pub_bytes);
            let (nonce, ct) = data.split_at(NONCE_LEN);
            let plain = hs_cipher.decrypt(nonce, Bytes::copy_from_slice(ct))?;
            let msg: AnetMessage = Message::decode(plain)?;

            let mut out = self.outgoing.lock().await;
            if self.inject_noise {
                out.push_back(Bytes::from_static(b"unparseable-noise-packet-1234567890"));
            }

            match msg.content {
                Some(Content::DhClientExchange(dh)) => {
                    let client_vk_bytes: [u8; 32] = dh.client_public_key.try_into().unwrap();
                    let client_vk = VerifyingKey::from_bytes(&client_vk_bytes).unwrap();
                    let mut signed = dh.public_key.clone();
                    if !dh.resume_session_id.is_empty() {
                        signed.extend_from_slice(dh.resume_session_id.as_bytes());
                    }
                    crypto_utils::verify_signature(&client_vk, &signed, &dh.client_signed_dh_key)
                        .expect("client Phase I signature must verify");

                    let client_dh_arr: [u8; 32] = dh.public_key.try_into().unwrap();
                    let client_dh_pk = PublicKey::from(client_dh_arr);
                    let shared_secret = self.server_dh_secret.diffie_hellman(&client_dh_pk);
                    *self.shared_key.lock().await = Some(derive_shared_key(&shared_secret));

                    let server_dh_pk = PublicKey::from(&self.server_dh_secret);
                    let sig = sign_data(&self.server_signing, server_dh_pk.as_bytes());
                    let resp = AnetMessage {
                        content: Some(Content::DhServerExchange(DhServerExchange {
                            public_key: server_dh_pk.as_bytes().to_vec(),
                            server_signed_dh_key: sig,
                        })),
                        padding: vec![],
                    };
                    out.push_back(encrypt_handshake_msg(&self.server_pub_bytes, &resp));
                }
                Some(Content::EncryptedAuthRequest(enc_req)) => {
                    let sk = self.shared_key.lock().await.expect("shared_key must exist");
                    let req_cipher = Cipher::new(&sk);
                    let req_plain = req_cipher
                        .decrypt(&enc_req.nonce, Bytes::from(enc_req.ciphertext))
                        .expect("Phase III decrypt must succeed");
                    let inner: AnetMessage = Message::decode(req_plain)?;
                    assert!(matches!(inner.content, Some(Content::AuthRequest(_))));

                    let inner_resp = AnetMessage {
                        content: Some(Content::AuthResponse(self.auth_response.clone())),
                        padding: vec![],
                    };
                    let mut raw_inner = Vec::new();
                    inner_resp.encode(&mut raw_inner)?;
                    let inner_nonce = [0x44u8; NONCE_LEN];
                    let inner_ct = req_cipher.encrypt(&inner_nonce, Bytes::from(raw_inner))?;
                    let outer = AnetMessage {
                        content: Some(Content::EncryptedAuthResponse(EncryptedAuthResponse {
                            ciphertext: inner_ct.to_vec(),
                            nonce: inner_nonce.to_vec(),
                        })),
                        padding: vec![],
                    };
                    out.push_back(encrypt_handshake_msg(&self.server_pub_bytes, &outer));
                }
                other => panic!("Unexpected message in ScriptedServerChannel: {:?}", other.is_some()),
            }
            Ok(())
        }

        async fn recv(&self, _timeout: Duration) -> Result<Bytes> {
            if self.fail_first_recv.swap(false, Ordering::SeqCst) {
                self.outgoing.lock().await.clear();
                return Err(anyhow::anyhow!("transient network glitch"));
            }
            let mut out = self.outgoing.lock().await;
            out.pop_front()
                .ok_or_else(|| anyhow::anyhow!("No scripted response"))
        }
    }

    #[test]
    fn test_auth_handler_init_validation_and_server_key_override() {
        let client_signing = SigningKey::from_bytes(&[15u8; 32]);
        let server_signing = SigningKey::from_bytes(&[25u8; 32]);
        let override_signing = SigningKey::from_bytes(&[35u8; 32]);

        let mut cfg = CoreConfig::default();
        cfg.keys.private_key = BASE64_STANDARD.encode(client_signing.to_bytes());
        assert!(AuthHandler::new(&cfg, None).is_err());

        cfg.keys.server_pub_key = "not-base64!!!".to_string();
        assert!(AuthHandler::new(&cfg, None).is_err());

        cfg.keys.server_pub_key = BASE64_STANDARD.encode([1u8; 16]);
        assert!(AuthHandler::new(&cfg, None).is_err());

        cfg.keys.server_pub_key = BASE64_STANDARD.encode(server_signing.verifying_key().to_bytes());
        let override_b64 = BASE64_STANDARD.encode(override_signing.verifying_key().to_bytes());
        let handler = AuthHandler::new(&cfg, Some(&override_b64)).expect("override key must work");
        assert_eq!(
            handler.client_id,
            generate_key_fingerprint(&client_signing.verifying_key())
        );
        assert_eq!(
            handler.server_pub_key_bytes,
            override_signing.verifying_key().to_bytes()
        );
    }

    #[tokio::test]
    async fn test_client_full_handshake_ignores_noise_and_derives_shared_key() {
        let (handler, server_signing, _) = make_test_handler_and_server_key();
        let expected_resp = AuthResponse {
            ip: "10.99.0.5".to_string(),
            netmask: "255.255.255.0".to_string(),
            gateway: "10.99.0.1".to_string(),
            mtu: 1380,
            session_id: "sess-client-ok".to_string(),
            nonce_prefix: vec![0xAA, 0xBB, 0xCC, 0xDD],
            quic_cert: b"-----BEGIN CERTIFICATE-----
TEST
-----END CERTIFICATE-----".to_vec(),
            ..Default::default()
        };
        let channel = ScriptedServerChannel::new(server_signing, expected_resp.clone(), false, true);

        let (resp, client_key) = handler
            .authenticate_once(&channel)
            .await
            .expect("full client handshake must succeed");
        let server_key = channel.shared_key.lock().await.unwrap();
        assert_eq!(client_key, server_key);
        assert_eq!(resp.ip, expected_resp.ip);
        assert_eq!(resp.session_id, expected_resp.session_id);
        assert_eq!(resp.nonce_prefix, expected_resp.nonce_prefix);
        assert_eq!(resp.mtu, 1380);
        assert_eq!(channel.send_count.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn test_phase_ii_rejects_bad_server_signature() {
        let (handler, _real_server_signing, server_pub_bytes) = make_test_handler_and_server_key();
        let wrong_server_signing = SigningKey::from_bytes(&[99u8; 32]);
        let server_dh_secret = StaticSecret::from([0x51u8; 32]);
        let server_dh_pub = PublicKey::from(&server_dh_secret);
        let bad_sig = sign_data(&wrong_server_signing, server_dh_pub.as_bytes());

        let spoofed_ii = AnetMessage {
            content: Some(Content::DhServerExchange(DhServerExchange {
                public_key: server_dh_pub.as_bytes().to_vec(),
                server_signed_dh_key: bad_sig,
            })),
            padding: vec![],
        };
        let pkt = encrypt_handshake_msg(&server_pub_bytes, &spoofed_ii);
        let channel = MockAuthChannel::new(vec![pkt]);

        let err = handler
            .authenticate_once(&channel)
            .await
            .expect_err("Phase II with bad server signature must fail");
        assert!(err.downcast_ref::<AuthDenyError>().is_none());
        assert_eq!(channel.send_count.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn test_phase_iv_rejects_empty_quic_cert() {
        let (handler, server_signing, _) = make_test_handler_and_server_key();
        let empty_cert_resp = AuthResponse {
            ip: "10.99.0.6".to_string(),
            session_id: "sess-no-cert".to_string(),
            quic_cert: Vec::new(),
            ..Default::default()
        };
        let channel = ScriptedServerChannel::new(server_signing, empty_cert_resp, false, false);

        let err = handler
            .authenticate_once(&channel)
            .await
            .expect_err("Empty quic_cert in AuthResponse must fail");
        assert!(err.downcast_ref::<AuthDenyError>().is_none());
        assert_eq!(channel.send_count.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn test_authenticate_retries_transient_recv_error_and_succeeds() {
        let (handler, server_signing, _) = make_test_handler_and_server_key();
        let expected_resp = AuthResponse {
            ip: "10.99.0.7".to_string(),
            session_id: "sess-retry-ok".to_string(),
            quic_cert: b"CERT".to_vec(),
            ..Default::default()
        };
        let channel = ScriptedServerChannel::new(server_signing, expected_resp, true, false);

        let (resp, client_key) = tokio::time::timeout(
            Duration::from_secs(3),
            handler.authenticate(&channel),
        )
        .await
        .expect("retry auth timed out")
        .expect("retry auth should succeed on second attempt");

        assert_eq!(resp.session_id, "sess-retry-ok");
        assert_eq!(client_key, channel.shared_key.lock().await.unwrap());
        assert_eq!(channel.send_count.load(Ordering::SeqCst), 3);
    }

    #[tokio::test]
    async fn test_stream_auth_channel_duplex_roundtrip() {
        let (handler, server_signing, server_pub_bytes) = make_test_handler_and_server_key();
        let (client_io, mut server_io) = tokio::io::duplex(16 * 1024);
        let channel = StreamAuthChannel::new(Arc::new(Mutex::new(client_io)));

        let expected_resp = AuthResponse {
            ip: "10.77.0.8".to_string(),
            netmask: "255.255.255.0".to_string(),
            gateway: "10.77.0.1".to_string(),
            mtu: 1360,
            session_id: "sess-stream-duplex".to_string(),
            nonce_prefix: vec![1, 2, 3, 4],
            quic_cert: b"STREAM-CERT".to_vec(),
            ..Default::default()
        };
        let expected_clone = expected_resp.clone();

        let server_task = tokio::spawn(async move {
            let hs_cipher = crypto_utils::create_handshake_cipher(&server_pub_bytes);
            let server_dh_secret = StaticSecret::from([0x71u8; 32]);

            // Phase I -> II
            let pkt1 = read_next_packet(&mut server_io).await.unwrap().unwrap();
            let (n1, c1) = pkt1.split_at(NONCE_LEN);
            let msg1: AnetMessage =
                Message::decode(hs_cipher.decrypt(n1, Bytes::copy_from_slice(c1)).unwrap()).unwrap();
            let client_dh_pk = match msg1.content {
                Some(Content::DhClientExchange(dh)) => {
                    let vk = VerifyingKey::from_bytes(&dh.client_public_key.try_into().unwrap()).unwrap();
                    crypto_utils::verify_signature(&vk, &dh.public_key, &dh.client_signed_dh_key).unwrap();
                    let arr: [u8; 32] = dh.public_key.try_into().unwrap();
                    PublicKey::from(arr)
                }
                _ => panic!("expected DhClientExchange"),
            };
            let shared_key = derive_shared_key(&server_dh_secret.diffie_hellman(&client_dh_pk));
            let server_dh_pk = PublicKey::from(&server_dh_secret);
            let msg2 = AnetMessage {
                content: Some(Content::DhServerExchange(DhServerExchange {
                    public_key: server_dh_pk.as_bytes().to_vec(),
                    server_signed_dh_key: sign_data(&server_signing, server_dh_pk.as_bytes()),
                })),
                padding: vec![],
            };
            let wired2 = frame_packet(encrypt_handshake_msg(&server_pub_bytes, &msg2));
            server_io.write_all(&wired2).await.unwrap();
            server_io.flush().await.unwrap();

            // Phase III -> IV
            let pkt3 = read_next_packet(&mut server_io).await.unwrap().unwrap();
            let (n3, c3) = pkt3.split_at(NONCE_LEN);
            let msg3: AnetMessage =
                Message::decode(hs_cipher.decrypt(n3, Bytes::copy_from_slice(c3)).unwrap()).unwrap();
            let req_cipher = Cipher::new(&shared_key);
            if let Some(Content::EncryptedAuthRequest(enc_req)) = msg3.content {
                let inner = req_cipher
                    .decrypt(&enc_req.nonce, Bytes::from(enc_req.ciphertext))
                    .unwrap();
                let auth_msg: AnetMessage = Message::decode(inner).unwrap();
                assert!(matches!(auth_msg.content, Some(Content::AuthRequest(_))));
            } else {
                panic!("expected EncryptedAuthRequest");
            }
            let inner_resp = AnetMessage {
                content: Some(Content::AuthResponse(expected_clone)),
                padding: vec![],
            };
            let mut raw_resp = Vec::new();
            inner_resp.encode(&mut raw_resp).unwrap();
            let rn = [0x33u8; NONCE_LEN];
            let ct = req_cipher.encrypt(&rn, Bytes::from(raw_resp)).unwrap();
            let outer_resp = AnetMessage {
                content: Some(Content::EncryptedAuthResponse(EncryptedAuthResponse {
                    ciphertext: ct.to_vec(),
                    nonce: rn.to_vec(),
                })),
                padding: vec![],
            };
            let wired4 = frame_packet(encrypt_handshake_msg(&server_pub_bytes, &outer_resp));
            server_io.write_all(&wired4).await.unwrap();
            server_io.flush().await.unwrap();
            shared_key
        });

        let (resp, client_key) = tokio::time::timeout(
            Duration::from_secs(3),
            handler.authenticate_once(&channel),
        )
        .await
        .expect("stream handshake timed out")
        .expect("stream handshake must succeed");
        let server_key = server_task.await.unwrap();
        assert_eq!(client_key, server_key);
        assert_eq!(resp.ip, expected_resp.ip);
        assert_eq!(resp.session_id, expected_resp.session_id);
        assert_eq!(resp.quic_cert, expected_resp.quic_cert);
    }

    #[tokio::test]
    async fn test_udp_auth_channel_dtls_stun_warmup_and_handshake_over_loopback() {
        use anet_common::handshake_fragmentation::DatagramReassembler;
        use anet_common::udp_finalmask::{
            build_stun_binding_response, parse_valid_stun_binding_request,
        };

        let (_h0, server_signing, server_pub_bytes) = make_test_handler_and_server_key();
        let client_signing = SigningKey::from_bytes(&[11u8; 32]);
        let mut cfg = CoreConfig::default();
        cfg.keys.private_key = BASE64_STANDARD.encode(client_signing.to_bytes());
        cfg.keys.server_pub_key = BASE64_STANDARD.encode(&server_pub_bytes);
        cfg.stealth.frag_enabled = true;
        cfg.stealth.frag_chunks = Some("2..3".to_string());
        let handler = AuthHandler::new(&cfg, None).unwrap();
        let server_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let server_addr = server_sock.local_addr().unwrap();
        let client_sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let channel = UdpAuthChannel::new(client_sock, server_addr).with_udp_mask(UdpMask::RtpVp8);

        let expected_resp = AuthResponse {
            ip: "10.88.0.9".to_string(),
            netmask: "255.255.255.0".to_string(),
            gateway: "10.88.0.1".to_string(),
            mtu: 1180,
            session_id: "sess-udp-dtls".to_string(),
            nonce_prefix: vec![9, 8, 7, 6],
            quic_cert: b"DTLS-UDP-CERT".to_vec(),
            ..Default::default()
        };
        let expected_clone = expected_resp.clone();

        let server_task = tokio::spawn(async move {
            let hs_cipher = crypto_utils::create_handshake_cipher(&server_pub_bytes);
            let server_dh_secret = StaticSecret::from([0x82u8; 32]);
            let mut shared_key: Option<[u8; 32]> = None;
            let mut seen_stun = false;
            let mut dtls_seq = 0u64;
            let mut reassembler = DatagramReassembler::new();
            let mut buf = [0u8; 4096];

            loop {
                let (n, peer) = server_sock.recv_from(&mut buf).await.unwrap();
                let raw = &buf[..n];
                if let Some(tx_id) = parse_valid_stun_binding_request(raw) {
                    seen_stun = true;
                    let stun_resp = build_stun_binding_response(&tx_id, peer);
                    server_sock.send_to(&stun_resp, peer).await.unwrap();
                    continue;
                }
                let (_epoch, _seq, frag) =
                    parse_dtls_handshake_record(raw).expect("expected DTLS handshake record");
                let Some(payload) = reassembler.feed(frag) else {
                    continue;
                };
                let (nonce, ct) = payload.split_at(NONCE_LEN);
                let plain = hs_cipher.decrypt(nonce, Bytes::copy_from_slice(ct)).unwrap();
                let msg: AnetMessage = Message::decode(plain).unwrap();
                match msg.content {
                    Some(Content::DhClientExchange(dh)) => {
                        let arr: [u8; 32] = dh.public_key.try_into().unwrap();
                        let sk = derive_shared_key(
                            &server_dh_secret.diffie_hellman(&PublicKey::from(arr)),
                        );
                        shared_key = Some(sk);
                        let server_dh_pk = PublicKey::from(&server_dh_secret);
                        let msg2 = AnetMessage {
                            content: Some(Content::DhServerExchange(DhServerExchange {
                                public_key: server_dh_pk.as_bytes().to_vec(),
                                server_signed_dh_key: sign_data(
                                    &server_signing,
                                    server_dh_pk.as_bytes(),
                                ),
                            })),
                            padding: vec![],
                        };
                        let dtls = wrap_dtls_handshake_record(
                            0,
                            dtls_seq,
                            &encrypt_handshake_msg(&server_pub_bytes, &msg2),
                        );
                        dtls_seq += 1;
                        server_sock.send_to(&dtls, peer).await.unwrap();
                    }
                    Some(Content::EncryptedAuthRequest(enc_req)) => {
                        let sk = shared_key.unwrap();
                        let req_cipher = Cipher::new(&sk);
                        let _ = req_cipher
                            .decrypt(&enc_req.nonce, Bytes::from(enc_req.ciphertext))
                            .unwrap();
                        let inner_resp = AnetMessage {
                            content: Some(Content::AuthResponse(expected_clone)),
                            padding: vec![],
                        };
                        let mut raw_resp = Vec::new();
                        inner_resp.encode(&mut raw_resp).unwrap();
                        let rn = [0x55u8; NONCE_LEN];
                        let ct = req_cipher.encrypt(&rn, Bytes::from(raw_resp)).unwrap();
                        let outer_resp = AnetMessage {
                            content: Some(Content::EncryptedAuthResponse(EncryptedAuthResponse {
                                ciphertext: ct.to_vec(),
                                nonce: rn.to_vec(),
                            })),
                            padding: vec![],
                        };
                        let dtls = wrap_dtls_handshake_record(
                            0,
                            dtls_seq,
                            &encrypt_handshake_msg(&server_pub_bytes, &outer_resp),
                        );
                        server_sock.send_to(&dtls, peer).await.unwrap();
                        return (sk, seen_stun);
                    }
                    _ => panic!("unexpected UDP auth message"),
                }
            }
        });

        let (resp, client_key) = tokio::time::timeout(
            Duration::from_secs(3),
            handler.authenticate_once(&channel),
        )
        .await
        .expect("UDP DTLS handshake timed out")
        .expect("UDP DTLS handshake must succeed");
        let (server_key, seen_stun) = server_task.await.unwrap();
        assert!(seen_stun, "STUN warmup must precede DTLS handshake");
        assert_eq!(client_key, server_key);
        assert_eq!(resp.session_id, "sess-udp-dtls");
        assert_eq!(resp.ip, "10.88.0.9");
    }
}

