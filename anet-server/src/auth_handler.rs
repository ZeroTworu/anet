use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::AtomicU64;
use std::time::Instant;

use anyhow::{anyhow, Context, Result};
use arc_swap::ArcSwap;
use bytes::{BufMut, Bytes, BytesMut};
use dashmap::DashMap;
use ed25519_dalek::{SigningKey, VerifyingKey};
use log::{info, warn};
use prost::Message;
use rand::rand_core::UnwrapErr;
use rand::rngs::SysRng;
use rand::Rng;
use x25519_dalek::{PublicKey, StaticSecret};

use anet_common::config::HandshakeMode;
use anet_common::consts::{NONCE_LEN, PROTO_PAD_FIELD_OVERHEAD};
use anet_common::crypto_utils;
use anet_common::dto::BillingType as DtoBillingType;
use anet_common::encryption::Cipher;
use anet_common::padding_utils::{PaddingSpec, generate_random_padding};
use anet_common::protocol::{
    message::Content, AuthDenyNotification, AuthResponse, BillingType as ProtoBillingType,
    DhClientExchange, DhServerExchange, EncryptedAuthRequest, EncryptedAuthResponse,
    Message as AnetMessage, TransportProbeResponse,
};

use crate::auth_provider::{AccessGrant, AuthProvider};
use crate::client_registry::{ClientRegistry, ClientTransportInfo};
use crate::multikey_udp_socket::TempDHInfo;
use crate::utils::{generate_seid, generate_unique_nonce_prefix};

#[derive(Clone)]
pub struct ServerAuthHandler {
    registry: Arc<ClientRegistry>,
    temp_dh_map: Arc<DashMap<SocketAddr, TempDHInfo>>,
    auth_provider: Arc<AuthProvider>,
    server_signing_key: SigningKey,
    handshake_cipher: Arc<Cipher>,
    quic_cert_pem: String,
    padding_spec: PaddingSpec,
    wrtc_mtu_cap: Option<u16>,
    resume_allow_fresh_fallback: bool,
    handshake_mode: HandshakeMode,
    handshake_psk: Option<Vec<u8>>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ip_pool::IpPool;
    use anet_client_core::auth::{AuthChannel, AuthHandler};
    use anet_client_core::config::CoreConfig;
    use anet_common::crypto_utils::generate_key_fingerprint;
    use anet_common::handshake_fragmentation::FragmentConfig;
    use async_trait::async_trait;
    use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
    use base64::Engine;
    use std::sync::Mutex;
    use std::time::Duration;

    struct InMemoryChannel {
        server: ServerAuthHandler,
        remote_addr: SocketAddr,
        protocol: &'static str,
        response: Mutex<Option<Bytes>>,
        authenticated: Mutex<Option<Arc<ClientTransportInfo>>>,
    }

    #[async_trait]
    impl AuthChannel for InMemoryChannel {
        async fn send(&self, data: Bytes, _frag: &FragmentConfig) -> Result<()> {
            let (response, authenticated) = self
                .server
                .process_handshake_packet(data, self.remote_addr, self.protocol)
                .await?;
            *self.response.lock().unwrap() = response;
            if let Some((client, _)) = authenticated {
                *self.authenticated.lock().unwrap() = Some(client);
            }
            Ok(())
        }

        async fn recv(&self, _timeout: Duration) -> Result<Bytes> {
            self.response
                .lock()
                .unwrap()
                .take()
                .context("test server did not produce a response")
        }
    }

    fn channel(server: ServerAuthHandler, port: u16) -> InMemoryChannel {
        channel_with_protocol(server, port, "quic")
    }

    fn channel_with_protocol(
        server: ServerAuthHandler,
        port: u16,
        protocol: &'static str,
    ) -> InMemoryChannel {
        InMemoryChannel {
            server,
            remote_addr: SocketAddr::from(([127, 0, 0, 1], port)),
            protocol,
            response: Mutex::new(None),
            authenticated: Mutex::new(None),
        }
    }

    #[tokio::test]
    async fn resume_keeps_logical_session_and_ip() {
        let _ = env_logger::builder()
            .is_test(true)
            .filter_level(log::LevelFilter::Info)
            .try_init();
        let client_signing = SigningKey::generate(&mut UnwrapErr(SysRng));
        let server_signing = SigningKey::generate(&mut UnwrapErr(SysRng));
        let fingerprint = generate_key_fingerprint(&client_signing.verifying_key());
        let auth_provider = Arc::new(AuthProvider::new(
            vec![fingerprint],
            vec![],
            String::new(),
        ));
        let registry = Arc::new(ClientRegistry::new(IpPool::new(
            "10.0.0.0".parse().unwrap(),
            "255.255.255.0".parse().unwrap(),
            "10.0.0.1".parse().unwrap(),
            "10.0.0.2".parse().unwrap(),
            1400,
        )));
        let server = ServerAuthHandler::new(
            registry.clone(),
            Arc::new(DashMap::new()),
            auth_provider,
            server_signing.clone(),
            "test-quic-cert".to_string(),
            128,
        );

        let mut config: CoreConfig = toml::from_str("").unwrap();
        config.keys.private_key = BASE64_STANDARD.encode(client_signing.to_bytes());
        config.keys.server_pub_key =
            BASE64_STANDARD.encode(server_signing.verifying_key().to_bytes());

        let first_channel = channel(server.clone(), 21001);
        let first_auth = AuthHandler::new(&config, None).unwrap();
        let (first_response, _) = tokio::time::timeout(
            Duration::from_secs(2),
            first_auth.authenticate(&first_channel),
        )
            .await
            .expect("initial authentication timed out")
            .unwrap();
        let first_info = first_channel
            .authenticated
            .lock()
            .unwrap()
            .take()
            .unwrap();
        registry.suspend_client(first_info);

        let resumed_channel = channel(server, 21002);
        let resumed_auth = AuthHandler::new_with_resume(
            &config,
            None,
            Some(first_response.session_id.clone()),
        )
            .unwrap();
        let (resumed_response, _) = tokio::time::timeout(
            Duration::from_secs(2),
            resumed_auth.authenticate(&resumed_channel),
        )
            .await
            .expect("resume authentication timed out")
            .unwrap();

        assert_eq!(resumed_response.session_id, first_response.session_id);
        assert_eq!(resumed_response.ip, first_response.ip);
        assert_eq!(resumed_response.gateway, first_response.gateway);
    }

    #[tokio::test]
    async fn expired_resume_falls_back_to_fresh_session_when_enabled() {
        let client_signing = SigningKey::generate(&mut UnwrapErr(SysRng));
        let server_signing = SigningKey::generate(&mut UnwrapErr(SysRng));
        let fingerprint = generate_key_fingerprint(&client_signing.verifying_key());
        let auth_provider = Arc::new(AuthProvider::new(
            vec![fingerprint],
            vec![],
            String::new(),
        ));
        let registry = Arc::new(ClientRegistry::new(IpPool::new(
            "10.0.0.0".parse().unwrap(),
            "255.255.255.0".parse().unwrap(),
            "10.0.0.1".parse().unwrap(),
            "10.0.0.2".parse().unwrap(),
            1400,
        )));
        let server = ServerAuthHandler::new(
            registry,
            Arc::new(DashMap::new()),
            auth_provider,
            server_signing.clone(),
            "test-quic-cert".to_string(),
            128,
        )
        .with_resume_allow_fresh_fallback(true);

        let mut config: CoreConfig = toml::from_str("").unwrap();
        config.keys.private_key = BASE64_STANDARD.encode(client_signing.to_bytes());
        config.keys.server_pub_key =
            BASE64_STANDARD.encode(server_signing.verifying_key().to_bytes());

        let fallback_channel = channel(server, 21003);
        let fallback_auth = AuthHandler::new_with_resume(
            &config,
            None,
            Some("expired-or-missing-session".to_string()),
        )
        .unwrap();
        let (response, _) = tokio::time::timeout(
            Duration::from_secs(2),
            fallback_auth.authenticate(&fallback_channel),
        )
        .await
        .expect("fallback authentication timed out")
        .unwrap();

        assert_ne!(response.session_id, "expired-or-missing-session");
        assert!(!response.session_id.is_empty());
        assert!(fallback_channel.authenticated.lock().unwrap().is_some());
    }

    #[tokio::test]
    async fn expired_resume_denies_when_fallback_disabled() {
        let client_signing = SigningKey::generate(&mut UnwrapErr(SysRng));
        let server_signing = SigningKey::generate(&mut UnwrapErr(SysRng));
        let fingerprint = generate_key_fingerprint(&client_signing.verifying_key());
        let auth_provider = Arc::new(AuthProvider::new(
            vec![fingerprint],
            vec![],
            String::new(),
        ));
        let registry = Arc::new(ClientRegistry::new(IpPool::new(
            "10.0.0.0".parse().unwrap(),
            "255.255.255.0".parse().unwrap(),
            "10.0.0.1".parse().unwrap(),
            "10.0.0.2".parse().unwrap(),
            1400,
        )));
        let server = ServerAuthHandler::new(
            registry,
            Arc::new(DashMap::new()),
            auth_provider,
            server_signing.clone(),
            "test-quic-cert".to_string(),
            128,
        )
        .with_resume_allow_fresh_fallback(false);

        let mut config: CoreConfig = toml::from_str("").unwrap();
        config.keys.private_key = BASE64_STANDARD.encode(client_signing.to_bytes());
        config.keys.server_pub_key =
            BASE64_STANDARD.encode(server_signing.verifying_key().to_bytes());

        let denied_channel = channel(server, 21004);
        let denied_auth = AuthHandler::new_with_resume(
            &config,
            None,
            Some("missing-session".to_string()),
        )
        .unwrap();
        let err = tokio::time::timeout(
            Duration::from_secs(2),
            denied_auth.authenticate(&denied_channel),
        )
        .await
        .expect("denied authentication timed out")
        .unwrap_err();

        assert!(err.downcast_ref::<anet_client_core::auth::AuthDenyError>().is_some());
    }

    fn make_server_setup(
        allow_client: bool,
    ) -> (
        SigningKey,
        SigningKey,
        Arc<ClientRegistry>,
        ServerAuthHandler,
        CoreConfig,
    ) {
        let client_signing = SigningKey::generate(&mut UnwrapErr(SysRng));
        let server_signing = SigningKey::generate(&mut UnwrapErr(SysRng));
        let fingerprint = generate_key_fingerprint(&client_signing.verifying_key());
        let allowed = if allow_client {
            vec![fingerprint]
        } else {
            vec![]
        };
        let auth_provider = Arc::new(AuthProvider::new(allowed, vec![], String::new()));
        let registry = Arc::new(ClientRegistry::new(IpPool::new(
            "10.0.0.0".parse().unwrap(),
            "255.255.255.0".parse().unwrap(),
            "10.0.0.1".parse().unwrap(),
            "10.0.0.2".parse().unwrap(),
            1400,
        )));
        let server = ServerAuthHandler::new(
            registry.clone(),
            Arc::new(DashMap::new()),
            auth_provider,
            server_signing.clone(),
            "test-quic-cert".to_string(),
            128,
        );
        let mut config: CoreConfig = toml::from_str("").unwrap();
        config.keys.private_key = BASE64_STANDARD.encode(client_signing.to_bytes());
        config.keys.server_pub_key =
            BASE64_STANDARD.encode(server_signing.verifying_key().to_bytes());
        (client_signing, server_signing, registry, server, config)
    }

    #[tokio::test]
    async fn full_authentication_happy_path_registers_client_and_matches_shared_key() {
        use anet_common::transport::{unwrap_packet, wrap_packet};
        use tokio::sync::mpsc;

        let (_client_sk, _server_sk, registry, server, config) = make_server_setup(true);
        let chan = channel(server.clone(), 21010);
        let auth = AuthHandler::new(&config, None).unwrap();

        let (resp, client_shared_key) = tokio::time::timeout(
            Duration::from_secs(2),
            auth.authenticate_once(&chan),
        )
        .await
        .expect("auth timed out")
        .expect("full auth should succeed");

        let client_info = chan
            .authenticated
            .lock()
            .unwrap()
            .take()
            .expect("server must return ClientTransportInfo");
        let (tx, _rx) = mpsc::channel(8);
        registry.finalize_client(&client_info.assigned_ip, tx);

        assert_eq!(resp.ip, client_info.assigned_ip);
        assert_eq!(resp.session_id, client_info.session_id);
        assert_eq!(resp.netmask, "255.255.255.0");
        assert_eq!(resp.gateway, "10.0.0.1");
        assert_eq!(resp.mtu, 1400);
        assert_eq!(resp.nonce_prefix, client_info.nonce_prefix.to_vec());
        assert_eq!(resp.quic_cert, b"test-quic-cert");
        assert!(registry.is_session_active(&resp.session_id));
        assert!(registry.get_by_prefix(&client_info.nonce_prefix).is_some());

        let client_cipher = Cipher::new(&client_shared_key);
        let wire = wrap_packet(
            &client_cipher,
            &client_info.nonce_prefix,
            7,
            Bytes::from_static(b"ping-from-client"),
            0,
        )
        .unwrap();
        let plain = unwrap_packet(&client_info.cipher, &wire).unwrap();
        assert_eq!(plain.as_ref(), b"ping-from-client");
    }

    #[tokio::test]
    async fn wrtc_protocol_applies_wrtc_mtu_cap_while_quic_keeps_base_mtu() {
        let (_client_sk, _server_sk, _registry, server, config) = make_server_setup(true);
        let server = server.with_wrtc_mtu_cap(1180);

        let auth_wrtc = AuthHandler::new(&config, None).unwrap();
        let wrtc_ch = channel_with_protocol(server.clone(), 21011, "wrtc");
        let (wrtc_resp, _) = auth_wrtc.authenticate_once(&wrtc_ch).await.unwrap();
        assert_eq!(wrtc_resp.mtu, 1180);

        let quic_ch = channel_with_protocol(server, 21012, "quic");
        let auth_quic = AuthHandler::new(&config, None).unwrap();
        let (quic_resp, _) = auth_quic.authenticate_once(&quic_ch).await.unwrap();
        assert_eq!(quic_resp.mtu, 1400);
    }

    #[tokio::test]
    async fn untrusted_client_is_denied_in_phase_i_without_leaving_state() {
        let (client_sk, _server_sk, registry, server, config) = make_server_setup(false);
        let fp = generate_key_fingerprint(&client_sk.verifying_key());
        let ch = channel(server.clone(), 21013);
        let auth = AuthHandler::new(&config, None).unwrap();

        let err = auth
            .authenticate(&ch)
            .await
            .expect_err("untrusted key must be denied");
        let deny = err
            .downcast_ref::<anet_client_core::auth::AuthDenyError>()
            .expect("must return AuthDenyError");
        assert_eq!(deny.message, "Все сервера авторизации недоступны");
        assert!(deny.is_node_transient());
        assert!(server.temp_dh_map.is_empty());
        assert_eq!(registry.active_session_count_for_fingerprint(&fp), 0);
    }

    #[tokio::test]
    async fn phase_i_rejects_bad_client_signature_and_noise_packets() {
        let (client_sk, _server_sk, _registry, server, _config) = make_server_setup(true);
        let addr = SocketAddr::from(([127, 0, 0, 1], 21014));

        assert!(
            server
                .process_handshake_packet(Bytes::from_static(b"random-noise"), addr, "quic")
                .await
                .is_err()
        );

        let client_dh = StaticSecret::from([0x21u8; 32]);
        let client_dh_pk = PublicKey::from(&client_dh);
        let wrong_signer = SigningKey::from_bytes(&[0x77u8; 32]);
        let bad_sig = crypto_utils::sign_data(&wrong_signer, client_dh_pk.as_bytes());
        let bad_req = DhClientExchange {
            public_key: client_dh_pk.as_bytes().to_vec(),
            client_signed_dh_key: bad_sig,
            client_public_key: client_sk.verifying_key().to_bytes().to_vec(),
            resume_session_id: String::new(),
            ..Default::default()
        };

        assert!(server.handle_dh_exchange(bad_req, addr).await.is_err());
        assert!(server.temp_dh_map.is_empty());
    }

    #[tokio::test]
    async fn draining_node_rejects_fresh_auth_but_allows_valid_resume() {
        let (_client_sk, _server_sk, registry, server, config) = make_server_setup(true);

        let ch1 = channel(server.clone(), 21015);
        let auth1 = AuthHandler::new(&config, None).unwrap();
        let (first_resp, _) = auth1.authenticate_once(&ch1).await.unwrap();
        let first_info = ch1.authenticated.lock().unwrap().take().unwrap();
        registry.suspend_client(first_info);

        registry.set_accepting_connections(false);

        let ch_fresh = channel(server.clone(), 21016);
        let auth_fresh = AuthHandler::new(&config, None).unwrap();
        let fresh_err = auth_fresh
            .authenticate_once(&ch_fresh)
            .await
            .expect_err("draining node must reject fresh client");
        let deny = fresh_err
            .downcast_ref::<anet_client_core::auth::AuthDenyError>()
            .expect("must return AuthDenyError");
        assert!(deny.is_node_transient());

        let ch_resume = channel(server, 21017);
        let auth_resume =
            AuthHandler::new_with_resume(&config, None, Some(first_resp.session_id.clone()))
                .unwrap();
        let (resumed_resp, _) = auth_resume
            .authenticate_once(&ch_resume)
            .await
            .expect("suspended session must still resume while draining");
        assert_eq!(resumed_resp.session_id, first_resp.session_id);
        assert_eq!(resumed_resp.ip, first_resp.ip);
    }

    #[tokio::test]
    async fn phase_iii_rejects_missing_dh_state_and_id_mismatch() {
        use anet_common::protocol::AuthRequest;

        let (client_sk, _server_sk, _registry, server, _config) = make_server_setup(true);
        let addr = SocketAddr::from(([127, 0, 0, 1], 21018));

        let missing_outer = AnetMessage {
            content: Some(Content::EncryptedAuthRequest(EncryptedAuthRequest {
                ciphertext: vec![0u8; 32],
                nonce: vec![0u8; NONCE_LEN],
            })),
            padding: vec![],
        };
        let missing_pkt = server.encode_obfuscated_packet(missing_outer).unwrap();
        assert!(
            server
                .process_handshake_packet(missing_pkt, addr, "quic")
                .await
                .is_err()
        );

        let client_dh = StaticSecret::from([0x61u8; 32]);
        let client_dh_pk = PublicKey::from(&client_dh);
        let sig = crypto_utils::sign_data(&client_sk, client_dh_pk.as_bytes());
        let dh_req = DhClientExchange {
            public_key: client_dh_pk.as_bytes().to_vec(),
            client_signed_dh_key: sig,
            client_public_key: client_sk.verifying_key().to_bytes().to_vec(),
            resume_session_id: String::new(),
            ..Default::default()
        };
        let dh_resp = server.handle_dh_exchange(dh_req, addr).await.unwrap();
        let server_dh_pk_bytes = match dh_resp.content {
            Some(Content::DhServerExchange(ex)) => ex.public_key,
            other => panic!("expected DhServerExchange, got {:?}", other.is_some()),
        };
        let server_dh_arr: [u8; 32] = server_dh_pk_bytes.try_into().unwrap();
        let shared = crypto_utils::derive_shared_key(
            &client_dh.diffie_hellman(&PublicKey::from(server_dh_arr)),
        );
        let cipher = Cipher::new(&shared);
        let inner = AnetMessage {
            content: Some(Content::AuthRequest(AuthRequest {
                client_id: "wrong-fingerprint".to_string(),
                resume_session_id: String::new(),
            })),
            padding: vec![],
        };
        let mut raw_inner = Vec::new();
        inner.encode(&mut raw_inner).unwrap();
        let nonce = [0x12u8; NONCE_LEN];
        let ct = cipher.encrypt(&nonce, Bytes::from(raw_inner)).unwrap();
        let enc_req = EncryptedAuthRequest {
            ciphertext: ct.to_vec(),
            nonce: nonce.to_vec(),
        };
        assert!(
            server
                .handle_encrypted_auth(enc_req, addr, "quic")
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn transport_probe_packet_roundtrip_reflects_accepting_state() {
        use anet_common::probe_nodes::{
            build_transport_probe_packet, parse_transport_probe_response,
        };

        let (_client_sk, server_sk, registry, server, _config) = make_server_setup(true);
        let server_pub_b64 = BASE64_STANDARD.encode(server_sk.verifying_key().to_bytes());
        let (probe_pkt, probe_nonce) = build_transport_probe_packet(&server_pub_b64).unwrap();

        assert!(server.is_probe_packet(&probe_pkt));
        assert!(!server.is_probe_packet(b"not-a-probe-packet"));

        let addr = SocketAddr::from(([127, 0, 0, 1], 21019));
        let (resp_opt, auth_opt) = server
            .process_handshake_packet(probe_pkt.clone(), addr, "quic")
            .await
            .unwrap();
        assert!(auth_opt.is_none());
        let resp_bytes = resp_opt.expect("probe must return encrypted response");
        let parsed =
            parse_transport_probe_response(&server_pub_b64, &resp_bytes, &probe_nonce).unwrap();
        assert_eq!(parsed.echo_nonce, probe_nonce);
        assert!(parsed.accepting_connections);

        registry.set_accepting_connections(false);
        let (resp_opt2, _) = server
            .process_handshake_packet(probe_pkt, addr, "quic")
            .await
            .unwrap();
        let parsed2 = parse_transport_probe_response(
            &server_pub_b64,
            &resp_opt2.unwrap(),
            &probe_nonce,
        )
        .unwrap();
        assert!(!parsed2.accepting_connections);
    }

    #[tokio::test]
    async fn phase_iii_replay_and_cross_client_resume_hijack_fail() {
        use anet_common::protocol::AuthRequest;

        let client_a = SigningKey::generate(&mut UnwrapErr(SysRng));
        let client_b = SigningKey::generate(&mut UnwrapErr(SysRng));
        let server_signing = SigningKey::generate(&mut UnwrapErr(SysRng));
        let fp_a = generate_key_fingerprint(&client_a.verifying_key());
        let fp_b = generate_key_fingerprint(&client_b.verifying_key());

        let auth_provider = Arc::new(AuthProvider::new(vec![fp_a, fp_b], vec![], String::new()));
        let registry = Arc::new(ClientRegistry::new(IpPool::new(
            "10.0.0.0".parse().unwrap(),
            "255.255.255.0".parse().unwrap(),
            "10.0.0.1".parse().unwrap(),
            "10.0.0.2".parse().unwrap(),
            1400,
        )));
        let server = ServerAuthHandler::new(
            registry.clone(),
            Arc::new(DashMap::new()),
            auth_provider,
            server_signing.clone(),
            "cert".to_string(),
            128,
        )
        .with_resume_allow_fresh_fallback(false);

        // 1. Проверка replay Phase III вручную через temp_dh_map (single-use)
        let addr_replay = SocketAddr::from(([127, 0, 0, 1], 21033));
        let dh_a = StaticSecret::from([0x91u8; 32]);
        let dh_a_pk = PublicKey::from(&dh_a);
        let dh_req = DhClientExchange {
            public_key: dh_a_pk.as_bytes().to_vec(),
            client_signed_dh_key: crypto_utils::sign_data(&client_a, dh_a_pk.as_bytes()),
            client_public_key: client_a.verifying_key().to_bytes().to_vec(),
            resume_session_id: String::new(),
            ..Default::default()
        };
        let dh_resp = server.handle_dh_exchange(dh_req, addr_replay).await.unwrap();
        let server_dh_bytes = match dh_resp.content {
            Some(Content::DhServerExchange(ex)) => ex.public_key,
            _ => panic!("expected DhServerExchange"),
        };
        let shared_a = crypto_utils::derive_shared_key(
            &dh_a.diffie_hellman(&PublicKey::from(<[u8; 32]>::try_from(server_dh_bytes).unwrap())),
        );
        let inner = AnetMessage {
            content: Some(Content::AuthRequest(AuthRequest {
                client_id: generate_key_fingerprint(&client_a.verifying_key()),
                resume_session_id: String::new(),
            })),
            padding: vec![],
        };
        let mut raw_inner = Vec::new();
        inner.encode(&mut raw_inner).unwrap();
        let n = [0x14u8; NONCE_LEN];
        let ct = Cipher::new(&shared_a).encrypt(&n, Bytes::from(raw_inner)).unwrap();
        let enc_req = EncryptedAuthRequest {
            ciphertext: ct.to_vec(),
            nonce: n.to_vec(),
        };

        let (_, auth_a) = server
            .handle_encrypted_auth(enc_req.clone(), addr_replay, "quic")
            .await
            .unwrap();
        let (info_a, resp_a) = auth_a.unwrap();
        // Повторный replay того же Phase III пакета должен упасть
        assert!(
            server
                .handle_encrypted_auth(enc_req, addr_replay, "quic")
                .await
                .is_err()
        );

        // 2. Client A уходит в suspend, а Client B пытается угнать session_id клиента A
        registry.suspend_client(info_a);
        let mut cfg_b: CoreConfig = toml::from_str("").unwrap();
        cfg_b.keys.private_key = BASE64_STANDARD.encode(client_b.to_bytes());
        cfg_b.keys.server_pub_key =
            BASE64_STANDARD.encode(server_signing.verifying_key().to_bytes());
        let ch_b = channel(server.clone(), 21034);
        let auth_b =
            AuthHandler::new_with_resume(&cfg_b, None, Some(resp_a.session_id.clone())).unwrap();
        let err_hijack = auth_b
            .authenticate_once(&ch_b)
            .await
            .expect_err("different client key must not hijack another client's suspended session");
        assert!(
            err_hijack
                .downcast_ref::<anet_client_core::auth::AuthDenyError>()
                .is_some()
        );

        // Оригинальный Client A по-прежнему может возобновить свою сессию
        let mut cfg_a: CoreConfig = toml::from_str("").unwrap();
        cfg_a.keys.private_key = BASE64_STANDARD.encode(client_a.to_bytes());
        cfg_a.keys.server_pub_key = cfg_b.keys.server_pub_key;
        let ch_a = channel(server, 21035);
        let auth_a_resume =
            AuthHandler::new_with_resume(&cfg_a, None, Some(resp_a.session_id.clone())).unwrap();
        let (resumed_a, _) = auth_a_resume.authenticate_once(&ch_a).await.unwrap();
        assert_eq!(resumed_a.session_id, resp_a.session_id);
        assert_eq!(resumed_a.ip, resp_a.ip);
    }

    #[tokio::test]
    async fn concurrent_handshakes_isolate_keys_ips_and_nonce_prefixes() {
        use anet_common::transport::{unwrap_packet, wrap_packet};

        let client_1 = SigningKey::generate(&mut UnwrapErr(SysRng));
        let client_2 = SigningKey::generate(&mut UnwrapErr(SysRng));
        let server_signing = SigningKey::generate(&mut UnwrapErr(SysRng));
        let fp1 = generate_key_fingerprint(&client_1.verifying_key());
        let fp2 = generate_key_fingerprint(&client_2.verifying_key());

        let auth_provider = Arc::new(AuthProvider::new(vec![fp1, fp2], vec![], String::new()));
        let registry = Arc::new(ClientRegistry::new(IpPool::new(
            "10.0.0.0".parse().unwrap(),
            "255.255.255.0".parse().unwrap(),
            "10.0.0.1".parse().unwrap(),
            "10.0.0.2".parse().unwrap(),
            1400,
        )));
        let server = ServerAuthHandler::new(
            registry,
            Arc::new(DashMap::new()),
            auth_provider,
            server_signing.clone(),
            "cert".to_string(),
            128,
        );

        let srv_b64 = BASE64_STANDARD.encode(server_signing.verifying_key().to_bytes());
        let mut cfg1: CoreConfig = toml::from_str("").unwrap();
        cfg1.keys.private_key = BASE64_STANDARD.encode(client_1.to_bytes());
        cfg1.keys.server_pub_key = srv_b64.clone();
        let mut cfg2: CoreConfig = toml::from_str("").unwrap();
        cfg2.keys.private_key = BASE64_STANDARD.encode(client_2.to_bytes());
        cfg2.keys.server_pub_key = srv_b64;

        let ch1 = channel(server.clone(), 21036);
        let ch2 = channel(server, 21037);
        let a1 = AuthHandler::new(&cfg1, None).unwrap();
        let a2 = AuthHandler::new(&cfg2, None).unwrap();

        let (r1, r2) = tokio::join!(a1.authenticate_once(&ch1), a2.authenticate_once(&ch2));
        let (resp1, key1) = r1.unwrap();
        let (resp2, key2) = r2.unwrap();
        let info1 = ch1.authenticated.lock().unwrap().take().unwrap();
        let info2 = ch2.authenticated.lock().unwrap().take().unwrap();

        assert_ne!(resp1.ip, resp2.ip);
        assert_ne!(resp1.session_id, resp2.session_id);
        assert_ne!(resp1.nonce_prefix, resp2.nonce_prefix);
        assert_ne!(key1, key2);

        let pkt1 = wrap_packet(
            &Cipher::new(&key1),
            &info1.nonce_prefix,
            1,
            Bytes::from_static(b"client-1-only"),
            0,
        )
        .unwrap();
        assert_eq!(unwrap_packet(&info1.cipher, &pkt1).unwrap().as_ref(), b"client-1-only");
        assert!(unwrap_packet(&info2.cipher, &pkt1).is_err());
    }

    #[tokio::test]
    async fn hybrid_phase_i_negotiates_v1_and_binds_kem_and_psk() {
        let (client_sk, server_sk, _registry, server, _config) = make_server_setup(true);
        let server = server.with_handshake_psk(Some(b"shared-psk".to_vec()));
        let addr = SocketAddr::from(([127, 0, 0, 1], 21050));

        let client_dh = StaticSecret::from([0x81u8; 32]);
        let client_dh_pub = PublicKey::from(&client_dh);
        let kp = crypto_utils::generate_ml_kem_keypair();
        let transcript = crypto_utils::encode_client_hybrid_transcript(
            crypto_utils::HANDSHAKE_VERSION_HYBRID,
            client_dh_pub.as_bytes(),
            kp.encapsulation_key(),
            "",
        );
        let req = DhClientExchange {
            public_key: client_dh_pub.as_bytes().to_vec(),
            client_signed_dh_key: vec![],
            client_public_key: client_sk.verifying_key().to_bytes().to_vec(),
            resume_session_id: String::new(),
            handshake_version: crypto_utils::HANDSHAKE_VERSION_HYBRID,
            kem_public_key: kp.encapsulation_key().to_vec(),
            client_signed_hybrid_key: crypto_utils::sign_data(&client_sk, &transcript),
        };

        let response = server.handle_dh_exchange(req.clone(), addr).await.unwrap();
        let payload = match response.content {
            Some(Content::DhServerExchange(payload)) => payload,
            _ => panic!("expected DhServerExchange"),
        };
        assert_eq!(payload.handshake_version, crypto_utils::HANDSHAKE_VERSION_HYBRID);
        assert_eq!(
            payload.kem_ciphertext.len(),
            crypto_utils::ML_KEM_768_CIPHERTEXT_LEN
        );
        assert_eq!(payload.server_signed_hybrid_key.len(), 64);
        assert!(payload.server_signed_dh_key.is_empty());

        let server_transcript = crypto_utils::encode_server_hybrid_transcript(
            crypto_utils::HANDSHAKE_VERSION_HYBRID,
            &req.public_key,
            &req.kem_public_key,
            &payload.public_key,
            &payload.kem_ciphertext,
            &req.resume_session_id,
        );
        crypto_utils::verify_signature(
            &server_sk.verifying_key(),
            &server_transcript,
            &payload.server_signed_hybrid_key,
        )
        .unwrap();

        let server_dh_pub = PublicKey::from(<[u8; 32]>::try_from(payload.public_key).unwrap());
        let x_shared = client_dh.diffie_hellman(&server_dh_pub);
        let ml_shared = kp.decapsulate(&payload.kem_ciphertext).unwrap();
        let expected_key = crypto_utils::derive_hybrid_shared_key(
            &x_shared,
            &ml_shared,
            &server_transcript,
            Some(b"shared-psk"),
        )
        .unwrap();
        let temp = server.temp_dh_map.get(&addr).unwrap();
        assert_eq!(temp.shared_key, expected_key);
        assert_eq!(temp.handshake_version, crypto_utils::HANDSHAKE_VERSION_HYBRID);
        drop(temp);

        let mut tampered = req;
        tampered.kem_public_key[0] ^= 0x01;
        assert!(server.handle_dh_exchange(tampered, addr).await.is_err());
    }

    #[tokio::test]
    async fn hybrid_psk_and_negotiation_modes_work_end_to_end() {
        let (_client_sk, _server_sk, _registry, server, mut config) = make_server_setup(true);
        config.stealth.handshake_mode = HandshakeMode::HybridOnly;
        config.stealth.handshake_psk = Some("e2e-psk".to_string());
        let server = server.with_handshake_psk(Some(b"e2e-psk".to_vec()));

        let ch = channel(server, 21051);
        let auth = AuthHandler::new(&config, None).unwrap();
        let (resp, key) = auth.authenticate_once(&ch).await.unwrap();
        assert!(!resp.session_id.is_empty());
        let info = ch.authenticated.lock().unwrap().take().unwrap();
        let packet = Bytes::from_static(b"hybrid-psk-ok");
        let single = packet.clone();
        let cipher = Cipher::new(&key);
        let wire = anet_common::transport::wrap_packet(&cipher, &info.nonce_prefix, 1, single, 0).unwrap();
        assert_eq!(
            anet_common::transport::unwrap_packet(&info.cipher, &wire)
                .unwrap()
                .as_ref(),
            b"hybrid-psk-ok"
        );
    }

    #[tokio::test]
    async fn handshake_mode_negotiation_and_mismatches() {
        // Auto-клиент + LegacyOnly-сервер: fallback на v0 и успешный хендшейк.
        let (_client_sk, _server_sk, _registry, server, config) = make_server_setup(true);
        let legacy_server = server.clone().with_handshake_mode(HandshakeMode::LegacyOnly);
        let ch = channel(legacy_server, 21052);
        let auth = AuthHandler::new(&config, None).unwrap();
        auth.authenticate_once(&ch).await.expect("auto client must fall back to legacy server");

        // Legacy-клиент + HybridOnly-сервер: отказ с AuthError, состояние не создаётся.
        let (_client_sk, _server_sk, _registry, server, mut config) = make_server_setup(true);
        config.stealth.handshake_mode = HandshakeMode::LegacyOnly;
        let hybrid_server = server.with_handshake_mode(HandshakeMode::HybridOnly);
        let ch = channel(hybrid_server.clone(), 21053);
        let auth = AuthHandler::new(&config, None).unwrap();
        let err = auth.authenticate_once(&ch).await.expect_err("legacy client must be denied");
        assert!(err.downcast_ref::<anet_client_core::auth::AuthDenyError>().is_some());
        assert!(hybrid_server.temp_dh_map.is_empty());

        // HybridOnly-клиент + LegacyOnly-сервер: клиент не принимает downgrade.
        let (_client_sk, _server_sk, _registry, server, mut config) = make_server_setup(true);
        config.stealth.handshake_mode = HandshakeMode::HybridOnly;
        let legacy_server = server.with_handshake_mode(HandshakeMode::LegacyOnly);
        let ch = channel(legacy_server, 21054);
        let auth = AuthHandler::new(&config, None).unwrap();
        assert!(auth.authenticate_once(&ch).await.is_err());

        // Разный PSK: фаза III не расшифровывается, хендшейк не завершается.
        let (_client_sk, _server_sk, _registry, server, mut config) = make_server_setup(true);
        config.stealth.handshake_psk = Some("client-psk".to_string());
        let server = server.with_handshake_psk(Some(b"server-psk".to_vec()));
        let ch = channel(server, 21055);
        let auth = AuthHandler::new(&config, None).unwrap();
        assert!(auth.authenticate_once(&ch).await.is_err());
    }
}

impl ServerAuthHandler {
    pub fn new(
        registry: Arc<ClientRegistry>,
        temp_dh_map: Arc<DashMap<SocketAddr, TempDHInfo>>,
        auth_provider: Arc<AuthProvider>,
        server_signing_key: SigningKey,
        quic_cert_pem: String,
        padding_spec: impl Into<PaddingSpec>,
    ) -> Self {
        let pub_key_bytes = server_signing_key.verifying_key().to_bytes();
        let handshake_cipher = Arc::new(crypto_utils::create_handshake_cipher(&pub_key_bytes));

        Self {
            registry,
            temp_dh_map,
            auth_provider,
            server_signing_key,
            handshake_cipher,
            quic_cert_pem,
            padding_spec: padding_spec.into(),
            wrtc_mtu_cap: None,
            resume_allow_fresh_fallback: true,
            handshake_mode: HandshakeMode::Auto,
            handshake_psk: None,
        }
    }

    pub fn with_wrtc_mtu_cap(mut self, wrtc_mtu_cap: u16) -> Self {
        self.wrtc_mtu_cap = Some(wrtc_mtu_cap);
        self
    }

    pub fn with_resume_allow_fresh_fallback(mut self, allow: bool) -> Self {
        self.resume_allow_fresh_fallback = allow;
        self
    }

    /// Политика хендшейка ядра ANet (`auto` по умолчанию, `hybrid_only`, `legacy_only`).
    pub fn with_handshake_mode(mut self, mode: HandshakeMode) -> Self {
        self.handshake_mode = mode;
        self
    }

    /// Опциональный PSK (UTF-8 байты), примешиваемый в HKDF гибридного хендшейка v1.
    pub fn with_handshake_psk(mut self, psk: Option<Vec<u8>>) -> Self {
        self.handshake_psk = psk.filter(|p| !p.is_empty());
        self
    }

    /// Возвращает 32-байтный Ed25519 публичный ключ сервера (`server_signing_key.verifying_key()`).
    pub fn server_public_key_bytes(&self) -> [u8; 32] {
        self.server_signing_key.verifying_key().to_bytes()
    }

    pub fn is_probe_packet(&self, packet: &[u8]) -> bool {
        if packet.len() < NONCE_LEN + 16 {
            return false;
        }
        let (nonce, ciphertext) = packet.split_at(NONCE_LEN);
        let Ok(plaintext) = self
            .handshake_cipher
            .decrypt(nonce, Bytes::copy_from_slice(ciphertext))
        else {
            return false;
        };
        let Ok(msg) = AnetMessage::decode(plaintext) else {
            return false;
        };
        matches!(msg.content, Some(Content::TransportProbeRequest(_)))
    }

    pub async fn process_handshake_packet(
        &self,
        packet: Bytes,
        remote_addr: SocketAddr,
        protocol: &str,
    ) -> Result<(
        Option<Bytes>,
        Option<(Arc<ClientTransportInfo>, AuthResponse)>,
    )> {
        let message = self
            .decode_obfuscated_packet(packet)
            .context("ASTP outer handshake decryption failed")?;

        match message.content {
            Some(Content::DhClientExchange(req)) => {
                let resp_msg = self.handle_dh_exchange(req, remote_addr).await?;
                let resp_bytes = self.encode_obfuscated_packet(resp_msg)?;
                Ok((Some(resp_bytes), None))
            }
            Some(Content::EncryptedAuthRequest(enc_req)) => {
                let (resp_msg, auth_tuple) = self
                    .handle_encrypted_auth(enc_req, remote_addr, protocol)
                    .await
                    .context("ASTP shared-key authentication failed")?;
                let resp_bytes = self.encode_obfuscated_packet(resp_msg)?;
                Ok((Some(resp_bytes), auth_tuple))
            }
            Some(Content::TransportProbeRequest(probe_req)) => {
                let mut resp_msg = AnetMessage {
                    content: Some(Content::TransportProbeResponse(TransportProbeResponse {
                        timestamp_micros: probe_req.timestamp_micros,
                        echo_nonce: probe_req.nonce,
                        accepting_connections: self.registry.is_accepting_connections(),
                    })),
                    padding: vec![],
                };
                let wire_len = resp_msg.encoded_len() + NONCE_LEN + PROTO_PAD_FIELD_OVERHEAD;
                resp_msg.padding =
                    generate_random_padding(self.padding_spec.calculate_unbounded(wire_len));
                let resp_bytes = self.encode_obfuscated_packet(resp_msg)?;
                Ok((Some(resp_bytes), None))
            }
            _ => Err(anyhow!("Invalid payload message type")),
        }
    }

    fn decode_obfuscated_packet(&self, packet: Bytes) -> Result<AnetMessage> {
        if packet.len() < NONCE_LEN + 16 {
            return Err(anyhow!("Packet too short"));
        }
        let (nonce, ciphertext) = packet.split_at(NONCE_LEN);
        let plaintext = self
            .handshake_cipher
            .decrypt(nonce, Bytes::copy_from_slice(ciphertext))?;
        Message::decode(plaintext).context("Failed to decode Protobuf")
    }

    fn encode_obfuscated_packet(&self, message: AnetMessage) -> Result<Bytes> {
        let mut data = Vec::new();
        message.encode(&mut data)?;

        let mut nonce = [0u8; NONCE_LEN];
        UnwrapErr(SysRng).fill_bytes(&mut nonce);

        let ciphertext = self.handshake_cipher.encrypt(&nonce, Bytes::from(data))?;
        let mut packet = BytesMut::with_capacity(NONCE_LEN + ciphertext.len());
        packet.put_slice(&nonce);
        packet.put(ciphertext);
        Ok(packet.freeze())
    }

    fn build_auth_error_message(&self, reason: String) -> AnetMessage {
        let mut response_message = AnetMessage {
            content: Some(Content::AuthError(AuthDenyNotification { message: reason })),
            padding: vec![],
        };
        let wire_len = response_message.encoded_len() + 16;
        response_message.padding =
            generate_random_padding(self.padding_spec.calculate_unbounded(wire_len));
        response_message
    }

    async fn handle_dh_exchange(
        &self,
        req: DhClientExchange,
        remote_addr: SocketAddr,
    ) -> Result<AnetMessage> {
        let client_public_key = VerifyingKey::from_bytes(
            &req.client_public_key
                .try_into()
                .map_err(|_| anyhow!("Invalid key length"))?,
        )
            .map_err(|_| anyhow!("Invalid verifying key"))?;

        let client_fingerprint = crypto_utils::generate_key_fingerprint(&client_public_key);

        let resume_allowed = self
            .registry
            .can_resume(&req.resume_session_id, &client_fingerprint);
        let (has_auth_grant, access) = if resume_allowed {
            (
                false,
                Ok(AccessGrant {
                    static_ip: None,
                    user_id: None,
                    speed_limit_kbps: None,
                    billing_type: None,
                    group_name: None,
                    traffic_limit: None,
                    traffic_consumed: None,
                    allowed_sessions: None,
                    active_sessions: None,
                    expires_at: None,
                }),
            )
        } else if !self.registry.is_accepting_connections() {
            (true, Err("Node is not accepting new connections".to_string()))
        } else {
            // Очищаем мёртвые сессии данного ключа, от которых не было пакетов/зондов > 10 секунд
            // (живые клиенты отправляют внутритуннельные ICMP-зонды каждые 2 секунды).
            self.registry
                .cleanup_inactive_for_fingerprint(&client_fingerprint, 10)
                .await;
            let local_active = self
                .registry
                .active_session_count_for_fingerprint(&client_fingerprint);
            (
                true,
                self.auth_provider
                    .is_client_allowed(&client_fingerprint, Some(local_active))
                    .await,
            )
        };

        match access {
            Ok(grant) => {
                if req.public_key.len() != 32 {
                    return Err(anyhow!("Invalid client X25519 public key length"));
                }

                let requested_version = req.handshake_version;
                let selected_version = match (self.handshake_mode, requested_version) {
                    (
                        HandshakeMode::LegacyOnly,
                        crypto_utils::HANDSHAKE_VERSION_LEGACY
                        | crypto_utils::HANDSHAKE_VERSION_HYBRID,
                    )
                    | (HandshakeMode::Auto, crypto_utils::HANDSHAKE_VERSION_LEGACY) => {
                        crypto_utils::HANDSHAKE_VERSION_LEGACY
                    }
                    (
                        HandshakeMode::Auto | HandshakeMode::HybridOnly,
                        crypto_utils::HANDSHAKE_VERSION_HYBRID,
                    ) => crypto_utils::HANDSHAKE_VERSION_HYBRID,
                    (
                        HandshakeMode::HybridOnly,
                        crypto_utils::HANDSHAKE_VERSION_LEGACY,
                    ) => {
                        return Ok(self.build_auth_error_message(
                            "Hybrid handshake is required by server policy".to_string(),
                        ));
                    }
                    (_, other) => {
                        return Err(anyhow!("Unsupported handshake version {}", other));
                    }
                };

                if selected_version == crypto_utils::HANDSHAKE_VERSION_LEGACY
                    && self.handshake_psk.is_some()
                {
                    return Ok(self.build_auth_error_message(
                        "Hybrid handshake v1 is required when handshake_psk is configured"
                            .to_string(),
                    ));
                }

                let server_ephemeral_secret = StaticSecret::random_from_rng(&mut UnwrapErr(SysRng));
                let server_pub_key = PublicKey::from(&server_ephemeral_secret);
                let client_dh_pub_array: [u8; 32] = req.public_key.as_slice().try_into()?;
                let client_dh_pub = PublicKey::from(client_dh_pub_array);
                let x25519_shared_secret =
                    server_ephemeral_secret.diffie_hellman(&client_dh_pub);

                let (
                    shared_key,
                    response_public_key,
                    response_legacy_sig,
                    response_kem_ciphertext,
                    response_hybrid_sig,
                ) = if selected_version == crypto_utils::HANDSHAKE_VERSION_HYBRID {
                    if req.kem_public_key.len()
                        != crypto_utils::ML_KEM_768_ENCAPSULATION_KEY_LEN
                    {
                        return Err(anyhow!(
                            "Invalid ML-KEM-768 encapsulation key length: expected {}, got {}",
                            crypto_utils::ML_KEM_768_ENCAPSULATION_KEY_LEN,
                            req.kem_public_key.len()
                        ));
                    }

                    let client_transcript =
                        crypto_utils::encode_client_hybrid_transcript(
                            requested_version,
                            &req.public_key,
                            &req.kem_public_key,
                            &req.resume_session_id,
                        );
                    crypto_utils::verify_signature(
                        &client_public_key,
                        &client_transcript,
                        &req.client_signed_hybrid_key,
                    )?;

                    let (kem_ciphertext, mlkem_shared_secret) =
                        crypto_utils::encapsulate_ml_kem(&req.kem_public_key)?;
                    let server_transcript =
                        crypto_utils::encode_server_hybrid_transcript(
                            selected_version,
                            &req.public_key,
                            &req.kem_public_key,
                            server_pub_key.as_bytes(),
                            &kem_ciphertext,
                            &req.resume_session_id,
                        );
                    let session_key = crypto_utils::derive_hybrid_shared_key(
                        &x25519_shared_secret,
                        &mlkem_shared_secret,
                        &server_transcript,
                        self.handshake_psk.as_deref(),
                    )?;
                    let hybrid_sig = crypto_utils::sign_data(
                        &self.server_signing_key,
                        &server_transcript,
                    );
                    (
                        session_key,
                        server_pub_key.as_bytes().to_vec(),
                        Vec::new(),
                        kem_ciphertext,
                        hybrid_sig,
                    )
                } else {
                    let mut signed_handshake = req.public_key.clone();
                    if !req.resume_session_id.is_empty() {
                        signed_handshake
                            .extend_from_slice(req.resume_session_id.as_bytes());
                    }
                    crypto_utils::verify_signature(
                        &client_public_key,
                        &signed_handshake,
                        &req.client_signed_dh_key,
                    )?;
                    let legacy_sig = crypto_utils::sign_data(
                        &self.server_signing_key,
                        server_pub_key.as_bytes(),
                    );
                    (
                        crypto_utils::derive_shared_key(&x25519_shared_secret),
                        server_pub_key.as_bytes().to_vec(),
                        legacy_sig,
                        Vec::new(),
                        Vec::new(),
                    )
                };

                info!("[AUTH] Auth Phase 1 success: {}", remote_addr);

                self.temp_dh_map.insert(
                    remote_addr,
                    TempDHInfo {
                        shared_key,
                        handshake_version: selected_version,
                        client_fingerprint,
                        static_ip: grant.static_ip,
                        user_id: grant.user_id,
                        resume_session_id: req.resume_session_id,
                        created_at: Instant::now(),
                        speed_limit_kbps: grant.speed_limit_kbps,
                        billing_type: grant.billing_type,
                        group_name: grant.group_name,
                        traffic_limit: grant.traffic_limit,
                        traffic_consumed: grant.traffic_consumed,
                        allowed_sessions: grant.allowed_sessions,
                        active_sessions: grant.active_sessions,
                        expires_at: grant.expires_at,
                        has_auth_grant,
                    },
                );

                let response_payload = DhServerExchange {
                    public_key: response_public_key,
                    server_signed_dh_key: response_legacy_sig,
                    handshake_version: selected_version,
                    kem_ciphertext: response_kem_ciphertext,
                    server_signed_hybrid_key: response_hybrid_sig,
                };

                let mut response_message = AnetMessage {
                    content: Some(Content::DhServerExchange(response_payload)),
                    padding: vec![],
                };

                let wire_len = response_message.encoded_len() + 16;
                response_message.padding =
                    generate_random_padding(self.padding_spec.calculate_unbounded(wire_len));

                Ok(response_message)
            }
            Err(reason) => {
                warn!(
                    "[AUTH] DH Exchange Phase 1 failed: {}, Reason: {}, Fingerprint: {}",
                    remote_addr, reason, client_fingerprint
                );

                let mut response_message = AnetMessage {
                    content: Some(Content::AuthError(AuthDenyNotification {
                        message: reason,
                    })),
                    padding: vec![],
                };

                let wire_len = response_message.encoded_len() + 16;
                response_message.padding =
                    generate_random_padding(self.padding_spec.calculate_unbounded(wire_len));

                Ok(response_message)
            }
        }
    }

    async fn handle_encrypted_auth(
        &self,
        enc_req: EncryptedAuthRequest,
        remote_addr: SocketAddr,
        protocol: &str,
    ) -> Result<(
        AnetMessage,
        Option<(Arc<ClientTransportInfo>, AuthResponse)>,
    )> {
        let mut temp_info = self
            .temp_dh_map
            .remove(&remote_addr)
            .map(|(_, v)| v)
            .context("DH session expired or not found")?;
        let cipher = Cipher::new(&temp_info.shared_key);
        let plaintext = cipher
            .decrypt(enc_req.nonce.as_slice(), Bytes::from(enc_req.ciphertext))
            .context("Phase III payload decryption failed")?;
        let auth_message: AnetMessage = Message::decode(plaintext)?;

        let req = match auth_message.content {
            Some(Content::AuthRequest(r)) => r,
            _ => return Err(anyhow!("Invalid content type")),
        };
        if req.client_id != temp_info.client_fingerprint {
            return Err(anyhow!("Client ID mismatch"));
        }
        if req.resume_session_id != temp_info.resume_session_id {
            return Err(anyhow!("Resume session ID changed during handshake"));
        }

        let resumed = self
            .registry
            .take_suspended(&req.resume_session_id, &temp_info.client_fingerprint);
        if !req.resume_session_id.is_empty() && resumed.is_none() {
            if !self.resume_allow_fresh_fallback {
                warn!(
                    "[AUTH] Phase 3 denied for {}: resume session {} is unavailable and fallback is disabled (FP {})",
                    remote_addr, req.resume_session_id, temp_info.client_fingerprint
                );
                let mut deny_msg = AnetMessage {
                    content: Some(Content::AuthError(AuthDenyNotification {
                        message: "Requested VPN session is not available for resume".to_string(),
                    })),
                    padding: vec![],
                };
                let wire_len = deny_msg.encoded_len() + NONCE_LEN + PROTO_PAD_FIELD_OVERHEAD;
                deny_msg.padding =
                    generate_random_padding(self.padding_spec.calculate_unbounded(wire_len));
                return Ok((deny_msg, None));
            }

            warn!(
                "[AUTH] Requested resume session {} unavailable for {} (FP {}); falling back to fresh session",
                req.resume_session_id, remote_addr, temp_info.client_fingerprint
            );

            // Если старая полумёртвая сессия с тем же session_id ещё числится активной,
            // освобождаем её до проверки лимита сессий и выделения нового IP.
            self.registry
                .remove_active_session_if_matching(
                    &req.resume_session_id,
                    &temp_info.client_fingerprint,
                )
                .await;

            // Если в Phase 1 проверка AuthProvider была пропущена из-за resume_allowed == true,
            // но к Phase 3 suspended-сессия уже истекла или была вытеснена, перепроверяем права доступа.
            if !temp_info.has_auth_grant {
                let access = if !self.registry.is_accepting_connections() {
                    Err("Node is not accepting new connections".to_string())
                } else {
                    self.registry
                        .cleanup_inactive_for_fingerprint(&temp_info.client_fingerprint, 10)
                        .await;
                    let local_active = self
                        .registry
                        .active_session_count_for_fingerprint(&temp_info.client_fingerprint);
                    self.auth_provider
                        .is_client_allowed(&temp_info.client_fingerprint, Some(local_active))
                        .await
                };

                match access {
                    Ok(grant) => {
                        temp_info.static_ip = grant.static_ip;
                        temp_info.user_id = grant.user_id;
                        temp_info.speed_limit_kbps = grant.speed_limit_kbps;
                        temp_info.billing_type = grant.billing_type;
                        temp_info.group_name = grant.group_name;
                        temp_info.traffic_limit = grant.traffic_limit;
                        temp_info.traffic_consumed = grant.traffic_consumed;
                        temp_info.allowed_sessions = grant.allowed_sessions;
                        temp_info.active_sessions = grant.active_sessions;
                        temp_info.expires_at = grant.expires_at;
                        temp_info.has_auth_grant = true;
                    }
                    Err(reason) => {
                        warn!(
                            "[AUTH] Phase 3 fallback denied for {} (FP {}): {}",
                            remote_addr, temp_info.client_fingerprint, reason
                        );
                        let mut deny_msg = AnetMessage {
                            content: Some(Content::AuthError(AuthDenyNotification {
                                message: reason,
                            })),
                            padding: vec![],
                        };
                        let wire_len =
                            deny_msg.encoded_len() + NONCE_LEN + PROTO_PAD_FIELD_OVERHEAD;
                        deny_msg.padding = generate_random_padding(
                            self.padding_spec.calculate_unbounded(wire_len),
                        );
                        return Ok((deny_msg, None));
                    }
                }
            }
        }
        let now_secs = std::time::SystemTime::now()
            .duration_since(std::time::SystemTime::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();

        let (
            assigned_ip,
            session_id,
            user_id,
            speed_limit_kbps,
            billing_type,
            group_name,
            traffic_limit,
            traffic_consumed,
            active_sessions,
            allowed_sessions,
            expires_at,
            created_at,
        ) = if let Some(previous) = resumed {
            info!(
                "[AUTH] Resuming logical session {} on a new transport",
                previous.session_id
            );
            (
                previous.assigned_ip.clone(),
                previous.session_id.clone(),
                previous.user_id.clone(),
                previous.speed_limit_kbps,
                previous.billing_type,
                previous.group_name.clone(),
                previous.traffic_limit,
                previous.traffic_consumed,
                previous.active_sessions,
                previous.allowed_sessions,
                previous.expires_at.clone(),
                previous.created_at,
            )
        } else {
            // Защита от гонки параллельных хендшейков на одной ноде:
            // если у пользователя задан лимит сессий (limit > 0) и локальное число активных сессий
            // уже достигло лимита — отклоняем новое подключение, не выбивая существующие сессии.
            if let Some(limit) = temp_info.allowed_sessions {
                if limit > 0 {
                    let local_active = self
                        .registry
                        .active_session_count_for_fingerprint(&temp_info.client_fingerprint);
                    if local_active >= limit as u32 {
                        warn!(
                            "[AUTH] Phase 3 denied for {}: session limit reached ({}/{}) for FP {}",
                            remote_addr, local_active, limit, temp_info.client_fingerprint
                        );
                        let mut deny_msg = AnetMessage {
                            content: Some(Content::AuthError(AuthDenyNotification {
                                message: "Достигнут лимит одновременных подключений".to_string(),
                            })),
                            padding: vec![],
                        };
                        let wire_len =
                            deny_msg.encoded_len() + NONCE_LEN + PROTO_PAD_FIELD_OVERHEAD;
                        deny_msg.padding = generate_random_padding(
                            self.padding_spec.calculate_unbounded(wire_len),
                        );
                        return Ok((deny_msg, None));
                    }
                }
            }

            let assigned_ip = if let Some(static_ip) = temp_info.static_ip {
                info!(
                    "[AUTH] Assigned static IP {} to client {}",
                    static_ip, req.client_id
                );
                static_ip
            } else {
                self.registry
                    .allocate_ip()
                    .context("IP POOL FOOL")?
                    .to_string()
            };
            (
                assigned_ip,
                generate_seid(),
                temp_info.user_id.clone(),
                temp_info.speed_limit_kbps,
                temp_info.billing_type,
                temp_info.group_name.clone(),
                temp_info.traffic_limit,
                temp_info.traffic_consumed,
                temp_info.active_sessions,
                temp_info.allowed_sessions,
                temp_info.expires_at.clone(),
                now_secs,
            )
        };

        let nonce_prefix = generate_unique_nonce_prefix(self.registry.clone());

        let cipher = Arc::new(Cipher::new(&temp_info.shared_key));
        let initial_ssrc = u32::from_be_bytes(cipher.derive_hop_ssrc(0));

        let client_info = Arc::new(ClientTransportInfo {
            cipher,
            sequence: Arc::new(AtomicU64::new(0)),
            assigned_ip: assigned_ip.clone(),
            session_id: session_id.clone(),
            nonce_prefix,
            remote_addr: ArcSwap::new(Arc::new(remote_addr)),
            prev_remote_addr: arc_swap::ArcSwapOption::empty(),
            fingerprint: temp_info.client_fingerprint.clone(),
            user_id,
            protocol: protocol.to_string(),
            speed_limit_kbps,
            billing_type,
            group_name: group_name.clone(),
            traffic_limit,
            traffic_consumed,
            allowed_sessions,
            active_sessions,
            expires_at: expires_at.clone(),

            // Инициализация сторожевого таймера:
            last_activity: Arc::new(AtomicU64::new(now_secs)),
            created_at,
            quic_conn: arc_swap::ArcSwapOption::empty(),
            traffic_counters: std::sync::OnceLock::new(),
            detected_udp_mask: std::sync::atomic::AtomicU8::new(
                anet_common::udp_finalmask::DetectedUdpMask::Unknown.as_u8(),
            ),
            rtp_clock: anet_common::udp_finalmask::RtpClockState::new(),
            active_hop_epoch: std::sync::atomic::AtomicU32::new(0),
            active_ssrc: std::sync::atomic::AtomicU32::new(initial_ssrc),
        });

        self.registry.pre_register_client(client_info.clone());

        let (netmask, gateway, base_mtu) = self.registry.get_network_params();
        let mtu = if protocol == "wrtc" {
            self.wrtc_mtu_cap
                .map_or(base_mtu, |cap| base_mtu.min(i32::from(cap)))
        } else {
            base_mtu
        };

        let pb_billing = match billing_type.unwrap_or(DtoBillingType::NoTariffNoGroup) {
            DtoBillingType::Unknown => ProtoBillingType::Unknown,
            DtoBillingType::NoTariffNoGroup => ProtoBillingType::NoTariffNoGroup,
            DtoBillingType::Group => ProtoBillingType::Group,
            DtoBillingType::Individual => ProtoBillingType::Individual,
            DtoBillingType::GroupAndIndividual => ProtoBillingType::GroupAndIndividual,
        };

        let response_payload = AuthResponse {
            ip: assigned_ip,
            netmask: netmask.to_string(),
            gateway: gateway.to_string(),
            mtu: mtu as i32,
            session_id,
            nonce_prefix: nonce_prefix.to_vec(),
            quic_cert: self.quic_cert_pem.as_bytes().to_vec(),
            billing_type: pb_billing as i32,
            group_name,
            traffic_limit,
            traffic_consumed,
            active_sessions: active_sessions.unwrap_or(1),
            allowed_sessions: allowed_sessions.unwrap_or(0),
            speed_limit_kbps: speed_limit_kbps.map(|v| v as i32),
            expires_at,
        };

        let mut inner_msg = AnetMessage {
            content: Some(Content::AuthResponse(response_payload.clone())),
            padding: vec![],
        };
        inner_msg.padding = generate_random_padding(
            self.padding_spec
                .calculate_unbounded(inner_msg.encoded_len() + PROTO_PAD_FIELD_OVERHEAD),
        );

        let mut raw_resp = Vec::new();
        inner_msg.encode(&mut raw_resp)?;

        let cipher = Cipher::new(&temp_info.shared_key);
        let mut nonce_bytes = [0u8; NONCE_LEN];
        UnwrapErr(SysRng).fill_bytes(&mut nonce_bytes);
        let ciphertext = cipher.encrypt(&nonce_bytes, Bytes::from(raw_resp))?;

        let mut outer_msg = AnetMessage {
            content: Some(Content::EncryptedAuthResponse(EncryptedAuthResponse {
                ciphertext: ciphertext.to_vec(),
                nonce: nonce_bytes.to_vec(),
            })),
            padding: vec![],
        };
        outer_msg.padding = generate_random_padding(
            self.padding_spec.calculate_unbounded(
                outer_msg.encoded_len() + NONCE_LEN + PROTO_PAD_FIELD_OVERHEAD,
            ),
        );

        Ok((outer_msg, Some((client_info, response_payload))))
    }
}
