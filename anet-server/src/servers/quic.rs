use crate::auth_handler::ServerAuthHandler;
use crate::client_registry::ClientRegistry;
use crate::config::Config;
use crate::multikey_udp_socket::{HandshakeData, MultiKeyAnetUdpSocket};
use anet_common::consts::{
    ASTP_AUTH_TIMEOUT, CHANNEL_BUFFER_SIZE, QUIC_HANDSHAKE_CONCURRENCY_LIMIT,
};
use anet_common::jitter::bridge_with_jitter;
use anet_common::quic_settings::{
    build_transport_config, effective_quic_payload_limit, tune_udp_socket_buffers,
    QUIC_UDP_SOCKET_BUFFER_SIZE,
};
use anet_common::stream_framing::FrameReader;
use anyhow::{Context, Result};
use bytes::Bytes;
use dashmap::DashMap;
use log::{error, info, warn};
use quinn::crypto::rustls::QuicServerConfig;
use quinn::{Endpoint, EndpointConfig, ServerConfig as QuinnServerConfig, TokioRuntime};
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::ServerConfig as RustlsServerConfig;
use rustls_pemfile::{certs, private_key};
use std::io::BufReader;
use std::sync::Arc;
use tokio::net::UdpSocket;
use tokio::sync::mpsc::error::TrySendError;
use tokio::sync::mpsc::{channel, Receiver, Sender};
use tokio::sync::Semaphore;
use tokio::task::AbortHandle;

fn load_cert_and_key(
    cert_pem: &str,
    key_pem: &str,
) -> Result<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>)> {
    let cert_chain = certs(&mut BufReader::new(cert_pem.as_bytes())).collect::<Result<_, _>>()?;
    let key = private_key(&mut BufReader::new(key_pem.as_bytes()))?
        .context("No quic private key found")?;
    Ok((cert_chain, key))
}

fn build_quinn_config(cfg: &Config) -> Result<QuinnServerConfig> {
    let (certs, key) = load_cert_and_key(&cfg.crypto.quic_cert, &cfg.crypto.quic_key)?;
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let server_crypto = RustlsServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_single_cert(certs, key)?;
    let mut s_cfg = QuinnServerConfig::with_crypto(Arc::new(QuicServerConfig::try_from(
        server_crypto,
    )?));
    let pad_headroom = cfg.stealth.padding_spec().mtu_headroom();
    let t_cfg = build_transport_config(&cfg.quic_transport, cfg.network.mtu, pad_headroom)?;
    s_cfg.transport_config(Arc::new(t_cfg));
    Ok(s_cfg)
}

async fn serve_udp_auth_layer(
    auth_core: ServerAuthHandler,
    socket: Arc<UdpSocket>,
    mut rx_from_auth: Receiver<HandshakeData>,
) {
    info!("[QUIC Auth Worker] Running isolated UDP DHCP acceptor");
    let semaphore = Arc::new(Semaphore::new(QUIC_HANDSHAKE_CONCURRENCY_LIMIT));
    while let Some((packet, remote_addr, wire_mode)) = rx_from_auth.recv().await {
        let Ok(permit) = semaphore.clone().try_acquire_owned() else {
            warn!("[QUIC Handshake] Auth concurrency limit reached, dropping packet from {remote_addr}");
            continue;
        };
        let handler = auth_core.clone();
        let s = socket.clone();
        tokio::spawn(async move {
            let _permit = permit;
            match handler.process_handshake_packet(packet, remote_addr, "quic").await {
                Ok((Some(resp), _)) => {
                    let wire_resp = wire_mode.wrap_response(&resp);
                    let _ = s.send_to(&wire_resp, remote_addr).await;
                }
                Err(e) => {
                    error!("[QUIC Handshake fail] {}: {}", remote_addr, e);
                }
                _ => {}
            }
        });
    }
}

pub async fn run_quic_server(
    config: Arc<Config>,
    registry: Arc<ClientRegistry>,
    tun_tx: Sender<Bytes>,
    auth_handler: ServerAuthHandler,
) -> Result<()> {
    let bind_to = &config.server.quic_bind_to;
    let s_cfg = build_quinn_config(&config)?;
    let udp_socket = UdpSocket::bind(bind_to).await?;
    tune_udp_socket_buffers(&udp_socket, QUIC_UDP_SOCKET_BUFFER_SIZE);
    let real_socket = Arc::new(udp_socket);

    let (tx_auth, rx_auth) = channel::<HandshakeData>(CHANNEL_BUFFER_SIZE);

    // Передаем провайдера в стейт мультисокетного транспорта
    let socket_wrapper = Arc::new(MultiKeyAnetUdpSocket::new(
        real_socket.clone(),
        registry.clone(),
        tx_auth,
        config.stealth.clone(),
    ));

    // Стартуем асинхронную ловушку DH Хендшейка UDP (Только для этого сокета)
    tokio::spawn(serve_udp_auth_layer(
        auth_handler.clone(),
        real_socket,
        rx_auth,
    ));

    info!("Starting ASTP[Crypted QUIC] Proxy Layer on {}", bind_to);
    let mut ep_config = EndpointConfig::default();
    let pad_headroom = config.stealth.padding_spec().mtu_headroom();
    let envelope_limit = effective_quic_payload_limit(&config.quic_transport, pad_headroom);
    let _ = ep_config.max_udp_payload_size(envelope_limit);
    let endpoint = Endpoint::new_with_abstract_socket(
        ep_config,
        Some(s_cfg),
        socket_wrapper,
        Arc::new(TokioRuntime),
    )?;

    let downlink_tasks: Arc<DashMap<String, (String, AbortHandle)>> = Arc::new(DashMap::new());

    while let Some(incoming) = endpoint.accept().await {
        let r = registry.clone();
        let c = config.clone();
        let t_tx = tun_tx.clone();
        let dl_tasks = downlink_tasks.clone();

        tokio::spawn(async move {
            let conn = match tokio::time::timeout(ASTP_AUTH_TIMEOUT, incoming).await {
                Ok(Ok(con)) => con,
                _ => return,
            };
            let addr = conn.remote_address();
            let client_info = match r.get_by_addr(&addr) {
                Some(ci) => ci,
                None => {
                    conn.close(0u32.into(), b"401");
                    return;
                }
            };
            client_info.set_quic_connection(conn.clone());

            let client_ip = client_info.assigned_ip.clone();
            let session_id = client_info.session_id.clone();
            info!("QUIC Connected. Routed IP: {}", client_ip);

            if let Ok(Ok((send, mut recv))) =
                tokio::time::timeout(ASTP_AUTH_TIMEOUT, conn.accept_bi()).await
            {
                if let Some((_, (_, old_handle))) = dl_tasks.remove(&client_ip) {
                    old_handle.abort();
                }

                let (tx_router, rx_router) = channel::<Bytes>(CHANNEL_BUFFER_SIZE);
                r.finalize_client(&client_ip, tx_router);

                let stealth_c = c.stealth.clone();

                let ci_tx = client_info.clone();
                let mut writer_task = tokio::spawn(async move {
                    if bridge_with_jitter(rx_router, send, stealth_c)
                        .await
                        .is_err()
                    {
                        warn!("Client {} tx abort", ci_tx.assigned_ip);
                    }
                });
                dl_tasks.insert(
                    client_ip.clone(),
                    (session_id.clone(), writer_task.abort_handle()),
                );

                let ci_rx = client_info.clone();
                let rx_registry = r.clone();
                let mut reader_task = tokio::spawn(async move {
                    let mut frame_reader = FrameReader::new();
                    while let Ok(Some(pkt)) = frame_reader.read_next_packet(&mut recv).await {
                        let packet_len = pkt.len();

                        // BACKPRESSURE ДЛЯ QUIC
                        // Если очередь TUN переполнена, отбрасываем пакет,
                        // чтобы не раздувать пинг (Bufferbloat) и не тормозить сокет.
                        match t_tx.try_send(pkt) {
                            Ok(_) => {
                                rx_registry.record_rx(&ci_rx, packet_len, "quic");
                            }
                            Err(TrySendError::Full(_)) => {
                                warn!(
                                    "[QUIC] TUN queue full, dropping uplink packet from {}",
                                    ci_rx.assigned_ip
                                );
                            }
                            Err(TrySendError::Closed(_)) => {
                                break;
                            }
                        }
                    }
                    warn!("Client {} rx abort", ci_rx.assigned_ip);
                });
                tokio::select! {
                    _ = &mut reader_task => {
                        writer_task.abort();
                        info!("QUIC reader task finished for {}", client_info.assigned_ip);
                    }
                    _ = &mut writer_task => {
                        reader_task.abort();
                        info!("QUIC writer task finished for {}", client_info.assigned_ip);
                    }
                }

                dl_tasks.remove_if(&client_ip, |_, (sid, _)| sid == &session_id);

                info!(
                    "[QUIC Node] Client disconnected and wiped: {}",
                    client_info.assigned_ip
                );

                r.remove_client(&client_info).await;
            } else {
                r.remove_client(&client_info).await;
            }
        });
    }
    Ok(())
}
