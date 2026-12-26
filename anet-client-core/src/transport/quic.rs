use super::{ClientTransport, ConnectionResult, ShutdownHook};
use crate::auth::{AuthHandler, UdpAuthChannel};
use crate::config::{CoreConfig, ServerConfig};
use crate::socket::AnetUdpSocket;
use anet_common::encryption::Cipher;
use anet_common::quic_settings::{
    QUIC_UDP_SOCKET_BUFFER_SIZE, build_transport_config, effective_quic_payload_limit,
    tune_udp_socket_buffers,
};
use anet_common::udp_finalmask::{parse_optional_port_range, parse_optional_range_u64};
use anyhow::{Result, anyhow};
use async_trait::async_trait;
use log::{info, warn};
use quinn::crypto::rustls::QuicClientConfig;
use quinn::{ClientConfig, Endpoint, EndpointConfig, RecvStream, SendStream, TokioRuntime};
use rand::RngExt;
use rustls::{ClientConfig as RustlsClientConfig, RootCertStore};
use rustls_pemfile::certs;
use std::io::{Error as IoError, Result as IoResult};
use std::net::{SocketAddr, ToSocketAddrs};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::UdpSocket;
use tokio::sync::oneshot;

/// Минимально допустимый интервал Port Hopping (секунды), защита от случайного флуда NAT.
const MIN_PORT_HOP_INTERVAL_SECS: u64 = 5;
const MAX_PORT_HOP_INTERVAL_SECS: u64 = 86_400;

pub struct QuicDuplexStream {
    send: SendStream,
    recv: RecvStream,
}

impl AsyncRead for QuicDuplexStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<IoResult<()>> {
        Pin::new(&mut self.recv).poll_read(cx, buf)
    }
}

impl AsyncWrite for QuicDuplexStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<IoResult<usize>> {
        Pin::new(&mut self.send)
            .poll_write(cx, buf)
            .map(|result| result.map_err(IoError::other))
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<IoResult<()>> {
        Pin::new(&mut self.send)
            .poll_flush(cx)
            .map(|result| result.map_err(IoError::other))
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<IoResult<()>> {
        Pin::new(&mut self.send)
            .poll_shutdown(cx)
            .map(|result| result.map_err(IoError::other))
    }
}

pub struct QuicTransport {
    config: CoreConfig,
    server: ServerConfig,
}

impl QuicTransport {
    pub fn new(config: CoreConfig, server: ServerConfig) -> Self {
        Self { config, server }
    }
}

#[async_trait]
impl ClientTransport for QuicTransport {
    async fn connect(&self) -> Result<ConnectionResult> {
        // Вытаскиваем адрес конкретной ноды и результирующий QUIC-конфиг (с учётом [[servers]] и DSN)
        let addr_str = self.server.endpoint()?;
        let server_addr: SocketAddr = addr_str
            .to_socket_addrs()?
            .next()
            .ok_or_else(|| anyhow!("Invalid server address"))?;

        let mut quic_cfg = self
            .server
            .effective_quic_config(&self.config.quic_transport);
        // Берем keep_alive_interval_seconds из конфигурации пользователя без принудительного
        // занижения до 10 секунд (по умолчанию 7s при отсутствии значения в конфиге).
        quic_cfg.keep_alive_interval_seconds =
            Some(quic_cfg.keep_alive_interval_seconds.unwrap_or(7));
        quic_cfg.idle_timeout_seconds = Some(quic_cfg.idle_timeout_seconds.unwrap_or(60));

        let bind_addr = if server_addr.is_ipv4() {
            "0.0.0.0:0"
        } else {
            "[::]:0"
        };
        let udp_socket = UdpSocket::bind(bind_addr).await?;
        tune_udp_socket_buffers(&udp_socket, QUIC_UDP_SOCKET_BUFFER_SIZE);
        let udp_socket = Arc::new(udp_socket);
        let channel = UdpAuthChannel::new(udp_socket.clone(), server_addr)
            .with_udp_mask(quic_cfg.udp_mask);

        // Передаем опциональный ключ сервера для переопределения
        let auth_handler = AuthHandler::new(&self.config, self.server.server_pub_key.as_deref())?;
        let (auth_response, shared_key) = auth_handler.authenticate(&channel).await?;

        let pad_headroom = quic_cfg
            .udp_mask
            .mtu_padding_headroom(self.config.stealth.padding_spec());
        let transport_config =
            build_transport_config(&quic_cfg, auth_response.mtu as u16, pad_headroom)?;

        let cipher = Arc::new(Cipher::new(&shared_key));
        let nonce_prefix: [u8; 4] = auth_response
            .nonce_prefix
            .as_slice()
            .try_into()
            .map_err(|_| anyhow!("Invalid nonce prefix len"))?;

        let anet_socket = Arc::new(AnetUdpSocket::new(
            udp_socket,
            cipher,
            nonce_prefix,
            self.config.stealth.clone(),
            quic_cfg.udp_mask,
            server_addr,
        ));
        let hop_socket = anet_socket.clone();

        // Сообщаем серверу через QUIC Transport Parameters (max_udp_payload_size) точный потолок
        // с учётом пользовательского `max_mtu`, выбранной UDP-маски и резерва `[stealth]` паддинга,
        // чтобы и Downlink от сервера укладывался в заданный wire MTU без фрагментации.
        let envelope_limit = effective_quic_payload_limit(&quic_cfg, pad_headroom);
        let mut ep_config = EndpointConfig::default();
        let _ = ep_config.max_udp_payload_size(envelope_limit);
        let mut endpoint = Endpoint::new_with_abstract_socket(
            ep_config,
            None,
            anet_socket,
            Arc::new(TokioRuntime),
        )?;

        let mut root_store = RootCertStore::empty();
        for cert in certs(&mut auth_response.quic_cert.as_slice()) {
            root_store.add(cert?)?;
        }

        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let client_crypto = RustlsClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()?
            .with_root_certificates(root_store)
            .with_no_client_auth();

        let mut client_config = ClientConfig::new(Arc::new(QuicClientConfig::try_from(
            client_crypto,
        )?));
        client_config.transport_config(Arc::new(transport_config));
        endpoint.set_default_client_config(client_config);

        info!(
            "[QUIC] Connecting to {} (udp_mask={}, max_udp_payload={})...",
            server_addr, quic_cfg.udp_mask, envelope_limit
        );
        let connection = endpoint.connect(server_addr, "alco")?.await?;

        info!(
            "[QUIC] Connection established. SEID: {}",
            auth_response.session_id
        );

        let (send, recv) = connection.open_bi().await?;
        let stream = QuicDuplexStream { send, recv };

        let shutdown_hook: Option<ShutdownHook> = if let Some((min_secs, max_secs)) =
            parse_optional_range_u64(
                &quic_cfg.port_hop_interval,
                MIN_PORT_HOP_INTERVAL_SECS,
                MAX_PORT_HOP_INTERVAL_SECS,
            ) {
            let hop_ports = parse_optional_port_range(&quic_cfg.port_hop_ports);
            info!(
                "[QUIC] Port Hopping enabled: interval={}..={}s, dst_ports={:?}",
                min_secs, max_secs, hop_ports
            );
            let (stop_tx, mut stop_rx) = oneshot::channel::<()>();
            let conn_for_hop = connection.clone();
            let hop_task = tokio::spawn(async move {
                loop {
                    let delay_secs = if max_secs > min_secs {
                        rand::rng().random_range(min_secs..=max_secs)
                    } else {
                        min_secs
                    };
                    tokio::select! {
                        _ = &mut stop_rx => break,
                        _ = conn_for_hop.closed() => break,
                        _ = tokio::time::sleep(Duration::from_secs(delay_secs)) => {}
                    }
                    if conn_for_hop.close_reason().is_some() {
                        break;
                    }
                    match UdpSocket::bind(bind_addr).await {
                        Ok(new_udp) => {
                            tune_udp_socket_buffers(&new_udp, QUIC_UDP_SOCKET_BUFFER_SIZE);
                            let new_dst_port = hop_ports.map(|(lo, hi)| {
                                if hi > lo {
                                    rand::rng().random_range(lo..=hi)
                                } else {
                                    lo
                                }
                            });
                            match hop_socket.perform_port_hop(Arc::new(new_udp), new_dst_port) {
                                Ok((new_local, new_dest)) => {
                                    info!(
                                        "[QUIC] Port hop complete: local {} -> remote {}",
                                        new_local, new_dest
                                    );
                                }
                                Err(e) => {
                                    warn!("[QUIC] Port hop swap failed: {}", e);
                                }
                            }
                        }
                        Err(e) => {
                            warn!("[QUIC] Port hop bind failed: {}", e);
                        }
                    }
                }
            });
            Some(Box::pin(async move {
                let _ = stop_tx.send(());
                hop_task.abort();
            }))
        } else {
            None
        };

        Ok(ConnectionResult {
            auth_response,
            vpn_stream: Box::new(stream),
            endpoint: Some(endpoint),
            connection: Some(connection),
            health_pause: None,
            remote_ip: Some(server_addr.ip()), // Передаем IP в bypass
            bypass_ips: Vec::new(),
            effective_mode: None,
            shutdown_hook,
        })
    }
}
