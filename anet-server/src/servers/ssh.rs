use crate::auth_handler::ServerAuthHandler;
use crate::client_registry::{ClientRegistry, ClientTransportInfo};
use crate::config::Config;
use anet_common::consts::{
    normalize_ssh_auth_secret, normalize_ssh_banner, normalize_ssh_exec_command, ASTP_AUTH_TIMEOUT,
    CHANNEL_BUFFER_SIZE, SSH_CHANNEL_WINDOW_SIZE, SSH_MAX_PACKET_SIZE,
};
use anet_common::handshake_fragmentation::FragmentConfig;
use anet_common::jitter::bridge_crypto_stream_with_jitter;
use anet_common::ssh_stealth::{
    derive_ssh_gate_public_key, openssh_preferred_server, SshHandshakeFragStream,
};
use anet_common::stream_framing::{
    frame_packet, read_next_packet, supervise_bidirectional_workers, FrameReader,
};
use anet_common::transport::unwrap_packet_bytes_in_place;
use anyhow::{bail, Context, Error as AnyhowError, Result};
use bytes::Bytes;
use log::{info, warn};
use russh::keys::{load_secret_key, PublicKey};
use russh::server::{
    run_stream, Auth, ChannelOpenHandle, Config as RusshServerConfig, Handler, Msg,
    PublicKeyOffer, Session, VerifiedPublicKey,
};
use russh::{Channel, ChannelId, MethodKind, MethodSet, SshId};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{split, AsyncRead, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::mpsc::channel;
use tokio::sync::mpsc::error::TrySendError;
use tokio::sync::mpsc::Sender;
use tokio::time::timeout;

struct AnetSshHandler {
    remote_addr: SocketAddr,
    config: Arc<Config>,
    registry: Arc<ClientRegistry>,
    tun_tx: Sender<Bytes>,
    auth_handler: ServerAuthHandler,
    expected_client_pubkey: Arc<PublicKey>,
    expected_exec_command: Arc<String>,
    pending_channels: HashMap<ChannelId, Channel<Msg>>,
    probe_completed: Arc<AtomicBool>,
}

impl AnetSshHandler {
    fn new(
        remote_addr: SocketAddr,
        config: Arc<Config>,
        registry: Arc<ClientRegistry>,
        tun_tx: Sender<Bytes>,
        auth_handler: ServerAuthHandler,
        expected_client_pubkey: Arc<PublicKey>,
        expected_exec_command: Arc<String>,
        probe_completed: Arc<AtomicBool>,
    ) -> Self {
        Self {
            remote_addr,
            config,
            registry,
            tun_tx,
            auth_handler,
            expected_client_pubkey,
            expected_exec_command,
            pending_channels: HashMap::new(),
            probe_completed,
        }
    }

    fn reject_publickey_only() -> Auth {
        Auth::Reject {
            proceed_with_methods: Some(MethodSet::from(&[MethodKind::PublicKey][..])),
            partial_success: false,
        }
    }
}

impl Handler for AnetSshHandler {
    type Error = AnyhowError;

    async fn auth_none(&mut self, _user: &str) -> Result<Auth, Self::Error> {
        Ok(Self::reject_publickey_only())
    }

    async fn auth_publickey_offered(
        &mut self,
        _user: &str,
        offer: PublicKeyOffer<'_>,
    ) -> Result<Auth, Self::Error> {
        if offer.public_key.key_data() == self.expected_client_pubkey.key_data() {
            Ok(Auth::Accept)
        } else {
            Ok(Self::reject_publickey_only())
        }
    }

    async fn auth_publickey(
        &mut self,
        _user: &str,
        key: VerifiedPublicKey<'_>,
    ) -> Result<Auth, Self::Error> {
        if key.public_key.key_data() == self.expected_client_pubkey.key_data() {
            Ok(Auth::Accept)
        } else {
            Ok(Self::reject_publickey_only())
        }
    }

    async fn channel_open_session(
        &mut self,
        channel: Channel<Msg>,
        reply: ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        let channel_id = channel.id();
        reply.accept().await;
        self.pending_channels.insert(channel_id, channel);
        Ok(())
    }

    async fn exec_request(
        &mut self,
        channel_id: ChannelId,
        command: &[u8],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        if command != self.expected_exec_command.as_bytes() {
            // Защита от активного зондирования ТСПУ: закрываем канал со стандартным кодом 127 (command not found)
            // без демаскирующих строк вроде "Simple SSH Server".
            self.pending_channels.remove(&channel_id);
            let _ = session.exit_status_request(channel_id, 127);
            let _ = session.eof(channel_id);
            let _ = session.close(channel_id);
            return Ok(());
        }
        let Some(channel) = self.pending_channels.remove(&channel_id) else {
            session.channel_failure(channel_id)?;
            return Ok(());
        };
        session.channel_success(channel_id)?;

        let registry = self.registry.clone();
        let config = self.config.clone();
        let tun_tx = self.tun_tx.clone();
        let remote_addr = self.remote_addr;
        let auth_handler = self.auth_handler.clone();
        let probe_completed = self.probe_completed.clone();

        tokio::spawn(async move {
            if let Err(error) = handle_ssh_vpn_session(
                channel.into_stream(),
                registry,
                config,
                tun_tx,
                remote_addr,
                auth_handler,
                probe_completed,
            )
            .await
            {
                warn!("[SSH] Session {remote_addr} stopped: {error:#}");
            }
        });
        Ok(())
    }

    async fn channel_eof(
        &mut self,
        channel_id: ChannelId,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.pending_channels.remove(&channel_id);
        let _ = session.close(channel_id);
        Ok(())
    }

    async fn channel_close(
        &mut self,
        channel_id: ChannelId,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.pending_channels.remove(&channel_id);
        Ok(())
    }

    /// Обработка интерактивного shell (зондирование сканерами ТСПУ / nmap).
    /// Штатно отклоняет PTY/shell-запрос и закрывает канал без демаскирующих баннеров.
    async fn shell_request(
        &mut self,
        channel: ChannelId,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.pending_channels.remove(&channel);
        let _ = session.channel_failure(channel);
        let _ = session.close(channel);
        Ok(())
    }
}

async fn handle_ssh_vpn_session<S>(
    mut stream: S,
    registry: Arc<ClientRegistry>,
    config: Arc<Config>,
    tun_tx: Sender<Bytes>,
    remote_addr: SocketAddr,
    auth_handler: ServerAuthHandler,
    probe_completed: Arc<AtomicBool>,
) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let Some(client_info) = timeout(
        ASTP_AUTH_TIMEOUT,
        authenticate(&mut stream, remote_addr, &auth_handler, &probe_completed),
    )
    .await
    .context("ASTP authentication timed out")??
    else {
        return Ok(());
    };
    info!(
        "[SSH] ASTP authenticated for {}; assigned IP {}",
        remote_addr, client_info.assigned_ip
    );

    let (router_tx, router_rx) = channel(CHANNEL_BUFFER_SIZE);
    registry.finalize_client(&client_info.assigned_ip, router_tx);
    let (reader, writer) = split(stream);
    let inbound = tokio::spawn(receive_from_client(
        reader,
        tun_tx,
        client_info.clone(),
        registry.clone(),
    ));
    let outbound = tokio::spawn(bridge_crypto_stream_with_jitter(
        router_rx,
        writer,
        config.stealth.clone(),
        client_info.cipher.clone(),
        client_info.sequence.clone(),
        client_info.nonce_prefix,
    ));

    let (_finished_worker, result) =
        supervise_bidirectional_workers(inbound, outbound, "SSH").await;
    registry.remove_client(&client_info).await;
    result
}

async fn authenticate<S>(
    stream: &mut S,
    remote_addr: SocketAddr,
    auth_handler: &ServerAuthHandler,
    probe_completed: &Arc<AtomicBool>,
) -> Result<Option<Arc<ClientTransportInfo>>>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    loop {
        let packet = read_next_packet(stream)
            .await?
            .context("client disconnected during ASTP authentication")?;
        let is_probe = auth_handler.is_probe_packet(&packet);
        let (response, result) = auth_handler
            .process_handshake_packet(packet, remote_addr, "ssh")
            .await?;

        if let Some(response) = response {
            stream.write_all(&frame_packet(response)).await?;
            stream.flush().await?;
        }
        if is_probe {
            probe_completed.store(true, Ordering::SeqCst);
            let _ = stream.shutdown().await;
            return Ok(None);
        }
        if let Some((client_info, _)) = result {
            return Ok(Some(client_info));
        }
    }
}

async fn receive_from_client<R>(
    mut reader: R,
    tun_tx: Sender<Bytes>,
    client_info: Arc<ClientTransportInfo>,
    registry: Arc<ClientRegistry>,
) -> Result<()>
where
    R: AsyncRead + Unpin,
{
    let mut frame_reader = FrameReader::new();
    while let Some(encrypted) = frame_reader.read_next_packet(&mut reader).await? {
        let packet = unwrap_packet_bytes_in_place(&client_info.cipher, encrypted)?;
        let packet_len = packet.len();

        // BACKPRESSURE
        match tun_tx.try_send(packet) {
            Ok(_) => {
                registry.record_rx(&client_info, packet_len, "ssh");
            }
            Err(TrySendError::Full(_)) => {
                warn!(
                    "[SSH] TUN queue full, dropping uplink packet from {}",
                    client_info.assigned_ip
                );
            }
            Err(TrySendError::Closed(_)) => {
                bail!("TUN input queue closed");
            }
        }
    }
    Ok(())
}

pub async fn run_ssh_server(
    config: Arc<Config>,
    registry: Arc<ClientRegistry>,
    tun_tx: Sender<Bytes>,
    auth_handler: ServerAuthHandler,
) -> Result<()> {
    let host_key = load_secret_key(&config.server.ssh_host_key, None)?;
    let banner = normalize_ssh_banner(config.server.ssh_banner.as_deref());
    let expected_client_pubkey = Arc::new(derive_ssh_gate_public_key(
        &auth_handler.server_public_key_bytes(),
        config.server.ssh_auth_secret.as_deref(),
    ));
    let expected_exec_command = Arc::new(normalize_ssh_exec_command(
        config.server.ssh_exec_command.as_deref(),
    ));
    let has_secret = normalize_ssh_auth_secret(config.server.ssh_auth_secret.as_deref()).is_some();

    let ssh_config = Arc::new(RusshServerConfig {
        server_id: SshId::Standard(banner.into()),
        methods: MethodSet::from(&[MethodKind::PublicKey][..]),
        auth_rejection_time: Duration::from_millis(200),
        auth_rejection_time_initial: Some(Duration::ZERO),
        max_auth_attempts: 6,
        preferred: openssh_preferred_server(),
        keys: vec![host_key],
        window_size: SSH_CHANNEL_WINDOW_SIZE,
        maximum_packet_size: SSH_MAX_PACKET_SIZE,
        channel_buffer_size: CHANNEL_BUFFER_SIZE,
        nodelay: true,
        ..Default::default()
    });

    info!(
        "[SSH] Listening on {} (auth: publickey gate{}, handshake_frag: {})",
        config.server.ssh_bind_to,
        if has_secret { "+secret" } else { "" },
        config.stealth.frag_enabled
    );
    let listener = TcpListener::bind(&config.server.ssh_bind_to).await?;
    loop {
        let (stream, remote_addr) = listener.accept().await?;
        stream.set_nodelay(true)?;
        let frag_cfg = FragmentConfig::from_stealth(&config.stealth);
        let stream = SshHandshakeFragStream::new(stream, frag_cfg);
        let ssh_config = ssh_config.clone();
        let probe_completed = Arc::new(AtomicBool::new(false));
        let handler = AnetSshHandler::new(
            remote_addr,
            config.clone(),
            registry.clone(),
            tun_tx.clone(),
            auth_handler.clone(),
            expected_client_pubkey.clone(),
            expected_exec_command.clone(),
            probe_completed.clone(),
        );

        tokio::spawn(async move {
            if let Err(error) = run_stream(ssh_config, stream, handler).await {
                if !probe_completed.load(Ordering::SeqCst) {
                    warn!("[SSH] Connection {remote_addr} stopped: {error:#}");
                }
            }
        });
    }
}
