use crate::auth_handler::ServerAuthHandler;
use crate::client_registry::{ClientRegistry, ClientTransportInfo};
use crate::config::Config;
use anet_common::config::StealthConfig;
use anet_common::consts::{
    normalize_vnc_password, ASTP_AUTH_TIMEOUT, CHANNEL_BUFFER_SIZE, CRYPTO_COALESCE_BUDGET_BYTES,
    MAX_PENDING_JITTER_PACKETS, PADDING_MTU, RFB_HANDSHAKE_TIMEOUT, TRANSPORT_ENVELOPE_OVERHEAD,
    WRTC_MIN_IP_PACKET_LEN,
};
use anet_common::handshake_fragmentation::{write_fragmented, FragmentConfig};
use anet_common::stream_framing::supervise_bidirectional_workers;
use anet_common::transport::{unwrap_packet_bytes_in_place, wrap_packet};
use anet_common::vnc::{
    derive_vnc_des_key, encode_framebuffer_update, encode_security_failed,
    read_next_client_cut_text, verify_vnc_challenge_response, write_cut_text,
    RFB_AUTH_FAILED_REASON, RFB_CHALLENGE_LEN, RFB_SECURITY_OK, RFB_SECURITY_TYPES,
    RFB_SECURITY_UNSUPPORTED_REASON, RFB_SERVER_INIT, RFB_VERSION, SECURITY_TYPE_VNC_AUTH,
    SERVER_CUT_TEXT,
};
use anyhow::{bail, ensure, Context, Result};
use bytes::{Bytes, BytesMut};
use futures::future::BoxFuture;
use futures::stream::FuturesUnordered;
use futures::{FutureExt, StreamExt};
use log::{info, warn};
use rand::rand_core::UnwrapErr;
use rand::{rngs::StdRng, rngs::SysRng, Rng, RngExt};
use std::net::SocketAddr;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{split, AsyncReadExt, AsyncWriteExt, BufReader, ReadHalf, WriteHalf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc::error::TrySendError;
use tokio::sync::mpsc::{channel, Receiver, Sender};
use tokio::time::{sleep, timeout};

async fn emulate_rfb_server_handshake(
    stream: &mut TcpStream,
    vnc_des_key: &[u8; 8],
    frag_cfg: &FragmentConfig,
) -> Result<()> {
    write_fragmented(stream, RFB_VERSION, frag_cfg).await?;

    let mut version = [0u8; 12];
    stream.read_exact(&mut version).await?;
    ensure!(&version == RFB_VERSION, "client does not speak RFB 3.8");

    stream.write_all(RFB_SECURITY_TYPES).await?;
    let selected_security = stream.read_u8().await?;
    if selected_security != SECURITY_TYPE_VNC_AUTH {
        let _ = stream
            .write_all(&encode_security_failed(RFB_SECURITY_UNSUPPORTED_REASON))
            .await;
        let _ = stream.flush().await;
        let _ = stream.shutdown().await;
        bail!("client selected unsupported VNC security type {selected_security}");
    }

    let mut challenge = [0u8; RFB_CHALLENGE_LEN];
    UnwrapErr(SysRng).fill_bytes(&mut challenge);
    stream.write_all(&challenge).await?;
    stream.flush().await?;

    let mut response = [0u8; RFB_CHALLENGE_LEN];
    stream.read_exact(&mut response).await?;

    if !verify_vnc_challenge_response(vnc_des_key, &challenge, &response) {
        let _ = stream
            .write_all(&encode_security_failed(RFB_AUTH_FAILED_REASON))
            .await;
        let _ = stream.flush().await;
        let _ = stream.shutdown().await;
        bail!("VNC authentication failed (active probe or invalid password)");
    }

    stream.write_all(RFB_SECURITY_OK).await?;
    let shared_desktop = stream.read_u8().await?;
    ensure!(shared_desktop <= 1, "invalid VNC ClientInit shared flag");
    stream.write_all(RFB_SERVER_INIT).await?;
    stream.flush().await?;
    Ok(())
}

async fn handle_vnc_session(
    mut stream: TcpStream,
    registry: Arc<ClientRegistry>,
    config: Arc<Config>,
    tun_tx: Sender<Bytes>,
    remote_addr: SocketAddr,
    auth_handler: ServerAuthHandler,
    vnc_des_key: [u8; 8],
) -> Result<()> {
    stream.set_nodelay(true)?;
    let frag_cfg = FragmentConfig::from_stealth(&config.stealth);
    timeout(
        RFB_HANDSHAKE_TIMEOUT,
        emulate_rfb_server_handshake(&mut stream, &vnc_des_key, &frag_cfg),
    )
    .await
    .context("RFB handshake timed out")??;
    info!("[VNC] RFB VNC Auth handshake complete for {remote_addr}");

    let Some(client_info) = timeout(
        ASTP_AUTH_TIMEOUT,
        authenticate(&mut stream, remote_addr, &auth_handler),
    )
    .await
    .context("ASTP authentication timed out")??
    else {
        return Ok(());
    };
    info!(
        "[VNC] ASTP authenticated for {}; assigned IP {}",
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
    let outbound = tokio::spawn(send_to_client(
        writer,
        router_rx,
        client_info.clone(),
        config.stealth.clone(),
    ));

    let (_finished_worker, result) =
        supervise_bidirectional_workers(inbound, outbound, "VNC").await;
    registry.remove_client(&client_info).await;
    result
}

/// Выполняет аутентификацию ASTP поверх VNC (RFB ClientCutText / ServerCutText).
/// Демультиплексор `read_next_client_cut_text` прозрачно потребляет стартовые RFB-сообщения
/// клиента (`SetPixelFormat`, `SetEncodings`, `FramebufferUpdateRequest`) и любые фоновые
/// `PointerEvent`/`KeyEvent`, а сторонние сканеры отсекаются ещё на этапе `SecurityType = 2`.
async fn authenticate(
    stream: &mut TcpStream,
    remote_addr: SocketAddr,
    auth_handler: &ServerAuthHandler,
) -> Result<Option<Arc<ClientTransportInfo>>> {
    loop {
        let Some(packet) = read_next_client_cut_text(stream).await? else {
            bail!("client disconnected during ASTP authentication");
        };

        let is_probe = auth_handler.is_probe_packet(&packet);
        let (response, result) = auth_handler
            .process_handshake_packet(packet, remote_addr, "vnc")
            .await?;

        if let Some(response) = response {
            write_cut_text(stream, SERVER_CUT_TEXT, &response).await?;
            stream.flush().await?;
        }
        if is_probe {
            let _ = stream.shutdown().await;
            return Ok(None);
        }
        if let Some((client_info, _)) = result {
            return Ok(Some(client_info));
        }
    }
}

async fn receive_from_client(
    reader: ReadHalf<TcpStream>,
    tun_tx: Sender<Bytes>,
    client_info: Arc<ClientTransportInfo>,
    registry: Arc<ClientRegistry>,
) -> Result<()> {
    let mut reader = BufReader::with_capacity(64 * 1024, reader);
    while let Some(encrypted) = read_next_client_cut_text(&mut reader).await? {
        let packet = unwrap_packet_bytes_in_place(&client_info.cipher, encrypted)?;
        let packet_len = packet.len();

        // BACKPRESSURE: Если TUN-очередь переполнена, отбрасываем пакет,
        // чтобы не блокировать TCP-чтение и не создавать Deadlock.
        match tun_tx.try_send(packet) {
            Ok(_) => {
                registry.record_rx(&client_info, packet_len, "vnc");
            }
            Err(TrySendError::Full(_)) => {
                warn!(
                    "[VNC] TUN queue full, dropping uplink packet from {}",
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

async fn send_to_client(
    mut writer: WriteHalf<TcpStream>,
    mut router_rx: Receiver<Bytes>,
    client_info: Arc<ClientTransportInfo>,
    stealth: StealthConfig,
) -> Result<()> {
    let mut rng: StdRng = rand::make_rng();
    let padding_spec = stealth.padding_spec();
    let jitter_enabled = stealth.is_jitter_enabled();
    let mut pending = FuturesUnordered::<BoxFuture<'static, Bytes>>::new();
    let mut input_open = true;

    // БУФЕР КОАЛЕСЦЕНЦИИ
    let mut batch_buf = BytesMut::with_capacity(CRYPTO_COALESCE_BUDGET_BYTES);

    while input_open || !pending.is_empty() {
        let mut packet = if !jitter_enabled {
            match router_rx.recv().await {
                Some(packet) => packet,
                None => break,
            }
        } else if pending.is_empty() {
            match router_rx.recv().await {
                Some(packet) => {
                    schedule_with_jitter(&mut pending, packet, &stealth, &mut rng);
                    continue;
                }
                None => {
                    input_open = false;
                    continue;
                }
            }
        } else if !input_open || pending.len() >= MAX_PENDING_JITTER_PACKETS {
            pending
                .next()
                .await
                .expect("pending jitter queue is not empty")
        } else {
            tokio::select! {
                packet = router_rx.recv() => {
                    match packet {
                        Some(packet) => {
                            schedule_with_jitter(&mut pending, packet, &stealth, &mut rng);
                            continue;
                        }
                        None => {
                            input_open = false;
                            continue;
                        }
                    }
                }
                packet = pending.next() => packet.expect("pending jitter queue is not empty"),
            }
        };

        batch_buf.clear();

        loop {
            if packet.len() >= WRTC_MIN_IP_PACKET_LEN {
                let sequence = client_info.sequence.fetch_add(1, Ordering::Relaxed);
                let total_len = packet.len() + TRANSPORT_ENVELOPE_OVERHEAD;
                let safe_padding = padding_spec.calculate_bounded(total_len, PADDING_MTU);

                let encrypted = wrap_packet(
                    &client_info.cipher,
                    &client_info.nonce_prefix,
                    sequence,
                    packet,
                    safe_padding,
                )?;

                if let Ok(frame) = encode_framebuffer_update(&encrypted) {
                    batch_buf.extend_from_slice(&frame);
                }
            }

            if batch_buf.len() >= CRYPTO_COALESCE_BUDGET_BYTES {
                break;
            }

            packet = match router_rx.try_recv() {
                Ok(p) => p,
                Err(_) => break,
            };
        }

        if !batch_buf.is_empty() {
            timeout(Duration::from_secs(15), writer.write_all(&batch_buf))
                .await
                .context("VNC stream write timed out")??;
            // FLUSH УДАЛЕН (сеть отправляет пакеты по мере заполнения окна TCP)
        }
    }
    let _ = timeout(Duration::from_secs(5), writer.shutdown()).await;
    Ok(())
}

fn schedule_with_jitter(
    pending: &mut FuturesUnordered<BoxFuture<'static, Bytes>>,
    packet: Bytes,
    stealth: &StealthConfig,
    rng: &mut StdRng,
) {
    let (min_ns, max_ns) = stealth.jitter_range_ns();
    let delay = if max_ns > min_ns {
        rng.random_range(min_ns..=max_ns)
    } else {
        min_ns
    };
    pending.push(
        async move {
            if delay > 0 {
                sleep(Duration::from_nanos(delay)).await;
            }
            packet
        }
        .boxed(),
    );
}

pub async fn run_vnc_server(
    config: Arc<Config>,
    registry: Arc<ClientRegistry>,
    tun_tx: Sender<Bytes>,
    auth_handler: ServerAuthHandler,
) -> Result<()> {
    let vnc_des_key = derive_vnc_des_key(
        &auth_handler.server_public_key_bytes(),
        config.server.vnc_password.as_deref(),
    );
    info!(
        "[VNC] Listening on {} (SecurityType=2 VNC Auth, custom_password={})",
        config.server.vnc_bind_to,
        normalize_vnc_password(config.server.vnc_password.as_deref()).is_some()
    );
    let listener = TcpListener::bind(&config.server.vnc_bind_to).await?;

    loop {
        let (stream, remote_addr) = listener.accept().await?;
        let registry = registry.clone();
        let config = config.clone();
        let tun_tx = tun_tx.clone();
        let auth_handler = auth_handler.clone();

        tokio::spawn(async move {
            if let Err(error) = handle_vnc_session(
                stream,
                registry,
                config,
                tun_tx,
                remote_addr,
                auth_handler,
                vnc_des_key,
            )
            .await
            {
                warn!("[VNC] Session {remote_addr} stopped: {error:#}");
            }
        });
    }
}
