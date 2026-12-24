use crate::auth_handler::ServerAuthHandler;
use crate::client_registry::{ClientRegistry, ClientTransportInfo};
use crate::config::Config;
use anet_common::consts::{
    MAX_PACKET_SIZE, VIDEO_BATCH_MARKER, VIDEO_WARMUP_ACK_PAYLOAD, VIDEO_WARMUP_MARKER_HI,
    VIDEO_WARMUP_MARKER_LO, VIDEO_WARMUP_PAYLOAD, VP8_ASTP_PREFIX_LEN,
    WRTC_COLIBRI_CHANNEL_CAPACITY, WRTC_DEFAULT_FALLBACK_JVB_IP,
    WRTC_HANDSHAKE_PROCESS_TIMEOUT_SECS,
    WRTC_MIN_ASTP_VIDEO_FRAME_LEN, WRTC_MIN_IP_PACKET_LEN, WRTC_P2P_ICE_GATHER_POLL_ATTEMPTS,
    WRTC_P2P_ICE_GATHER_POLL_INTERVAL_MS, WRTC_SDP_RENEGOTIATE_TIMEOUT_SECS,
    WRTC_SERVER_RECONNECT_PAUSE_SECS, WRTC_SERVER_RETRY_DELAY_SECS, WRTC_WATCHDOG_TICK_SECS,
};
use anet_common::http_help::BrowserProfile;
use anet_common::icmp_probe::{clamp_tcp_mss_bytes, handle_in_tunnel_icmp_probe};
use anet_common::transport::{
    unwrap_packet_bytes, wrap_packet_padded, wrap_packet_slice, wrap_packet_slice_with_headroom,
};
use anet_common::wrtc::{
    batcher::{flush_wrtc_batcher, is_priority_ip_packet, unpack_batch, PacketBatcher},
    colibri::{
        client_tag_from_ip, compute_server_endpoint_suffix, generate_server_endpoint_id,
        sign_beacon, AdaptiveVideoPacer, ColibriMessage, ReceiverVideoConstraints,
        WsFallbackBulkLimiter, WrtcMessage,
        WrtcMode,
    },
    jingle::{filter_p2p_sdp_relay_only, JingleAction},
    peer::{create_p2p_channel, P2pSession, WrtcPeer},
    providers::{ProviderKind, WrtcProviderRegistry},
    stealth::generate_random_guest_name,
    xmpp::XmppSession,
    xmpp_xml::{parse_xmpp_stanzas, InboundXmpp},
};
use anyhow::{anyhow, Context, Result};
use base64::prelude::*;
use bytes::{BufMut, Bytes, BytesMut};
use dashmap::{DashMap, DashSet};
use ed25519_dalek::SigningKey;
use http::Uri;
use log::{info, trace, warn};
use rtc::peer_connection::sdp::RTCSessionDescription;
use std::collections::{HashSet, VecDeque};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::sync::{mpsc, Mutex as TokioMutex, Notify};
use tokio::task::{yield_now, AbortHandle};
use tokio::time::{interval, sleep, sleep_until, timeout, Instant, MissedTickBehavior};

const WRTC_DL_BULK_QUEUE_CAP: usize = 768;
const WRTC_DL_PRIO_QUEUE_CAP: usize = 1024;
const WRTC_DL_MAX_BURST_ITERS: usize = 64;

#[allow(clippy::too_many_arguments)]
async fn handle_wrtc_warmup_tick(
    client_modes_dl: &DashMap<String, String>,
    target_client_id: &str,
    client_video_ep_dl: &DashSet<String>,
    srv_mode: WrtcMode,
    peer_downlink: &WrtcPeer,
    client_dl_stalled_dl: &DashMap<u16, u64>,
    client_tag: u16,
    client_video_warmed_dl: &DashSet<u16>,
    client_last_video_rx_dl: &DashMap<u16, u64>,
    uplink_video_stalled: &mut bool,
    last_constraints_sent_ms: &mut u64,
    sender_advisory_refresh_attempts: &mut u8,
    last_bwe_report_bps: &mut u64,
    last_bwe_report_ms: &mut u64,
    c_info: &ClientTransportInfo,
) {
    let client_pref_mode = client_modes_dl
        .get(target_client_id)
        .map(|m| m.clone())
        .unwrap_or_else(|| "auto".to_string());
    let has_video = client_video_ep_dl.contains(target_client_id);
    if (srv_mode == WrtcMode::MediaVideo || srv_mode == WrtcMode::Auto)
        && matches!(client_pref_mode.as_str(), "media_video" | "auto")
        && has_video
    {
        let now_ms = peer_downlink.start_instant.elapsed().as_millis() as u64;
        let dl_stalled = client_dl_stalled_dl
            .get(&client_tag)
            .map(|t| now_ms.saturating_sub(*t) <= 8_000)
            .unwrap_or(false);
        let uplink_ever_warmed = client_video_warmed_dl.contains(&client_tag);
        let fwd_paused = peer_downlink.is_remote_video_forwarded(target_client_id) == Some(false);
        let uplink_rx_age_ms = client_last_video_rx_dl
            .get(&client_tag)
            .map(|t| now_ms.saturating_sub(*t));
        let uplink_rx_fresh = uplink_rx_age_ms
            .map(|age| age <= 1_200)
            .unwrap_or(false);
        let uplink_video_ok = uplink_ever_warmed
            && (!fwd_paused || uplink_rx_fresh)
            && uplink_rx_age_ms
                .map(|age| age <= 2_500)
                .unwrap_or(false);
        if uplink_ever_warmed {
            let next_ul_stalled = !uplink_video_ok;
            if next_ul_stalled != *uplink_video_stalled {
                *uplink_video_stalled = next_ul_stalled;
                if *uplink_video_stalled {
                    warn!(
                        "[WRTC Server] Uplink VP8 video stalled from client {} ({target_client_id}, age={uplink_rx_age_ms:?} ms) | {}",
                        c_info.assigned_ip,
                        peer_downlink.video_diag_summary()
                    );
                } else {
                    info!(
                        "[WRTC Server] Uplink VP8 video recovered from client {} ({target_client_id}) | {}",
                        c_info.assigned_ip,
                        peer_downlink.video_diag_summary()
                    );
                }
            }
        }
        let sender_h = peer_downlink.sender_video_height_limit();
        if sender_h >= 720 {
            *sender_advisory_refresh_attempts = 0;
        }
        // `sender_h == 0` означает реальную блокировку исходящего видео в JVB;
        // ненулевой лимит (например `maxHeight: 180`) носит рекомендательный характер
        // и не режет RTP-пропускную способность, поэтому для него делаем не более 2 одноразовых
        // попыток обновления без бесконечного 5-секундного спама и лишних force_next_keyframe().
        let sender_blocked = sender_h == 0;
        let need_advisory_refresh =
            sender_h > 0 && sender_h < 720 && *sender_advisory_refresh_attempts < 2;
        let is_warmed = !dl_stalled && uplink_video_ok;
        if !is_warmed || sender_blocked || need_advisory_refresh {
            if *last_constraints_sent_ms == 0
                || now_ms.saturating_sub(*last_constraints_sent_ms) >= 5_000
            {
                let video_eps: Vec<String> = client_video_ep_dl
                    .iter()
                    .map(|e| e.key().clone())
                    .collect();
                if !video_eps.is_empty() {
                    let constraints = ReceiverVideoConstraints::for_endpoints(
                        &video_eps,
                        peer_downlink.video_max_height,
                    );
                    let _ = peer_downlink.send_video_constraints(&constraints).await;
                }
                if sender_blocked || need_advisory_refresh {
                    let _ = peer_downlink
                        .send(ColibriMessage::video_constraints_refresh(
                            target_client_id.to_string(),
                        ))
                        .await;
                    if need_advisory_refresh {
                        *sender_advisory_refresh_attempts =
                            sender_advisory_refresh_attempts.saturating_add(1);
                    }
                    info!(
                        "[WRTC Server] JVB lowered sender video limit to {}p; requesting ReceiverVideoConstraints refresh from client {} ({target_client_id})",
                        sender_h,
                        c_info.assigned_ip
                    );
                }
                *last_constraints_sent_ms = now_ms.max(1);
            }
            if !is_warmed || sender_blocked {
                peer_downlink.force_next_keyframe();
            }
        }
        if peer_downlink.has_ws.load(Ordering::Relaxed)
            || peer_downlink.dc_is_open.load(Ordering::Relaxed)
        {
            if let Some(bps) = peer_downlink
                .jvb_estimated_dl_bps()
                .filter(|&b| b >= 500_000)
            {
                let min_interval_ok = *last_bwe_report_ms == 0
                    || now_ms.saturating_sub(*last_bwe_report_ms) >= 2_000;
                let changed_enough = *last_bwe_report_bps == 0
                    || bps.abs_diff(*last_bwe_report_bps).saturating_mul(100)
                        >= (*last_bwe_report_bps).max(1).saturating_mul(15);
                let periodic_refresh = now_ms.saturating_sub(*last_bwe_report_ms) >= 5_000;
                if min_interval_ok && (changed_enough || periodic_refresh) {
                    let _ = peer_downlink
                        .send(ColibriMessage::bwe_report(
                            target_client_id.to_string(),
                            bps,
                        ))
                        .await;
                    *last_bwe_report_bps = bps;
                    *last_bwe_report_ms = now_ms.max(1);
                }
            }
        }
        let probe_payload = if uplink_video_ok {
            &VIDEO_WARMUP_ACK_PAYLOAD
        } else {
            &VIDEO_WARMUP_PAYLOAD
        };
        let probe_count = if dl_stalled { 2 } else { 1 };
        for _ in 0..probe_count {
            let seq = c_info.sequence.fetch_add(1, Ordering::Relaxed);
            if let Ok(enc_buf) = wrap_packet_slice_with_headroom(
                &c_info.cipher,
                &c_info.nonce_prefix,
                seq,
                probe_payload,
                VP8_ASTP_PREFIX_LEN,
            ) {
                let _ = peer_downlink
                    .send_video_frame_preallocated(client_tag, enc_buf)
                    .await;
            }
        }
    }
}

fn endpoint_to_socket_addr(ep: &str) -> SocketAddr {
    let num = u32::from_str_radix(ep, 16).unwrap_or(0);
    SocketAddr::new(IpAddr::V4(Ipv4Addr::from(num)), 0)
}

fn extract_sdp_ice_ufrag(sdp: &str) -> Option<String> {
    for line in sdp.lines() {
        let trimmed = line.trim();
        if let Some(ufrag) = trimmed.strip_prefix("a=ice-ufrag:") {
            return Some(ufrag.trim().to_string());
        }
    }
    None
}

pub async fn run_wrtc_server(
    config: Arc<Config>,
    registry: Arc<ClientRegistry>,
    tun_tx: mpsc::Sender<Bytes>,
    auth_handler: ServerAuthHandler,
) -> Result<()> {
    let wrtc_room_url = config
        .server
        .wrtc_room_url
        .as_ref()
        .context("WRTC room URL is not configured")?;

    let parsed_url: Uri = wrtc_room_url.parse()?;
    let domain = parsed_url
        .host()
        .context("WRTC room URL has no host")?
        .to_string();
    let room_name = parsed_url.path().trim_start_matches('/').to_string();

    let signing_key_bytes: [u8; 32] = BASE64_STANDARD
        .decode(&config.crypto.server_signing_key)?
        .as_slice()
        .try_into()
        .map_err(|_| anyhow!("Invalid server_signing_key length (expected 32 bytes)"))?;

    let signing_key = SigningKey::from_bytes(&signing_key_bytes);
    let server_pub_key_b64 = BASE64_STANDARD.encode(signing_key.verifying_key().to_bytes());
    info!(
        "[WRTC Server] Server Public Key (must match client.toml server_pub_key): {server_pub_key_b64}"
    );

    let provider_kind = WrtcProviderRegistry::detect(&domain);
    info!(
        "[WRTC Server] Starting worker for {:?} room '{}' at domain '{}'...",
        provider_kind, room_name, domain
    );

    loop {
        anet_common::boring_tls::set_default_tls_config(config.stealth.to_tls_client_config());
        let browser_profile = BrowserProfile::with_tls_config(config.stealth.to_tls_client_config());
        let guest_name = generate_random_guest_name();

        let bootstrap = match WrtcProviderRegistry::bootstrap_room(
            &domain,
            &room_name,
            Some(&guest_name),
            &browser_profile,
            &config.wrtc,
        )
        .await
        {
            Ok(b) => b,
            Err(e) => {
                warn!(
                    "[WRTC Server] Conference room bootstrap failed: {e:#}. Retrying in {}s...",
                    WRTC_SERVER_RETRY_DELAY_SECS
                );
                sleep(Duration::from_secs(WRTC_SERVER_RETRY_DELAY_SECS)).await;
                continue;
            }
        };

        let ping_secs = config.server.wrtc_ping_interval_secs;
        let server_mode = config.server.wrtc_transport_mode();
        let use_desktop_video = matches!(server_mode, WrtcMode::MediaVideo | WrtcMode::Auto);
        let pub_key_bytes = signing_key.verifying_key().to_bytes();
        let deterministic_ep =
            generate_server_endpoint_id(&pub_key_bytes, &bootstrap.conference_id);
        let mut xmpp = match XmppSession::connect_from_bootstrap_ext(
            &bootstrap,
            Some(&guest_name),
            Some(deterministic_ep),
            &browser_profile,
            ping_secs,
            &config.wrtc,
            use_desktop_video,
        )
        .await
        {
            Ok(session) => session,
            Err(e) => {
                warn!(
                    "[WRTC Server] XMPP connection failed: {e}. Retrying in {}s...",
                    WRTC_SERVER_RETRY_DELAY_SECS
                );
                sleep(Duration::from_secs(WRTC_SERVER_RETRY_DELAY_SECS)).await;
                continue;
            }
        };

        let server_endpoint_id = xmpp.endpoint_id.clone();
        info!(
            "[WRTC Server] Joined room as deterministic server occupant: {}",
            server_endpoint_id
        );

        let fallback_ip_owned = if bootstrap.provider_kind == ProviderKind::StandardJitsi
            && config.server.wrtc_fallback_jvb_ip == WRTC_DEFAULT_FALLBACK_JVB_IP
        {
            xmpp.remote_ip
                .map(|ip| ip.to_string())
                .unwrap_or_else(|| config.server.wrtc_fallback_jvb_ip.clone())
        } else {
            config.server.wrtc_fallback_jvb_ip.clone()
        };
        let fallback_ip = fallback_ip_owned.as_str();
        let fallback_port = config.server.wrtc_fallback_jvb_port;

        if !bootstrap.pre_allocate_before_muc {
            let _ = xmpp.request_conference_allocation().await;
        }

        info!("[WRTC Server] Waiting for Jicofo session-initiate (client arrival)...");
        let mut parsed_session = None;
        let idle_rotation_secs = config.wrtc.server_idle_room_rotation_secs.max(60);
        let idle_rotation_dur = anet_common::wrtc::peer::jittered_duration(
            Duration::from_secs(idle_rotation_secs),
            config.wrtc.idle_room_rotation_jitter_percent,
        )
        .max(Duration::from_secs(60));
        let idle_deadline = Instant::now() + idle_rotation_dur;

        let my_srv_suffix = compute_server_endpoint_suffix(&pub_key_bytes, &bootstrap.conference_id);
        let conf_muc_prefix = format!("{}@muc.meet.jitsi/", bootstrap.conference_id);
        if xmpp
            .get_other_occupants()
            .iter()
            .any(|occ| occ != "focus" && occ != &xmpp.endpoint_id && !occ.ends_with(&my_srv_suffix))
        {
            info!(
                "[WRTC Server] Non-server occupants already present in room '{}'; requesting conference allocation...",
                bootstrap.conference_id
            );
            let _ = xmpp.request_conference_allocation().await;
        }
        loop {
            let now = Instant::now();
            if now >= idle_deadline {
                info!(
                    "[WRTC Server] No client joined for {}s; rotating server room session...",
                    idle_rotation_secs
                );
                break;
            }
            let wait_dur = Duration::from_secs(5).min(idle_deadline.saturating_duration_since(now));
            match timeout(wait_dur, xmpp.recv_stanza()).await {
                Ok(Some(stanza)) => {
                    let mut should_realloc = false;
                    for parsed in parse_xmpp_stanzas(&stanza, fallback_ip, fallback_port) {
                        match parsed {
                            InboundXmpp::Jingle(session) => {
                                parsed_session = Some(session);
                                break;
                            }
                            InboundXmpp::Presence {
                                from,
                                is_unavailable,
                                ..
                            } => {
                                if let Some(occ) = from.strip_prefix(&conf_muc_prefix) {
                                    if occ == "focus" && is_unavailable {
                                        info!(
                                            "[WRTC Server] Jicofo focus left room '{}' before session-initiate; re-requesting conference allocation...",
                                            bootstrap.conference_id
                                        );
                                        should_realloc = true;
                                    } else if occ != "focus"
                                        && occ != xmpp.endpoint_id
                                        && !occ.ends_with(&my_srv_suffix)
                                        && !is_unavailable
                                    {
                                        should_realloc = true;
                                    }
                                }
                            }
                            _ => {}
                        }
                    }
                    if parsed_session.is_some() {
                        break;
                    }
                    if should_realloc {
                        let _ = xmpp.request_conference_allocation().await;
                    }
                }
                Ok(None) => {
                    warn!(
                        "[WRTC Server] XMPP stream closed while waiting for session-initiate. Reconnecting in {}s...",
                        WRTC_SERVER_RECONNECT_PAUSE_SECS
                    );
                    break;
                }
                Err(_) => {
                    if xmpp.get_other_occupants().iter().any(|occ| {
                        occ != "focus" && occ != &xmpp.endpoint_id && !occ.ends_with(&my_srv_suffix)
                    }) {
                        let _ = xmpp.request_conference_allocation().await;
                    }
                }
            }
        }

        let Some(session) = parsed_session else {
            xmpp.leave_room().await;
            sleep(Duration::from_secs(WRTC_SERVER_RECONNECT_PAUSE_SECS)).await;
            continue;
        };

        if session.sources.len() > 50 || session.video_sources.len() > 50 {
            warn!(
                "[WRTC Server] Conference room '{}' contains {} audio / {} video Jingle sources in Jicofo (stale ghost endpoints). If WRTC VIDEO fails to warm up due to multi-bridge JVB split, switch to a fresh room URL.",
                bootstrap.conference_id,
                session.sources.len(),
                session.video_sources.len()
            );
        }

        let mut server_wrtc_cfg = config.wrtc.clone();
        server_wrtc_cfg.bwe_mode = config.server.effective_wrtc_bwe(&server_wrtc_cfg);
        info!(
            "[WRTC Server] WebRTC transport mode: {:?} (bwe={:?})",
            server_mode, server_wrtc_cfg.bwe_mode
        );
        let audio_keepalive_ms = config.server.wrtc_media_keepalive_interval_ms;
        let peer = match WrtcPeer::create(
            Some(&session),
            Some(&xmpp),
            fallback_ip,
            fallback_port,
            audio_keepalive_ms,
            server_mode,
            &server_wrtc_cfg,
        )
        .await
        {
            Ok(p) => p,
            Err(e) => {
                warn!(
                    "[WRTC Server] Failed to initialize WebRTC Peer: {e:#}. Retrying in {}s...",
                    WRTC_SERVER_RECONNECT_PAUSE_SECS
                );
                xmpp.leave_room().await;
                sleep(Duration::from_secs(WRTC_SERVER_RECONNECT_PAUSE_SECS)).await;
                continue;
            }
        };

        info!(
            "[WRTC Server] WebRTC Peer ICE configuration: {} | Local candidates: {:?}",
            peer.ice_tier_summary, peer.local_candidates_summary
        );
        info!("[WRTC Server] WebRTC connection active. Waiting for clients...");

        let shared_peer = Arc::new(peer);
        let active_clients: Arc<DashMap<String, Arc<ClientTransportInfo>>> =
            Arc::new(DashMap::new());
        let clients_by_tag: Arc<DashMap<u16, Arc<ClientTransportInfo>>> =
            Arc::new(DashMap::new());
        let p2p_clients: Arc<DashMap<String, Arc<P2pSession>>> =
            Arc::new(DashMap::new());
        let pending_p2p_candidates: Arc<DashMap<String, Vec<String>>> =
            Arc::new(DashMap::new());
        let last_p2p_offer_ufrag: Arc<DashMap<String, String>> =
            Arc::new(DashMap::new());
        let client_modes: Arc<DashMap<String, String>> =
            Arc::new(DashMap::new());
        let last_discover_nonces: Arc<DashMap<String, (String, Instant)>> =
            Arc::new(DashMap::new());
        let client_video_endpoints: Arc<DashSet<String>> =
            Arc::new(DashSet::new());
        let known_client_video_ssrcs: Arc<DashSet<u32>> =
            Arc::new(DashSet::new());
        let room_jingle_video_ssrcs: Arc<DashSet<u32>> =
            Arc::new(DashSet::new());
        for &v_ssrc in &session.video_sources {
            room_jingle_video_ssrcs.insert(v_ssrc);
        }
        let downlink_tasks_by_tag: Arc<DashMap<u16, (String, AbortHandle)>> =
            Arc::new(DashMap::new());
        let downlink_tasks_by_ep: Arc<DashMap<String, (String, AbortHandle)>> =
            Arc::new(DashMap::new());
        let handshake_locks: Arc<DashMap<String, Arc<TokioMutex<()>>>> =
            Arc::new(DashMap::new());

        let reg_clone = registry.clone();
        let auth_clone = auth_handler.clone();
        let tun_clone = tun_tx.clone();
        let clients_map = active_clients.clone();
        let srv_id = server_endpoint_id.clone();
        let padding_step = config.stealth.padding_spec();
        let min_tun_mtu_global = config.wrtc.min_tun_mtu.clamp(576, 1500);
        let wrtc_max_tun_mtu_global =
            (config.wrtc.max_video_batch_bytes.clamp(400, 1400) + 30) as u16;
        let server_tun_mtu_global = config
            .network
            .mtu
            .saturating_sub(config.wrtc.video_mtu_overhead)
            .min(wrtc_max_tun_mtu_global)
            .max(min_tun_mtu_global) as usize;
        let tcp_clamp_mtu = server_tun_mtu_global;

        // Воркер Uplink из Fake Video Track (VP8 over DTLS-SRTP / JVB)
        let peer_video_rx = shared_peer.clone();
        let clients_by_tag_rx = clients_by_tag.clone();
        let tun_clone_video = tun_clone.clone();
        let reg_clone_video = reg_clone.clone();

        let client_video_warmed_up: Arc<DashSet<u16>> = Arc::new(DashSet::new());
        let client_video_warmed_rx = client_video_warmed_up.clone();
        let client_last_video_rx_ms: Arc<DashMap<u16, u64>> = Arc::new(DashMap::new());
        let client_last_video_rx_rx = client_last_video_rx_ms.clone();
        let client_dl_video_stalled: Arc<DashMap<u16, u64>> = Arc::new(DashMap::new());
        let client_remote_bwe_bps: Arc<DashMap<u16, u64>> = Arc::new(DashMap::new());
        let video_uplink_task = tokio::spawn(async move {
            let mut last_tun_full_log: Option<tokio::time::Instant> = None;
            let mut tun_full_drops: u64 = 0;
            while let Some(first_frame) = peer_video_rx.recv_video_frame().await {
                let mut current_frame = Some(first_frame);
                let mut drained = 0usize;
                while let Some(raw_frame) = current_frame.take() {
                    if raw_frame.len() < WRTC_MIN_ASTP_VIDEO_FRAME_LEN {
                        // Слишком короткий для ASTP кадра (2B tag + 12B nonce + 20B IPv4 + 16B MAC)
                        current_frame = peer_video_rx.try_recv_video_frame();
                        continue;
                    }
                    let client_tag = u16::from_be_bytes([raw_frame[0], raw_frame[1]]);
                    let Some(client_info) = clients_by_tag_rx
                        .get(&client_tag)
                        .map(|entry| entry.value().clone())
                    else {
                        current_frame = peer_video_rx.try_recv_video_frame();
                        continue;
                    };

                    let raw_astp = raw_frame.slice(2..);
                    if let Ok(decrypted) = unwrap_packet_bytes(&client_info.cipher, raw_astp) {
                        let now_ms = peer_video_rx.start_instant.elapsed().as_millis() as u64;
                        client_last_video_rx_rx.insert(client_tag, now_ms);
                        if tun_clone_video.capacity() > 0 {
                            let now_epoch = SystemTime::now()
                                .duration_since(UNIX_EPOCH)
                                .unwrap_or_default()
                                .as_secs();
                            client_info.last_activity.store(now_epoch, Ordering::Relaxed);
                        }
                        let is_first_rx = client_video_warmed_rx.insert(client_tag);
                        let is_warmup_probe = decrypted.len() == VIDEO_WARMUP_PAYLOAD.len()
                            && decrypted.starts_with(&[
                                VIDEO_BATCH_MARKER,
                                VIDEO_WARMUP_MARKER_HI,
                                VIDEO_WARMUP_MARKER_LO,
                            ]);
                        if is_first_rx {
                            peer_video_rx.force_next_keyframe();
                            info!(
                                "[WRTC Server Video IN] First video frame decrypted from client {} (len: {} bytes, tag: 0x{:04X})",
                                client_info.assigned_ip,
                                decrypted.len(),
                                client_tag
                            );
                        }
                        if is_first_rx || is_warmup_probe {
                            let ack_count = if is_first_rx { 2 } else { 1 };
                            let mut ack_bufs = Vec::with_capacity(ack_count);
                            for _ in 0..ack_count {
                                let seq = client_info.sequence.fetch_add(1, Ordering::Relaxed);
                                if let Ok(enc_buf) = wrap_packet_slice_with_headroom(
                                    &client_info.cipher,
                                    &client_info.nonce_prefix,
                                    seq,
                                    &VIDEO_WARMUP_ACK_PAYLOAD,
                                    VP8_ASTP_PREFIX_LEN,
                                ) {
                                    ack_bufs.push(enc_buf);
                                }
                            }
                            if !ack_bufs.is_empty() {
                                let peer_ack = peer_video_rx.clone();
                                tokio::spawn(async move {
                                    for enc_buf in ack_bufs {
                                        let _ = peer_ack
                                            .send_video_frame_preallocated(client_tag, enc_buf)
                                            .await;
                                    }
                                });
                            }
                        }
                        if is_warmup_probe {
                            current_frame = peer_video_rx.try_recv_video_frame();
                            continue;
                        }
                        if decrypted.first() == Some(&VIDEO_BATCH_MARKER) {
                            for sub_pkt in unpack_batch(&decrypted[1..]) {
                                let pkt_len = sub_pkt.len();
                                if pkt_len >= WRTC_MIN_IP_PACKET_LEN {
                                    if let Some(reply) = handle_in_tunnel_icmp_probe(&sub_pkt) {
                                        if tun_clone_video.capacity() > 0 {
                                            let seq = client_info
                                                .sequence
                                                .fetch_add(1, Ordering::Relaxed);
                                            if let Ok(enc_buf) = wrap_packet_slice_with_headroom(
                                                &client_info.cipher,
                                                &client_info.nonce_prefix,
                                                seq,
                                                &reply,
                                                VP8_ASTP_PREFIX_LEN,
                                            ) {
                                                let peer_icmp = peer_video_rx.clone();
                                                tokio::spawn(async move {
                                                    let _ = peer_icmp
                                                        .send_video_frame_preallocated(client_tag, enc_buf)
                                                        .await;
                                                });
                                            }
                                        }
                                        continue;
                                    }
                                    let sub_pkt = clamp_tcp_mss_bytes(sub_pkt, tcp_clamp_mtu);
                                    match tun_clone_video.try_send(sub_pkt) {
                                        Ok(_) => {
                                            reg_clone_video.record_rx(
                                                client_info.as_ref(),
                                                pkt_len,
                                                "wrtc_video",
                                            );
                                        }
                                        Err(mpsc::error::TrySendError::Full(_)) => {
                                            tun_full_drops += 1;
                                            if last_tun_full_log
                                                .is_none_or(|t| t.elapsed() >= Duration::from_secs(5))
                                            {
                                                warn!(
                                                    "[WRTC Server Video IN] TUN uplink queue full for {}, tail-dropped {} packet(s)",
                                                    client_info.assigned_ip,
                                                    tun_full_drops
                                                );
                                                last_tun_full_log = Some(tokio::time::Instant::now());
                                                tun_full_drops = 0;
                                            }
                                        }
                                        Err(mpsc::error::TrySendError::Closed(_)) => {
                                            return;
                                        }
                                    }
                                }
                            }
                        } else if decrypted.len() >= WRTC_MIN_IP_PACKET_LEN {
                            if let Some(reply) = handle_in_tunnel_icmp_probe(&decrypted) {
                                if tun_clone_video.capacity() > 0 {
                                    let seq = client_info
                                        .sequence
                                        .fetch_add(1, Ordering::Relaxed);
                                    if let Ok(enc_buf) = wrap_packet_slice_with_headroom(
                                        &client_info.cipher,
                                        &client_info.nonce_prefix,
                                        seq,
                                        &reply,
                                        VP8_ASTP_PREFIX_LEN,
                                    ) {
                                        let peer_icmp = peer_video_rx.clone();
                                        tokio::spawn(async move {
                                            let _ = peer_icmp
                                                .send_video_frame_preallocated(client_tag, enc_buf)
                                                .await;
                                        });
                                    }
                                }
                            } else {
                                let packet_len = decrypted.len();
                                let clamped = clamp_tcp_mss_bytes(decrypted, tcp_clamp_mtu);
                                match tun_clone_video.try_send(clamped) {
                                    Ok(_) => {
                                        reg_clone_video.record_rx(
                                            client_info.as_ref(),
                                            packet_len,
                                            "wrtc_video",
                                        );
                                    }
                                    Err(mpsc::error::TrySendError::Full(_)) => {
                                        tun_full_drops += 1;
                                        if last_tun_full_log
                                            .is_none_or(|t| t.elapsed() >= Duration::from_secs(5))
                                        {
                                            warn!(
                                                "[WRTC Server Video IN] TUN uplink queue full for {}, tail-dropped {} packet(s)",
                                                client_info.assigned_ip,
                                                tun_full_drops
                                            );
                                            last_tun_full_log = Some(tokio::time::Instant::now());
                                            tun_full_drops = 0;
                                        }
                                    }
                                    Err(mpsc::error::TrySendError::Closed(_)) => {
                                        return;
                                    }
                                }
                            }
                        }
                    }
                    drained += 1;
                    if drained >= 256 {
                        yield_now().await;
                        break;
                    }
                    current_frame = peer_video_rx.try_recv_video_frame();
                }
            }
        });

        let mut health_watchdog = interval(Duration::from_secs(WRTC_WATCHDOG_TICK_SECS));
        health_watchdog.set_missed_tick_behavior(MissedTickBehavior::Delay);

        loop {
            let msg_opt = tokio::select! {
                res = shared_peer.recv() => res,
                stanza_opt = xmpp.recv_stanza() => {
                    let Some(stanza) = stanza_opt else {
                        warn!("[WRTC Server] XMPP signaling WebSocket closed. Re-establishing server session...");
                        break;
                    };
                    let mut self_removed = false;
                    for parsed in parse_xmpp_stanzas(&stanza, fallback_ip, fallback_port) {
                        match parsed {
                            InboundXmpp::Jingle(jingle) => {
                                match jingle.action_kind() {
                                    JingleAction::SessionTerminate => {
                                        info!(
                                            "[WRTC Server] Jicofo terminated Jingle session {} (reason: {:?}). Rotating server room session...",
                                            jingle.sid, jingle.reason
                                        );
                                        self_removed = true;
                                    }
                                    JingleAction::SourceAdd
                                    | JingleAction::DescriptionInfo
                                    | JingleAction::SessionInitiate => {
                                        let mut filtered_video_ssrcs = Vec::new();
                                        let mut any_video_updated = false;
                                        for (v_ssrc, owner) in &jingle.video_source_owners {
                                            if owner != &srv_id && !owner.ends_with(&my_srv_suffix) {
                                                known_client_video_ssrcs.insert(*v_ssrc);
                                                client_video_endpoints.insert(owner.clone());
                                            }
                                        }
                                        for v_ssrc in jingle.video_sources {
                                            let owned_by_server = jingle
                                                .video_source_owners
                                                .iter()
                                                .find(|(s, _)| *s == v_ssrc)
                                                .map(|(_, owner)| {
                                                    owner == &srv_id || owner.ends_with(&my_srv_suffix)
                                                })
                                                .unwrap_or(false);
                                            if owned_by_server {
                                                continue;
                                            }
                                            if room_jingle_video_ssrcs.insert(v_ssrc) {
                                                info!(
                                                    "[WRTC Server] Jingle stanza ({}) announced remote video SSRC: {v_ssrc}",
                                                    jingle.action
                                                );
                                                filtered_video_ssrcs.push(v_ssrc);
                                                any_video_updated = true;
                                            }
                                        }
                                        let video_eps_opt = if any_video_updated || !client_video_endpoints.is_empty() {
                                            let video_eps: Vec<String> = client_video_endpoints
                                                .iter()
                                                .map(|e| e.key().clone())
                                                .collect();
                                            if video_eps.is_empty() {
                                                None
                                            } else {
                                                Some(video_eps)
                                            }
                                        } else {
                                            None
                                        };
                                        if !jingle.sources.is_empty()
                                            || !filtered_video_ssrcs.is_empty()
                                            || video_eps_opt.is_some()
                                        {
                                            let peer_j = shared_peer.clone();
                                            let sources_j = jingle.sources;
                                            let rtx_j = jingle.rtx_pairs;
                                            tokio::spawn(async move {
                                                if !sources_j.is_empty() || !filtered_video_ssrcs.is_empty() {
                                                    let _ = timeout(
                                                        Duration::from_secs(WRTC_SDP_RENEGOTIATE_TIMEOUT_SECS),
                                                        peer_j.add_remote_ssrcs_with_rtx(
                                                            &sources_j,
                                                            &filtered_video_ssrcs,
                                                            &rtx_j,
                                                        ),
                                                    )
                                                    .await;
                                                }
                                                if let Some(video_eps) = video_eps_opt {
                                                    let constraints = ReceiverVideoConstraints::for_endpoints(
                                                        &video_eps,
                                                        peer_j.video_max_height,
                                                    );
                                                    let _ = peer_j.send_video_constraints(&constraints).await;
                                                    peer_j.force_next_keyframe();
                                                }
                                            });
                                        }
                                    }
                                    JingleAction::SourceRemove => {
                                        let mut removed_any = false;
                                        for v_ssrc in &jingle.video_sources {
                                            room_jingle_video_ssrcs.remove(v_ssrc);
                                            if known_client_video_ssrcs.remove(v_ssrc).is_some() {
                                                removed_any = true;
                                            }
                                        }
                                        for (_, owner) in &jingle.video_source_owners {
                                            if owner != &srv_id
                                                && !owner.ends_with(&my_srv_suffix)
                                                && client_video_endpoints.remove(owner).is_some()
                                            {
                                                removed_any = true;
                                            }
                                        }
                                        if removed_any {
                                            let video_eps: Vec<String> = client_video_endpoints
                                                .iter()
                                                .map(|e| e.key().clone())
                                                .collect();
                                            let constraints = ReceiverVideoConstraints::for_endpoints(
                                                &video_eps,
                                                shared_peer.video_max_height,
                                            );
                                            let peer_j = shared_peer.clone();
                                            tokio::spawn(async move {
                                                let _ = peer_j.send_video_constraints(&constraints).await;
                                            });
                                        }
                                    }
                                    _ => {}
                                }
                            }
                            InboundXmpp::JingleAck {
                                id: ack_id,
                                ..
                            } => {
                                info!("[WRTC Server] Jicofo acknowledged Jingle IQ {ack_id}");
                                let needs_warmup = clients_map.is_empty()
                                    || clients_map.iter().any(|entry| {
                                        let c_tag = client_tag_from_ip(&entry.value().assigned_ip);
                                        !client_video_warmed_up.contains(&c_tag)
                                    });
                                if needs_warmup {
                                    let video_eps: Vec<String> = client_video_endpoints
                                        .iter()
                                        .map(|e| e.key().clone())
                                        .collect();
                                    if !video_eps.is_empty() {
                                        let constraints = ReceiverVideoConstraints::for_endpoints(
                                            &video_eps,
                                            shared_peer.video_max_height,
                                        );
                                        let peer_j = shared_peer.clone();
                                        tokio::spawn(async move {
                                            let _ = peer_j.send_video_constraints(&constraints).await;
                                            peer_j.force_next_keyframe();
                                        });
                                    }
                                }
                            }
                            InboundXmpp::ExtdiscoServices(fresh_ice) => {
                                let peer_rot = shared_peer.clone();
                                let p2p_list: Vec<Arc<P2pSession>> = p2p_clients
                                    .iter()
                                    .map(|e| e.value().clone())
                                    .collect();
                                tokio::spawn(async move {
                                    peer_rot.rotate_turn_credentials(&fresh_ice).await;
                                    for p2p in p2p_list {
                                        p2p.rotate_turn_credentials(&fresh_ice).await;
                                    }
                                });
                            }
                            InboundXmpp::Presence { from, is_unavailable: true, .. } => {
                                if let Some(occupant_id) = from.split('/').nth(1) {
                                    if occupant_id == srv_id {
                                        warn!("[WRTC Server] Server occupant {srv_id} was removed from MUC room. Re-establishing server session...");
                                        self_removed = true;
                                    } else if occupant_id != "focus" {
                                        client_modes.remove(occupant_id);
                                        last_discover_nonces.remove(occupant_id);
                                        pending_p2p_candidates.remove(occupant_id);
                                        last_p2p_offer_ufrag.remove(occupant_id);
                                        handshake_locks.remove(occupant_id);
                                        let removed_video_ep = client_video_endpoints.remove(occupant_id).is_some();
                                        let removed_p2p = p2p_clients.remove(occupant_id).map(|(_, p)| p);
                                        let video_eps_opt = if removed_video_ep {
                                            Some(
                                                client_video_endpoints
                                                    .iter()
                                                    .map(|e| e.key().clone())
                                                    .collect::<Vec<String>>(),
                                            )
                                        } else {
                                            None
                                        };
                                        if let Some((_, (_, h))) = downlink_tasks_by_ep.remove(occupant_id) {
                                            h.abort();
                                        }
                                        let removed_client = if let Some((_, dead_client)) = clients_map.remove(occupant_id) {
                                            info!(
                                                "[WRTC Server] Occupant {occupant_id} left MUC room. Removing session {} (IP: {}) immediately.",
                                                dead_client.session_id, dead_client.assigned_ip
                                            );
                                            let old_tag = client_tag_from_ip(&dead_client.assigned_ip);
                                            if let Some((_, (_, h))) = downlink_tasks_by_tag.remove(&old_tag) {
                                                h.abort();
                                            }
                                            clients_by_tag.remove(&old_tag);
                                            client_video_warmed_up.remove(&old_tag);
                                            client_last_video_rx_ms.remove(&old_tag);
                                            client_dl_video_stalled.remove(&old_tag);
                                            client_remote_bwe_bps.remove(&old_tag);
                                            Some(dead_client)
                                        } else {
                                            None
                                        };
                                        if removed_p2p.is_some()
                                            || video_eps_opt.is_some()
                                            || removed_client.is_some()
                                        {
                                            let peer_p = shared_peer.clone();
                                            let reg_p = reg_clone.clone();
                                            tokio::spawn(async move {
                                                if let Some(old_p2p) = removed_p2p {
                                                    old_p2p.close().await;
                                                }
                                                if let Some(video_eps) = video_eps_opt {
                                                    let constraints = ReceiverVideoConstraints::for_endpoints(
                                                        &video_eps,
                                                        peer_p.video_max_height,
                                                    );
                                                    let _ = peer_p.send_video_constraints(&constraints).await;
                                                }
                                                if let Some(dead_client) = removed_client {
                                                    reg_p.remove_client(&dead_client).await;
                                                }
                                            });
                                        }
                                    }
                                }
                            }
                            _ => {}
                        }
                    }
                    if self_removed {
                        break;
                    }
                    continue;
                }
                _ = shared_peer.failed_notify.notified() => {
                    warn!("[WRTC Server] WebRTC PeerConnection failed/closed by JVB. Re-establishing server session...");
                    break;
                }
                _ = health_watchdog.tick() => {
                    let any_p2p_ready = p2p_clients.iter().any(|entry| entry.value().is_ready());
                    shared_peer.set_p2p_alive(any_p2p_ready);
                    if let Some(reason) = shared_peer.check_dead_reason() {
                        warn!("[WRTC Server] Watchdog detected dead session ({reason}). Re-establishing server session...");
                        break;
                    }
                    continue;
                }
            };

            let Some(msg) = msg_opt else {
                warn!("[WRTC Server] Connection closed (room expired or connection reset).");
                break;
            };

            let from_endpoint = msg.from.clone().unwrap_or_default();
            if from_endpoint.is_empty() || from_endpoint == srv_id {
                continue;
            }

            match msg.msg_payload {
                WrtcMessage::Discover { client_nonce, video_ssrc, mode } => {
                    let is_dup_discover = last_discover_nonces
                        .get(&from_endpoint)
                        .map(|entry| {
                            entry.value().0 == client_nonce
                                && entry.value().1.elapsed() < Duration::from_millis(1500)
                        })
                        .unwrap_or(false);
                    let mut video_reg_task: Option<(u32, Vec<String>)> = None;
                    let mut should_force_keyframe = false;
                    if is_dup_discover {
                        trace!(
                            "[WRTC Server] Ignoring duplicate anet_discover from client {from_endpoint} (nonce: {client_nonce}); re-answering beacon only"
                        );
                    } else {
                        last_discover_nonces.insert(
                            from_endpoint.clone(),
                            (client_nonce.clone(), Instant::now()),
                        );
                        let pref_mode = mode.unwrap_or_else(|| {
                            if video_ssrc.is_some() {
                                "media_video".to_string()
                            } else {
                                "ws".to_string()
                            }
                        });
                        info!(
                            "[WRTC Server] Received anet_discover from client {from_endpoint} (nonce: {client_nonce}, mode: {pref_mode}, video_ssrc: {video_ssrc:?})! Answering beacon..."
                        );
                        client_modes.insert(from_endpoint.clone(), pref_mode.clone());

                        if let Some(c_v_ssrc) = video_ssrc {
                            if matches!(pref_mode.as_str(), "media_video" | "auto") {
                                known_client_video_ssrcs.insert(c_v_ssrc);
                                let already_in_jingle = room_jingle_video_ssrcs.contains(&c_v_ssrc);
                                info!(
                                    "[WRTC Server] Registered client video SSRC: {c_v_ssrc} for {from_endpoint} (already_in_jingle={already_in_jingle})"
                                );
                                client_video_endpoints.insert(from_endpoint.clone());
                                let video_eps: Vec<String> = client_video_endpoints
                                    .iter()
                                    .map(|e| e.key().clone())
                                    .collect();
                                video_reg_task = Some((c_v_ssrc, video_eps));
                            }
                        }
                        should_force_keyframe = true;
                    }
                    let signature = sign_beacon(&signing_key_bytes, &client_nonce, &srv_id);
                    let beacon_msg = ColibriMessage::beacon(
                        from_endpoint.clone(),
                        srv_id.clone(),
                        client_nonce,
                        signature,
                        Some(shared_peer.video_ssrc),
                    );
                    let peer_disc = shared_peer.clone();
                    tokio::spawn(async move {
                        if let Some((c_v_ssrc, video_eps)) = video_reg_task {
                            let _ = timeout(
                                Duration::from_secs(WRTC_SDP_RENEGOTIATE_TIMEOUT_SECS),
                                peer_disc.add_remote_video_ssrc(c_v_ssrc),
                            )
                            .await;
                            let constraints = ReceiverVideoConstraints::for_endpoints(
                                &video_eps,
                                peer_disc.video_max_height,
                            );
                            let _ = peer_disc.send_video_constraints(&constraints).await;
                        }
                        if should_force_keyframe {
                            peer_disc.force_next_keyframe();
                        }
                        let _ = peer_disc.send(beacon_msg).await;
                    });
                }
                WrtcMessage::Ping => {
                    if let Some(client_info) = clients_map.get(&from_endpoint) {
                        // Отвечаем pong только если сессия клиента реально активна в реестре.
                        // Если сессия была выселена таймером неактивности или удалена,
                        // не шлем pong, чтобы клиент своевременно распознал обрыв и выполнил чистый реконнект.
                        if reg_clone.is_session_active(&client_info.session_id) {
                            client_info.last_activity.store(
                                SystemTime::now()
                                    .duration_since(UNIX_EPOCH)
                                    .unwrap_or_default()
                                    .as_secs(),
                                Ordering::Relaxed,
                            );
                            let pong_msg = ColibriMessage::pong(from_endpoint.clone());
                            let peer_pong = shared_peer.clone();
                            tokio::spawn(async move {
                                let _ = peer_pong.send(pong_msg).await;
                            });
                        } else {
                            warn!(
                                "[WRTC Server] Ping from {from_endpoint} dropped: session {} already evicted",
                                client_info.session_id
                            );
                        }
                    }
                }
                WrtcMessage::Pong => {
                    // Pongs от клиентов можно игнорировать
                }
                WrtcMessage::VideoRxStall { stalled } => {
                    if let Some(client_info) = clients_map.get(&from_endpoint) {
                        if reg_clone.is_session_active(&client_info.session_id) {
                            let c_tag = client_tag_from_ip(&client_info.assigned_ip);
                            if stalled {
                                let now_ms =
                                    shared_peer.start_instant.elapsed().as_millis() as u64;
                                if !client_dl_video_stalled.contains_key(&c_tag) {
                                    warn!(
                                        "[WRTC Server] Client {} ({from_endpoint}) reported downlink VP8 stall; falling back downlink to Colibri-WS/DC | {}",
                                        client_info.assigned_ip,
                                        shared_peer.video_diag_summary()
                                    );
                                }
                                client_dl_video_stalled.insert(c_tag, now_ms);
                            } else {
                                if client_dl_video_stalled.remove(&c_tag).is_some() {
                                    info!(
                                        "[WRTC Server] Client {} ({from_endpoint}) cleared downlink VP8 stall | {}",
                                        client_info.assigned_ip,
                                        shared_peer.video_diag_summary()
                                    );
                                }
                                shared_peer.force_next_keyframe();
                            }
                        }
                    }
                }
                WrtcMessage::VideoConstraintsRefresh => {
                    if let Some(client_info) = clients_map.get(&from_endpoint) {
                        if reg_clone.is_session_active(&client_info.session_id) {
                            let video_eps: Vec<String> = client_video_endpoints
                                .iter()
                                .map(|e| e.key().clone())
                                .collect();
                            if !video_eps.is_empty() {
                                let constraints = ReceiverVideoConstraints::for_endpoints(
                                    &video_eps,
                                    shared_peer.video_max_height,
                                );
                                let peer_ref = shared_peer.clone();
                                let client_ip = client_info.assigned_ip.clone();
                                tokio::spawn(async move {
                                    let _ = peer_ref.send_video_constraints(&constraints).await;
                                    peer_ref.force_next_keyframe();
                                    info!(
                                        "[WRTC Server] Re-asserted ReceiverVideoConstraints ({}p) on client {} refresh request",
                                        peer_ref.video_max_height,
                                        client_ip
                                    );
                                });
                            }
                        }
                    }
                }
                WrtcMessage::BweReport { estimated_dl_bps } => {
                    if estimated_dl_bps >= 500_000 {
                        if let Some(client_info) = clients_map.get(&from_endpoint) {
                            if reg_clone.is_session_active(&client_info.session_id) {
                                let c_tag = client_tag_from_ip(&client_info.assigned_ip);
                                client_remote_bwe_bps.insert(c_tag, estimated_dl_bps);
                            }
                        }
                    }
                }
                WrtcMessage::Astp { data } => {
                    match BASE64_STANDARD.decode(&data) {
                        Ok(raw_bytes) => {
                            let mut client_found = false;
                            if let Some(client_info) = clients_map.get(&from_endpoint) {
                                if reg_clone.get_by_session(&client_info.session_id).is_some() {
                                    client_found = true;
                                    match unwrap_packet_bytes(
                                        &client_info.cipher,
                                        Bytes::from(raw_bytes.clone()),
                                    ) {
                                        Ok(packet) => {
                                            if packet.first() == Some(&VIDEO_BATCH_MARKER) {
                                                let inner_pkts = unpack_batch(&packet[1..]);
                                                for pkt in inner_pkts {
                                                    if pkt.len() < WRTC_MIN_IP_PACKET_LEN {
                                                        continue;
                                                    }
                                                    if let Some(reply) =
                                                        handle_in_tunnel_icmp_probe(&pkt)
                                                    {
                                                        let seq = client_info
                                                            .sequence
                                                            .fetch_add(1, Ordering::Relaxed);
                                                        if let Ok(enc_reply) = wrap_packet_slice(
                                                            &client_info.cipher,
                                                            &client_info.nonce_prefix,
                                                            seq,
                                                            &reply,
                                                            0,
                                                        ) {
                                                            let b64 = BASE64_STANDARD.encode(&enc_reply);
                                                            let msg = ColibriMessage::astp(
                                                                from_endpoint.clone(),
                                                                b64,
                                                            );
                                                            let peer_icmp = shared_peer.clone();
                                                            tokio::spawn(async move {
                                                                let _ = peer_icmp.send(msg).await;
                                                            });
                                                        }
                                                    } else {
                                                        let packet_len = pkt.len();
                                                        let clamped = clamp_tcp_mss_bytes(
                                                            pkt,
                                                            tcp_clamp_mtu,
                                                        );
                                                        if tun_clone.try_send(clamped).is_ok() {
                                                            reg_clone.record_rx(&client_info, packet_len, "wrtc");
                                                        }
                                                    }
                                                }
                                            } else if let Some(reply) =
                                                handle_in_tunnel_icmp_probe(&packet)
                                            {
                                                let seq = client_info
                                                    .sequence
                                                    .fetch_add(1, Ordering::Relaxed);
                                                if let Ok(enc_reply) = wrap_packet_slice(
                                                    &client_info.cipher,
                                                    &client_info.nonce_prefix,
                                                    seq,
                                                    &reply,
                                                    0,
                                                ) {
                                                    let b64 = BASE64_STANDARD.encode(&enc_reply);
                                                    let msg = ColibriMessage::astp(
                                                        from_endpoint.clone(),
                                                        b64,
                                                    );
                                                    let peer_icmp = shared_peer.clone();
                                                    tokio::spawn(async move {
                                                        let _ = peer_icmp.send(msg).await;
                                                    });
                                                }
                                            } else {
                                                let packet_len = packet.len();
                                                let clamped = clamp_tcp_mss_bytes(
                                                    packet,
                                                    tcp_clamp_mtu,
                                                );
                                                match tun_clone.try_send(clamped) {
                                                    Ok(_) => {
                                                        reg_clone.record_rx(&client_info, packet_len, "wrtc");
                                                    }
                                                    Err(e) => {
                                                        warn!("[WRTC Server] TUN queue error for {}: {e}", client_info.assigned_ip);
                                                    }
                                                }
                                            }
                                        }
                                        Err(e) => {
                                            warn!("[WRTC Server] Decrypt packet failed for {from_endpoint}: {e}");
                                            client_found = false;
                                        }
                                    }
                                } else {
                                    drop(client_info);
                                    clients_map.remove(&from_endpoint);
                                }
                            }

                            if !client_found {
                                let ep_hs = from_endpoint.clone();
                                let ep_lock = handshake_locks
                                    .entry(ep_hs.clone())
                                    .or_insert_with(|| Arc::new(TokioMutex::new(())))
                                    .value()
                                    .clone();
                                let auth_hs = auth_clone.clone();
                                let reg_hs = reg_clone.clone();
                                let tun_hs = tun_clone.clone();
                                let peer_hs = shared_peer.clone();
                                let clients_map_hs = clients_map.clone();
                                let clients_by_tag_hs = clients_by_tag.clone();
                                let downlink_tasks_by_tag_hs = downlink_tasks_by_tag.clone();
                                let downlink_tasks_by_ep_hs = downlink_tasks_by_ep.clone();
                                let client_video_warmed_hs = client_video_warmed_up.clone();
                                let client_last_video_rx_hs = client_last_video_rx_ms.clone();
                                let client_dl_stalled_hs = client_dl_video_stalled.clone();
                                let client_remote_bwe_hs = client_remote_bwe_bps.clone();
                                let p2p_clients_hs = p2p_clients.clone();
                                let pending_p2p_hs = pending_p2p_candidates.clone();
                                let last_ufrag_hs = last_p2p_offer_ufrag.clone();
                                let client_modes_hs = client_modes.clone();
                                let client_video_ep_hs = client_video_endpoints.clone();
                                let cfg_hs = config.clone();
                                let padding_step_hs = padding_step;

                                tokio::spawn(async move {
                                    let _hs_guard = ep_lock.lock().await;

                                    if let Some(existing) = clients_map_hs.get(&ep_hs) {
                                        if reg_hs.get_by_session(&existing.session_id).is_some() {
                                            if let Ok(packet) = unwrap_packet_bytes(
                                                &existing.cipher,
                                                Bytes::from(raw_bytes.clone()),
                                            ) {
                                                if packet.first() == Some(&VIDEO_BATCH_MARKER) {
                                                    for pkt in unpack_batch(&packet[1..]) {
                                                        if pkt.len() < WRTC_MIN_IP_PACKET_LEN {
                                                            continue;
                                                        }
                                                        if let Some(reply) = handle_in_tunnel_icmp_probe(&pkt) {
                                                            let seq = existing.sequence.fetch_add(1, Ordering::Relaxed);
                                                            if let Ok(enc_reply) = wrap_packet_slice(
                                                                &existing.cipher,
                                                                &existing.nonce_prefix,
                                                                seq,
                                                                &reply,
                                                                0,
                                                            ) {
                                                                let b64 = BASE64_STANDARD.encode(&enc_reply);
                                                                let msg = ColibriMessage::astp(ep_hs.clone(), b64);
                                                                let _ = peer_hs.send(msg).await;
                                                            }
                                                        } else {
                                                            let packet_len = pkt.len();
                                                            let clamped = clamp_tcp_mss_bytes(pkt, tcp_clamp_mtu);
                                                            if tun_hs.try_send(clamped).is_ok() {
                                                                reg_hs.record_rx(&existing, packet_len, "wrtc");
                                                            }
                                                        }
                                                    }
                                                } else if let Some(reply) = handle_in_tunnel_icmp_probe(&packet) {
                                                    let seq = existing.sequence.fetch_add(1, Ordering::Relaxed);
                                                    if let Ok(enc_reply) = wrap_packet_slice(
                                                        &existing.cipher,
                                                        &existing.nonce_prefix,
                                                        seq,
                                                        &reply,
                                                        0,
                                                    ) {
                                                        let b64 = BASE64_STANDARD.encode(&enc_reply);
                                                        let msg = ColibriMessage::astp(ep_hs.clone(), b64);
                                                        let _ = peer_hs.send(msg).await;
                                                    }
                                                } else if packet.len() >= WRTC_MIN_IP_PACKET_LEN {
                                                    let packet_len = packet.len();
                                                    let clamped = clamp_tcp_mss_bytes(packet, tcp_clamp_mtu);
                                                    if tun_hs.try_send(clamped).is_ok() {
                                                        reg_hs.record_rx(&existing, packet_len, "wrtc");
                                                    }
                                                }
                                                return;
                                            }
                                        }
                                    }

                                    let client_addr = endpoint_to_socket_addr(&ep_hs);
                                    let hs_res = timeout(
                                        Duration::from_secs(WRTC_HANDSHAKE_PROCESS_TIMEOUT_SECS),
                                        auth_hs.process_handshake_packet(Bytes::from(raw_bytes), client_addr, "wrtc"),
                                    )
                                    .await;
                                    match hs_res {
                                        Ok(Ok((response, result))) => {
                                            // 1. Сначала финализируем и регистрируем клиента, чтобы быть готовыми к приему трафика
                                            if let Some((client_info, _)) = result {
                                                let assigned_ip = client_info.assigned_ip.clone();
                                                info!(
                                                    "[WRTC Server] Client {ep_hs} authenticated! Assigned IP: {assigned_ip}"
                                                );

                                                // 1. Если этот же MUC occupant (ep_hs) переаутентифицировался, очищаем его старую сессию
                                                if let Some((_, (_, h))) = downlink_tasks_by_ep_hs.remove(&ep_hs) {
                                                    h.abort();
                                                }
                                                if let Some((_, old_ep_client)) = clients_map_hs.remove(&ep_hs) {
                                                    if old_ep_client.session_id != client_info.session_id {
                                                        let old_tag = client_tag_from_ip(&old_ep_client.assigned_ip);
                                                        if let Some((_, (_, h))) = downlink_tasks_by_tag_hs.remove(&old_tag) {
                                                            h.abort();
                                                        }
                                                        clients_by_tag_hs.remove(&old_tag);
                                                        client_video_warmed_hs.remove(&old_tag);
                                                        client_last_video_rx_hs.remove(&old_tag);
                                                        client_dl_stalled_hs.remove(&old_tag);
                                                        client_remote_bwe_hs.remove(&old_tag);
                                                        reg_hs.remove_client(&old_ep_client).await;
                                                    }
                                                }

                                                // 2. Очищаем из локальных таблиц WRTC мёртвые сессии этого fingerprint,
                                                // которые уже были удалены из ClientRegistry (например, по таймауту неактивности в Phase 1),
                                                // не затрагивая живые параллельные сессии.
                                                let stale_eps: Vec<(String, Arc<ClientTransportInfo>)> = clients_map_hs
                                                    .iter()
                                                    .filter(|entry| {
                                                        entry.value().fingerprint == client_info.fingerprint
                                                            && entry.value().session_id != client_info.session_id
                                                            && !reg_hs.is_session_active(&entry.value().session_id)
                                                    })
                                                    .map(|entry| (entry.key().clone(), entry.value().clone()))
                                                    .collect();
                                                for (ep, stale) in stale_eps {
                                                    let old_tag = client_tag_from_ip(&stale.assigned_ip);
                                                    if let Some((_, (_, h))) = downlink_tasks_by_tag_hs.remove(&old_tag) {
                                                        h.abort();
                                                    }
                                                    if let Some((_, (_, h))) = downlink_tasks_by_ep_hs.remove(&ep) {
                                                        h.abort();
                                                    }
                                                    clients_by_tag_hs.remove(&old_tag);
                                                    client_video_warmed_hs.remove(&old_tag);
                                                    client_last_video_rx_hs.remove(&old_tag);
                                                    client_dl_stalled_hs.remove(&old_tag);
                                                    client_remote_bwe_hs.remove(&old_tag);
                                                    clients_map_hs.remove(&ep);
                                                    pending_p2p_hs.remove(&ep);
                                                    last_ufrag_hs.remove(&ep);
                                                    if let Some((_, old_p2p)) = p2p_clients_hs.remove(&ep) {
                                                        old_p2p.close().await;
                                                    }
                                                }

                                                let client_tag = client_tag_from_ip(&assigned_ip);
                                                if let Some((_, (_, old_h))) = downlink_tasks_by_tag_hs.remove(&client_tag) {
                                                    old_h.abort();
                                                }
                                                client_video_warmed_hs.remove(&client_tag);
                                                client_last_video_rx_hs.remove(&client_tag);
                                                client_dl_stalled_hs.remove(&client_tag);
                                                client_remote_bwe_hs.remove(&client_tag);
                                                clients_by_tag_hs.insert(client_tag, client_info.clone());
                                                peer_hs.force_next_keyframe();

                                                let (tx_router, mut rx_router) =
                                                    mpsc::channel::<Bytes>(WRTC_COLIBRI_CHANNEL_CAPACITY);
                                                reg_hs.finalize_client(&assigned_ip, tx_router);
                                                clients_map_hs
                                                    .insert(ep_hs.clone(), client_info.clone());

                                                let target_client_id = ep_hs.clone();
                                                let c_info = client_info.clone();
                                                let session_id_dl = client_info.session_id.clone();
                                                let peer_downlink = peer_hs.clone();
                                                let p2p_clients_dl = p2p_clients_hs.clone();
                                                let srv_mode = server_mode;
                                                let client_modes_dl = client_modes_hs.clone();
                                                let client_video_ep_dl = client_video_ep_hs.clone();
                                                let client_video_warmed_dl = client_video_warmed_hs.clone();
                                                let client_last_video_rx_dl = client_last_video_rx_hs.clone();
                                                let client_dl_stalled_dl = client_dl_stalled_hs.clone();
                                                let client_remote_bwe_dl = client_remote_bwe_hs.clone();
                                                let clients_map_dl = clients_map_hs.clone();
                                                let clients_by_tag_dl = clients_by_tag_hs.clone();
                                                let downlink_tasks_ep_dl = downlink_tasks_by_ep_hs.clone();
                                                let downlink_tasks_tag_dl = downlink_tasks_by_tag_hs.clone();
                                                let min_tun_mtu = cfg_hs.wrtc.min_tun_mtu.clamp(576, 1500);
                                                let cfg_max_video_batch_bytes = cfg_hs.wrtc.max_video_batch_bytes.clamp(400, 1400);
                                                let video_batch_max_packets = cfg_hs.wrtc.video_batch_max_packets.clamp(1, 64);
                                                let ws_batcher_max_bytes = cfg_hs.wrtc.ws_batcher_max_bytes.clamp(512, 65536);
                                                let ws_batcher_max_delay_ms = cfg_hs.wrtc.ws_batcher_max_delay_ms.clamp(1, 50);
                                                let video_tun_mtu = cfg_hs
                                                    .network
                                                    .mtu
                                                    .saturating_sub(cfg_hs.wrtc.video_mtu_overhead)
                                                    .min((cfg_max_video_batch_bytes + 30) as u16)
                                                    .max(min_tun_mtu)
                                                    as usize;
                                                let ws_tun_mtu = (cfg_hs.network.mtu as usize).max(min_tun_mtu as usize);
                                                let max_single_video_pkt_bytes = video_tun_mtu;
                                                let max_video_batch_bytes = video_tun_mtu
                                                    .saturating_sub(30)
                                                    .min(cfg_max_video_batch_bytes);
                                                let downlink_pacing_ns_per_byte =
                                                    cfg_hs.wrtc.downlink_pacing_ns_per_byte;
                                                let dl_pacing_mode = cfg_hs.wrtc.pacing_mode;
                                                let dl_pacing_horizon =
                                                    Duration::from_nanos(cfg_hs.wrtc.pacing_horizon_ns);

                                                let downlink_handle = tokio::spawn(async move {
                                                    let mut batcher = PacketBatcher::new(
                                                        ws_batcher_max_bytes,
                                                        ws_batcher_max_delay_ms,
                                                    );
                                                    let mut batch_interval = interval(
                                                        Duration::from_millis(ws_batcher_max_delay_ms),
                                                    );
                                                    batch_interval.set_missed_tick_behavior(MissedTickBehavior::Skip);
                                                    let mut warmup_probe_interval = interval(
                                                        Duration::from_secs(1),
                                                    );
                                                    warmup_probe_interval.set_missed_tick_behavior(MissedTickBehavior::Delay);
                                                    let mut batch_buf = BytesMut::with_capacity(MAX_PACKET_SIZE);
                                                    let mut prio_q: VecDeque<Bytes> = VecDeque::with_capacity(128);
                                                    let mut bulk_q: VecDeque<Bytes> = VecDeque::with_capacity(WRTC_DL_BULK_QUEUE_CAP);
                                                    let mut dl_pacer = AdaptiveVideoPacer::with_mode(downlink_pacing_ns_per_byte, dl_pacing_mode);
                                                    let mut dl_pacing_next_at = Instant::now();
                                                    let mut ws_stall_bulk_limiter = WsFallbackBulkLimiter::new(
                                                        4_000,
                                                        Duration::from_millis(12),
                                                    );
                                                    let mut uplink_video_stalled = false;
                                                    let mut last_constraints_sent_ms = 0u64;
                                                    let mut sender_advisory_refresh_attempts = 0u8;
                                                    let mut last_bwe_report_bps = 0u64;
                                                    let mut last_bwe_report_ms = 0u64;
                                                    let mut router_closed = false;

                                                    if (srv_mode == WrtcMode::MediaVideo
                                                        || srv_mode == WrtcMode::Auto)
                                                        && client_video_ep_dl.contains(&target_client_id)
                                                    {
                                                        peer_downlink.force_next_keyframe();
                                                        let initial_payload = if client_video_warmed_dl.contains(&client_tag) {
                                                            &VIDEO_WARMUP_ACK_PAYLOAD
                                                        } else {
                                                            &VIDEO_WARMUP_PAYLOAD
                                                        };
                                                        for _ in 0..3 {
                                                            let seq = c_info.sequence.fetch_add(1, Ordering::Relaxed);
                                                            if let Ok(enc_buf) = wrap_packet_slice_with_headroom(
                                                                &c_info.cipher,
                                                                &c_info.nonce_prefix,
                                                                seq,
                                                                initial_payload,
                                                                VP8_ASTP_PREFIX_LEN,
                                                            ) {
                                                                let _ = peer_downlink
                                                                    .send_video_frame_preallocated(client_tag, enc_buf)
                                                                    .await;
                                                            }
                                                        }
                                                    }

                                                    loop {
                                                        if !router_closed {
                                                            loop {
                                                                match rx_router.try_recv() {
                                                                    Ok(p) => {
                                                                        if p.len() < WRTC_MIN_IP_PACKET_LEN {
                                                                            continue;
                                                                        }
                                                                        if is_priority_ip_packet(&p) {
                                                                            if prio_q.len() < WRTC_DL_PRIO_QUEUE_CAP {
                                                                                prio_q.push_back(p);
                                                                            }
                                                                        } else if bulk_q.len() < WRTC_DL_BULK_QUEUE_CAP {
                                                                            bulk_q.push_back(p);
                                                                        }
                                                                    }
                                                                    Err(mpsc::error::TryRecvError::Empty) => break,
                                                                    Err(mpsc::error::TryRecvError::Disconnected) => {
                                                                        router_closed = true;
                                                                        break;
                                                                    }
                                                                }
                                                            }
                                                        }

                                                        let has_queued = !prio_q.is_empty() || !bulk_q.is_empty();
                                                        if !has_queued && router_closed {
                                                            break;
                                                        }

                                                        let first_pkt = if has_queued {
                                                            tokio::select! {
                                                                biased;
                                                                _ = batch_interval.tick(), if !batcher.is_empty() => {
                                                                    let _ = flush_wrtc_batcher(
                                                                        &mut batcher,
                                                                        &peer_downlink,
                                                                        &target_client_id,
                                                                        true,
                                                                    )
                                                                    .await;
                                                                    continue;
                                                                }
                                                                _ = warmup_probe_interval.tick() => {
                                                                    handle_wrtc_warmup_tick(
                                                                        &client_modes_dl,
                                                                        &target_client_id,
                                                                        &client_video_ep_dl,
                                                                        srv_mode,
                                                                        &peer_downlink,
                                                                        &client_dl_stalled_dl,
                                                                        client_tag,
                                                                        &client_video_warmed_dl,
                                                                        &client_last_video_rx_dl,
                                                                        &mut uplink_video_stalled,
                                                                        &mut last_constraints_sent_ms,
                                                                        &mut sender_advisory_refresh_attempts,
                                                                        &mut last_bwe_report_bps,
                                                                        &mut last_bwe_report_ms,
                                                                        &c_info,
                                                                    )
                                                                    .await;
                                                                    continue;
                                                                }
                                                                ready_pkt = std::future::ready(prio_q.pop_front().or_else(|| bulk_q.pop_front())) => {
                                                                    ready_pkt
                                                                }
                                                            }
                                                        } else {
                                                            tokio::select! {
                                                                biased;
                                                                _ = batch_interval.tick(), if !batcher.is_empty() => {
                                                                    let _ = flush_wrtc_batcher(
                                                                        &mut batcher,
                                                                        &peer_downlink,
                                                                        &target_client_id,
                                                                        true,
                                                                    )
                                                                    .await;
                                                                    continue;
                                                                }
                                                                _ = warmup_probe_interval.tick() => {
                                                                    handle_wrtc_warmup_tick(
                                                                        &client_modes_dl,
                                                                        &target_client_id,
                                                                        &client_video_ep_dl,
                                                                        srv_mode,
                                                                        &peer_downlink,
                                                                        &client_dl_stalled_dl,
                                                                        client_tag,
                                                                        &client_video_warmed_dl,
                                                                        &client_last_video_rx_dl,
                                                                        &mut uplink_video_stalled,
                                                                        &mut last_constraints_sent_ms,
                                                                        &mut sender_advisory_refresh_attempts,
                                                                        &mut last_bwe_report_bps,
                                                                        &mut last_bwe_report_ms,
                                                                        &c_info,
                                                                    )
                                                                    .await;
                                                                    continue;
                                                                }
                                                                packet_opt = rx_router.recv() => {
                                                                    let Some(p) = packet_opt else {
                                                                        break;
                                                                    };
                                                                    Some(p)
                                                                }
                                                            }
                                                        };

                                                        let Some(mut packet) = first_pkt else {
                                                            continue;
                                                        };

                                                        let is_p2p_pref = client_modes_dl
                                                            .get(&target_client_id)
                                                            .map(|m| m.as_str() == "p2p_direct")
                                                            .unwrap_or(false);
                                                        let is_video_or_auto_pref = client_modes_dl
                                                            .get(&target_client_id)
                                                            .map(|m| matches!(m.as_str(), "media_video" | "auto"))
                                                            .unwrap_or(true);
                                                        let has_video = client_video_ep_dl.contains(&target_client_id);
                                                        let has_text_fallback = peer_downlink.has_ws.load(Ordering::Relaxed)
                                                            || peer_downlink.dc_is_open.load(Ordering::Relaxed);
                                                        let now_ms = peer_downlink.start_instant.elapsed().as_millis() as u64;
                                                        let fwd_paused = peer_downlink.is_remote_video_forwarded(&target_client_id) == Some(false);
                                                        let dl_stalled = has_text_fallback
                                                            && client_dl_stalled_dl
                                                                .get(&client_tag)
                                                                .map(|t| now_ms.saturating_sub(*t) <= 8_000)
                                                                .unwrap_or(false);
                                                        let uplink_rx_age_ms = client_last_video_rx_dl
                                                            .get(&client_tag)
                                                            .map(|t| now_ms.saturating_sub(*t));
                                                        let uplink_rx_fresh = uplink_rx_age_ms
                                                            .map(|age| age <= 1_200)
                                                            .unwrap_or(false);
                                                        let video_warmed_up = !dl_stalled
                                                            && (!fwd_paused || uplink_rx_fresh)
                                                            && client_video_warmed_dl.contains(&client_tag)
                                                            && uplink_rx_age_ms
                                                                .map(|age| age <= 2_500)
                                                                .unwrap_or(false);

                                                        let p2p_session = if is_p2p_pref {
                                                            p2p_clients_dl
                                                                .get(&target_client_id)
                                                                .and_then(|entry| {
                                                                    if entry.is_ready() {
                                                                        Some(entry.value().clone())
                                                                    } else {
                                                                        None
                                                                    }
                                                                })
                                                        } else {
                                                            None
                                                        };
                                                        let p2p_active = p2p_session.is_some();

                                                        let client_uses_video = !p2p_active
                                                            && !dl_stalled
                                                            && (srv_mode == WrtcMode::MediaVideo
                                                                || srv_mode == WrtcMode::Auto)
                                                            && is_video_or_auto_pref
                                                            && has_video;
                                                        let dl_tcp_clamp_mtu = if client_uses_video || p2p_active || dl_stalled {
                                                            video_tun_mtu
                                                        } else {
                                                            ws_tun_mtu
                                                        };

                                                        let mut burst_iters = 0usize;
                                                        loop {
                                                            if packet.len() >= WRTC_MIN_IP_PACKET_LEN {
                                                                packet = clamp_tcp_mss_bytes(
                                                                    packet,
                                                                    dl_tcp_clamp_mtu,
                                                                );

                                                                if client_uses_video && packet.len() <= max_single_video_pkt_bytes {
                                                                    if video_warmed_up && packet.len() + 3 < max_video_batch_bytes {
                                                                        batch_buf.clear();
                                                                        batch_buf.put_u8(VIDEO_BATCH_MARKER);
                                                                        batch_buf.put_u16(packet.len() as u16);
                                                                        batch_buf.extend_from_slice(&packet);
                                                                        let mut count = 1usize;

                                                                        while count < video_batch_max_packets {
                                                                            if !router_closed {
                                                                                loop {
                                                                                    match rx_router.try_recv() {
                                                                                        Ok(p) => {
                                                                                            if p.len() < WRTC_MIN_IP_PACKET_LEN {
                                                                                                continue;
                                                                                            }
                                                                                            if is_priority_ip_packet(&p) {
                                                                                                if prio_q.len() < WRTC_DL_PRIO_QUEUE_CAP {
                                                                                                    prio_q.push_back(p);
                                                                                                }
                                                                                            } else if bulk_q.len() < WRTC_DL_BULK_QUEUE_CAP {
                                                                                                bulk_q.push_back(p);
                                                                                            }
                                                                                        }
                                                                                        Err(mpsc::error::TryRecvError::Empty) => break,
                                                                                        Err(mpsc::error::TryRecvError::Disconnected) => {
                                                                                            router_closed = true;
                                                                                            break;
                                                                                        }
                                                                                    }
                                                                                }
                                                                            }
                                                                            let Some(next_p) = prio_q.pop_front().or_else(|| bulk_q.pop_front()) else {
                                                                                break;
                                                                            };
                                                                            if next_p.len() < WRTC_MIN_IP_PACKET_LEN {
                                                                                continue;
                                                                            }
                                                                            let next_p = clamp_tcp_mss_bytes(
                                                                                next_p,
                                                                                dl_tcp_clamp_mtu,
                                                                            );
                                                                            if batch_buf.len() + 2 + next_p.len() <= max_video_batch_bytes {
                                                                                batch_buf.put_u16(next_p.len() as u16);
                                                                                batch_buf.extend_from_slice(&next_p);
                                                                                count += 1;
                                                                            } else {
                                                                                if is_priority_ip_packet(&next_p) {
                                                                                    prio_q.push_front(next_p);
                                                                                } else {
                                                                                    bulk_q.push_front(next_p);
                                                                                }
                                                                                break;
                                                                            }
                                                                        }

                                                                        let seq = c_info.sequence.fetch_add(1, Ordering::Relaxed);
                                                                        let payload_slice = if count == 1 {
                                                                            &batch_buf[3..]
                                                                        } else {
                                                                            &batch_buf[..]
                                                                        };
                                                                        if let Ok(enc_buf) = wrap_packet_slice_with_headroom(
                                                                            &c_info.cipher,
                                                                            &c_info.nonce_prefix,
                                                                            seq,
                                                                            payload_slice,
                                                                            VP8_ASTP_PREFIX_LEN,
                                                                        ) {
                                                                            let remote_dl_bwe = client_remote_bwe_dl
                                                                                .get(&client_tag)
                                                                                .map(|v| *v);
                                                                            let eff_ns = dl_pacer.update_and_get_ns_per_byte(
                                                                                enc_buf.len() as u64,
                                                                                dl_stalled,
                                                                                peer_downlink.is_sender_video_suppressed(),
                                                                                remote_dl_bwe,
                                                                                peer_downlink.video_tx_errors(),
                                                                            );
                                                                            if eff_ns > 0 {
                                                                                let frame_wire_bytes = enc_buf.len() as u64;
                                                                                let pace_now = Instant::now();
                                                                                let pace_start = dl_pacing_next_at.max(pace_now);
                                                                                let pace_sched = pace_start
                                                                                    + Duration::from_nanos(
                                                                                        frame_wire_bytes
                                                                                            .saturating_mul(eff_ns),
                                                                                    );
                                                                                if pace_sched.saturating_duration_since(pace_now)
                                                                                    > dl_pacing_horizon
                                                                                {
                                                                                    sleep_until(pace_sched).await;
                                                                                }
                                                                                dl_pacing_next_at = pace_sched;
                                                                            }

                                                                            let _ = peer_downlink
                                                                                .send_video_frame_preallocated(client_tag, enc_buf)
                                                                                .await;
                                                                        }
                                                                    } else {
                                                                        // Одиночный пакет без stealth-паддинга в едином преаллоцированном буфере VP8+ASTP
                                                                        let is_prio_pkt = is_priority_ip_packet(&packet);
                                                                        let seq = c_info.sequence.fetch_add(1, Ordering::Relaxed);
                                                                        if let Ok(enc_buf) = wrap_packet_slice_with_headroom(
                                                                            &c_info.cipher,
                                                                            &c_info.nonce_prefix,
                                                                            seq,
                                                                            &packet,
                                                                            VP8_ASTP_PREFIX_LEN,
                                                                        ) {
                                                                            let remote_dl_bwe = client_remote_bwe_dl
                                                                                .get(&client_tag)
                                                                                .map(|v| *v);
                                                                            let eff_ns = dl_pacer.update_and_get_ns_per_byte(
                                                                                enc_buf.len() as u64,
                                                                                dl_stalled,
                                                                                peer_downlink.is_sender_video_suppressed(),
                                                                                remote_dl_bwe,
                                                                                peer_downlink.video_tx_errors(),
                                                                            );
                                                                            if eff_ns > 0 {
                                                                                let frame_wire_bytes = enc_buf.len() as u64;
                                                                                let pace_now = Instant::now();
                                                                                let pace_start = dl_pacing_next_at.max(pace_now);
                                                                                let pace_sched = pace_start
                                                                                    + Duration::from_nanos(
                                                                                        frame_wire_bytes
                                                                                            .saturating_mul(eff_ns),
                                                                                    );
                                                                                if pace_sched.saturating_duration_since(pace_now)
                                                                                    > dl_pacing_horizon
                                                                                {
                                                                                    sleep_until(pace_sched).await;
                                                                                }
                                                                                dl_pacing_next_at = pace_sched;
                                                                            }

                                                                            if let Ok(frozen) = peer_downlink
                                                                                .send_video_frame_preallocated(client_tag, enc_buf)
                                                                                .await
                                                                            {
                                                                                if !video_warmed_up
                                                                                    && (peer_downlink.has_ws.load(Ordering::Relaxed)
                                                                                        || peer_downlink.dc_is_open.load(Ordering::Relaxed))
                                                                                {
                                                                                    // До прогрева видео дублируем ASTP-срез в WS/DC батчер без копирования;
                                                                                    // bulk ограничиваем (~2 Мбит/с), чтобы не забивать TCP-буфер Colibri-WS.
                                                                                    let astp_slice = frozen.slice(VP8_ASTP_PREFIX_LEN..);
                                                                                    if is_prio_pkt {
                                                                                        batcher.push_priority(astp_slice);
                                                                                    } else if ws_stall_bulk_limiter.allow(astp_slice.len()) {
                                                                                        batcher.push_bulk(astp_slice);
                                                                                    }
                                                                                    if batcher.should_flush() {
                                                                                        let _ = flush_wrtc_batcher(
                                                                                            &mut batcher,
                                                                                            &peer_downlink,
                                                                                            &target_client_id,
                                                                                            false,
                                                                                        )
                                                                                        .await;
                                                                                    }
                                                                                }
                                                                            }
                                                                        }
                                                                    }
                                                                } else if p2p_active && packet.len() + 3 < max_video_batch_bytes {
                                                                    batch_buf.clear();
                                                                    batch_buf.put_u8(VIDEO_BATCH_MARKER);
                                                                    batch_buf.put_u16(packet.len() as u16);
                                                                    batch_buf.extend_from_slice(&packet);
                                                                    let mut count = 1usize;

                                                                    while count < video_batch_max_packets {
                                                                        if !router_closed {
                                                                            loop {
                                                                                match rx_router.try_recv() {
                                                                                    Ok(p) => {
                                                                                        if p.len() < WRTC_MIN_IP_PACKET_LEN {
                                                                                            continue;
                                                                                        }
                                                                                        if is_priority_ip_packet(&p) {
                                                                                            if prio_q.len() < WRTC_DL_PRIO_QUEUE_CAP {
                                                                                                prio_q.push_back(p);
                                                                                            }
                                                                                        } else if bulk_q.len() < WRTC_DL_BULK_QUEUE_CAP {
                                                                                            bulk_q.push_back(p);
                                                                                        }
                                                                                    }
                                                                                    Err(mpsc::error::TryRecvError::Empty) => break,
                                                                                    Err(mpsc::error::TryRecvError::Disconnected) => {
                                                                                        router_closed = true;
                                                                                        break;
                                                                                    }
                                                                                }
                                                                            }
                                                                        }
                                                                        let Some(next_p) = prio_q.pop_front().or_else(|| bulk_q.pop_front()) else {
                                                                            break;
                                                                        };
                                                                        if next_p.len() < WRTC_MIN_IP_PACKET_LEN {
                                                                            continue;
                                                                        }
                                                                        if batch_buf.len() + 2 + next_p.len() <= max_video_batch_bytes {
                                                                            batch_buf.put_u16(next_p.len() as u16);
                                                                            batch_buf.extend_from_slice(&next_p);
                                                                            count += 1;
                                                                        } else {
                                                                            if is_priority_ip_packet(&next_p) {
                                                                                prio_q.push_front(next_p);
                                                                            } else {
                                                                                bulk_q.push_front(next_p);
                                                                            }
                                                                            break;
                                                                        }
                                                                    }

                                                                    let seq = c_info.sequence.fetch_add(1, Ordering::Relaxed);
                                                                    let payload_slice = if count == 1 {
                                                                        &batch_buf[3..]
                                                                    } else {
                                                                        &batch_buf[..]
                                                                    };
                                                                    let is_prio_pkt = count == 1
                                                                        && is_priority_ip_packet(payload_slice);
                                                                    if let Ok(enc_bytes) = wrap_packet_slice(
                                                                        &c_info.cipher,
                                                                        &c_info.nonce_prefix,
                                                                        seq,
                                                                        payload_slice,
                                                                        0,
                                                                    ) {
                                                                        let mut sent_p2p = false;
                                                                        if let Some(ref p2p_entry) = p2p_session {
                                                                            if p2p_entry.send_packet(&enc_bytes).await.is_ok() {
                                                                                sent_p2p = true;
                                                                            }
                                                                        }
                                                                        if !sent_p2p {
                                                                            if is_prio_pkt {
                                                                                batcher.push_priority(enc_bytes);
                                                                            } else {
                                                                                batcher.push_bulk(enc_bytes);
                                                                            }
                                                                            if batcher.should_flush() {
                                                                                let _ = flush_wrtc_batcher(
                                                                                    &mut batcher,
                                                                                    &peer_downlink,
                                                                                    &target_client_id,
                                                                                    false,
                                                                                )
                                                                                .await;
                                                                            }
                                                                        }
                                                                    }
                                                                } else {
                                                                    let pkt_len = packet.len();
                                                                    let is_prio_pkt = is_priority_ip_packet(&packet);
                                                                    let seq = c_info
                                                                        .sequence
                                                                        .fetch_add(1, Ordering::Relaxed);
                                                                    let effective_pad = if p2p_active || client_uses_video || dl_stalled { anet_common::padding_utils::PaddingSpec::Disabled } else { padding_step_hs };
                                                                    if let Ok(encrypted) = wrap_packet_padded(
                                                                        &c_info.cipher,
                                                                        &c_info.nonce_prefix,
                                                                        seq,
                                                                        packet,
                                                                        effective_pad,
                                                                    ) {
                                                                        let enc_bytes = Bytes::from(encrypted);
                                                                        let mut sent = false;

                                                                        // 1. Приоритет №1: Прямой P2P DataChannel с клиентом (для p2p_direct и auto)
                                                                        if let Some(ref p2p_entry) = p2p_session {
                                                                            if pkt_len <= max_single_video_pkt_bytes && p2p_entry.send_packet(&enc_bytes).await.is_ok() {
                                                                                sent = true;
                                                                            }
                                                                        }

                                                                        // 2. Если P2P и Video не сработали (или пакет > server_tun_mtu / клиент в WS режиме), шлем через батчер (Colibri-WS/DC).
                                                                        // Во время dl_stalled ограничиваем bulk-поток в WS (~2 Мбит/с), чтобы control-кадры
                                                                        // (video-rx-stall: false, bwe-report) и priority ACK/DNS проходили без многосекундного HOL.
                                                                        if !sent {
                                                                            if is_prio_pkt {
                                                                                batcher.push_priority(enc_bytes);
                                                                            } else if !dl_stalled
                                                                                || ws_stall_bulk_limiter.allow(enc_bytes.len())
                                                                            {
                                                                                batcher.push_bulk(enc_bytes);
                                                                            }
                                                                            if batcher.should_flush() {
                                                                                let _ = flush_wrtc_batcher(
                                                                                    &mut batcher,
                                                                                    &peer_downlink,
                                                                                    &target_client_id,
                                                                                    false,
                                                                                )
                                                                                .await;
                                                                            }
                                                                        }
                                                                    }
                                                                }
                                                            }

                                                            burst_iters += 1;
                                                            if burst_iters >= WRTC_DL_MAX_BURST_ITERS {
                                                                break;
                                                            }
                                                            if !router_closed {
                                                                loop {
                                                                    match rx_router.try_recv() {
                                                                        Ok(p) => {
                                                                            if p.len() < WRTC_MIN_IP_PACKET_LEN {
                                                                                continue;
                                                                            }
                                                                            if is_priority_ip_packet(&p) {
                                                                                if prio_q.len() < WRTC_DL_PRIO_QUEUE_CAP {
                                                                                    prio_q.push_back(p);
                                                                                }
                                                                            } else if bulk_q.len() < WRTC_DL_BULK_QUEUE_CAP {
                                                                                bulk_q.push_back(p);
                                                                            }
                                                                        }
                                                                        Err(mpsc::error::TryRecvError::Empty) => break,
                                                                        Err(mpsc::error::TryRecvError::Disconnected) => {
                                                                            router_closed = true;
                                                                            break;
                                                                        }
                                                                    }
                                                                }
                                                            }
                                                            if let Some(next_p) = prio_q.pop_front().or_else(|| bulk_q.pop_front()) {
                                                                packet = next_p;
                                                            } else {
                                                                break;
                                                            }
                                                        }
                                                    }

                                                    downlink_tasks_ep_dl.remove_if(&target_client_id, |_, (sid, _)| sid == &session_id_dl);
                                                    downlink_tasks_tag_dl.remove_if(&client_tag, |_, (sid, _)| sid == &session_id_dl);
                                                    clients_map_dl.remove_if(&target_client_id, |_, v| v.session_id == session_id_dl);
                                                    if clients_by_tag_dl
                                                        .remove_if(&client_tag, |_, v| v.session_id == session_id_dl)
                                                        .is_some()
                                                    {
                                                        client_video_warmed_dl.remove(&client_tag);
                                                        client_last_video_rx_dl.remove(&client_tag);
                                                        client_dl_stalled_dl.remove(&client_tag);
                                                        client_remote_bwe_dl.remove(&client_tag);
                                                    }
                                                });
                                                let abort_handle = downlink_handle.abort_handle();
                                                downlink_tasks_by_tag_hs.insert(
                                                    client_tag,
                                                    (client_info.session_id.clone(), abort_handle.clone()),
                                                );
                                                downlink_tasks_by_ep_hs.insert(
                                                    ep_hs.clone(),
                                                    (client_info.session_id.clone(), abort_handle),
                                                );
                                            }

                                            // 2. Затем отправляем финальный ответ хэндшейка клиенту
                                            if let Some(resp_bytes) = response {
                                                let b64 = BASE64_STANDARD.encode(&resp_bytes);
                                                let resp_msg =
                                                    ColibriMessage::astp(ep_hs.clone(), b64);
                                                let _ = peer_hs.send(resp_msg).await;
                                            }
                                        }
                                        Ok(Err(_)) => {
                                            // При опережающих пакетах трафика от TUN не забиваем лог warn-штормом
                                        }
                                        Err(_) => {
                                            warn!("[WRTC Server] Handshake processing timed out after 10s for {ep_hs}");
                                        }
                                    }
                                });
                            }
                        }
                        Err(e) => {
                            warn!("[WRTC Server] Base64 decode error from {from_endpoint}: {e}");
                        }
                    }
                }
                WrtcMessage::AstpBatch { data } => {
                    match BASE64_STANDARD.decode(&data) {
                        Ok(raw_bytes) => {
                            let packets = unpack_batch(&raw_bytes);
                            if let Some(client_info) = clients_map.get(&from_endpoint) {
                                if reg_clone.get_by_session(&client_info.session_id).is_some() {
                                    let c_tag = client_tag_from_ip(&client_info.assigned_ip);
                                    let now_ms =
                                        shared_peer.start_instant.elapsed().as_millis() as u64;
                                    let video_active = client_last_video_rx_ms
                                        .get(&c_tag)
                                        .map(|ts| now_ms.saturating_sub(*ts) <= 2_500)
                                        .unwrap_or(false);
                                    let dl_stalled = client_dl_video_stalled
                                        .get(&c_tag)
                                        .map(|ts| now_ms.saturating_sub(*ts) <= 8_000)
                                        .unwrap_or(false);
                                    if !video_active || dl_stalled {
                                        for enc_pkt in packets {
                                            match unwrap_packet_bytes(
                                                &client_info.cipher,
                                                enc_pkt,
                                            ) {
                                                Ok(packet) => {
                                                    if packet.first() == Some(&VIDEO_BATCH_MARKER) {
                                                        let inner_pkts = unpack_batch(&packet[1..]);
                                                        for pkt in inner_pkts {
                                                            if pkt.len() < WRTC_MIN_IP_PACKET_LEN {
                                                                continue;
                                                            }
                                                            if let Some(reply) =
                                                                handle_in_tunnel_icmp_probe(&pkt)
                                                            {
                                                                let seq = client_info
                                                                    .sequence
                                                                    .fetch_add(1, Ordering::Relaxed);
                                                                if let Ok(enc_reply) = wrap_packet_slice(
                                                                    &client_info.cipher,
                                                                    &client_info.nonce_prefix,
                                                                    seq,
                                                                    &reply,
                                                                    0,
                                                                ) {
                                                                    let b64 = BASE64_STANDARD.encode(&enc_reply);
                                                                    let msg = ColibriMessage::astp(
                                                                        from_endpoint.clone(),
                                                                        b64,
                                                                    );
                                                                    let peer_icmp = shared_peer.clone();
                                                                    tokio::spawn(async move {
                                                                        let _ = peer_icmp.send(msg).await;
                                                                    });
                                                                }
                                                                continue;
                                                            }
                                                            let packet_len = pkt.len();
                                                            let clamped = clamp_tcp_mss_bytes(
                                                                pkt,
                                                                tcp_clamp_mtu,
                                                            );
                                                            if let Err(e) = tun_clone.try_send(clamped) {
                                                                warn!("[WRTC Server] TUN queue error for {}: {e}", client_info.assigned_ip);
                                                                break;
                                                            } else {
                                                                reg_clone.record_rx(&client_info, packet_len, "wrtc");
                                                            }
                                                        }
                                                        continue;
                                                    }
                                                    if let Some(reply) =
                                                        handle_in_tunnel_icmp_probe(&packet)
                                                    {
                                                        let seq = client_info
                                                            .sequence
                                                            .fetch_add(1, Ordering::Relaxed);
                                                        if let Ok(enc_reply) = wrap_packet_slice(
                                                            &client_info.cipher,
                                                            &client_info.nonce_prefix,
                                                            seq,
                                                            &reply,
                                                            0,
                                                        ) {
                                                            let b64 = BASE64_STANDARD.encode(&enc_reply);
                                                            let msg = ColibriMessage::astp(
                                                                from_endpoint.clone(),
                                                                b64,
                                                            );
                                                            let peer_icmp = shared_peer.clone();
                                                            tokio::spawn(async move {
                                                                let _ = peer_icmp.send(msg).await;
                                                            });
                                                        }
                                                        continue;
                                                    }
                                                    let packet_len = packet.len();
                                                    let clamped = clamp_tcp_mss_bytes(
                                                        packet,
                                                        tcp_clamp_mtu,
                                                    );
                                                    match tun_clone.try_send(clamped) {
                                                        Ok(_) => {
                                                            reg_clone.record_rx(&client_info, packet_len, "wrtc");
                                                        }
                                                        Err(e) => {
                                                            warn!("[WRTC Server] TUN queue error for {}: {e}", client_info.assigned_ip);
                                                            break;
                                                        }
                                                    }
                                                }
                                                Err(e) => {
                                                    warn!("[WRTC Server] Decrypt batch packet failed for {from_endpoint}: {e}");
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                        Err(e) => {
                            warn!("[WRTC Server] Base64 batch decode error from {from_endpoint}: {e}");
                        }
                    }
                }
                WrtcMessage::P2pCandidate { candidate } => {
                    if let Some(p2p) = p2p_clients.get(&from_endpoint).map(|e| e.value().clone()) {
                        tokio::spawn(async move {
                            p2p.add_remote_candidate(candidate).await;
                        });
                    } else {
                        pending_p2p_candidates
                            .entry(from_endpoint.clone())
                            .or_default()
                            .push(candidate);
                    }
                }
                WrtcMessage::P2pOffer { sdp, .. } => {
                    let offer_ufrag = extract_sdp_ice_ufrag(&sdp);
                    if let Some(ref ufrag) = offer_ufrag {
                        let is_dup = last_p2p_offer_ufrag
                            .get(&from_endpoint)
                            .map(|prev| prev.value() == ufrag)
                            .unwrap_or(false);
                        if is_dup {
                            trace!("[P2P Direct] Ignoring duplicate ice-offer (ufrag={ufrag}) from {from_endpoint}");
                            continue;
                        }
                        last_p2p_offer_ufrag.insert(from_endpoint.clone(), ufrag.clone());
                    }

                    info!("[P2P Direct] Received ice-offer from client {from_endpoint}! Setting up Relay-Only P2P DataChannel...");
                    let p2p_map_c = p2p_clients.clone();
                    let pending_p2p_c = pending_p2p_candidates.clone();
                    let ufrag_map_c = last_p2p_offer_ufrag.clone();
                    let peer_c = shared_peer.clone();
                    let tun_tx_c = tun_clone.clone();
                    let clients_map_c = clients_map.clone();
                    let reg_c = reg_clone.clone();
                    let client_ep = from_endpoint.clone();
                    let ice_servers = xmpp.get_ice_servers();
                    let p2p_tls_cfg = xmpp.profile.tls_config.clone();
                    let wrtc_cfg_p2p = config.wrtc.clone();

                    tokio::spawn(async move {
                        match create_p2p_channel(
                            &ice_servers,
                            &wrtc_cfg_p2p,
                            &peer_c.bind_addr,
                            &p2p_tls_cfg,
                        )
                        .await
                        {
                            Ok(p2p) => {
                                let p2p_arc = Arc::new(p2p);
                                if let Some(prev_p2p) =
                                    p2p_map_c.insert(client_ep.clone(), p2p_arc.clone())
                                {
                                    tokio::spawn(async move {
                                        prev_p2p.close().await;
                                    });
                                }
                                if let Some((_, buffered_cands)) = pending_p2p_c.remove(&client_ep) {
                                    for c in buffered_cands {
                                        p2p_arc.add_remote_candidate(c).await;
                                    }
                                }

                                let answer_sent_notify = Arc::new(Notify::new());
                                let answer_aborted = Arc::new(AtomicBool::new(false));
                                let sent_cands: Arc<StdMutex<HashSet<String>>> =
                                    Arc::new(StdMutex::new(HashSet::new()));
                                if let Some(mut cand_rx) = p2p_arc.take_candidate_rx() {
                                    let notify_c = answer_sent_notify.clone();
                                    let aborted_c = answer_aborted.clone();
                                    let sent_cands_c = sent_cands.clone();
                                    let peer_sig_c = peer_c.clone();
                                    let client_ep_c = client_ep.clone();
                                    let cand_task = tokio::spawn(async move {
                                        if timeout(Duration::from_secs(10), notify_c.notified())
                                            .await
                                            .is_err()
                                            || aborted_c.load(Ordering::SeqCst)
                                        {
                                            return;
                                        }
                                        while let Some(cand) = cand_rx.recv().await {
                                            let norm = cand
                                                .trim()
                                                .strip_prefix("a=")
                                                .unwrap_or(cand.trim())
                                                .to_string();
                                            let already_sent = sent_cands_c
                                                .lock()
                                                .map(|mut s| !s.insert(norm.clone()))
                                                .unwrap_or(false);
                                            if already_sent {
                                                continue;
                                            }
                                            let msg = ColibriMessage::p2p_candidate(
                                                client_ep_c.clone(),
                                                norm,
                                            );
                                            if peer_sig_c.send(msg).await.is_err() {
                                                break;
                                            }
                                        }
                                    });
                                    if let Ok(mut tasks) = p2p_arc.bg_tasks.lock() {
                                        tasks.push(cand_task.abort_handle());
                                    }
                                }

                                let relay_offer_sdp = filter_p2p_sdp_relay_only(&sdp);
                                match RTCSessionDescription::offer(relay_offer_sdp) {
                                    Ok(offer_desc) => {
                                        if let Err(e) = p2p_arc.set_remote_description_and_flush(offer_desc).await {
                                            warn!("[P2P Direct] Server set_remote_description error: {e}");
                                            answer_aborted.store(true, Ordering::SeqCst);
                                            answer_sent_notify.notify_waiters();
                                            p2p_map_c.remove_if(&client_ep, |_, v| Arc::ptr_eq(v, &p2p_arc));
                                            if let Some(ref u) = offer_ufrag {
                                                ufrag_map_c.remove_if(&client_ep, |_, v| v == u);
                                            }
                                            p2p_arc.close().await;
                                            return;
                                        }
                                        match p2p_arc.pc.create_answer(None).await {
                                            Ok(answer) => {
                                                if let Err(e) = p2p_arc.pc.set_local_description(answer.clone()).await {
                                                    warn!("[P2P Direct] Server set_local_description error: {e}");
                                                    answer_aborted.store(true, Ordering::SeqCst);
                                                    answer_sent_notify.notify_waiters();
                                                    p2p_map_c.remove_if(&client_ep, |_, v| Arc::ptr_eq(v, &p2p_arc));
                                                    if let Some(ref u) = offer_ufrag {
                                                        ufrag_map_c.remove_if(&client_ep, |_, v| v == u);
                                                    }
                                                    p2p_arc.close().await;
                                                    return;
                                                }

                                                let mut answer_sdp = answer.sdp.clone();
                                                for _ in 0..WRTC_P2P_ICE_GATHER_POLL_ATTEMPTS {
                                                    if let Some(desc) = p2p_arc.pc.local_description().await {
                                                        if desc.sdp.contains("a=candidate:") {
                                                            answer_sdp = desc.sdp;
                                                            if answer_sdp.contains("typ relay") {
                                                                break;
                                                            }
                                                        }
                                                    }
                                                    sleep(Duration::from_millis(
                                                        WRTC_P2P_ICE_GATHER_POLL_INTERVAL_MS,
                                                    ))
                                                    .await;
                                                }
                                                if answer_sdp.is_empty() {
                                                    if let Some(desc) = p2p_arc.pc.local_description().await {
                                                        answer_sdp = desc.sdp;
                                                    }
                                                }
                                                let relay_answer_sdp = filter_p2p_sdp_relay_only(&answer_sdp);
                                                if let Ok(mut set) = sent_cands.lock() {
                                                    for line in relay_answer_sdp.lines() {
                                                        let trimmed = line.trim();
                                                        if trimmed.starts_with("a=candidate:") {
                                                            let norm = trimmed
                                                                .strip_prefix("a=")
                                                                .unwrap_or(trimmed)
                                                                .to_string();
                                                            set.insert(norm);
                                                        }
                                                    }
                                                }

                                                let answer_msg = ColibriMessage::p2p_answer(client_ep.clone(), relay_answer_sdp, vec![]);
                                                if let Err(e) = peer_c.send(answer_msg).await {
                                                    warn!("[P2P Direct] Failed to send ice-answer: {e}");
                                                    answer_aborted.store(true, Ordering::SeqCst);
                                                    answer_sent_notify.notify_waiters();
                                                    p2p_map_c.remove_if(&client_ep, |_, v| Arc::ptr_eq(v, &p2p_arc));
                                                    if let Some(ref u) = offer_ufrag {
                                                        ufrag_map_c.remove_if(&client_ep, |_, v| v == u);
                                                    }
                                                    p2p_arc.close().await;
                                                    return;
                                                }
                                                answer_sent_notify.notify_waiters();
                                                info!("[P2P Direct] Sent Relay-Only ice-answer to client {client_ep}");

                                                // Воркер чтения пакетов из прямого DataChannel клиента в TUN
                                                let p2p_read = p2p_arc.clone();
                                                let client_id_read = client_ep.clone();
                                                let rx_task = tokio::spawn(async move {
                                                    while let Some(first_bytes) = p2p_read.recv_packet().await {
                                                        let mut current_raw = Some(first_bytes);
                                                        while let Some(raw_bytes) = current_raw.take() {
                                                            if let Some(c_info) = clients_map_c.get(&client_id_read) {
                                                                if reg_c.get_by_session(&c_info.session_id).is_some() {
                                                                    match unwrap_packet_bytes(&c_info.cipher, raw_bytes) {
                                                                        Ok(decrypted) => {
                                                                            if decrypted.first() == Some(&VIDEO_BATCH_MARKER) {
                                                                                let packets = unpack_batch(&decrypted[1..]);
                                                                                for pkt in packets {
                                                                                    if pkt.len() >= WRTC_MIN_IP_PACKET_LEN {
                                                                                        if let Some(reply) =
                                                                                            handle_in_tunnel_icmp_probe(&pkt)
                                                                                        {
                                                                                            let seq = c_info
                                                                                                .sequence
                                                                                                .fetch_add(1, Ordering::Relaxed);
                                                                                            if let Ok(enc_reply) = wrap_packet_slice(
                                                                                                &c_info.cipher,
                                                                                                &c_info.nonce_prefix,
                                                                                                seq,
                                                                                                &reply,
                                                                                                0,
                                                                                            ) {
                                                                                                let _ = p2p_read.send_packet(&enc_reply).await;
                                                                                            }
                                                                                            continue;
                                                                                        }
                                                                                        let pkt_len = pkt.len();
                                                                                        let clamped = clamp_tcp_mss_bytes(
                                                                                            pkt,
                                                                                            tcp_clamp_mtu,
                                                                                        );
                                                                                        if tun_tx_c.try_send(clamped).is_ok() {
                                                                                            reg_c.record_rx(&c_info, pkt_len, "wrtc");
                                                                                        }
                                                                                    }
                                                                                }
                                                                            } else if decrypted.len() >= WRTC_MIN_IP_PACKET_LEN {
                                                                                if let Some(reply) =
                                                                                    handle_in_tunnel_icmp_probe(&decrypted)
                                                                                {
                                                                                    let seq = c_info
                                                                                        .sequence
                                                                                        .fetch_add(1, Ordering::Relaxed);
                                                                                    if let Ok(enc_reply) = wrap_packet_slice(
                                                                                        &c_info.cipher,
                                                                                        &c_info.nonce_prefix,
                                                                                        seq,
                                                                                        &reply,
                                                                                        0,
                                                                                    ) {
                                                                                        let _ = p2p_read.send_packet(&enc_reply).await;
                                                                                    }
                                                                                } else {
                                                                                    let packet_len = decrypted.len();
                                                                                    let clamped = clamp_tcp_mss_bytes(
                                                                                        decrypted,
                                                                                        tcp_clamp_mtu,
                                                                                    );
                                                                                    if tun_tx_c.try_send(clamped).is_ok() {
                                                                                        reg_c.record_rx(&c_info, packet_len, "wrtc");
                                                                                        trace!("[P2P Direct IN] {} bytes from {}", packet_len, c_info.assigned_ip);
                                                                                    }
                                                                                }
                                                                            }
                                                                        }
                                                                        Err(_) => {}
                                                                    }
                                                            } else {
                                                                drop(c_info);
                                                                clients_map_c.remove(&client_id_read);
                                                                if let Some((_, dead_p2p)) = p2p_map_c.remove(&client_id_read) {
                                                                    dead_p2p.close().await;
                                                                }
                                                                break;
                                                            }
                                                        } else {
                                                            if let Some((_, dead_p2p)) = p2p_map_c.remove(&client_id_read) {
                                                                dead_p2p.close().await;
                                                            }
                                                            break;
                                                        }
                                                        current_raw = p2p_read.try_recv_packet();
                                                    }
                                                }
                                                info!("[P2P Direct] Receiver loop stopped for {client_id_read}");
                                                });
                                                if let Ok(mut tasks) = p2p_arc.bg_tasks.lock() {
                                                    tasks.push(rx_task.abort_handle());
                                                }
                                            }
                                            Err(e) => {
                                                warn!("[P2P Direct] Server create_answer error: {e}");
                                                answer_aborted.store(true, Ordering::SeqCst);
                                                answer_sent_notify.notify_waiters();
                                                p2p_map_c.remove_if(&client_ep, |_, v| Arc::ptr_eq(v, &p2p_arc));
                                                if let Some(ref u) = offer_ufrag {
                                                    ufrag_map_c.remove_if(&client_ep, |_, v| v == u);
                                                }
                                                p2p_arc.close().await;
                                            }
                                        }
                                    }
                                    Err(e) => {
                                        warn!("[P2P Direct] Invalid remote offer SDP from {client_ep}: {e}");
                                        answer_aborted.store(true, Ordering::SeqCst);
                                        answer_sent_notify.notify_waiters();
                                        p2p_map_c.remove_if(&client_ep, |_, v| Arc::ptr_eq(v, &p2p_arc));
                                        if let Some(ref u) = offer_ufrag {
                                            ufrag_map_c.remove_if(&client_ep, |_, v| v == u);
                                        }
                                        p2p_arc.close().await;
                                    }
                                }
                            }
                            Err(e) => {
                                warn!("[P2P Direct] Failed to create server P2P channel: {e:#}");
                                if let Some(ref u) = offer_ufrag {
                                    ufrag_map_c.remove_if(&client_ep, |_, v| v == u);
                                }
                            }
                        }
                    });
                }
            _ => {}
        }
    }

    video_uplink_task.abort();
    for entry in downlink_tasks_by_tag.iter() {
        entry.value().1.abort();
    }
    downlink_tasks_by_tag.clear();
    for entry in downlink_tasks_by_ep.iter() {
        entry.value().1.abort();
    }
    downlink_tasks_by_ep.clear();
    handshake_locks.clear();
    let stale_p2ps: Vec<Arc<P2pSession>> = p2p_clients.iter().map(|e| e.value().clone()).collect();
    for p2p in stale_p2ps {
        p2p.close().await;
    }
    p2p_clients.clear();
    pending_p2p_candidates.clear();
    last_p2p_offer_ufrag.clear();
    xmpp.leave_room().await;
    let _ = shared_peer.close().await;

    for entry in active_clients.iter() {
        registry.suspend_client(entry.value().clone());
    }
    active_clients.clear();
    clients_by_tag.clear();
    client_video_warmed_up.clear();
    client_last_video_rx_ms.clear();
    client_dl_video_stalled.clear();
    client_remote_bwe_bps.clear();
    client_modes.clear();
    client_video_endpoints.clear();
    known_client_video_ssrcs.clear();

        info!(
            "[WRTC Server] Pausing {}s before re-entering conference room...",
            WRTC_SERVER_RECONNECT_PAUSE_SECS
        );
        sleep(Duration::from_secs(WRTC_SERVER_RECONNECT_PAUSE_SECS)).await;
    }
}
