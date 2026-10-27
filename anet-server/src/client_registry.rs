use crate::ip_pool::IpPool;
use crate::multikey_udp_socket::StreamSender;
use crate::shaper::Shaper;
use anet_common::dto::{BillingType, NodeSessionCountItem, TrafficUsageSample};
use anet_common::encryption::Cipher;
use anet_common::udp_finalmask::{DetectedUdpMask, RtpClockState, UdpMask, matches_xor_prefix};
use arc_swap::{ArcSwap, ArcSwapOption};
use bytes::Bytes;
use dashmap::DashMap;
use log::{info, warn};
use quinn::Connection;
use std::collections::{HashMap, HashSet};
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant, SystemTime};
use tokio::sync::Notify;

fn current_timestamp_secs() -> u64 {
    SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

pub struct ClientTransportInfo {
    pub cipher: Arc<Cipher>,
    pub sequence: Arc<AtomicU64>,
    pub assigned_ip: String,
    pub session_id: String,
    pub nonce_prefix: [u8; 4],
    pub remote_addr: ArcSwap<SocketAddr>,
    /// Предыдущий адрес клиента (сохраняется в `clients_by_addr` во время миграции/Port Hopping,
    /// чтобы Quinn мог завершить отправку in-flight пакетов и RFC 9000 Path Validation без обрыва).
    pub prev_remote_addr: ArcSwapOption<(SocketAddr, Instant)>,
    pub fingerprint: String,
    pub user_id: Option<String>,
    pub protocol: String, // "quic" | "ssh" | "vnc" | "ws"
    /// Ограничение скорости в kbps, `None` = без ограничения. Применяется
    /// eBPF-шейпером на TUN-интерфейсе (см. `crate::shaper::Shaper`).
    pub speed_limit_kbps: Option<u32>,

    pub billing_type: Option<BillingType>,
    pub group_name: Option<String>,
    pub traffic_limit: Option<i64>,
    pub traffic_consumed: Option<i64>,

    pub active_sessions: Option<i32>,
    pub allowed_sessions: Option<i32>,

    pub expires_at: Option<String>,

    /// Метка времени последней активности для сторожевого таймера
    pub last_activity: Arc<AtomicU64>,
    /// Момент создания логической сессии для честного вытеснения самой старой сессии (FIFO)
    pub created_at: u64,
    /// Активное QUIC-соединение (для гарантированной отправки CONNECTION_CLOSE ДО удаления записи из clients_by_addr)
    pub quic_conn: ArcSwapOption<Connection>,
    /// Предкэшированные атомарные счётчики трафика (исключают format! и DashMap write-lock на каждый пакет)
    pub traffic_counters: OnceLock<Arc<TrafficCounters>>,
    /// Автоопределённый режим UDP Finalmask для QUIC-сессии (0 = Unknown, 1 = None, 2 = Xor, 3 = RtpVp8)
    pub detected_udp_mask: AtomicU8,
    /// Серверные счётчики и кадровая машина состояний RTP/VP8 для Downlink в режиме `udp_mask = "rtp_vp8"`
    pub rtp_clock: RtpClockState,
    /// Текущая эпоха Port Hopping (увеличивается при каждом прыжке порта клиента)
    pub active_hop_epoch: AtomicU32,
    /// Кэшированный 4-байтный RTP `SSRC` текущей эпохи (`cipher.derive_hop_ssrc(active_hop_epoch)`)
    pub active_ssrc: AtomicU32,
}

impl ClientTransportInfo {
    pub fn set_quic_connection(&self, conn: Connection) {
        self.quic_conn.store(Some(Arc::new(conn)));
    }

    #[inline]
    pub fn detected_udp_mask(&self) -> DetectedUdpMask {
        DetectedUdpMask::from_u8(self.detected_udp_mask.load(Ordering::Relaxed))
    }

    #[inline]
    pub fn set_detected_udp_mask(&self, mask: UdpMask) {
        self.detected_udp_mask
            .store(DetectedUdpMask::from_mask(mask).as_u8(), Ordering::Relaxed);
    }

    #[inline]
    pub fn active_hop_epoch(&self) -> u32 {
        self.active_hop_epoch.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn active_ssrc(&self) -> [u8; 4] {
        self.active_ssrc.load(Ordering::Relaxed).to_be_bytes()
    }

    #[inline]
    pub fn active_downlink_ssrc(&self) -> [u8; 4] {
        let epoch = self.active_hop_epoch.load(Ordering::Relaxed);
        self.cipher.derive_hop_ssrc_downlink(epoch)
    }
}

pub struct TrafficCounters {
    user_id: Option<String>,
    fingerprint: String,
    protocol: String,
    rx_bytes: AtomicU64,
    tx_bytes: AtomicU64,
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::sync::mpsc;

    fn registry() -> ClientRegistry {
        ClientRegistry::new(IpPool::new(
            "10.0.0.0".parse().unwrap(),
            "255.255.255.0".parse().unwrap(),
            "10.0.0.1".parse().unwrap(),
            "10.0.0.2".parse().unwrap(),
            1400,
        ))
    }

    fn client(session_id: &str, fingerprint: &str) -> Arc<ClientTransportInfo> {
        let cipher = Arc::new(Cipher::new(&[7u8; 32]));
        let initial_ssrc = u32::from_be_bytes(cipher.derive_hop_ssrc(0));
        Arc::new(ClientTransportInfo {
            cipher,
            sequence: Arc::new(AtomicU64::new(0)),
            assigned_ip: "10.0.0.3".to_string(),
            session_id: session_id.to_string(),
            nonce_prefix: [1, 2, 3, 4],
            remote_addr: ArcSwap::new(Arc::new("127.0.0.1:12345".parse().unwrap())),
            prev_remote_addr: ArcSwapOption::empty(),
            fingerprint: fingerprint.to_string(),
            user_id: None,
            protocol: "quic".to_string(),
            speed_limit_kbps: None,
            traffic_consumed: None,
            billing_type: None,
            group_name: None,
            traffic_limit: None,
            allowed_sessions: None,
            active_sessions: None,
            expires_at: None,
            last_activity: Arc::new(AtomicU64::new(current_timestamp_secs())),
            created_at: current_timestamp_secs(),
            quic_conn: ArcSwapOption::empty(),
            traffic_counters: OnceLock::new(),
            detected_udp_mask: AtomicU8::new(DetectedUdpMask::Unknown.as_u8()),
            rtp_clock: RtpClockState::new(),
            active_hop_epoch: AtomicU32::new(0),
            active_ssrc: AtomicU32::new(initial_ssrc),
        })
    }

    #[tokio::test]
    async fn suspended_session_resumes_only_for_same_identity() {
        let registry = registry();
        let client = client("session-1", "fingerprint-1");
        let (router, _receiver) = mpsc::channel(1);
        registry.pre_register_client(client.clone());
        registry.finalize_client(&client.assigned_ip, router);
        registry.suspend_client(client);

        assert!(!registry.can_resume("session-1", "somebody-else"));
        assert!(
            registry
                .take_suspended("session-1", "somebody-else")
                .is_none()
        );
        assert!(registry.can_resume("session-1", "fingerprint-1"));
        let resumed = registry
            .take_suspended("session-1", "fingerprint-1")
            .expect("session must resume");
        assert_eq!(resumed.assigned_ip, "10.0.0.3");
        assert!(!registry.can_resume("session-1", "fingerprint-1"));
    }

    #[test]
    fn admission_state_can_be_changed_by_control_plane() {
        let registry = registry();
        assert!(registry.is_accepting_connections());
        registry.set_accepting_connections(false);
        assert!(!registry.is_accepting_connections());
        registry.set_accepting_connections(true);
        assert!(registry.is_accepting_connections());
    }

    #[tokio::test]
    async fn traffic_snapshot_counts_decrypted_payload_bytes() {
        let registry = registry();
        let client = client("session-traffic", "fingerprint-traffic");
        let (router, mut receiver) = mpsc::channel(1);
        registry.pre_register_client(client.clone());
        registry.finalize_client(&client.assigned_ip, router);

        registry.record_rx(&client, 120, "quic");
        registry
            .route_packet_to_client(&client.assigned_ip, Bytes::from(vec![0; 80]))
            .await;
        assert_eq!(receiver.recv().await.unwrap().len(), 80);

        let snapshot = registry.traffic_snapshot();
        assert_eq!(snapshot.len(), 1);
        assert_eq!(snapshot[0].rx_bytes, 120);
        assert_eq!(snapshot[0].tx_bytes, 80);
    }

    #[tokio::test]
    async fn suspended_session_does_not_inflate_active_session_counts() {
        let registry = registry();
        let client = client("sess-ws", "fp-ws");
        let (router, _receiver) = mpsc::channel(1);
        registry.pre_register_client(client.clone());
        registry.finalize_client(&client.assigned_ip, router);
        assert_eq!(registry.active_session_count_for_fingerprint("fp-ws"), 1);

        registry.suspend_client(client);
        assert_eq!(registry.active_session_count_for_fingerprint("fp-ws"), 0);
        assert!(registry.active_session_counts().is_empty());
    }

    #[tokio::test]
    async fn roaming_keeps_previous_addr_accessible_and_cleans_up_on_next_hop() {
        let registry = registry();
        let client = client("sess-hop", "fp-hop");
        let addr1: SocketAddr = "127.0.0.1:12345".parse().unwrap();
        let addr2: SocketAddr = "127.0.0.1:22345".parse().unwrap();
        let addr3: SocketAddr = "127.0.0.1:32345".parse().unwrap();

        registry.pre_register_client(client.clone());
        assert!(registry.get_by_addr(&addr1).is_some());

        // Первый прыжок: оба адреса должны быть доступны для try_send
        registry.update_client_addr(&client, addr2);
        assert!(registry.get_by_addr(&addr1).is_some());
        assert!(registry.get_by_addr(&addr2).is_some());
        assert_eq!(**client.remote_addr.load(), addr2);

        // Запоздалый пакет со старого адреса в grace-окне не должен перекидывать remote_addr обратно
        registry.update_client_addr(&client, addr1);
        assert_eq!(**client.remote_addr.load(), addr2);

        // Второй прыжок: addr1 вытесняется, addr2 и addr3 оба доступны
        registry.update_client_addr(&client, addr3);
        assert!(registry.get_by_addr(&addr1).is_none());
        assert!(registry.get_by_addr(&addr2).is_some());
        assert!(registry.get_by_addr(&addr3).is_some());

        // Удаление клиента должно очистить оба адреса
        registry.remove_client(&client).await;
        assert!(registry.get_by_addr(&addr2).is_none());
        assert!(registry.get_by_addr(&addr3).is_none());
    }

    #[tokio::test]
    async fn ssrc_hop_epoch_advances_lookahead_and_cleans_up_stale_epochs() {
        let registry = registry();
        let client = client("sess-ssrc", "fp-ssrc");
        registry.pre_register_client(client.clone());

        let ssrc0 = client.cipher.derive_hop_ssrc(0);
        let ssrc1 = client.cipher.derive_hop_ssrc(1);
        let ssrc2 = client.cipher.derive_hop_ssrc(2);
        let ssrc10 = client.cipher.derive_hop_ssrc(10);

        assert_eq!(registry.get_by_ssrc(&ssrc0).map(|(_, e)| e), Some(0));
        assert_eq!(registry.get_by_ssrc(&ssrc1).map(|(_, e)| e), Some(1));
        assert!(registry.get_by_ssrc(&ssrc10).is_none());

        registry.advance_client_hop_epoch(&client, 2);
        assert_eq!(client.active_hop_epoch(), 2);
        assert_eq!(client.active_ssrc(), ssrc2);
        // Эпоха 1 остаётся в grace-окне, эпоха 0 удалена, эпоха 10 зарегистрирована в lookahead
        assert!(registry.get_by_ssrc(&ssrc0).is_none());
        assert_eq!(registry.get_by_ssrc(&ssrc1).map(|(_, e)| e), Some(1));
        assert_eq!(registry.get_by_ssrc(&ssrc10).map(|(_, e)| e), Some(10));

        registry.remove_client(&client).await;
        assert!(registry.get_by_ssrc(&ssrc1).is_none());
        assert!(registry.get_by_ssrc(&ssrc2).is_none());
        assert!(registry.get_by_ssrc(&ssrc10).is_none());
    }
}

struct SuspendedSession {
    client_info: Arc<ClientTransportInfo>,
    expires_at: Instant,
}

const RESUME_WINDOW: Duration = Duration::from_secs(anet_common::consts::WS_DEFAULT_RESUME_WINDOW_SECS);
/// Окно подавления ping-pong роуминга для запоздалых пакетов со старого сокета при Port Hopping.
const ROAM_REORDER_GRACE: Duration = Duration::from_secs(5);
/// Количество будущих эпох Port Hopping (`SSRC`), заранее регистрируемых для O(1) роутинга.
const SSRC_HOP_LOOKAHEAD: u32 = 8;

#[derive(Clone)]
pub struct ClientRegistry {
    clients_by_prefix: Arc<DashMap<[u8; 4], Arc<ClientTransportInfo>>>,
    clients_by_ssrc: Arc<DashMap<[u8; 4], (Arc<ClientTransportInfo>, u32)>>,
    clients_by_addr: Arc<DashMap<SocketAddr, Arc<ClientTransportInfo>>>,
    clients_by_ip: Arc<DashMap<String, Arc<ClientTransportInfo>>>,
    quic_router: Arc<DashMap<String, StreamSender>>,
    ipv4_router: Arc<DashMap<Ipv4Addr, (StreamSender, Option<Arc<TrafficCounters>>)>>,
    suspended_sessions: Arc<DashMap<String, SuspendedSession>>,
    resume_window: Duration,
    ip_pool: IpPool,
    accepting_connections: Arc<AtomicBool>,
    traffic_totals: Arc<DashMap<String, Arc<TrafficCounters>>>,
    shaper: Arc<ArcSwapOption<Shaper>>,
    state_changed: Arc<Notify>,
}

impl ClientRegistry {
    pub fn new(ip_pool: IpPool) -> Self {
        Self {
            clients_by_prefix: Arc::new(DashMap::new()),
            clients_by_ssrc: Arc::new(DashMap::new()),
            clients_by_addr: Arc::new(DashMap::new()),
            clients_by_ip: Arc::new(DashMap::new()),
            quic_router: Arc::new(DashMap::new()),
            ipv4_router: Arc::new(DashMap::new()),
            suspended_sessions: Arc::new(DashMap::new()),
            resume_window: RESUME_WINDOW,
            ip_pool,
            accepting_connections: Arc::new(AtomicBool::new(true)),
            traffic_totals: Arc::new(DashMap::new()),
            shaper: Arc::new(ArcSwapOption::empty()),
            state_changed: Arc::new(Notify::new()),
        }
    }

    pub fn with_resume_window(mut self, resume_window: Duration) -> Self {
        self.resume_window = resume_window;
        self
    }

    pub async fn wait_state_changed(&self) {
        self.state_changed.notified().await;
    }

    pub fn get_by_session(&self, session_id: &str) -> Option<Arc<ClientTransportInfo>> {
        self.clients_by_ip
            .iter()
            .find(|entry| entry.value().session_id == session_id)
            .map(|entry| entry.value().clone())
    }

    /// Удаляет активную (возможно полумёртвую) сессию, если она принадлежит
    /// тому же `fingerprint` и имеет ровно указанный `session_id`.
    pub async fn remove_active_session_if_matching(
        &self,
        session_id: &str,
        fingerprint: &str,
    ) -> bool {
        if session_id.is_empty() {
            return false;
        }
        let target = self
            .clients_by_ip
            .iter()
            .find(|entry| {
                entry.value().session_id == session_id
                    && entry.value().fingerprint == fingerprint
            })
            .map(|entry| entry.value().clone());

        if let Some(client) = target {
            info!(
                "[Registry] Displacing active session {} (IP: {}, proto: {}) for FP {} during reconnect",
                client.session_id, client.assigned_ip, client.protocol, fingerprint
            );
            self.remove_client(&client).await;
            true
        } else {
            false
        }
    }

    pub fn set_shaper(&self, shaper: Arc<Shaper>) {
        self.shaper.store(Some(shaper));
    }

    fn apply_shaper_limit(&self, client_info: &ClientTransportInfo) {
        let (Some(shaper), Some(kbps)) = (self.shaper.load().clone(), client_info.speed_limit_kbps)
        else {
            return;
        };
        let Ok(ip) = client_info.assigned_ip.parse::<Ipv4Addr>() else {
            return;
        };
        tokio::spawn(async move {
            if kbps == 0 {
                shaper.clear_limit(ip).await;
            } else if let Err(e) = shaper.set_limit(ip, kbps).await {
                warn!("[Shaper] Failed to apply speed limit for {}: {}", ip, e);
            }
        });
    }

    fn clear_shaper_limit(&self, assigned_ip: &str) {
        let Some(shaper) = self.shaper.load().clone() else {
            return;
        };
        let Ok(ip) = assigned_ip.parse::<Ipv4Addr>() else {
            return;
        };
        tokio::spawn(async move {
            shaper.clear_limit(ip).await;
        });
    }

    pub fn get_network_params(&self) -> (String, String, i32) {
        (
            self.ip_pool.netmask.to_string(),
            self.ip_pool.gateway.to_string(),
            self.ip_pool.mtu as i32,
        )
    }

    pub fn active_connection_count(&self) -> usize {
        // quic_router содержит только завершённые и реально обслуживаемые
        // подключения, поэтому это значение подходит для least-connections.
        self.quic_router.len()
    }

    /// Возвращает декларативный снимок живых логических сессий по каждому fingerprint на этой ноде.
    /// Учитываются только реально обслуживаемые (финализированные) сессии в `quic_router`.
    pub fn active_session_counts(&self) -> Vec<NodeSessionCountItem> {
        let mut stats: HashMap<String, (u32, u64)> = HashMap::new();
        let mut seen_sessions = HashSet::new();

        for entry in self.clients_by_ip.iter() {
            let info = entry.value();
            if !self.quic_router.contains_key(&info.assigned_ip) {
                continue;
            }
            if seen_sessions.insert(info.session_id.clone()) {
                let item = stats
                    .entry(info.fingerprint.clone())
                    .or_insert((0, info.created_at));
                item.0 += 1;
                if info.created_at < item.1 {
                    item.1 = info.created_at;
                }
            }
        }

        stats
            .into_iter()
            .map(|(fingerprint, (count, oldest_created_at))| NodeSessionCountItem {
                fingerprint,
                count,
                oldest_created_at,
            })
            .collect()
    }

    /// Возвращает фактическое число живых (финализированных) сессий указанного `fingerprint` на этой ноде.
    pub fn active_session_count_for_fingerprint(&self, fingerprint: &str) -> u32 {
        let mut seen_sessions = HashSet::new();
        for entry in self.clients_by_ip.iter() {
            let info = entry.value();
            if info.fingerprint == fingerprint && self.quic_router.contains_key(&info.assigned_ip) {
                seen_sessions.insert(info.session_id.clone());
            }
        }
        seen_sessions.len() as u32
    }

    pub fn is_accepting_connections(&self) -> bool {
        self.accepting_connections.load(Ordering::Acquire)
    }

    pub fn set_accepting_connections(&self, accepting: bool) {
        // Admission влияет только на новые handshake; уже установленные
        // логические сессии продолжают работать и могут быть resumed.
        self.accepting_connections.store(accepting, Ordering::Release);
        info!("[ControlPlane] accepting_connections={accepting}");
    }

    pub fn touch_client(&self, client: &ClientTransportInfo) {
        client.last_activity.store(current_timestamp_secs(), Ordering::Relaxed);
    }

    pub fn record_rx(&self, client: &ClientTransportInfo, bytes: usize, protocol: &str) {
        client.last_activity.store(current_timestamp_secs(), Ordering::Relaxed);
        if let Some(counters) = client.traffic_counters.get() {
            counters.rx_bytes.fetch_add(bytes as u64, Ordering::Relaxed);
        } else {
            self.traffic_counters(client, protocol)
                .rx_bytes
                .fetch_add(bytes as u64, Ordering::Relaxed);
        }
    }

    /// Проверяет и выселяет сессии, от которых не было входящих пакетов дольше timeout_secs
    pub async fn cleanup_inactive_clients(&self, timeout_secs: u64) {
        let now = current_timestamp_secs();
        let dead_clients: Vec<Arc<ClientTransportInfo>> = self.clients_by_ip
            .iter()
            .filter(|entry| {
                let last = entry.value().last_activity.load(Ordering::Relaxed);
                now.saturating_sub(last) > timeout_secs
            })
            .map(|entry| entry.value().clone())
            .collect();

        for client in dead_clients {
            info!(
                "[Registry] Client {} (FP: {}, proto: {}) inactive for >{}s. Evicting dead session.",
                client.assigned_ip, client.fingerprint, client.protocol, timeout_secs
            );
            self.remove_client(&client).await;
        }
    }

    /// Точечно проверяет и выселяет неактивные сессии конкретного `fingerprint`, молчащие дольше `timeout_secs`
    pub async fn cleanup_inactive_for_fingerprint(&self, fingerprint: &str, timeout_secs: u64) {
        let now = current_timestamp_secs();
        let dead_clients: Vec<Arc<ClientTransportInfo>> = self
            .clients_by_ip
            .iter()
            .filter(|entry| {
                entry.value().fingerprint == fingerprint
                    && now.saturating_sub(entry.value().last_activity.load(Ordering::Relaxed))
                        > timeout_secs
            })
            .map(|entry| entry.value().clone())
            .collect();

        for client in dead_clients {
            info!(
                "[Registry] Client {} (FP: {}, proto: {}) inactive for >{}s before new handshake. Evicting dead session.",
                client.assigned_ip, client.fingerprint, client.protocol, timeout_secs
            );
            self.remove_client(&client).await;
        }
    }

    pub fn traffic_snapshot(&self) -> Vec<TrafficUsageSample> {
        let active_sessions: HashSet<String> = self.clients_by_prefix
            .iter()
            .map(|entry| format!("{}#{}", entry.value().fingerprint, entry.value().protocol))
            .collect();

        self.traffic_totals
            .iter()
            .filter(|entry| {
                let key = format!("{}#{}", entry.value().fingerprint, entry.value().protocol);
                active_sessions.contains(&key)
            })
            .map(|entry| TrafficUsageSample {
                user_id: entry.value().user_id.clone(),
                fingerprint: entry.value().fingerprint.clone(),
                rx_bytes: entry.value().rx_bytes.load(Ordering::Relaxed),
                tx_bytes: entry.value().tx_bytes.load(Ordering::Relaxed),
                protocol: Some(entry.value().protocol.clone()),
            })
            .collect()
    }

    fn traffic_counters(&self, client: &ClientTransportInfo, protocol: &str) -> Arc<TrafficCounters> {
        let key = format!("{}#{}", client.fingerprint, protocol);
        self.traffic_totals
            .entry(key)
            .or_insert_with(|| Arc::new(TrafficCounters {
                user_id: client.user_id.clone(),
                fingerprint: client.fingerprint.clone(),
                protocol: protocol.to_string(),
                rx_bytes: AtomicU64::new(0),
                tx_bytes: AtomicU64::new(0),
            }))
            .clone()
    }

    pub fn pre_register_client(&self, client_info: Arc<ClientTransportInfo>) {
        let remote_addr = **client_info.remote_addr.load();
        info!(
            "[Registry] Pre-registered client {} for address {}",
            client_info.assigned_ip, remote_addr
        );

        // Если у этого же ключа и протокола висела приостановленная (suspended) сессия,
        // которая не была возобновлена (клиент сделал полный новый handshake), закрываем её сразу,
        // чтобы она не задваивала счётчик active_session_counts.
        let stale_suspended: Vec<String> = self
            .suspended_sessions
            .iter()
            .filter(|e| {
                e.value().client_info.fingerprint == client_info.fingerprint
                    && e.value().client_info.protocol == client_info.protocol
                    && e.key() != &client_info.session_id
            })
            .map(|e| e.key().clone())
            .collect();
        for sid in stale_suspended {
            if let Some((_, suspended)) = self.suspended_sessions.remove(&sid) {
                if suspended.client_info.assigned_ip != client_info.assigned_ip {
                    if let Ok(ip_addr) = suspended.client_info.assigned_ip.parse::<Ipv4Addr>() {
                        self.ip_pool.release(ip_addr);
                    }
                    self.clear_shaper_limit(&suspended.client_info.assigned_ip);
                }
            }
        }

        // Если с этого же remote_addr (например, IP:0 за прокси в WS/AHTTP или тот же endpoint в WRTC/QUIC)
        // тот же ключ делает новый handshake, вытесняем старую сессию сразу при регистрации.
        if let Some((_, displaced)) = self.clients_by_addr.remove(&remote_addr) {
            if displaced.session_id != client_info.session_id
                && displaced.fingerprint == client_info.fingerprint
            {
                info!(
                    "[Registry] Address {} reconnect for FP {}: displacing previous session {} (IP: {})",
                    remote_addr, client_info.fingerprint, displaced.session_id, displaced.assigned_ip
                );
                self.quic_router.remove(&displaced.assigned_ip);
                if let Ok(ip_addr) = displaced.assigned_ip.parse::<Ipv4Addr>() {
                    self.ipv4_router.remove(&ip_addr);
                }
                self.clients_by_prefix.remove(&displaced.nonce_prefix);
                self.remove_client_ssrcs(&displaced);
                self.clients_by_ip.remove(&displaced.assigned_ip);
                self.remove_client_addrs(&displaced);
                if displaced.assigned_ip != client_info.assigned_ip {
                    self.clear_shaper_limit(&displaced.assigned_ip);
                    if let Ok(ip_addr) = displaced.assigned_ip.parse::<Ipv4Addr>() {
                        self.ip_pool.release(ip_addr);
                    }
                }
            } else if displaced.session_id != client_info.session_id {
                // Если по этому адресу (например, за общим NAT с port=0) был другой пользователь, не теряем его
                self.clients_by_addr.insert(remote_addr, displaced);
            }
        }

        // Если на этом же виртуальном IP (например, static_ip) висела старая сессия,
        // очищаем её маршруты и записи перед регистрацией новой.
        if let Some((_, displaced)) = self.clients_by_ip.remove(&client_info.assigned_ip) {
            if displaced.session_id != client_info.session_id {
                warn!(
                    "[Registry] IP {} was held by old session {} (FP: {}). Displacing old session.",
                    client_info.assigned_ip, displaced.session_id, displaced.fingerprint
                );
                if let Some(conn) = displaced.quic_conn.swap(None) {
                    conn.close(0u32.into(), b"Disconnected by admin");
                }
                self.quic_router.remove(&displaced.assigned_ip);
                if let Ok(ip_addr) = displaced.assigned_ip.parse::<Ipv4Addr>() {
                    self.ipv4_router.remove(&ip_addr);
                }
                self.clients_by_prefix.remove(&displaced.nonce_prefix);
                self.remove_client_ssrcs(&displaced);
                self.remove_client_addrs(&displaced);
            }
        }

        let counters = self.traffic_counters(&client_info, &client_info.protocol);
        let _ = client_info.traffic_counters.set(counters);

        self.clients_by_prefix
            .insert(client_info.nonce_prefix, client_info.clone());
        let start_epoch = client_info.active_hop_epoch();
        self.register_ssrc_window(
            &client_info,
            start_epoch,
            start_epoch.saturating_add(SSRC_HOP_LOOKAHEAD),
        );
        self.clients_by_addr.insert(remote_addr, client_info.clone());
        self.clients_by_ip
            .insert(client_info.assigned_ip.clone(), client_info.clone());
        self.apply_shaper_limit(&client_info);
    }

    pub fn is_session_active(&self, session_id: &str) -> bool {
        self.clients_by_ip
            .iter()
            .any(|entry| entry.value().session_id == session_id)
    }

    pub fn finalize_client(&self, client_ip: &str, router_sender: StreamSender) {
        if let Ok(ipv4) = client_ip.parse::<Ipv4Addr>() {
            let counters = self.clients_by_ip.get(client_ip).map(|client| {
                client
                    .traffic_counters
                    .get()
                    .cloned()
                    .unwrap_or_else(|| self.traffic_counters(&client, &client.protocol))
            });
            self.ipv4_router
                .insert(ipv4, (router_sender.clone(), counters));
        }
        self.quic_router
            .insert(client_ip.to_string(), router_sender);
        self.state_changed.notify_one();
        info!(
            "[Registry] Finalized client {}. Total active clients: {}",
            client_ip,
            self.quic_router.len()
        );
    }

    fn cleanup_traffic_totals_if_no_active_sessions(&self, fingerprint: &str, protocol: &str) {
        let still_active = self.clients_by_ip.iter().any(|e| {
            e.value().fingerprint == fingerprint && e.value().protocol == protocol
        }) || self.suspended_sessions.iter().any(|e| {
            e.value().client_info.fingerprint == fingerprint
                && e.value().client_info.protocol == protocol
        });
        if !still_active {
            let key = format!("{}#{}", fingerprint, protocol);
            self.traffic_totals.remove(&key);
        }
    }

    pub async fn remove_client(&self, client_info: &ClientTransportInfo) {
        let client_ip = &client_info.assigned_ip;

        self.suspended_sessions.remove(&client_info.session_id);

        // АТОМАРНАЯ ЗАЩИТА: удаляем роутер и записи реестра только если текущая сессия
        // по данному IP действительно совпадает с удаляемой (защита от гонки при реконнекте/перезахвате IP).
        let is_current = self
            .clients_by_ip
            .get(client_ip)
            .is_some_and(|current| current.session_id == client_info.session_id);

        if is_current {
            // ВАЖНО: закрываем QUIC-соединение ДО удаления записи из clients_by_addr,
            // чтобы MultiKeyAnetUdpSocket::try_send смог зашифровать и отправить пакет CONNECTION_CLOSE клиенту.
            if let Some(conn) = client_info.quic_conn.swap(None) {
                conn.close(0u32.into(), b"Disconnected by admin");
            }

            if self
                .clients_by_ip
                .remove_if(client_ip, |_, current| {
                    current.session_id == client_info.session_id
                })
                .is_some()
            {
                self.quic_router.remove(client_ip);
                if let Ok(ip_addr) = client_ip.parse::<Ipv4Addr>() {
                    self.ipv4_router.remove(&ip_addr);
                }
                self.clients_by_prefix
                    .remove_if(&client_info.nonce_prefix, |_, current| {
                        current.session_id == client_info.session_id
                    });
                self.remove_client_ssrcs(client_info);
                self.remove_client_addrs(client_info);
                self.clear_shaper_limit(client_ip);

                // Очищаем локальные счетчики трафика только если у этого ключа+протокола больше нет живых сессий
                self.cleanup_traffic_totals_if_no_active_sessions(
                    &client_info.fingerprint,
                    &client_info.protocol,
                );

                if let Ok(ip_addr) = client_ip.parse::<Ipv4Addr>() {
                    self.ip_pool.release(ip_addr);
                }
                self.state_changed.notify_one();
                info!("[Registry] Client {} removed.", client_ip);
            } else {
                info!(
                    "[Registry] Skip removing IP {} routes: session {} was concurrently replaced",
                    client_ip, client_info.session_id
                );
            }
        } else {
            info!(
                "[Registry] Skip removing IP {} routes: session {} already removed or replaced",
                client_ip, client_info.session_id
            );
        }
    }

    pub fn suspend_client(&self, client_info: Arc<ClientTransportInfo>) {
        let client_ip = client_info.assigned_ip.clone();

        // АТОМАРНАЯ ЗАЩИТА: очищаем роутер и переводим сессию в suspended ТОЛЬКО если
        // в таблице активных клиентов сейчас действительно числится именно ЭТА сессия,
        // а не более новая (и она ещё не была вытеснена через remove_client).
        let removed_current = self
            .clients_by_ip
            .remove_if(&client_ip, |_, current| {
                current.session_id == client_info.session_id
            })
            .is_some();

        if !removed_current {
            info!(
                "[Registry] Skip suspending IP {}: session {} already removed or superseded",
                client_ip, client_info.session_id
            );
            return;
        }

        self.quic_router.remove(&client_ip);
        if let Ok(ip_addr) = client_ip.parse::<Ipv4Addr>() {
            self.ipv4_router.remove(&ip_addr);
        }
        self.clients_by_prefix
            .remove_if(&client_info.nonce_prefix, |_, current| {
                current.session_id == client_info.session_id
            });
        self.remove_client_ssrcs(&client_info);
        self.remove_client_addrs(&client_info);

        // ПРИМЕЧАНИЕ: лимит скорости намеренно НЕ снимается — плановая
        // ротация WS-сессии ожидаемо резюмируется на том же assigned_ip, и
        // держать правило в BPF-карте дешевле, чем пересоздавать его.
        self.suspended_sessions.insert(
            client_info.session_id.clone(),
            SuspendedSession {
                client_info,
                expires_at: Instant::now() + self.resume_window,
            },
        );
        self.state_changed.notify_one();
        info!("[Registry] Session {} suspended for WS resume", client_ip);
    }

    pub fn take_suspended(
        &self,
        session_id: &str,
        fingerprint: &str,
    ) -> Option<Arc<ClientTransportInfo>> {
        if session_id.is_empty() {
            return None;
        }
        let valid = self
            .suspended_sessions
            .get(session_id)
            .is_some_and(|entry| {
                entry.expires_at > Instant::now() && entry.client_info.fingerprint == fingerprint
            });
        if !valid {
            return None;
        }
        self.suspended_sessions
            .remove(session_id)
            .map(|(_, session)| session.client_info)
    }

    pub fn can_resume(&self, session_id: &str, fingerprint: &str) -> bool {
        !session_id.is_empty()
            && self
                .suspended_sessions
                .get(session_id)
                .is_some_and(|entry| {
                    entry.expires_at > Instant::now()
                        && entry.client_info.fingerprint == fingerprint
                })
    }

    pub async fn cleanup_suspended(&self) {
        let expired: Vec<String> = self
            .suspended_sessions
            .iter()
            .filter(|entry| entry.expires_at <= Instant::now())
            .map(|entry| entry.key().clone())
            .collect();
        for session_id in expired {
            if let Some((_, session)) = self.suspended_sessions.remove(&session_id) {
                self.finish_suspended(session.client_info).await;
            }
        }
    }

    async fn finish_suspended(&self, client_info: Arc<ClientTransportInfo>) {
        let ip_still_in_use = self
            .clients_by_ip
            .contains_key(&client_info.assigned_ip);
        if !ip_still_in_use {
            if let Ok(ip_addr) = client_info.assigned_ip.parse::<Ipv4Addr>() {
                self.ip_pool.release(ip_addr);
            }
            self.clear_shaper_limit(&client_info.assigned_ip);
        }

        // Очищаем локальные счетчики трафика только если у этого ключа+протокола больше нет живых сессий
        self.cleanup_traffic_totals_if_no_active_sessions(
            &client_info.fingerprint,
            &client_info.protocol,
        );

        info!(
            "[Registry] Suspended session {} expired",
            client_info.session_id
        );
    }

    pub fn allocate_ip(&self) -> Option<Ipv4Addr> {
        self.ip_pool.allocate()
    }

    pub fn get_by_addr(&self, remote_addr: &SocketAddr) -> Option<Arc<ClientTransportInfo>> {
        self.clients_by_addr
            .get(remote_addr)
            .map(|entry| entry.value().clone())
    }

    pub fn get_by_prefix(&self, nonce_prefix: &[u8; 4]) -> Option<Arc<ClientTransportInfo>> {
        self.clients_by_prefix
            .get(nonce_prefix)
            .map(|entry| entry.value().clone())
    }

    pub fn get_by_ssrc(&self, ssrc: &[u8; 4]) -> Option<(Arc<ClientTransportInfo>, u32)> {
        self.clients_by_ssrc
            .get(ssrc)
            .map(|entry| entry.value().clone())
    }

    fn register_ssrc_window(
        &self,
        client_info: &Arc<ClientTransportInfo>,
        from_epoch: u32,
        to_epoch: u32,
    ) {
        if client_info.protocol != "quic" {
            return;
        }
        for epoch in from_epoch..=to_epoch {
            let ssrc = client_info.cipher.derive_hop_ssrc(epoch);
            self.clients_by_ssrc
                .insert(ssrc, (client_info.clone(), epoch));
        }
    }

    fn remove_client_ssrcs(&self, client_info: &ClientTransportInfo) {
        if client_info.protocol != "quic" {
            return;
        }
        let active = client_info.active_hop_epoch();
        let from_epoch = active.saturating_sub(1);
        let to_epoch = active.saturating_add(SSRC_HOP_LOOKAHEAD);
        for epoch in from_epoch..=to_epoch {
            let ssrc = client_info.cipher.derive_hop_ssrc(epoch);
            self.clients_by_ssrc.remove_if(&ssrc, |_, (current, _)| {
                current.session_id == client_info.session_id
            });
        }
    }

    /// Переводит серверную сессию на новую эпоху Port Hopping `seen_epoch`:
    /// обновляет `active_ssrc`, сбрасывает Downlink `RTP SeqNum`/`Timestamp`/`PictureID`,
    /// расширяет окно предрегистрации и оставляет предыдущую эпоху в grace-окне.
    pub fn advance_client_hop_epoch(&self, client_info: &Arc<ClientTransportInfo>, seen_epoch: u32) {
        let mut current = client_info.active_hop_epoch.load(Ordering::Relaxed);
        while seen_epoch > current {
            match client_info.active_hop_epoch.compare_exchange_weak(
                current,
                seen_epoch,
                Ordering::AcqRel,
                Ordering::Relaxed,
            ) {
                Ok(_) => {
                    let new_ssrc = client_info.cipher.derive_hop_ssrc(seen_epoch);
                    client_info
                        .active_ssrc
                        .store(u32::from_be_bytes(new_ssrc), Ordering::Relaxed);
                    client_info.rtp_clock.reset_for_hop();

                    // Расширяем lookahead-окно вперёд, если сессия ещё активна
                    let still_registered = self
                        .clients_by_prefix
                        .get(&client_info.nonce_prefix)
                        .is_some_and(|cur| cur.session_id == client_info.session_id);
                    if still_registered {
                        let old_hi = current.saturating_add(SSRC_HOP_LOOKAHEAD);
                        let new_hi = seen_epoch.saturating_add(SSRC_HOP_LOOKAHEAD);
                        if new_hi > old_hi {
                            self.register_ssrc_window(client_info, old_hi.saturating_add(1), new_hi);
                        }
                    }

                    // Удаляем устаревшие эпохи старше `seen_epoch - 1` (предыдущую оставляем в grace)
                    let prune_from = current.saturating_sub(1);
                    let keep_from = seen_epoch.saturating_sub(1);
                    for stale_epoch in prune_from..keep_from {
                        let stale_ssrc = client_info.cipher.derive_hop_ssrc(stale_epoch);
                        self.clients_by_ssrc
                            .remove_if(&stale_ssrc, |_, (cur, _)| {
                                cur.session_id == client_info.session_id
                            });
                    }
                    return;
                }
                Err(actual) => current = actual,
            }
        }
    }

    /// Медленный путь для `UdpMask::Xor` при NAT Rebinding / Port Hopping с неизвестного `SocketAddr`.
    /// Перебирает только активные QUIC-сессии в режиме `Xor`/`Unknown` через быструю 4-байтную проверку HP-маски.
    pub fn find_xor_client_for_packet(&self, raw: &[u8]) -> Option<Arc<ClientTransportInfo>> {
        for entry in self.clients_by_prefix.iter() {
            let ci = entry.value();
            if ci.protocol != "quic" {
                continue;
            }
            if !matches!(
                ci.detected_udp_mask(),
                DetectedUdpMask::Xor | DetectedUdpMask::Unknown
            ) {
                continue;
            }
            if matches_xor_prefix(&ci.cipher, &ci.nonce_prefix, raw) {
                return Some(ci.clone());
            }
        }
        None
    }

    fn remove_client_addrs(&self, client_info: &ClientTransportInfo) {
        let remote_addr = **client_info.remote_addr.load();
        self.clients_by_addr
            .remove_if(&remote_addr, |_, current| {
                current.session_id == client_info.session_id
            });
        if let Some(prev) = client_info.prev_remote_addr.swap(None) {
            self.clients_by_addr.remove_if(&prev.0, |_, current| {
                current.session_id == client_info.session_id
            });
        }
    }

    pub fn update_client_addr(&self, client_info: &Arc<ClientTransportInfo>, new_addr: SocketAddr) {
        // NAT rebinding / Port Hopping is rare. Keep the common path read-only and allocation-free
        // instead of swapping a new Arc for every received QUIC datagram.
        if **client_info.remote_addr.load() == new_addr {
            return;
        }

        // Запоздалые/переупорядоченные пакеты со старого draining-сокета сразу после Port Hop
        // не должны вызывать ping-pong переключение remote_addr обратно.
        if let Some(prev) = client_info.prev_remote_addr.load_full() {
            if prev.0 == new_addr && prev.1.elapsed() < ROAM_REORDER_GRACE {
                return;
            }
        }

        // Не воскрешаем уже вытесненную/удалённую сессию в clients_by_addr.
        let still_registered = self
            .clients_by_prefix
            .get(&client_info.nonce_prefix)
            .is_some_and(|current| current.session_id == client_info.session_id);
        if !still_registered {
            return;
        }

        let old_addr_arc = client_info.remote_addr.swap(Arc::new(new_addr));
        let old_addr = *old_addr_arc;

        if old_addr == new_addr {
            return;
        }

        // Оставляем old_addr в clients_by_addr до следующего прыжка (или удаления сессии):
        // во время RFC 9000 Path Validation и drain-окна серверный Quinn продолжает слать
        // уже поставленные в очередь пакеты на old_addr и одновременно шлёт PATH_CHALLENGE на new_addr.
        let evicted_prev = client_info
            .prev_remote_addr
            .swap(Some(Arc::new((old_addr, Instant::now()))));
        if let Some(prev) = evicted_prev {
            if prev.0 != new_addr && prev.0 != old_addr {
                self.clients_by_addr.remove_if(&prev.0, |_, current| {
                    current.session_id == client_info.session_id
                });
            }
        }

        self.clients_by_addr.insert(new_addr, client_info.clone());
        info!(
            "[Registry] Client {} roamed from {} to {}",
            client_info.assigned_ip, old_addr, new_addr
        );
    }

    pub async fn route_packet_to_ipv4(&self, dst_ip: Ipv4Addr, packet: Bytes) {
        static LAST_ROUTE_DROP_LOG_SECS: AtomicU64 = AtomicU64::new(0);
        let route = self
            .ipv4_router
            .get(&dst_ip)
            .map(|entry| (entry.value().0.clone(), entry.value().1.clone()));
        if let Some((sender, counters)) = route {
            let packet_len = packet.len();
            match sender.try_send(packet) {
                Ok(()) => {
                    if let Some(counters) = counters {
                        counters.tx_bytes.fetch_add(packet_len as u64, Ordering::Relaxed);
                    }
                }
                Err(tokio::sync::mpsc::error::TrySendError::Full(_)) => {
                    let now = current_timestamp_secs();
                    let prev = LAST_ROUTE_DROP_LOG_SECS.load(Ordering::Relaxed);
                    if now.saturating_sub(prev) >= 5
                        && LAST_ROUTE_DROP_LOG_SECS
                            .compare_exchange(prev, now, Ordering::Relaxed, Ordering::Relaxed)
                            .is_ok()
                    {
                        warn!(
                            "[Registry] Downlink queue full for {}, tail-dropping packet",
                            dst_ip
                        );
                    }
                }
                Err(tokio::sync::mpsc::error::TrySendError::Closed(_)) => {
                    let now = current_timestamp_secs();
                    let prev = LAST_ROUTE_DROP_LOG_SECS.load(Ordering::Relaxed);
                    if now.saturating_sub(prev) >= 5
                        && LAST_ROUTE_DROP_LOG_SECS
                            .compare_exchange(prev, now, Ordering::Relaxed, Ordering::Relaxed)
                            .is_ok()
                    {
                        warn!("[Registry] Failed to route to {}: channel closed.", dst_ip);
                    }
                }
            }
        }
    }

    pub async fn route_packet_to_client(&self, dst_ip: &str, packet: Bytes) {
        static LAST_CLIENT_DROP_LOG_SECS: AtomicU64 = AtomicU64::new(0);
        if let Ok(ipv4) = dst_ip.parse::<Ipv4Addr>() {
            self.route_packet_to_ipv4(ipv4, packet).await;
            return;
        }
        let sender_opt = self.quic_router.get(dst_ip).map(|s| s.value().clone());
        if let Some(sender) = sender_opt {
            let packet_len = packet.len();
            match sender.try_send(packet) {
                Ok(()) => {
                    if let Some(client) = self.clients_by_ip.get(dst_ip) {
                        if let Some(counters) = client.traffic_counters.get() {
                            counters.tx_bytes.fetch_add(packet_len as u64, Ordering::Relaxed);
                        } else {
                            self.traffic_counters(&client, &client.protocol)
                                .tx_bytes
                                .fetch_add(packet_len as u64, Ordering::Relaxed);
                        }
                    }
                }
                Err(tokio::sync::mpsc::error::TrySendError::Full(_)) => {
                    let now = current_timestamp_secs();
                    let prev = LAST_CLIENT_DROP_LOG_SECS.load(Ordering::Relaxed);
                    if now.saturating_sub(prev) >= 5
                        && LAST_CLIENT_DROP_LOG_SECS
                            .compare_exchange(prev, now, Ordering::Relaxed, Ordering::Relaxed)
                            .is_ok()
                    {
                        warn!(
                            "[Registry] Downlink queue full for {}, tail-dropping packet",
                            dst_ip
                        );
                    }
                }
                Err(tokio::sync::mpsc::error::TrySendError::Closed(_)) => {
                    let now = current_timestamp_secs();
                    let prev = LAST_CLIENT_DROP_LOG_SECS.load(Ordering::Relaxed);
                    if now.saturating_sub(prev) >= 5
                        && LAST_CLIENT_DROP_LOG_SECS
                            .compare_exchange(prev, now, Ordering::Relaxed, Ordering::Relaxed)
                            .is_ok()
                    {
                        warn!("[Registry] Failed to route to {}: channel closed.", dst_ip);
                    }
                }
            }
        }
    }

    /// Отключает самую старую сессию пользователя с указанным `fingerprint` (FIFO).
    pub async fn disconnect_by_fingerprint(&self, fingerprint: &str) -> bool {
        let mut matching: Vec<Arc<ClientTransportInfo>> = self
            .clients_by_ip
            .iter()
            .filter(|entry| entry.value().fingerprint == fingerprint)
            .map(|entry| entry.value().clone())
            .collect();

        matching.sort_by_key(|c| (c.created_at, c.last_activity.load(Ordering::Relaxed)));

        if let Some(oldest_client) = matching.into_iter().next() {
            info!(
                "[Registry] Disconnecting oldest session {} (IP: {}, proto: {}) for fingerprint {}",
                oldest_client.session_id, oldest_client.assigned_ip, oldest_client.protocol, fingerprint
            );
            self.remove_client(&oldest_client).await;
            true
        } else {
            false
        }
    }
}
