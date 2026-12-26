use log::{debug, warn};
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::ops::Add;
use std::time::{Duration, Instant};
use stun::attributes::*;
use stun::error_code::*;
use stun::fingerprint::*;
use stun::integrity::*;
use stun::message::*;
use stun::textattrs::*;

use super::permission::*;
use super::transaction::*;
use crate::proto;

use crate::client::binding::BindingState;
use crate::client::{Client, Event, RelayedAddr};
use shared::error::{Error, Result};

const PERM_REFRESH_INTERVAL: Duration = Duration::from_secs(120);
// https://datatracker.ietf.org/doc/html/rfc8656#name-permissions-2
// The Permission Lifetime MUST be 300 seconds (= 5 minutes).
const PERM_LIFETIME: Duration = Duration::from_secs(300);
/// How many times in a row a request may be rejected with 438 (Stale Nonce) before the client
/// stops retrying it. Each rejection carries a fresh nonce, so a well-behaved server accepts the
/// first retry; the bound only stops a server that keeps rejecting from looping the client.
pub(super) const MAX_RETRY_ATTEMPTS: u16 = 3;
/// How soon a refresh that got no answer is tried again.
///
/// The refresh timers move a full interval ahead when a refresh is sent, not when it is
/// answered. Waiting that interval after a lost refresh leaves little or no margin: at the
/// default allocation interval of half the lifetime, the next attempt lands on the moment the
/// server expires the allocation.
const REFRESH_RETRY_INTERVAL: Duration = Duration::from_secs(5);
/// Smallest step the allocation-refresh timer may advance by.
///
/// The timer advances by a fixed cadence from its own previous value, which keeps the refresh
/// schedule drift-free. That only works while the step is positive. `lifetime` is assigned
/// straight from the server's LIFETIME attribute, and a refresh carrying `LIFETIME=0` — how
/// RFC 5766 deallocates, and what [`Relay::close`] sends — makes `lifetime / 2` zero. The timer
/// then freezes on an already-expired instant and `poll_timeout` reports that same instant
/// forever. A caller that treats an expired deadline as "handle it and go round again" spins
/// on it without ever reaching its socket reads, which is
/// [webrtc#862](https://github.com/webrtc-rs/webrtc/issues/862).
const MIN_ALLOC_REFRESH_INTERVAL: Duration = Duration::from_secs(1);

fn allocation_refresh_interval(lifetime: Duration, interval_cap: Option<Duration>) -> Duration {
    let half_lifetime = lifetime / 2;
    interval_cap
        .map_or(half_lifetime, |cap| half_lifetime.min(cap))
        .max(MIN_ALLOC_REFRESH_INTERVAL)
}

// RelayState is a set of params use by Relay
pub(crate) struct RelayState {
    pub(crate) relayed_addr: RelayedAddr,
    /// The long-term credential key the allocation's requests are signed with; empty for an
    /// allocation the server granted without authentication (RFC 8656 §7.2), whose requests
    /// carry no USERNAME, REALM, NONCE or MESSAGE-INTEGRITY.
    pub(crate) long_term_integrity_key: Vec<u8>,
    pub(crate) nonce: Nonce,
    pub(crate) lifetime: Duration,
    allocation_refresh_interval_cap: Option<Duration>,
    // Keyed by peer IP: a permission covers the IP address only and ignores the port
    // (RFC 8656 §9).
    perm_map: HashMap<IpAddr, Permission>,
    // A pending request is not a grant. Keep the caller's id across 438 retries.
    pending_permissions: HashMap<IpAddr, TransactionId>,
    refresh_alloc_timer: Instant,
    refresh_perms_timer: Instant,
}

impl RelayState {
    pub(super) fn new(
        now: Instant,
        relayed_addr: RelayedAddr,
        long_term_integrity_key: Vec<u8>,
        nonce: Nonce,
        lifetime: Duration,
        allocation_refresh_interval_cap: Option<Duration>,
    ) -> Self {
        debug!("initial lifetime: {} seconds", lifetime.as_secs());

        Self {
            relayed_addr,
            long_term_integrity_key,
            nonce,
            lifetime,
            allocation_refresh_interval_cap,
            perm_map: HashMap::new(),
            pending_permissions: HashMap::new(),
            refresh_alloc_timer: now.add(allocation_refresh_interval(
                lifetime,
                allocation_refresh_interval_cap,
            )),
            refresh_perms_timer: now.add(PERM_REFRESH_INTERVAL),
        }
    }

    fn permitted(&self, peer: SocketAddr, now: Instant) -> bool {
        self.perm_map
            .get(&peer.ip())
            .is_some_and(|p| now < p.expires)
    }

    fn grant(&mut self, peer: SocketAddr, now: Instant) {
        self.perm_map
            .entry(peer.ip())
            .and_modify(|p| p.expires = now + PERM_LIFETIME)
            .or_insert(Permission {
                addr: peer,
                expires: now + PERM_LIFETIME,
            });
    }

    pub(super) fn clear_pending(&mut self, peer: SocketAddr, id: TransactionId) -> bool {
        if self.pending_permissions.get(&peer.ip()) == Some(&id) {
            self.pending_permissions.remove(&peer.ip());
            return true;
        }
        false
    }

    /// Whether the allocation's requests carry long-term credentials.
    pub(super) fn is_authenticated(&self) -> bool {
        !self.long_term_integrity_key.is_empty()
    }

    /// The key a response to one of the allocation's requests is checked with, if it has one.
    pub(super) fn integrity_key(&self) -> Option<Vec<u8>> {
        self.is_authenticated()
            .then(|| self.long_term_integrity_key.clone())
    }

    pub(super) fn set_nonce_from_msg(&mut self, msg: &Message) {
        // Update nonce
        match Nonce::get_from_as(msg, ATTR_NONCE) {
            Ok(nonce) => {
                self.nonce = nonce;
                debug!("{}: 438 (Stale Nonce), got a new nonce", msg.typ);
            }
            Err(_) => warn!("{}: 438 (Stale Nonce) without a nonce", msg.typ),
        }
    }
}

/// A borrowed handle to one live allocation on the TURN server.
///
/// Obtained from [`Client::relay`](crate::client::Client::relay). Sending to a peer requires
/// a permission for it first — see [`Self::create_permission`].
pub struct Relay<'a> {
    pub(crate) relayed_addr: RelayedAddr,
    pub(crate) client: &'a mut Client,
}

impl Relay<'_> {
    /// Asks the server to permit traffic to and from `peer_addr`.
    ///
    /// The relay silently drops data for peers with no permission, and permissions expire after
    /// five minutes unless refreshed. Returns the transaction id to match against the resulting
    /// [`Event`], or `None` if a permission is already granted or pending for this IP.
    /// A pending request reports one result under its original id and address.
    /// Wait for success before sending to a new peer.
    ///
    /// A permission covers every port of `peer_addr`'s IP address (RFC 8656 §9), so once one is
    /// granted, other ports on the same IP need no further request.
    ///
    /// # Errors
    ///
    /// Fails if the allocation no longer exists or the request cannot be encoded.
    pub fn create_permission(
        &mut self,
        now: Instant,
        peer_addr: SocketAddr,
    ) -> Result<Option<TransactionId>> {
        let ip = peer_addr.ip();
        let is_non_routable = match ip {
            IpAddr::V4(v4) => {
                v4.is_loopback()
                    || v4.is_unspecified()
                    || v4.is_private()
                    || v4.is_link_local()
                    || v4.is_broadcast()
                    || v4.is_multicast()
                    || (v4.octets()[0] == 172 && v4.octets()[1] == 112)
            }
            IpAddr::V6(v6) => {
                v6.is_loopback() || v6.is_unspecified() || v6.is_multicast()
            }
        };
        if is_non_routable {
            debug!(
                "skipping TURN CreatePermission for non-public peer address {}",
                peer_addr
            );
            return Ok(None);
        }

        let relay = self
            .client
            .relays
            .get(&self.relayed_addr)
            .ok_or(Error::ErrConnClosed)?;
        if relay.permitted(peer_addr, now)
            || relay.pending_permissions.contains_key(&peer_addr.ip())
        {
            return Ok(None);
        }
        self.create_permissions(now, PermissionRequest::Create(peer_addr), None)
            .map(Some)
    }

    pub(crate) fn poll_timeout(&self) -> Option<Instant> {
        if let Some(relay) = self.client.relays.get(&self.relayed_addr) {
            if relay.refresh_alloc_timer < relay.refresh_perms_timer {
                Some(relay.refresh_alloc_timer)
            } else {
                Some(relay.refresh_perms_timer)
            }
        } else {
            None
        }
    }

    pub(crate) fn handle_timeout(&mut self, now: Instant) {
        let (refresh_alloc_timer, refresh_perms_timer) =
            if let Some(relay) = self.client.relays.get_mut(&self.relayed_addr) {
                let refresh_alloc_timer = if relay.refresh_alloc_timer <= now {
                    // Floored so the timer always moves. A zero step would leave it pinned to an
                    // instant already in the past — see `MIN_ALLOC_REFRESH_INTERVAL`.
                    let step = allocation_refresh_interval(
                        relay.lifetime,
                        relay.allocation_refresh_interval_cap,
                    );
                    relay.refresh_alloc_timer = now.add(step);
                    Some(relay.lifetime)
                } else {
                    None
                };

                let refresh_perms_timer = if relay.refresh_perms_timer <= now {
                    relay.refresh_perms_timer = now.add(PERM_REFRESH_INTERVAL);
                    true
                } else {
                    false
                };

                (refresh_alloc_timer, refresh_perms_timer)
            } else {
                (None, false)
            };

        if let Some(lifetime) = refresh_alloc_timer {
            let _ = self.refresh_allocation(now, lifetime);
        }
        if refresh_perms_timer {
            let _ = self.refresh_permissions(now);
        }
    }

    /// Sends `p` to `peer_addr` through the relay.
    ///
    /// Uses ChannelData framing if a channel is bound for that peer, otherwise a Send indication.
    ///
    /// # Errors
    ///
    /// Fails if the allocation is gone or the peer IP has no active permission.
    pub fn send_to(&mut self, now: Instant, p: &[u8], peer_addr: SocketAddr) -> Result<()> {
        let relay = self
            .client
            .relays
            .get(&self.relayed_addr)
            .ok_or(Error::ErrConnClosed)?;
        if !relay.permitted(peer_addr, now) {
            return Err(Error::ErrNoPermission);
        }
        self.send(
            now,
            p,
            peer_addr,
            relay.long_term_integrity_key.clone(),
            relay.nonce.clone(),
        )
    }

    fn send(
        &mut self,
        now: Instant,
        p: &[u8],
        peer_addr: SocketAddr,
        long_term_integrity_key: Vec<u8>,
        nonce: Nonce,
    ) -> Result<()> {
        let channel_number = {
            let (bind_st, bind_at, bind_number, bind_addr) = {
                let b = if let Some(b) = self.client.binding_mgr.find_by_addr(&peer_addr) {
                    b
                } else {
                    self.client
                        .binding_mgr
                        .create(now, peer_addr)
                        .ok_or_else(|| Error::Other("Addr not found".to_owned()))?
                };
                (b.state(), b.refreshed_at(), b.number, b.addr)
            };

            if bind_st == BindingState::Idle
                || bind_st == BindingState::Request
                || bind_st == BindingState::Failed
            {
                // block only callers with the same binding until
                // the binding transaction has been complete
                // binding state may have been changed while waiting. check again.
                if bind_st == BindingState::Idle
                    || (bind_st == BindingState::Request
                        && now.saturating_duration_since(bind_at) > Duration::from_secs(15))
                    || (bind_st == BindingState::Failed
                        && now.saturating_duration_since(bind_at) > Duration::from_secs(5))
                {
                    if let Some(b) = self.client.binding_mgr.get_by_addr(&bind_addr) {
                        b.set_state(BindingState::Request);
                        b.set_refreshed_at(now);
                    }
                    self.channel_bind(
                        now,
                        self.relayed_addr,
                        bind_addr,
                        bind_number,
                        nonce,
                        long_term_integrity_key,
                        None,
                    )?;
                }

                // send data using SendIndication
                let mut msg = Message::new();
                msg.build(&[
                    Box::new(TransactionId::new()),
                    Box::new(MessageType::new(METHOD_SEND, CLASS_INDICATION)),
                    Box::new(proto::data::Data(p.to_vec())),
                    Box::new(proto::peeraddr::PeerAddress {
                        ip: peer_addr.ip(),
                        port: peer_addr.port(),
                    }),
                    Box::new(FINGERPRINT),
                ])?;

                // indication has no transaction (fire-and-forget)
                self.client
                    .write_to(now, &msg.raw, self.client.turn_server_addr()?);
                return Ok(());
            }

            // binding is ready
            // check if the binding needs a refresh (refresh proactively at PERM_REFRESH_INTERVAL = 120s
            // well before the 300s permission and 600s channel lifetimes expire)
            if (bind_st == BindingState::Ready
                && now.saturating_duration_since(bind_at) > PERM_REFRESH_INTERVAL)
                || (bind_st == BindingState::Refresh
                    && now.saturating_duration_since(bind_at) > Duration::from_secs(15))
            {
                if let Some(b) = self.client.binding_mgr.get_by_addr(&bind_addr) {
                    b.set_state(BindingState::Refresh);
                    b.set_refreshed_at(now);
                }
                self.channel_bind(
                    now,
                    self.relayed_addr,
                    bind_addr,
                    bind_number,
                    nonce,
                    long_term_integrity_key,
                    None,
                )?;
            }

            bind_number
        };

        // send via ChannelData
        self.send_channel_data(now, p, channel_number)
    }

    // Close closes the connection.
    // Any blocked ReadFrom or write_to operations will be unblocked and return errors.
    /// Releases the allocation by refreshing it with a zero lifetime.
    ///
    /// # Errors
    ///
    /// Fails if the refresh request cannot be sent.
    pub fn close(&mut self, now: Instant) -> Result<()> {
        self.refresh_allocation(now, Duration::from_secs(0))
    }

    fn create_permissions(
        &mut self,
        now: Instant,
        request: PermissionRequest,
        retry: Option<StaleNonceRetry>,
    ) -> Result<TransactionId> {
        let server = self.client.turn_server_addr()?;
        let (username, realm) = (self.client.username(), self.client.realm());
        if let Some(relay) = self.client.relays.get_mut(&self.relayed_addr) {
            let msg = {
                let mut setters: Vec<Box<dyn Setter + '_>> = vec![
                    Box::new(TransactionId::new()),
                    Box::new(MessageType::new(METHOD_CREATE_PERMISSION, CLASS_REQUEST)),
                ];

                for addr in request.peers() {
                    setters.push(Box::new(proto::peeraddr::PeerAddress {
                        ip: addr.ip(),
                        port: addr.port(),
                    }));
                }

                if relay.is_authenticated() {
                    setters.push(Box::new(username));
                    setters.push(Box::new(realm));
                    setters.push(Box::new(relay.nonce.clone()));
                    setters.push(Box::new(MessageIntegrity::new_raw_integrity_with_provider(
                        relay.long_term_integrity_key.clone(),
                        self.client.crypto_provider.crypto(),
                    )));
                }
                setters.push(Box::new(FINGERPRINT));

                let mut msg = Message::new();
                msg.build(&setters)?;
                msg
            };

            let retry = retry.unwrap_or_else(|| StaleNonceRetry::first(msg.transaction_id));
            let integrity_key = relay.integrity_key();
            if let PermissionRequest::Create(peer) = &request {
                relay.pending_permissions.insert(peer.ip(), retry.first_id);
            }
            Ok(self.client.perform_transaction(
                now,
                &msg,
                server,
                TransactionType::CreatePermissionRequest(self.relayed_addr, request, retry),
                integrity_key,
            ))
        } else {
            Err(Error::ErrConnClosed)
        }
    }

    pub(super) fn handle_create_permission_response(
        &mut self,
        now: Instant,
        res: Message,
        request: PermissionRequest,
        retry: StaleNonceRetry,
    ) -> Result<()> {
        let Some(relay) = self.client.relays.get_mut(&self.relayed_addr) else {
            return Err(Error::ErrConnClosed);
        };

        // A 438 retry registers the same caller id once the new request is encoded.
        if let PermissionRequest::Create(peer) = &request
            && !relay.clear_pending(*peer, retry.first_id)
        {
            return Ok(());
        }
        if res.typ.class != CLASS_ERROR_RESPONSE {
            for &peer in request.peers() {
                relay.grant(peer, now);
            }
            if let PermissionRequest::Create(peer) = request {
                self.client
                    .events
                    .push_back(Event::CreatePermissionResponse(retry.first_id, peer));
            }
            return Ok(());
        }

        let mut code = ErrorCodeAttribute::default();
        let err = if code.get_from(&res).is_err() {
            Error::Other(format!("{}", res.typ))
        } else if code.code == CODE_STALE_NONCE {
            relay.set_nonce_from_msg(&res);
            if retry.rejections < MAX_RETRY_ATTEMPTS {
                self.create_permissions(now, request, Some(retry.rejected()))?;
                return Ok(());
            }
            Error::ErrTryAgain
        } else {
            Error::Other(format!("{} (error {})", res.typ, code))
        };

        match request {
            PermissionRequest::Create(_) => self
                .client
                .events
                .push_back(Event::CreatePermissionError(retry.first_id, err)),
            PermissionRequest::Refresh(_) => warn!("refreshing permissions failed: {err}"),
        }
        Ok(())
    }

    pub(super) fn refresh_allocation(&mut self, now: Instant, lifetime: Duration) -> Result<()> {
        self.send_refresh(now, lifetime, None)
    }

    fn send_refresh(
        &mut self,
        now: Instant,
        lifetime: Duration,
        retry: Option<StaleNonceRetry>,
    ) -> Result<()> {
        let (username, realm) = (self.client.username(), self.client.realm());
        if let Some(relay) = self.client.relays.get_mut(&self.relayed_addr) {
            let mut setters: Vec<Box<dyn Setter + '_>> = vec![
                Box::new(TransactionId::new()),
                Box::new(MessageType::new(METHOD_REFRESH, CLASS_REQUEST)),
                Box::new(proto::lifetime::Lifetime(lifetime)),
            ];
            if relay.is_authenticated() {
                setters.push(Box::new(username));
                setters.push(Box::new(realm));
                setters.push(Box::new(relay.nonce.clone()));
                setters.push(Box::new(MessageIntegrity::new_raw_integrity_with_provider(
                    relay.long_term_integrity_key.clone(),
                    self.client.crypto_provider.crypto(),
                )));
            }
            setters.push(Box::new(FINGERPRINT));
            let mut msg = Message::new();
            msg.build(&setters)?;
            drop(setters);

            let retry = retry.unwrap_or_else(|| StaleNonceRetry::first(msg.transaction_id));
            let integrity_key = relay.integrity_key();
            let _ = self.client.perform_transaction(
                now,
                &msg,
                self.client.turn_server_addr()?,
                TransactionType::RefreshRequest(self.relayed_addr, lifetime, retry),
                integrity_key,
            );

            Ok(())
        } else {
            Err(Error::ErrConnClosed)
        }
    }

    pub(super) fn handle_refresh_allocation_response(
        &mut self,
        now: Instant,
        res: Message,
        lifetime: Duration,
        retry: StaleNonceRetry,
    ) -> Result<()> {
        let mut released = false;
        let mut send_again = false;
        let result = if let Some(relay) = self.client.relays.get_mut(&self.relayed_addr) {
            if res.typ.class == CLASS_ERROR_RESPONSE {
                let mut code = ErrorCodeAttribute::default();
                let result = code.get_from(&res);
                if result.is_err() {
                    Err(Error::Other(format!("{}", res.typ)))
                } else if code.code == CODE_STALE_NONCE {
                    relay.set_nonce_from_msg(&res);
                    // The refresh has to be sent again now (RFC 8489 §9.2.5): the next one is
                    // only due half a lifetime away, which is when the allocation expires.
                    send_again = retry.rejections < MAX_RETRY_ATTEMPTS;
                    if !send_again {
                        warn!(
                            "refresh allocation: rejected with 438 (Stale Nonce) {} times in a row",
                            retry.rejections + 1
                        );
                    }
                    Ok(())
                } else if code.code == CODE_ALLOC_MISMATCH {
                    // The server no longer holds this allocation (expired, NAT tuple changed,
                    // or already released). Drop the stale relay so periodic Refresh stops
                    // retrying and spamming `ERROR handle_read error: Refresh error response (error 437: )`.
                    warn!(
                        "refresh allocation: server returned 437 (Allocation Mismatch) for {}; dropping stale relay",
                        self.relayed_addr
                    );
                    released = true;
                    Ok(())
                } else {
                    Err(Error::Other(format!("{} (error {})", res.typ, code)))
                }
            } else {
                // Getting lifetime from response
                let mut updated_lifetime = proto::lifetime::Lifetime::default();
                updated_lifetime.get_from(&res)?;

                relay.lifetime = updated_lifetime.0;
                relay.refresh_alloc_timer = now.add(allocation_refresh_interval(
                    relay.lifetime,
                    relay.allocation_refresh_interval_cap,
                ));
                debug!("updated lifetime: {} seconds", relay.lifetime.as_secs());

                // A zero lifetime is the server confirming deallocation — the reply to the
                // refresh `close()` sends. The allocation no longer exists, so neither should
                // the relay: leaving it in the map means it keeps reporting refresh deadlines
                // for something that is gone, and keeps trying to refresh it.
                released = relay.lifetime.is_zero();

                Ok(())
            }
        } else {
            Err(Error::ErrConnClosed)
        };

        if released {
            self.client.relays.remove(&self.relayed_addr);
            debug!("allocation released; relay {} dropped", self.relayed_addr);
        }
        if send_again {
            // With the lifetime the request asked for: a `close()` must stay a close.
            self.send_refresh(now, lifetime, Some(retry.rejected()))?;
        }

        result
    }

    pub(super) fn refresh_permissions(&mut self, now: Instant) -> Result<()> {
        let (addrs, nonce, key) = if let Some(relay) = self.client.relays.get_mut(&self.relayed_addr) {
            // One XOR-PEER-ADDRESS per permitted IP.
            relay.perm_map.retain(|_, p| now < p.expires);
            let addrs: Vec<SocketAddr> = relay.perm_map.values().map(|p| p.addr).collect();
            (addrs, relay.nonce.clone(), relay.long_term_integrity_key.clone())
        } else {
            return Err(Error::ErrConnClosed);
        };

        if addrs.is_empty() {
            debug!("no permission to refresh");
            return Ok(());
        }

        let _ = self.create_permissions(now, PermissionRequest::Refresh(addrs.clone()), None)?;

        // Also proactively refresh any established or pending channel bindings alongside
        // permission refreshes (every 120s), so that even if a secondary TURN socket in the
        // pool only receives inbound traffic or low-rate traffic, its ChannelBind never expires
        // at the 600s mark on coturn.
        let mut binds_to_refresh = Vec::new();
        let known_addrs = self.client.binding_mgr.addrs();
        for addr in known_addrs {
            if !addrs.iter().any(|p| p.ip() == addr.ip()) {
                continue;
            }
            if let Some(b) = self.client.binding_mgr.get_by_addr(&addr) {
                let state = b.state();
                if state == BindingState::Ready
                    || state == BindingState::Failed
                    || ((state == BindingState::Refresh || state == BindingState::Request)
                        && now.saturating_duration_since(b.refreshed_at()) > Duration::from_secs(10))
                {
                    if state == BindingState::Ready {
                        b.set_state(BindingState::Refresh);
                    }
                    b.set_refreshed_at(now);
                    binds_to_refresh.push((addr, b.number));
                }
            }
        }

        for (bind_addr, bind_number) in binds_to_refresh {
            let _ = self.channel_bind(
                now,
                self.relayed_addr,
                bind_addr,
                bind_number,
                nonce.clone(),
                key.clone(),
                None,
            );
        }

        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn channel_bind(
        &mut self,
        now: Instant,
        relayed_addr: RelayedAddr,
        bind_addr: SocketAddr,
        bind_number: u16,
        nonce: Nonce,
        long_term_integrity_key: Vec<u8>,
        retry: Option<StaleNonceRetry>,
    ) -> Result<()> {
        let (msg, turn_server_addr) = {
            let mut setters: Vec<Box<dyn Setter + '_>> = vec![
                Box::new(TransactionId::new()),
                Box::new(MessageType::new(METHOD_CHANNEL_BIND, CLASS_REQUEST)),
                Box::new(proto::peeraddr::PeerAddress {
                    ip: bind_addr.ip(),
                    port: bind_addr.port(),
                }),
                Box::new(proto::channum::ChannelNumber(bind_number)),
            ];
            if !long_term_integrity_key.is_empty() {
                setters.push(Box::new(self.client.username()));
                setters.push(Box::new(self.client.realm()));
                setters.push(Box::new(nonce));
                // Built here rather than by the caller: it borrows `crypto_provider`, and that
                // borrow must end with `setters` so the `&mut self` transaction below is free.
                setters.push(Box::new(MessageIntegrity::new_raw_integrity_with_provider(
                    long_term_integrity_key.clone(),
                    self.client.crypto_provider.crypto(),
                )));
            }
            setters.push(Box::new(FINGERPRINT));

            let mut msg = Message::new();
            msg.build(&setters)?;

            (msg, self.client.turn_server_addr()?)
        };

        debug!("UDPConn.bind call PerformTransaction 1");
        let retry = retry.unwrap_or_else(|| StaleNonceRetry::first(msg.transaction_id));
        let _ = self.client.perform_transaction(
            now,
            &msg,
            turn_server_addr,
            TransactionType::ChannelBindRequest(relayed_addr, bind_addr, retry),
            (!long_term_integrity_key.is_empty()).then_some(long_term_integrity_key),
        );

        Ok(())
    }

    pub(super) fn handle_channel_bind_response(
        &mut self,
        now: Instant,
        res: Message,
        bind_addr: SocketAddr,
        retry: StaleNonceRetry,
    ) -> Result<()> {
        if let Some(relay) = self.client.relays.get_mut(&self.relayed_addr) {
            let result = if res.typ.class == CLASS_ERROR_RESPONSE {
                let mut code = ErrorCodeAttribute::default();
                let result = code.get_from(&res);
                if result.is_err() {
                    Err(Error::Other(format!("{}", res.typ)))
                } else if code.code == CODE_STALE_NONCE {
                    relay.set_nonce_from_msg(&res);
                    let (nonce, long_term_integrity_key) =
                        (relay.nonce.clone(), relay.long_term_integrity_key.clone());
                    return self.handle_channel_bind_stale_nonce(
                        now,
                        bind_addr,
                        nonce,
                        long_term_integrity_key,
                        retry,
                    );
                } else {
                    Err(Error::Other(format!("{} (error {})", res.typ, code)))
                }
            } else if res.typ != MessageType::new(METHOD_CHANNEL_BIND, CLASS_SUCCESS_RESPONSE) {
                Err(Error::ErrUnexpectedResponse)
            } else {
                Ok(())
            };

            if let Err(err) = result {
                if let Some(b) = self.client.binding_mgr.get_by_addr(&bind_addr) {
                    // Never delete a channel binding from `binding_mgr` on error:
                    // if the remote peer or TURN server already knows this channel number
                    // (e.g. 0x4000), deleting it causes `no binding found for channel`
                    // on every subsequent inbound ChannelData packet.
                    if b.state() == BindingState::Refresh {
                        b.set_state(BindingState::Ready);
                    } else {
                        b.set_state(BindingState::Failed);
                    }
                }

                // keep going...
                warn!("bind() failed: {}", err);
            } else if let Some(b) = self.client.binding_mgr.get_by_addr(&bind_addr) {
                // ChannelBind also installs or refreshes the IP permission (RFC 8656 §12.3).
                relay.grant(bind_addr, now);
                b.set_refreshed_at(now);
                b.set_state(BindingState::Ready);
                debug!("channel binding successful: {}", bind_addr);
            }
            Ok(())
        } else {
            Err(Error::ErrConnClosed)
        }
    }

    /// A ChannelBind rejected with 438 (Stale Nonce) is sent again with the new nonce and the
    /// same channel number.
    ///
    /// A 438 only says the nonce was stale; the server may hold the binding all the same. It
    /// does when this is a refresh of a binding that already exists, and it can when an earlier
    /// transmission of the same request got through, for example a retransmission that crossed
    /// the nonce change. Dropping the binding made the next packet to the peer bind it to a new
    /// number, which RFC 8656 §12.2 has the server refuse with 400 while the peer is bound to
    /// the old one: for the rest of that binding's life the peer could not be bound, and the
    /// server's ChannelData on the old number found no binding here.
    fn handle_channel_bind_stale_nonce(
        &mut self,
        now: Instant,
        bind_addr: SocketAddr,
        nonce: Nonce,
        long_term_integrity_key: Vec<u8>,
        retry: StaleNonceRetry,
    ) -> Result<()> {
        let Some(bind_number) = self
            .client
            .binding_mgr
            .get_by_addr(&bind_addr)
            .map(|b| b.number)
        else {
            return Ok(());
        };

        if retry.rejections < MAX_RETRY_ATTEMPTS {
            self.channel_bind(
                now,
                self.relayed_addr,
                bind_addr,
                bind_number,
                nonce,
                long_term_integrity_key,
                Some(retry.rejected()),
            )?;
        } else if let Some(b) = self.client.binding_mgr.get_by_addr(&bind_addr) {
            // Still the same number, bound again by the next packet sent to the peer.
            b.set_state(BindingState::Idle);
            warn!(
                "bind() for {bind_addr}: rejected with 438 (Stale Nonce) {} times in a row",
                retry.rejections + 1
            );
        }
        Ok(())
    }

    /// Puts a binding whose ChannelBind went unanswered back where it was before the request,
    /// with its channel number: a first bind back to `Idle`, a refresh back to `Ready`. Either
    /// way the next send binds again.
    pub(super) fn rewind_binding(&mut self, now: Instant, bind_addr: SocketAddr) {
        if let Some(b) = self.client.binding_mgr.get_by_addr(&bind_addr) {
            match b.state() {
                BindingState::Request => b.set_state(BindingState::Idle),
                BindingState::Refresh => {
                    // The refresh went unanswered: keep using the existing channel, but mark
                    // it due so the next send binds again instead of waiting a full interval.
                    b.set_state(BindingState::Ready);
                    match now.checked_sub(PERM_REFRESH_INTERVAL + Duration::from_nanos(1)) {
                        Some(stale_at) => b.set_refreshed_at(stale_at),
                        None => b.set_state(BindingState::Idle),
                    }
                }
                _ => {}
            }
        }
    }

    /// Reports a keep-alive Refresh that got no answer, and tries again soon rather than a full
    /// interval later.
    pub(super) fn handle_refresh_allocation_timeout(&mut self, now: Instant, id: TransactionId) {
        if let Some(relay) = self.client.relays.get_mut(&self.relayed_addr) {
            relay.refresh_alloc_timer = relay
                .refresh_alloc_timer
                .min(now.add(REFRESH_RETRY_INTERVAL));
            self.client.events.push_back(Event::RefreshAllocationError(
                id,
                self.relayed_addr,
                Error::ErrTimeout,
            ));
        }
    }

    /// Reports a timer-driven permission refresh that got no answer, and tries again soon rather
    /// than a full interval later.
    pub(super) fn handle_refresh_permissions_timeout(&mut self, now: Instant, id: TransactionId) {
        if let Some(relay) = self.client.relays.get_mut(&self.relayed_addr) {
            relay.refresh_perms_timer = relay
                .refresh_perms_timer
                .min(now.add(REFRESH_RETRY_INTERVAL));
            self.client.events.push_back(Event::RefreshPermissionsError(
                id,
                self.relayed_addr,
                Error::ErrTimeout,
            ));
        }
    }

    fn send_channel_data(&mut self, now: Instant, data: &[u8], channel_number: u16) -> Result<()> {
        let mut ch_data = proto::chandata::ChannelData {
            data: data.to_vec(),
            number: proto::channum::ChannelNumber(channel_number),
            ..Default::default()
        };
        ch_data.encode();

        self.client
            .write_to(now, &ch_data.raw, self.client.turn_server_addr()?);

        Ok(())
    }
}
