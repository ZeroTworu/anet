pub(crate) mod factory;
pub(crate) mod quic;
pub(crate) mod ssh;
pub(crate) mod vnc;
pub(crate) mod websocket;
pub(crate) mod ahttp;
pub(crate) mod wrtc;
pub(crate) mod imap;
pub(crate) mod maild;

use anet_common::protocol::AuthResponse;
use anet_common::transport_trait::VpnStream;
use anyhow::Result;
use async_trait::async_trait;
use quinn::{Endpoint, Connection};

use std::sync::Arc;
use std::sync::atomic::AtomicBool;

pub type ShutdownHook = std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>>;

pub struct ConnectionResult {
    pub auth_response: AuthResponse,
    pub vpn_stream: Box<dyn VpnStream>,
    pub endpoint: Option<Endpoint>,
    pub connection: Option<Connection>,
    /// Set only while a transport performs a planned internal reconnect.
    pub health_pause: Option<Arc<AtomicBool>>,
    pub remote_ip: Option<std::net::IpAddr>,
    pub bypass_ips: Vec<std::net::IpAddr>,
    pub effective_mode: Option<String>,
    pub shutdown_hook: Option<ShutdownHook>,
}

#[async_trait]
pub trait ClientTransport: Send + Sync {
    async fn connect(&self) -> Result<ConnectionResult>;
}
