use std::net::SocketAddr;
use std::time::Instant;

/// One granted permission per IP. The port is retained for XOR-PEER-ADDRESS only.
pub(super) struct Permission {
    pub(super) addr: SocketAddr,
    pub(super) expires: Instant,
}

/// Keep the exact peers on the transaction across nonce retries. A refresh
/// response must never grant permissions for IPs added after the request.
pub(crate) enum PermissionRequest {
    Create(SocketAddr),
    Refresh(Vec<SocketAddr>),
}

impl PermissionRequest {
    pub(super) fn peers(&self) -> &[SocketAddr] {
        match self {
            Self::Create(addr) => std::slice::from_ref(addr),
            Self::Refresh(addrs) => addrs,
        }
    }
}
