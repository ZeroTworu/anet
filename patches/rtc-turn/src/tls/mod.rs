#[cfg(test)]
mod tls_test;

mod config;
mod server_name;
mod session;

#[cfg(all(
    feature = "tls-test-support",
    any(feature = "crypto-ring", feature = "crypto-aws-lc-rs")
))]
pub mod test_support;

pub use config::{STUN_TURN_ALPN, TurnTlsConfig, TurnTlsConfigError, TurnTlsTrust};
pub use server_name::{InvalidTurnTlsServerName, TurnTlsServerName};
pub use session::{
    HandshakeProgress, TurnTlsClosed, TurnTlsHandshake, TurnTlsHandshakeFailed, TurnTlsStartError,
    TurnTlsStream,
};

/// The rustls API.
///
/// Re-exported so a caller can name the root store and verifier types this module takes without
/// adding, and version-matching, a direct `rustls` dependency.
pub use rustls;
