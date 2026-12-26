#[cfg(test)]
mod tls_test;

mod config;
#[cfg(feature = "crypto-ring")]
mod key_exchange;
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

/// A certificate in DER, as [`TurnTlsTrust::Roots`] takes it, and the trait that reads one from PEM. Both
/// are of the `rustls-pki-types` crate.
pub use rustls::pki_types::{CertificateDer, pem::PemObject};

/// The rustls API.
///
/// Re-exported so a caller can name the verifier and provider types this module takes without
/// adding, and version-matching, a direct `rustls` dependency. These types are not covered by the
/// semver promise of this crate: a minor release may move to a new version of rustls.
pub use rustls;
