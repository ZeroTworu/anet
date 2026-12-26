//! The handshake of DTLS 1.3 (RFC 9147 section 5, RFC 9846 section 4).

pub(crate) mod client;
pub(crate) mod codec;
pub(crate) mod common;
pub(crate) mod extension;
pub(crate) mod key_schedule;
pub(crate) mod message;
#[cfg(test)]
pub(crate) mod rfc8448;
pub(crate) mod server;
pub(crate) mod transcript;

#[cfg(all(test, any(feature = "crypto-ring", feature = "crypto-aws-lc-rs")))]
mod handshake_test;

/// The code point of DTLS 1.3 in `supported_versions` (RFC 9147 section 5.3).
pub(crate) const VERSION_DTLS13: u16 = 0xfefc;
/// DTLS 1.2 in `supported_versions`.
pub(crate) const VERSION_DTLS12: u16 = 0xfefd;
