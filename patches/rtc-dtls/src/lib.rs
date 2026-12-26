#![warn(rust_2018_idioms)]
#![warn(missing_docs)]
#![allow(dead_code)]

//! DTLS 1.2 and 1.3 for the Sans-I/O WebRTC stack.
//!
//! An implementation of Datagram Transport Layer Security ([RFC 6347], [RFC 9147]) with the
//! extensions WebRTC requires: DTLS-SRTP key export ([RFC 5764]), extended master secret
//! ([RFC 7627]), and elliptic-curve cipher suites ([RFC 4492], [RFC 5289]). It secures the
//! media and data-channel path: SRTP keying material comes out of the DTLS handshake, and
//! SCTP data channels run over the DTLS association itself.
//!
//! # Versions
//!
//! The default is DTLS 1.2 only.
//! [`ConfigBuilder::with_version_range`](config::ConfigBuilder::with_version_range) allows DTLS 1.3,
//! alone or together with 1.2. With both, a connection uses 1.3 if the peer has it, and
//! [`State::version`](state::State::version) tells which one it is. The calls of the
//! [`Endpoint`](endpoint::Endpoint) are the same for both.
//!
//! ```
//! use rtc_dtls::config::{ConfigBuilder, DtlsVersion};
//!
//! let builder = ConfigBuilder::default().with_version_range(DtlsVersion::V1_2, DtlsVersion::V1_3);
//! # let _ = builder;
//! ```
//!
//! With DTLS 1.3:
//!
//! - The suites are AES-128-GCM, AES-256-GCM and ChaCha20-Poly1305, and the groups are X25519, P-256,
//!   P-384 and the hybrid X25519MLKEM768 ([RFC 10024]).
//!   [`ConfigBuilder::with_named_curves`](config::ConfigBuilder::with_named_curves) says when the
//!   hybrid is used.
//! - A server makes every client prove its address. If that was done by other means, such as ICE,
//!   [`CookieExchange::Never`](config::CookieExchange::Never) saves the round trip.
//! - The keys of a connection are changed before they reach their limits, and by
//!   [`Endpoint::update_keys`](endpoint::Endpoint::update_keys).
//! - Pre-shared keys, resumption, 0-RTT, connection IDs and
//!   [`State::marshal_binary`](state::State::marshal_binary) are not supported. With a pre-shared key,
//!   a connection uses DTLS 1.2.
//!
//! # Structure
//!
//! * [`endpoint`] — the Sans-I/O entry point: feed it datagrams, poll it for the datagrams
//!   it wants to send and the events it produces. No sockets, no timers of its own.
//! * [`config`] — certificates, cipher-suite and curve preferences, the client/server role,
//!   and the SRTP protection profiles to negotiate.
//! * [`state`] — what a handshake has negotiated: the version, the suite, the certificates of the
//!   peer, and the keying material to export.
//! * [`handshake`], [`flight`], [`handshaker`] — the handshake message types of DTLS 1.2 and the
//!   flight state machine that drives them, including retransmission.
//! * [`cipher_suite`], [`crypto`], [`curve`], [`signature_hash_algorithm`] — the names of suites,
//!   groups and signature schemes for both versions, certificates, and the record ciphers of
//!   DTLS 1.2. The cryptography itself comes from a [`crypto_provider`].
//! * [`extension`] — the ClientHello/ServerHello extensions, including `use_srtp` and SNI.
//! * [`alert`], [`content`], [`record_layer`] — the record layer and its content types.
//!
//! The handshake, the record layer and the retransmission of DTLS 1.3 are internal.
//!
//! # Example
//!
//! A WebRTC handshake is configured with a self-signed certificate and the SRTP profiles to
//! negotiate through `use_srtp`; the keys for those profiles are then exported from the
//! completed handshake rather than signalled:
//!
//! ```
//! use rtc_dtls::config::{ConfigBuilder, ExtendedMasterSecretType};
//! use rtc_dtls::extension::extension_use_srtp::SrtpProtectionProfile;
//!
//! let builder = ConfigBuilder::default()
//!     .with_srtp_protection_profiles(vec![
//!         SrtpProtectionProfile::Srtp_Aead_Aes_128_Gcm,
//!         SrtpProtectionProfile::Srtp_Aes128_Cm_Hmac_Sha1_80,
//!     ])
//!     .with_extended_master_secret(ExtendedMasterSecretType::Require);
//! # let _ = builder;
//! ```
//!
//! Most applications do not depend on this crate directly — the
//! [`rtc`](https://docs.rs/rtc) crate drives it as one layer of the peer-connection
//! pipeline.
//!
//! [RFC 9147]: https://datatracker.ietf.org/doc/html/rfc9147
//! [RFC 6347]: https://datatracker.ietf.org/doc/html/rfc6347
//! [RFC 5764]: https://datatracker.ietf.org/doc/html/rfc5764
//! [RFC 7627]: https://datatracker.ietf.org/doc/html/rfc7627
//! [RFC 4492]: https://datatracker.ietf.org/doc/html/rfc4492
//! [RFC 5289]: https://datatracker.ietf.org/doc/html/rfc5289
//! [RFC 10024]: https://datatracker.ietf.org/doc/html/rfc10024

/// The crypto provider API.
///
/// Re-exported because this crate's public constructors take an `Arc<dyn RTCCryptoProvider>`,
/// which a caller must be able to name without adding — and version-matching — a direct
/// `rtc-crypto` dependency. Named `crypto_provider` here because this crate already has its own
/// [`crypto`] module for DTLS record ciphers and certificates.
pub use ::crypto as crypto_provider;

/// Alert records: fatal errors and the orderly `close_notify`.
pub mod alert;
/// Application data records — the payload DTLS carries once the handshake completes.
pub mod application_data;
/// Handing handshake flights to a carrier outside DTLS, and who then retransmits them.
pub mod carrier;
/// The ChangeCipherSpec record of DTLS 1.2, which switches a side over to the negotiated keys.
pub mod change_cipher_spec;
/// The negotiable cipher suites, and the [`CipherSuite`] trait that those of DTLS 1.2
/// implement.
pub mod cipher_suite;
/// Certificate types a server may request from a client.
pub mod client_certificate_type;
/// The compression-methods field. DTLS in WebRTC always negotiates null compression.
pub mod compression_methods;
/// Handshake configuration: certificates, roles, cipher-suite and SRTP profile preferences.
pub mod config;
/// Connection state shared across the handshake and record layers.
pub mod conn;
/// Record content types: handshake, alert, change-cipher-spec, application data and ACK.
pub mod content;
/// Cryptographic primitives: the AEAD and CBC ciphers, certificates and signatures.
pub mod crypto;
/// The groups for the key exchange, and the key pairs for them.
pub mod curve;
/// The Sans-I/O entry point: feed it datagrams, poll it for output and events.
pub mod endpoint;
/// ClientHello and ServerHello extensions, including `use_srtp` and SNI.
pub mod extension;
/// The flight state machine of DTLS 1.2, which drives the handshake and its retransmissions.
pub mod flight;
/// Reassembly of handshake messages fragmented across datagrams.
pub mod fragment_buffer;
/// The handshake message types of DTLS 1.2, and the cache that hashes them for `Finished`.
pub mod handshake;
mod handshake13;
/// Handshake orchestration of DTLS 1.2, with its retransmission timer.
pub mod handshaker;
mod negotiation;
/// The pseudo-random function of DTLS 1.2, which expands the master secret into keys.
pub mod prf;
mod record13;
/// The record layer of DTLS 1.2: framing, sequence numbers and epochs.
pub mod record_layer;
mod reliability;
/// Signature schemes, as negotiated for certificate verification.
pub mod signature_hash_algorithm;
/// The negotiated connection state: keys, sequence numbers and peer identity.
pub mod state;

use cipher_suite::*;
use config::SrtpProfileSelection;
use extension::extension_use_srtp::SrtpProtectionProfile;

pub(crate) fn find_matching_srtp_profile(
    a: &[SrtpProtectionProfile],
    b: &[SrtpProtectionProfile],
) -> Result<SrtpProtectionProfile, ()> {
    for a_profile in a {
        for b_profile in b {
            if a_profile == b_profile {
                return Ok(*a_profile);
            }
        }
    }
    Err(())
}

/// Select the SRTP protection profile per the configured policy: whose list
/// order wins when intersecting the client's `use_srtp` offer with the
/// server's configured profiles. [RFC 5764, §4.1.1] mandates only that the
/// selected profile is one the client offered; the order policy is the
/// server's choice.
pub(crate) fn select_srtp_profile(
    selection: SrtpProfileSelection,
    client_offer: &[SrtpProtectionProfile],
    local_profiles: &[SrtpProtectionProfile],
) -> Result<SrtpProtectionProfile, ()> {
    match selection {
        SrtpProfileSelection::ServerPreference => {
            find_matching_srtp_profile(local_profiles, client_offer)
        }
        SrtpProfileSelection::ClientPreference => {
            find_matching_srtp_profile(client_offer, local_profiles)
        }
    }
}

pub(crate) fn find_matching_cipher_suite(
    a: &[CipherSuiteId],
    b: &[CipherSuiteId],
) -> Result<CipherSuiteId, ()> {
    for a_suite in a {
        for b_suite in b {
            if a_suite == b_suite {
                return Ok(*a_suite);
            }
        }
    }
    Err(())
}

#[cfg(test)]
mod srtp_selection_tests {
    use super::*;

    const SHA1_80: SrtpProtectionProfile = SrtpProtectionProfile::Srtp_Aes128_Cm_Hmac_Sha1_80;
    const SHA1_32: SrtpProtectionProfile = SrtpProtectionProfile::Srtp_Aes128_Cm_Hmac_Sha1_32;
    const GCM128: SrtpProtectionProfile = SrtpProtectionProfile::Srtp_Aead_Aes_128_Gcm;

    #[test]
    fn client_preference_follows_the_client_order() {
        let client = [SHA1_80, SHA1_32];
        let server = [SHA1_32, SHA1_80];
        assert_eq!(
            select_srtp_profile(SrtpProfileSelection::ClientPreference, &client, &server),
            Ok(SHA1_80)
        );
    }

    #[test]
    fn server_preference_follows_the_server_order() {
        let client = [SHA1_80, SHA1_32];
        let server = [SHA1_32, SHA1_80];
        assert_eq!(
            select_srtp_profile(SrtpProfileSelection::ServerPreference, &client, &server),
            Ok(SHA1_32)
        );
    }

    #[test]
    fn server_preference_still_selects_within_the_client_offer() {
        // The server order only ranks the intersection: a profile the client
        // did not offer is never selected (RFC 5764 §4.1.1).
        let client = [SHA1_80, GCM128];
        let server = [SHA1_32, GCM128];
        assert_eq!(
            select_srtp_profile(SrtpProfileSelection::ServerPreference, &client, &server),
            Ok(GCM128)
        );
    }

    #[test]
    fn no_intersection_is_an_error() {
        let client = [GCM128];
        let server = [SHA1_80, SHA1_32];
        assert!(
            select_srtp_profile(SrtpProfileSelection::ServerPreference, &client, &server).is_err()
        );
        assert!(
            select_srtp_profile(SrtpProfileSelection::ClientPreference, &client, &server).is_err()
        );
    }
}
