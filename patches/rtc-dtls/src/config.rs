//! Handshake configuration.
//!
//! [`ConfigBuilder`](crate::config::ConfigBuilder) is what a caller supplies: certificates, the client/server role, which cipher
//! suites and curves to offer, the SRTP protection profiles to negotiate through `use_srtp`,
//! and how strictly to require the extended master secret
//! ([`ExtendedMasterSecretType`](crate::config::ExtendedMasterSecretType)).
//!
//! WebRTC authenticates peers by comparing the certificate fingerprint against the one
//! signalled in SDP, not against a CA chain — so certificates here are normally self-signed
//! (see [`Certificate::generate_self_signed`](crate::crypto::Certificate::generate_self_signed)) and the check is implemented by supplying a
//! [`VerifyPeerCertificateFn`](crate::config::VerifyPeerCertificateFn).
//!
//! [`HandshakeConfig`](crate::config::HandshakeConfig) is the resolved form the handshake
//! actually runs with, produced by [`ConfigBuilder::build`](crate::config::ConfigBuilder::build).

#[cfg(test)]
mod config_test;

use crate::cipher_suite::*;
use crate::conn::{
    DEFAULT_MAXIMUM_RETRANSMIT_NUMBER, DEFAULT_REPLAY_PROTECTION_WINDOW, INITIAL_TICKER_INTERVAL,
};
use crate::crypto::*;
use crate::curve::named_curve::NamedCurve;
use crate::extension::extension_use_srtp::SrtpProtectionProfile;
use crate::record13::cipher_suite::CipherSuite13;
use crate::signature_hash_algorithm::{
    RSA_PSS_SCHEMES, SignatureSchemeId, parse_signature_schemes,
};
use crypto::{RTCCrypto, RTCCryptoProvider};
use log::warn;
use shared::error::*;
use std::collections::HashMap;
use std::fmt;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use rustls::pki_types::CertificateDer;

/// Config is used to configure a DTLS client or server.
/// After a Config is passed to a DTLS function it must not be modified.
#[derive(Clone)]
pub struct ConfigBuilder {
    crypto_provider: Option<Arc<dyn RTCCryptoProvider>>,
    certificates: Vec<Certificate>,
    cipher_suites: Vec<CipherSuiteId>,
    signature_schemes: Vec<SignatureSchemeId>,
    srtp_protection_profiles: Vec<SrtpProtectionProfile>,
    srtp_profile_selection: SrtpProfileSelection,
    client_auth: ClientAuthType,
    extended_master_secret: ExtendedMasterSecretType,
    flight_interval: Duration,
    maximum_retransmit_number: Option<usize>,
    psk: Option<PskCallback>,
    psk_identity_hint: Option<Vec<u8>>,
    insecure_skip_verify: bool,
    insecure_hashes: bool,
    insecure_verification: bool,
    verify_peer_certificate: Option<VerifyPeerCertificateFn>,
    roots_cas: Vec<CertificateDer<'static>>,
    client_cas: Vec<CertificateDer<'static>>,
    server_name: String,
    mtu: usize,
    replay_protection_window: usize,
    min_version: DtlsVersion,
    max_version: DtlsVersion,
    cookie_exchange: CookieExchange,
    named_curves: Vec<NamedCurve>,
}

impl Default for ConfigBuilder {
    fn default() -> Self {
        Self {
            crypto_provider: None,
            certificates: vec![],
            cipher_suites: vec![],
            signature_schemes: vec![],
            srtp_protection_profiles: vec![],
            srtp_profile_selection: SrtpProfileSelection::default(),
            client_auth: ClientAuthType::default(),
            extended_master_secret: ExtendedMasterSecretType::default(),
            flight_interval: Duration::default(),
            maximum_retransmit_number: None,
            psk: None,
            psk_identity_hint: None,
            insecure_skip_verify: false,
            insecure_hashes: false,
            insecure_verification: false,
            verify_peer_certificate: None,
            roots_cas: vec![],
            client_cas: vec![],
            server_name: String::default(),
            mtu: 0,
            replay_protection_window: 0,
            min_version: DtlsVersion::V1_2,
            max_version: DtlsVersion::V1_2,
            cookie_exchange: CookieExchange::default(),
            named_curves: vec![],
        }
    }
}

impl ConfigBuilder {
    /// Selects the cryptography and CSPRNG implementation for this DTLS association.
    ///
    /// The provider is resolved while building the handshake configuration and is reused for the
    /// entire handshake and record lifetime. No global registration is required.
    pub fn with_crypto_provider(mut self, provider: Arc<dyn RTCCryptoProvider>) -> Self {
        self.crypto_provider = Some(provider);
        self
    }

    /// certificates contains certificate chain to present to the other side of the connection.
    /// Server MUST set this if psk is nil, and MAY set it alongside a psk to serve both families
    /// Client SHOULD set this so CertificateRequests can be handled, and MUST NOT set it with a psk
    pub fn with_certificates(mut self, certificates: Vec<Certificate>) -> Self {
        self.certificates = certificates;
        self
    }

    /// cipher_suites is a list of supported cipher suites.
    /// If cipher_suites is nil, a default list is used
    ///
    /// The suites of DTLS 1.2 and 1.3 are different ones, so a list without one of a version does not
    /// allow that version.
    pub fn with_cipher_suites(mut self, cipher_suites: Vec<CipherSuiteId>) -> Self {
        self.cipher_suites = cipher_suites;
        self
    }

    /// signature_schemes contains the signature schemes that the peer requests to verify.
    pub fn with_signature_schemes(mut self, signature_schemes: Vec<SignatureSchemeId>) -> Self {
        self.signature_schemes = signature_schemes;
        self
    }

    /// srtp_protection_profiles are the supported protection profiles
    /// Clients will send this via use_srtp and assert that the server properly responds
    /// Servers will assert that clients send one of these profiles and will respond as needed
    pub fn with_srtp_protection_profiles(
        mut self,
        srtp_protection_profiles: Vec<SrtpProtectionProfile>,
    ) -> Self {
        self.srtp_protection_profiles = srtp_protection_profiles;
        self
    }

    /// srtp_profile_selection declares whose preference order wins when the
    /// server intersects the client's `use_srtp` offer with the configured
    /// profiles. The default is [`SrtpProfileSelection::ClientPreference`]
    /// (historical behavior); [`SrtpProfileSelection::ServerPreference`]
    /// makes the server pick by its own configured order.
    /// Only affects the server; a client accepts the single profile the server selects.
    pub fn with_srtp_profile_selection(
        mut self,
        srtp_profile_selection: SrtpProfileSelection,
    ) -> Self {
        self.srtp_profile_selection = srtp_profile_selection;
        self
    }

    /// client_auth determines the server's policy for
    /// TLS Client Authentication. The default is NoClientCert.
    pub fn with_client_auth(mut self, client_auth: ClientAuthType) -> Self {
        self.client_auth = client_auth;
        self
    }

    /// extended_master_secret determines if the "Extended Master Secret" extension
    /// should be disabled, requested, or required (default requested).
    /// It is only for DTLS 1.2, as DTLS 1.3 always has what it is for.
    pub fn with_extended_master_secret(
        mut self,
        extended_master_secret: ExtendedMasterSecretType,
    ) -> Self {
        self.extended_master_secret = extended_master_secret;
        self
    }

    /// Sets the initial handshake retransmission timeout. Each retry doubles the
    /// timeout up to 60 seconds, or the initial value if higher. A loss-free
    /// exchange restores the initial timeout (RFC 6347 §4.2.4.1, RFC 9147 §5.8.2).
    /// Defaults to one second. Building fails if the interval exceeds `u64::MAX` nanoseconds.
    pub fn with_flight_interval(mut self, flight_interval: Duration) -> Self {
        self.flight_interval = flight_interval;
        self
    }

    /// maximum_retransmit_number controls how many times a handshake flight may be
    /// retransmitted before the handshake fails.
    /// Defaults to `DEFAULT_MAXIMUM_RETRANSMIT_NUMBER` (7) when unset.
    /// Passing `0` fails the pending handshake on its first retransmit timeout.
    /// This does not disable required final-flight replies after completion (RFC 6347 §4.2.4).
    pub fn with_maximum_retransmit_number(mut self, maximum_retransmit_number: usize) -> Self {
        self.maximum_retransmit_number = Some(maximum_retransmit_number);
        self
    }

    /// psk sets the pre-shared key used by this DTLS connection, which then uses DTLS 1.2
    /// A client with a psk offers only psk cipher_suites; a server that also holds certificates
    /// offers both families and lets the negotiated suite decide which credential it uses
    pub fn with_psk(mut self, psk: Option<PskCallback>) -> Self {
        self.psk = psk;
        self
    }

    /// psk_identity_hint sets the pre-shared key hint
    pub fn with_psk_identity_hint(mut self, psk_identity_hint: Option<Vec<u8>>) -> Self {
        self.psk_identity_hint = psk_identity_hint;
        self
    }

    /// insecure_skip_verify controls whether a client verifies the
    /// server's certificate chain and host name.
    /// If insecure_skip_verify is true, TLS accepts any certificate
    /// presented by the server and any host name in that certificate.
    /// In this mode, TLS is susceptible to man-in-the-middle attacks.
    /// This should be used only for testing.
    pub fn with_insecure_skip_verify(mut self, insecure_skip_verify: bool) -> Self {
        self.insecure_skip_verify = insecure_skip_verify;
        self
    }

    /// insecure_hashes allows the use of hashing algorithms that are known
    /// to be vulnerable.
    pub fn with_insecure_hashes(mut self, insecure_hashes: bool) -> Self {
        self.insecure_hashes = insecure_hashes;
        self
    }

    /// insecure_verification allows the use of verification algorithms that are
    /// known to be vulnerable or deprecated
    pub fn with_insecure_verification(mut self, insecure_verification: bool) -> Self {
        self.insecure_verification = insecure_verification;
        self
    }

    /// VerifyPeerCertificate, if not nil, is called after normal
    /// certificate verification by either a client or server. It
    /// receives the certificate provided by the peer and also a flag
    /// that tells if normal verification has succeeded. If it returns a
    /// non-nil error, the handshake is aborted and that error results.
    ///
    /// If normal verification fails then the handshake will abort before
    /// considering this callback. If normal verification is disabled by
    /// setting insecure_skip_verify, or (for a server) when client_auth is
    /// RequestClientCert or RequireAnyClientCert, then this callback will
    /// be considered but the verifiedChains will always be nil.
    pub fn with_verify_peer_certificate(
        mut self,
        verify_peer_certificate: Option<VerifyPeerCertificateFn>,
    ) -> Self {
        self.verify_peer_certificate = verify_peer_certificate;
        self
    }

    /// The certificate authorities with which a client checks the certificate of the server. Without
    /// any, no certificate passes the check.
    ///
    /// [`build`](Self::build) returns an error if one of them cannot be parsed.
    pub fn with_roots_cas(mut self, roots_cas: Vec<CertificateDer<'static>>) -> Self {
        self.roots_cas = roots_cas;
        self
    }

    /// The certificate authorities with which a server checks the certificate of a client, if
    /// [`with_client_auth`](Self::with_client_auth) asks for that check.
    ///
    /// [`build`](Self::build) returns an error if one of them cannot be parsed.
    pub fn with_client_cas(mut self, client_cas: Vec<CertificateDer<'static>>) -> Self {
        self.client_cas = client_cas;
        self
    }

    /// server_name is used to verify the hostname on the returned
    /// certificates unless insecure_skip_verify is given.
    pub fn with_server_name(mut self, server_name: String) -> Self {
        self.server_name = server_name;
        self
    }

    /// mtu is the most bytes a handshake datagram may have, headers included (default is 1200).
    /// Longer handshake messages are split into fragments.
    pub fn with_mtu(mut self, mtu: usize) -> Self {
        self.mtu = mtu;
        self
    }

    /// replay_protection_window is the size of the replay attack protection window.
    /// Duplication of the sequence number is checked in this window size.
    /// Packet with sequence number older than this value compared to the latest
    /// accepted packet will be discarded. (default is 64)
    pub fn with_replay_protection_window(mut self, replay_protection_window: usize) -> Self {
        self.replay_protection_window = replay_protection_window;
        self
    }

    /// The protocol versions to allow. The default is DTLS 1.2 only.
    ///
    /// When both are allowed, a connection uses DTLS 1.3 if the peer has it. A version is left out if
    /// the rest of the configuration cannot do it. For DTLS 1.3 that is so with a pre-shared key, or
    /// if there is no suite or signature scheme for it.
    pub fn with_version_range(mut self, min: DtlsVersion, max: DtlsVersion) -> Self {
        self.min_version = min;
        self.max_version = max;
        self
    }

    /// Whether a DTLS 1.3 server makes every client prove its address. It does by default.
    pub fn with_cookie_exchange(mut self, cookie_exchange: CookieExchange) -> Self {
        self.cookie_exchange = cookie_exchange;
        self
    }

    /// The groups for the key exchange, the favourite first. A DTLS 1.3 client sends a key for the
    /// first one, so a server that supports others only costs a round trip.
    ///
    /// The default is X25519, X25519MLKEM768, P-256, P-384 if DTLS 1.3 is allowed, and P-256, X25519,
    /// P-384 otherwise. DTLS 1.2 does not have [`NamedCurve::X25519MlKem768`], and leaves it out. As its keys are big, it is only used if
    /// that costs no round trip:
    ///
    /// - A server uses it if the client has sent a key for it, wherever it is in this list.
    /// - If it comes first, a client sends keys for it and for X25519 if that is in the list too.
    ///   Its ClientHello then takes two datagrams. A server asks every client that supports it for
    ///   a key.
    pub fn with_named_curves(mut self, named_curves: Vec<NamedCurve>) -> Self {
        self.named_curves = named_curves;
        self
    }
}

/// A version of the protocol.
#[derive(Debug, Copy, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum DtlsVersion {
    /// DTLS 1.2 (RFC 6347).
    V1_2,
    /// DTLS 1.3 (RFC 9147).
    V1_3,
}

/// Whether a DTLS 1.3 server sends a cookie that the client has to repeat (RFC 9147 section 5.1).
///
/// It costs a round trip. A server that sends its flight without it can be made to send a lot to
/// a forged address. DTLS 1.2 is not affected by this.
#[derive(Debug, Default, Copy, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum CookieExchange {
    /// Every client has to repeat a cookie.
    #[default]
    Always,
    /// The address was verified by other means, such as ICE.
    Never,
}

pub(crate) const DEFAULT_MTU: usize = 1200; // bytes

const DEFAULT_NAMED_CURVES12: [NamedCurve; 3] =
    [NamedCurve::P256, NamedCurve::X25519, NamedCurve::P384];
const DEFAULT_NAMED_CURVES13: [NamedCurve; 4] = [
    NamedCurve::X25519,
    NamedCurve::X25519MlKem768,
    NamedCurve::P256,
    NamedCurve::P384,
];

/// PSKCallback is called once we have the remote's psk_identity_hint.
/// If the remote provided none it will be nil
pub(crate) type PskCallback = Arc<dyn (Fn(&[u8]) -> Result<Vec<u8>>) + Send + Sync>;

/// ClientAuthType declares the policy the server will follow for
/// TLS Client Authentication.
#[derive(Debug, Default, Copy, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum ClientAuthType {
    #[default]
    /// `NO_CLIENT_CERT` (`0`).
    NoClientCert = 0,
    /// `REQUEST_CLIENT_CERT` (`1`).
    RequestClientCert = 1,
    /// `REQUIRE_ANY_CLIENT_CERT` (`2`).
    RequireAnyClientCert = 2,
    /// `VERIFY_CLIENT_CERT_IF_GIVEN` (`3`).
    VerifyClientCertIfGiven = 3,
    /// `REQUIRE_AND_VERIFY_CLIENT_CERT` (`4`).
    RequireAndVerifyClientCert = 4,
}

// ExtendedMasterSecretType declares the policy the client and server
// will follow for the Extended Master Secret extension
#[derive(Debug, Default, PartialEq, Eq, Copy, Clone)]
/// How strictly to require the extended master secret extension ([RFC 7627]).
#[non_exhaustive]
pub enum ExtendedMasterSecretType {
    #[default]
    /// `REQUEST` (`0`).
    Request = 0,
    /// `REQUIRE` (`1`).
    Require = 1,
    /// `DISABLE` (`2`).
    Disable = 2,
}

/// SrtpProfileSelection declares whose preference order wins when the server
/// intersects the client's `use_srtp` offer with the server's configured
/// protection profiles. Only affects the server; a client accepts the single
/// profile the server selects.
///
/// [RFC 5764, §4.1.1] requires only that the server select a single profile
/// the client offered; the selection policy within the offered set is the
/// server's. The historical pion/webrtc-rs behavior iterates the client's
/// list first.
#[derive(Debug, Default, PartialEq, Eq, Copy, Clone)]
#[non_exhaustive]
pub enum SrtpProfileSelection {
    /// The client's `use_srtp` offer order wins (historical behavior).
    #[default]
    ClientPreference,
    /// The server's configured profile order wins.
    ServerPreference,
}

impl ConfigBuilder {
    fn offered_cipher_suites(&self, is_client: bool) -> Result<Vec<Box<dyn CipherSuite>>> {
        // a client offers one family or the other, while a server can only offer them if
        // it actually holds a certificate.
        let exclude_certificate = if is_client {
            self.psk.is_some()
        } else {
            self.certificates.is_empty()
        };

        let mut ids = self.cipher_suites.clone();
        if self.max_version > DtlsVersion::V1_2 && !ids.is_empty() {
            ids.retain(|id| CipherSuite13::from_id(*id).is_none());
            if ids.is_empty() {
                return Err(Error::ErrNoAvailableCipherSuites);
            }
        }
        parse_cipher_suites(&ids, self.psk.is_none(), exclude_certificate)
    }

    fn validate(&self, is_client: bool) -> Result<()> {
        if self.min_version > self.max_version {
            return Err(Error::Other(
                "the lowest DTLS version is above the highest".to_owned(),
            ));
        }

        if is_client && self.psk.is_some() && self.psk_identity_hint.is_none() {
            return Err(Error::ErrPskAndIdentityMustBeSetForClient);
        }

        if !is_client && self.psk.is_none() && self.certificates.is_empty() {
            return Err(Error::ErrServerMustHaveCertificate);
        }

        // A server may hold both and let each handshake pick
        if is_client && !self.certificates.is_empty() && self.psk.is_some() {
            return Err(Error::ErrPskAndCertificate);
        }

        if self.psk_identity_hint.is_some() && self.psk.is_none() {
            return Err(Error::ErrIdentityNoPsk);
        }

        // Keep the interval representable on nanosecond clocks without reading
        // a system clock. The caller supplies the actual Instant at run time.
        if self.flight_interval > Duration::from_nanos(u64::MAX) {
            return Err(Error::Other(
                "DTLS flight interval exceeds u64::MAX nanoseconds".into(),
            ));
        }

        if self.max_version == DtlsVersion::V1_2 {
            self.offered_cipher_suites(is_client)?;
        }

        Ok(())
    }

    /// The suites for DTLS 1.2, each with whether it needs a pre-shared key. An error if this
    /// configuration cannot do that version.
    fn cipher_suites12(
        &self,
        is_client: bool,
        crypto: &dyn RTCCrypto,
        signature_schemes: &[SignatureSchemeId],
    ) -> Result<Vec<(CipherSuiteId, bool)>> {
        let mut suites: Vec<_> = self
            .offered_cipher_suites(is_client)?
            .iter()
            .map(|suite| (suite.id(), suite.is_psk()))
            .filter(|(id, _)| id.supported_by(crypto))
            .collect();
        if suites.is_empty() {
            return Err(Error::ErrNoAvailableCipherSuites);
        }
        let named_curves = if self.named_curves.is_empty() {
            &DEFAULT_NAMED_CURVES12
        } else {
            self.named_curves.as_slice()
        };
        let is_usable = |curve: &NamedCurve| curve.is_for_dtls12() && curve.supported_by(crypto);
        if !named_curves.iter().any(is_usable) {
            suites.retain(|(_, is_psk)| *is_psk);
            if suites.is_empty() {
                return Err(Error::ErrNoAvailableCipherSuites);
            }
        }
        if is_client || suites.iter().all(|(_, is_psk)| *is_psk) {
            return Ok(suites);
        }

        let signing_key = &self.certificates[0].private_key.signing_key;
        suites.retain(|(id, is_psk)| {
            *is_psk
                || signature_schemes.iter().any(|algorithm| {
                    let signature_family_matches = match id {
                        CipherSuiteId::Tls_Ecdhe_Rsa_With_Aes_128_Gcm_Sha256
                        | CipherSuiteId::Tls_Ecdhe_Rsa_With_Aes_256_Cbc_Sha
                        | CipherSuiteId::Tls_Ecdhe_Rsa_With_ChaCha20_Poly1305_Sha256 => {
                            algorithm.is_rsa()
                        }
                        _ => algorithm.is_ecdsa(),
                    };
                    signature_family_matches
                        && algorithm
                            .crypto_scheme()
                            .is_ok_and(|scheme| signing_key.supports(scheme))
                })
        });
        // A mixed config keeps its psk suites either way, so being left with only those
        // means the certificate can sign none of the suites offered alongside them.
        if suites.iter().all(|(_, is_psk)| *is_psk) {
            return Err(Error::ErrNoAvailableCipherSuites);
        }
        Ok(suites)
    }

    /// The suites for DTLS 1.3. An error if this configuration cannot do that version.
    fn cipher_suites13(
        &self,
        is_client: bool,
        crypto: &dyn RTCCrypto,
        signature_schemes: &[SignatureSchemeId],
    ) -> Result<Vec<CipherSuite13>> {
        if self.psk.is_some() {
            return Err(Error::Other(
                "pre-shared keys are only supported with DTLS 1.2".to_owned(),
            ));
        }
        let can_be_used = |scheme: &&SignatureSchemeId| {
            let is_usable =
                |certificate: &Certificate| scheme.is_compatible(&certificate.private_key);
            scheme.is_for_dtls13() && (is_client || self.certificates.iter().any(is_usable))
        };
        if !signature_schemes.iter().any(|scheme| can_be_used(&scheme)) {
            return Err(Error::ErrNoAvailableSignatureSchemes);
        }
        let mut suites: Vec<CipherSuite13> = if self.cipher_suites.is_empty() {
            CipherSuite13::DEFAULT.to_vec()
        } else {
            let ids = self.cipher_suites.iter();
            ids.filter_map(|id| CipherSuite13::from_id(*id)).collect()
        };
        suites.retain(|suite| suite.supported_by(crypto));
        if suites.is_empty() {
            return Err(Error::ErrNoAvailableCipherSuites);
        }
        Ok(suites)
    }

    /// build handshake config
    pub fn build(
        mut self,
        is_client: bool,
        remote_addr: Option<SocketAddr>,
    ) -> Result<HandshakeConfig> {
        // The caller supplies the provider; this crate never resolves a default. An application
        // that wants the feature-selected built-in passes `crypto::default_provider()?`.
        let crypto_provider = self.crypto_provider.take().ok_or_else(|| {
            Error::Crypto(
                "no crypto provider configured: call ConfigBuilder::with_crypto_provider"
                    .to_owned(),
            )
        })?;
        self.validate(is_client)?;

        let mut signature_schemes =
            parse_signature_schemes(&self.signature_schemes, self.insecure_hashes)?;
        if self.signature_schemes.is_empty() && self.max_version == DtlsVersion::V1_3 {
            signature_schemes.extend(RSA_PSS_SCHEMES);
        }
        let local_signature_schemes: Vec<_> = signature_schemes
            .into_iter()
            .filter(|algorithm| {
                algorithm.crypto_scheme().is_ok_and(|scheme| {
                    crypto_provider
                        .crypto()
                        .supports(crypto::CryptoAlgorithm::Signature(scheme))
                })
            })
            .collect();

        // The error is that of the only version, or of DTLS 1.2.
        let crypto = crypto_provider.crypto();
        let allows = |version| self.min_version <= version && version <= self.max_version;
        let suites12 = allows(DtlsVersion::V1_2)
            .then(|| self.cipher_suites12(is_client, crypto, &local_signature_schemes));
        let suites13 = allows(DtlsVersion::V1_3)
            .then(|| self.cipher_suites13(is_client, crypto, &local_signature_schemes));
        let (local_cipher_suites, local_cipher_suites13) = match (suites12, suites13) {
            (Some(Err(error)), None | Some(Err(_))) | (None, Some(Err(error))) => {
                return Err(error);
            }
            (suites12, suites13) => (
                suites12.and_then(Result::ok).unwrap_or_default(),
                suites13.and_then(Result::ok).unwrap_or_default(),
            ),
        };
        let min_version = if local_cipher_suites.is_empty() {
            DtlsVersion::V1_3
        } else {
            DtlsVersion::V1_2
        };
        let max_version = if local_cipher_suites13.is_empty() {
            DtlsVersion::V1_2
        } else {
            DtlsVersion::V1_3
        };

        let has_non_psk_suites = !local_cipher_suites13.is_empty()
            || local_cipher_suites.iter().any(|(_, is_psk)| !is_psk);
        if has_non_psk_suites && local_signature_schemes.is_empty() {
            return Err(Error::ErrNoAvailableSignatureSchemes);
        }

        let mut named_curves = if !self.named_curves.is_empty() {
            std::mem::take(&mut self.named_curves)
        } else if max_version == DtlsVersion::V1_3 {
            DEFAULT_NAMED_CURVES13.to_vec()
        } else {
            DEFAULT_NAMED_CURVES12.to_vec()
        };
        named_curves.retain(|curve| curve.supported_by(crypto));
        let mut local_named_curves = named_curves.clone();
        local_named_curves.retain(|curve| curve.is_for_dtls12());
        let local_named_curves13 = if max_version == DtlsVersion::V1_3 {
            named_curves
        } else {
            vec![]
        };
        if has_non_psk_suites && local_named_curves.is_empty() && local_named_curves13.is_empty() {
            return Err(Error::ErrNoAvailableCipherSuites);
        }

        let local_cipher_suites: Vec<CipherSuiteId> =
            local_cipher_suites.into_iter().map(|(id, _)| id).collect();

        let retransmit_interval = if self.flight_interval != Duration::from_secs(0) {
            self.flight_interval
        } else {
            INITIAL_TICKER_INTERVAL
        };

        let maximum_transmission_unit = if self.mtu == 0 { DEFAULT_MTU } else { self.mtu };

        // `..Default::default()` used to supply this; when P7 replaced that with an explicit
        // field list it wrote `0`, which means *no retransmits are permitted at all*. The very
        // first firing of the retransmit timer then takes the handshake straight to `Errored`
        // (see `handshaker::handshake_timeout`), so a single reply arriving later than one
        // `retransmit_interval` kills the handshake instead of being retried.
        //
        // That is exactly what a loaded CI machine produces: under `-Cinstrument-coverage` on a
        // two-vCPU runner, a round trip between two in-process peers can easily exceed the 1 s
        // interval, and the connection ends with `ErrDeadlineExceeded`.
        let maximum_retransmit_number = self
            .maximum_retransmit_number
            .unwrap_or(DEFAULT_MAXIMUM_RETRANSMIT_NUMBER);

        let replay_protection_window = if self.replay_protection_window == 0 {
            DEFAULT_REPLAY_PROTECTION_WINDOW
        } else {
            self.replay_protection_window
        };

        let mut server_name = self.server_name.clone();

        // Use host from conn address when server_name is not provided, unless certificate
        // hostname verification is disabled (e.g. WebRTC DTLS-SRTP fingerprint mode, where
        // emitting SNI = "localhost" or an IP literal leaks a non-browser DTLS fingerprint).
        if is_client && server_name.is_empty() && !self.insecure_skip_verify {
            if let Some(remote_addr) = remote_addr {
                server_name = remote_addr.ip().to_string();
            } else {
                warn!(
                    "conn.remote_addr is empty, please set explicitly server_name in Config! Use default \"localhost\" as server_name now"
                );
                "localhost".clone_into(&mut server_name);
            }
        }

        if self.client_auth as u8 >= ClientAuthType::VerifyClientCertIfGiven as u8
            && self.client_cas.is_empty()
        {
            return Err(Error::Other(
                "verifying client certificates needs an authority in client_cas".to_owned(),
            ));
        }

        // Fields not derived from the builder come from `HandshakeConfig::new`, which also
        // supplies `crypto_provider`.
        Ok(HandshakeConfig {
            crypto_provider,
            local_psk_callback: self.psk.take(),
            local_psk_identity_hint: self.psk_identity_hint.take(),
            min_version,
            max_version,
            cookie_exchange: self.cookie_exchange,
            local_cipher_suites,
            local_cipher_suites13,
            local_named_curves,
            local_named_curves13,
            local_signature_schemes,
            extended_master_secret: self.extended_master_secret,
            local_srtp_protection_profiles: self.srtp_protection_profiles,
            srtp_profile_selection: self.srtp_profile_selection,
            server_name,
            client_auth: self.client_auth,
            local_certificates: self.certificates,
            name_to_certificate: Default::default(),
            insecure_skip_verify: self.insecure_skip_verify,
            insecure_verification: self.insecure_verification,
            verify_peer_certificate: self.verify_peer_certificate.take(),
            roots_cas: root_cert_store("roots_cas", self.roots_cas)?,
            client_cas: root_cert_store("client_cas", self.client_cas)?,
            retransmit_interval,
            initial_epoch: 0,
            maximum_transmission_unit,
            maximum_retransmit_number,
            replay_protection_window,
        })
    }
}

fn root_cert_store(
    name: &str,
    certificates: Vec<CertificateDer<'static>>,
) -> Result<rustls::RootCertStore> {
    let mut store = rustls::RootCertStore::empty();
    for (i, certificate) in certificates.into_iter().enumerate() {
        store.add(certificate).map_err(|error| {
            Error::Other(format!("certificate {i} of {name} is not valid: {error}"))
        })?;
    }
    Ok(store)
}

/// A callback that decides whether a peer's certificate chain is acceptable.
///
/// WebRTC verifies the fingerprint from SDP instead of a CA chain, so this is where that check
/// goes.
pub type VerifyPeerCertificateFn =
    Arc<dyn (Fn(&[Vec<u8>], &[CertificateDer<'static>]) -> Result<()>) + Send + Sync>;

#[derive(Clone)]
/// The resolved configuration a handshake runs with, produced by [`ConfigBuilder::build`].
pub struct HandshakeConfig {
    pub(crate) crypto_provider: Arc<dyn RTCCryptoProvider>,
    pub(crate) local_psk_callback: Option<PskCallback>,
    pub(crate) local_psk_identity_hint: Option<Vec<u8>>,
    pub(crate) min_version: DtlsVersion, // The lowest that is allowed and possible
    pub(crate) max_version: DtlsVersion, // The highest that is allowed and possible
    pub(crate) cookie_exchange: CookieExchange,
    pub(crate) local_cipher_suites: Vec<CipherSuiteId>, // Available CipherSuites
    pub(crate) local_cipher_suites13: Vec<CipherSuite13>, // Available ones of DTLS 1.3, empty if that is not allowed
    pub(crate) local_named_curves: Vec<NamedCurve>,       // Available groups for DTLS 1.2
    pub(crate) local_named_curves13: Vec<NamedCurve>, // Available ones for DTLS 1.3, empty if that is not allowed
    pub(crate) local_signature_schemes: Vec<SignatureSchemeId>, // Available signature schemes
    pub(crate) extended_master_secret: ExtendedMasterSecretType, // Policy for the Extended Master Support extension
    pub(crate) local_srtp_protection_profiles: Vec<SrtpProtectionProfile>, // Available SRTPProtectionProfiles, if empty no SRTP support
    pub(crate) srtp_profile_selection: SrtpProfileSelection, // Whose order wins when intersecting the client's use_srtp offer
    pub(crate) server_name: String,
    pub(crate) client_auth: ClientAuthType, // If we are a client should we request a client certificate
    pub(crate) local_certificates: Vec<Certificate>,
    pub(crate) name_to_certificate: HashMap<String, Certificate>,
    pub(crate) insecure_skip_verify: bool,
    pub(crate) insecure_verification: bool,
    pub(crate) verify_peer_certificate: Option<VerifyPeerCertificateFn>,
    pub(crate) roots_cas: rustls::RootCertStore,
    pub(crate) client_cas: rustls::RootCertStore,
    pub(crate) retransmit_interval: Duration,
    pub(crate) initial_epoch: u16,
    pub(crate) maximum_transmission_unit: usize,
    pub(crate) maximum_retransmit_number: usize,
    pub(crate) replay_protection_window: usize,
}

impl fmt::Debug for HandshakeConfig {
    fn fmt(&self, fmt: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt.debug_struct("HandshakeConfig<T>")
            .field("crypto_provider", &self.crypto_provider.name())
            .field("local_psk_identity_hint", &self.local_psk_identity_hint)
            .field("min_version", &self.min_version)
            .field("max_version", &self.max_version)
            .field("cookie_exchange", &self.cookie_exchange)
            .field("local_cipher_suites", &self.local_cipher_suites)
            .field("local_cipher_suites13", &self.local_cipher_suites13)
            .field("local_named_curves", &self.local_named_curves)
            .field("local_named_curves13", &self.local_named_curves13)
            .field("local_signature_schemes", &self.local_signature_schemes)
            .field("extended_master_secret", &self.extended_master_secret)
            .field(
                "local_srtp_protection_profiles",
                &self.local_srtp_protection_profiles,
            )
            .field("server_name", &self.server_name)
            .field("client_auth", &self.client_auth)
            .field("local_certificates", &self.local_certificates)
            .field("name_to_certificate", &self.name_to_certificate)
            .field("insecure_skip_verify", &self.insecure_skip_verify)
            .field("insecure_verification", &self.insecure_verification)
            .field("roots_cas", &self.roots_cas)
            .field("client_cas", &self.client_cas)
            .field("retransmit_interval", &self.retransmit_interval)
            .field("initial_epoch", &self.initial_epoch)
            .field("maximum_transmission_unit", &self.maximum_transmission_unit)
            .field("maximum_retransmit_number", &self.maximum_retransmit_number)
            .field("replay_protection_window", &self.replay_protection_window)
            .finish()
    }
}

impl HandshakeConfig {
    pub(crate) fn new(crypto_provider: Arc<dyn RTCCryptoProvider>) -> Self {
        Self {
            crypto_provider,
            local_psk_callback: None,
            local_psk_identity_hint: None,
            min_version: DtlsVersion::V1_2,
            max_version: DtlsVersion::V1_2,
            cookie_exchange: CookieExchange::default(),
            local_cipher_suites: vec![],
            local_cipher_suites13: vec![],
            local_named_curves: vec![],
            local_named_curves13: vec![],
            local_signature_schemes: vec![],
            extended_master_secret: ExtendedMasterSecretType::Disable,
            local_srtp_protection_profiles: vec![],
            srtp_profile_selection: SrtpProfileSelection::default(),
            server_name: String::new(),
            client_auth: ClientAuthType::NoClientCert,
            local_certificates: vec![],
            name_to_certificate: HashMap::new(),
            insecure_skip_verify: false,
            insecure_verification: false,
            verify_peer_certificate: None,
            roots_cas: rustls::RootCertStore::empty(),
            client_cas: rustls::RootCertStore::empty(),
            retransmit_interval: std::time::Duration::from_secs(0),
            initial_epoch: 0,
            maximum_transmission_unit: DEFAULT_MTU,
            maximum_retransmit_number: DEFAULT_MAXIMUM_RETRANSMIT_NUMBER,
            replay_protection_window: DEFAULT_REPLAY_PROTECTION_WINDOW,
        }
    }

    pub(crate) fn provider(&self) -> &Arc<dyn RTCCryptoProvider> {
        &self.crypto_provider
    }

    /// Returns the initial handshake timeout before exponential backoff.
    pub fn retransmit_interval(&self) -> Duration {
        self.retransmit_interval
    }

    /// Returns the maximum number of handshake flight retransmissions before failing.
    pub fn maximum_retransmit_number(&self) -> usize {
        self.maximum_retransmit_number
    }

    pub(crate) fn get_certificate(&self, server_name: &str) -> Result<Certificate> {
        if self.local_certificates.is_empty() {
            return Err(Error::ErrNoCertificates);
        }

        if self.local_certificates.len() == 1 {
            // There's only one choice, so no point doing any work.
            return Ok(self.local_certificates[0].clone());
        }

        if server_name.is_empty() {
            return Ok(self.local_certificates[0].clone());
        }

        let lower = server_name.to_lowercase();
        let name = lower.trim_end_matches('.');

        if let Some(cert) = self.name_to_certificate.get(name) {
            return Ok(cert.clone());
        }

        // try replacing labels in the name with wildcards until we get a
        // match.
        let mut labels: Vec<&str> = name.split_terminator('.').collect();
        for i in 0..labels.len() {
            labels[i] = "*";
            let candidate = labels.join(".");
            if let Some(cert) = self.name_to_certificate.get(&candidate) {
                return Ok(cert.clone());
            }
        }

        // If nothing matches, return the first certificate.
        Ok(self.local_certificates[0].clone())
    }
}
