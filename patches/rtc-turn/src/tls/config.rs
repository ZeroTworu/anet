use rustls::pki_types::CertificateDer;
use std::fmt;
use std::sync::Arc;

/// How a TURN client decides whether to trust the server's certificate.
#[derive(Clone)]
#[non_exhaustive]
pub enum TurnTlsTrust {
    /// Verifies the server's chain against these trust anchors, certificates in DER, with the WebPKI
    /// verifier.
    ///
    /// This checks no revocation. RFC 8489 §6.2.3 has a client that finds the server's
    /// certificate revoked not proceed; to check certificate revocation lists, pass instead a
    /// [`Verifier`](Self::Verifier) built with
    /// [`WebPkiServerVerifier::builder_with_provider`](rustls::client::WebPkiServerVerifier::builder_with_provider)
    /// and its `with_crls`.
    Roots(Vec<CertificateDer<'static>>),
    /// Delegates verification of the server's certificate to this verifier.
    ///
    /// A rejection is reported as [`CertificateRejected`] only when the verifier returns
    /// [`rustls::Error::InvalidCertificate`]; any other error it returns is reported as
    /// [`Protocol`].
    ///
    /// [`CertificateRejected`]: super::TurnTlsClosed::CertificateRejected
    /// [`Protocol`]: super::TurnTlsClosed::Protocol
    Verifier(Arc<dyn rustls::client::danger::ServerCertVerifier>),
}

impl fmt::Debug for TurnTlsTrust {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Roots(_) => f.write_str("Roots"),
            Self::Verifier(_) => f.write_str("Verifier"),
        }
    }
}

/// The ALPN protocol ID of TURN, registered by RFC 7443.
pub const STUN_TURN_ALPN: &[u8] = b"stun.turn";

/// The TLS client configuration a TURN client uses to connect to a `turns:` server.
#[derive(Clone)]
pub struct TurnTlsConfig {
    pub(super) client_config: Arc<rustls::ClientConfig>,
}

impl fmt::Debug for TurnTlsConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("TurnTlsConfig")
    }
}

impl TurnTlsConfig {
    /// Builds a configuration that trusts servers according to `trust`, using this crate's built-in
    /// rustls backend.
    ///
    /// That is `ring` if the feature `crypto-ring` is on, and `aws-lc-rs` if only `crypto-aws-lc-rs`
    /// is. To choose another one, use [`with_crypto_provider`](Self::with_crypto_provider).
    ///
    /// With both, TLS 1.3 prefers the key exchange X25519MLKEM768 (RFC 10024), which protects traffic
    /// recorded today from quantum computers of the future. A server without it uses another group.
    #[cfg(any(feature = "crypto-ring", feature = "crypto-aws-lc-rs"))]
    pub fn new(trust: TurnTlsTrust) -> Result<Self, TurnTlsConfigError> {
        Self::with_crypto_provider(trust, built_in_provider())
    }

    /// Builds a configuration that trusts servers according to `trust`, using `provider` for its
    /// cryptography; this works without `crypto-ring` or `crypto-aws-lc-rs`.
    ///
    /// The provider's cipher suites and key exchange groups are the ones offered, with TLS 1.3 and
    /// 1.2 where it supports them. A provider that supports neither is refused with
    /// [`TurnTlsConfigError::Rustls`].
    pub fn with_crypto_provider(
        trust: TurnTlsTrust,
        provider: Arc<rustls::crypto::CryptoProvider>,
    ) -> Result<Self, TurnTlsConfigError> {
        let builder = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(TurnTlsConfigError::Rustls)?;
        let builder = match trust {
            TurnTlsTrust::Roots(roots) => builder.with_root_certificates(root_cert_store(roots)?),
            TurnTlsTrust::Verifier(verifier) => builder
                .dangerous()
                .with_custom_certificate_verifier(verifier),
        };
        Ok(Self {
            client_config: Arc::new(builder.with_no_client_auth()),
        })
    }

    /// Returns this configuration offering [`STUN_TURN_ALPN`] with ALPN (RFC 7443), which lets a
    /// server or front end on a shared port, such as 443, tell TURN from other protocols.
    ///
    /// Not offered by default: a server that supports ALPN but not `stun.turn` refuses the
    /// handshake (RFC 7301 §3.2). A server that does not support ALPN ignores the offer;
    /// [`TurnTlsStream::alpn_protocol`](super::TurnTlsStream::alpn_protocol) tells the two apart.
    pub fn with_stun_turn_alpn(mut self) -> Self {
        Arc::make_mut(&mut self.client_config).alpn_protocols = vec![STUN_TURN_ALPN.to_vec()];
        self
    }
}

fn root_cert_store(
    roots: Vec<CertificateDer<'static>>,
) -> Result<rustls::RootCertStore, TurnTlsConfigError> {
    if roots.is_empty() {
        return Err(TurnTlsConfigError::NoTrustAnchors);
    }
    let mut store = rustls::RootCertStore::empty();
    for root in roots {
        store
            .add(root)
            .map_err(TurnTlsConfigError::InvalidTrustAnchor)?;
    }
    Ok(store)
}

/// Why a [`TurnTlsConfig`] could not be built.
#[derive(Debug)]
#[non_exhaustive]
pub enum TurnTlsConfigError {
    /// There are no trust anchors, so no server could be trusted.
    NoTrustAnchors,
    /// A trust anchor is not a certificate that can be parsed.
    InvalidTrustAnchor(rustls::Error),
    /// rustls rejected the configuration.
    Rustls(rustls::Error),
}

impl fmt::Display for TurnTlsConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoTrustAnchors => f.write_str("there are no TLS trust anchors"),
            Self::InvalidTrustAnchor(_) => f.write_str("a TLS trust anchor cannot be parsed"),
            Self::Rustls(_) => f.write_str("rustls rejected the TLS configuration"),
        }
    }
}

impl std::error::Error for TurnTlsConfigError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::NoTrustAnchors => None,
            Self::InvalidTrustAnchor(err) | Self::Rustls(err) => Some(err),
        }
    }
}

/// Returns the rustls backend of this crate's crypto features: ring if `crypto-ring` is on, as in
/// [`crypto::default_provider`].
///
/// X25519MLKEM768 is added in front, as in the backend for aws-lc-rs. rustls sends a key for it and
/// one for the first classical group.
#[cfg(feature = "crypto-ring")]
#[allow(deprecated)]
pub(crate) fn built_in_provider() -> Arc<rustls::crypto::CryptoProvider> {
    let mut provider = rustls::crypto::ring::default_provider();
    provider
        .kx_groups
        .insert(0, &super::key_exchange::X25519MlKem768);
    Arc::new(provider)
}

/// Returns the rustls backend of this crate's crypto features: aws-lc-rs if only
/// `crypto-aws-lc-rs` is on.
#[cfg(all(feature = "crypto-aws-lc-rs", not(feature = "crypto-ring")))]
pub(crate) fn built_in_provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::aws_lc_rs::default_provider())
}
