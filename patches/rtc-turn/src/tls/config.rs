use std::fmt;
use std::sync::Arc;

/// How a TURN client decides whether to trust the server's certificate.
#[derive(Clone)]
#[non_exhaustive]
pub enum TurnTlsTrust {
    /// Verifies the server's chain against these trust anchors with the WebPKI verifier.
    ///
    /// This checks no revocation. RFC 8489 §6.2.3 has a client that finds the server's
    /// certificate revoked not proceed; to check certificate revocation lists, pass instead a
    /// [`Verifier`](Self::Verifier) built with
    /// [`WebPkiServerVerifier::builder_with_provider`](rustls::client::WebPkiServerVerifier::builder_with_provider)
    /// and its `with_crls`.
    Roots(Arc<rustls::RootCertStore>),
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
        if let TurnTlsTrust::Roots(roots) = &trust
            && roots.is_empty()
        {
            return Err(TurnTlsConfigError::NoTrustAnchors);
        }
        let builder = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(TurnTlsConfigError::Rustls)?;
        let builder = match trust {
            TurnTlsTrust::Roots(roots) => builder.with_root_certificates(roots),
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

/// Why a [`TurnTlsConfig`] could not be built.
#[derive(Debug)]
#[non_exhaustive]
pub enum TurnTlsConfigError {
    /// The root store holds no trust anchors, so no server could be trusted.
    NoTrustAnchors,
    /// rustls rejected the configuration.
    Rustls(rustls::Error),
}

impl fmt::Display for TurnTlsConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoTrustAnchors => f.write_str("the TLS root store holds no trust anchors"),
            Self::Rustls(_) => f.write_str("rustls rejected the TLS configuration"),
        }
    }
}

impl std::error::Error for TurnTlsConfigError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::NoTrustAnchors => None,
            Self::Rustls(err) => Some(err),
        }
    }
}

/// Returns the rustls backend selected by this crate's crypto features, preferring aws-lc-rs.
#[cfg(feature = "crypto-aws-lc-rs")]
pub(crate) fn built_in_provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::aws_lc_rs::default_provider())
}

/// Returns the rustls backend selected by this crate's crypto features, preferring aws-lc-rs.
#[cfg(all(feature = "crypto-ring", not(feature = "crypto-aws-lc-rs")))]
#[allow(deprecated)]
pub(crate) fn built_in_provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}
