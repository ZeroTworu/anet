use super::*;
use shared::error::Result;

struct IncompleteProvider;

impl crypto::RTCCryptoProvider for IncompleteProvider {
    fn name(&self) -> &'static str {
        "incomplete"
    }

    fn crypto(&self) -> &dyn crypto::RTCCrypto {
        self
    }

    fn random(&self) -> &dyn crypto::RTCRandom {
        self
    }
}

impl crypto::RTCCrypto for IncompleteProvider {
    fn supports(&self, _algorithm: crypto::CryptoAlgorithm) -> bool {
        false
    }
}

impl crypto::RTCRandom for IncompleteProvider {
    fn fill(&self, _output: &mut [u8]) -> std::result::Result<(), crypto::CryptoError> {
        Err(crypto::CryptoError::RandomnessFailed)
    }
}

#[derive(Debug)]
struct MockSigner;

impl crypto::SigningKey for MockSigner {
    fn supports(&self, _scheme: crypto::SignatureScheme) -> bool {
        true
    }

    fn public_key(&self) -> crypto::PublicKey<'_> {
        crypto::PublicKey::new(crypto::PublicKeyEncoding::SubjectPublicKeyInfoDer, &[])
    }

    fn sign(
        &self,
        _scheme: crypto::SignatureScheme,
        _message: &[u8],
    ) -> std::result::Result<Vec<u8>, crypto::CryptoError> {
        Ok(vec![])
    }
}

#[test]
fn test_config_accepts_external_signing_key() -> Result<()> {
    let cert = Certificate {
        certificate: vec![],
        private_key: CryptoPrivateKey::from_signing_key(std::sync::Arc::new(MockSigner)),
    };

    let handshake = ConfigBuilder::default()
        .with_crypto_provider(crypto::default_provider().map_err(crypto_error)?)
        .with_certificates(vec![cert])
        .build(false, None)?;

    assert!(
        handshake.local_certificates[0]
            .private_key
            .signing_key
            .supports(crypto::SignatureScheme::EcdsaP256Sha256)
    );

    Ok(())
}

#[test]
fn test_config_rejects_incomplete_provider() {
    let result = ConfigBuilder::default()
        .with_crypto_provider(Arc::new(IncompleteProvider))
        .build(true, None);

    assert!(matches!(result, Err(Error::ErrNoAvailableCipherSuites)));
}

#[cfg(feature = "crypto-ring")]
#[test]
fn test_config_accepts_ring_provider() -> Result<()> {
    let handshake = ConfigBuilder::default()
        .with_crypto_provider(Arc::new(crypto::providers::RingProvider::new()))
        .build(true, None)?;

    assert_eq!(handshake.provider().name(), "ring");
    Ok(())
}

#[cfg(feature = "crypto-aws-lc-rs")]
#[test]
fn test_config_accepts_aws_lc_rs_provider() -> Result<()> {
    let handshake = ConfigBuilder::default()
        .with_crypto_provider(Arc::new(crypto::providers::AwsLcRsProvider::new()))
        .build(true, None)?;

    assert_eq!(handshake.provider().name(), "aws-lc-rs");
    Ok(())
}

/// A built handshake config must permit retransmissions.
///
/// `maximum_retransmit_number: 0` means the *first* firing of the retransmit timer takes the
/// handshake straight to `HandshakeState::Errored`, which surfaces as
/// `ErrDeadlineExceeded` — so a single reply slower than one `retransmit_interval` kills the
/// connection instead of being retried. `ConfigBuilder::build` shipped exactly that between P7
/// (which replaced `..Default::default()` with an explicit field list) and the fix, and it only
/// showed up as flaky DTLS failures on loaded CI machines.
#[test]
fn test_config_build_permits_retransmissions() -> Result<()> {
    let handshake = ConfigBuilder::default()
        .with_crypto_provider(crypto::default_provider().map_err(crypto_error)?)
        .build(true, None)?;

    assert!(
        handshake.maximum_retransmit_number > 0,
        "a handshake that cannot retransmit fails on the first slow reply"
    );
    assert_eq!(
        handshake.maximum_retransmit_number,
        HandshakeConfig::new(crypto::default_provider().map_err(crypto_error)?)
            .maximum_retransmit_number,
        "the builder must agree with `HandshakeConfig::new`, which it silently diverged from"
    );

    Ok(())
}

/// A client still presents one credential, so psk and certificates remain exclusive for it.
///
/// Only the server side was relaxed to hold both. The identity hint is set so the build gets past
/// the earlier `ErrPskAndIdentityMustBeSetForClient` check and reaches this one.
#[test]
fn test_client_rejects_psk_and_certificate_but_server_accepts_both() -> Result<()> {
    let provider = crypto::default_provider().map_err(crypto_error)?;
    let with_both = || {
        ConfigBuilder::default()
            .with_crypto_provider(provider.clone())
            .with_cipher_suites(vec![
                CipherSuiteId::Tls_Ecdhe_Ecdsa_With_Aes_128_Gcm_Sha256,
                CipherSuiteId::Tls_Psk_With_Aes_128_Ccm_8,
            ])
            .with_psk(Some(Arc::new(|_| Ok(vec![0xab, 0xcd, 0xef]))))
            .with_psk_identity_hint(Some(b"rtc-dtls-test".to_vec()))
            .with_certificates(vec![
                Certificate::generate_self_signed(vec!["localhost".to_owned()], provider.crypto())
                    .expect("self-signed certificate"),
            ])
    };

    assert!(matches!(
        with_both().build(true, None),
        Err(Error::ErrPskAndCertificate)
    ));

    let server = with_both().build(false, None)?;
    assert_eq!(
        server.local_cipher_suites,
        vec![
            CipherSuiteId::Tls_Ecdhe_Ecdsa_With_Aes_128_Gcm_Sha256,
            CipherSuiteId::Tls_Psk_With_Aes_128_Ccm_8,
        ],
        "the same credentials a client is rejected for let a server offer both families"
    );

    Ok(())
}

#[test]
fn test_config_build_custom_maximum_retransmit_number() -> Result<()> {
    let provider = crypto::default_provider().map_err(crypto_error)?;

    let default_handshake = ConfigBuilder::default()
        .with_crypto_provider(provider.clone())
        .build(true, None)?;
    assert_eq!(default_handshake.maximum_retransmit_number(), 7);
    assert_eq!(
        default_handshake.retransmit_interval(),
        std::time::Duration::from_secs(1)
    );

    let extended_handshake = ConfigBuilder::default()
        .with_crypto_provider(provider.clone())
        .with_flight_interval(std::time::Duration::from_millis(250))
        .with_maximum_retransmit_number(15)
        .build(true, None)?;
    assert_eq!(
        extended_handshake.retransmit_interval(),
        std::time::Duration::from_millis(250)
    );
    assert_eq!(extended_handshake.maximum_retransmit_number(), 15);

    let no_retry_handshake = ConfigBuilder::default()
        .with_crypto_provider(provider)
        .with_maximum_retransmit_number(0)
        .build(true, None)?;
    assert_eq!(no_retry_handshake.maximum_retransmit_number(), 0);

    Ok(())
}

mod dtls13 {
    use super::super::*;
    use crate::curve::named_curve::NamedCurve::*;
    use crypto::SignatureScheme as KeyScheme;

    fn config() -> ConfigBuilder {
        let provider = crypto::default_provider().unwrap();
        let certificate =
            Certificate::generate_self_signed(vec!["localhost".to_owned()], provider.crypto());
        ConfigBuilder::default()
            .with_crypto_provider(provider)
            .with_version_range(DtlsVersion::V1_3, DtlsVersion::V1_3)
            .with_certificates(vec![certificate.unwrap()])
            .with_insecure_skip_verify(true)
    }

    fn suites(config: &HandshakeConfig) -> Vec<CipherSuiteId> {
        let suites = config.local_cipher_suites13.iter();
        suites.map(|suite| suite.id).collect()
    }

    #[test]
    fn the_default_is_dtls12_only() {
        let config = config()
            .with_version_range(DtlsVersion::V1_2, DtlsVersion::V1_2)
            .build(false, None)
            .unwrap();
        assert!(config.local_cipher_suites13.is_empty());
        assert!(!config.local_cipher_suites.is_empty());
        assert_eq!(config.local_named_curves, [P256, X25519, P384]);
        assert!(config.local_named_curves13.is_empty());
        assert!(!config.local_signature_schemes.contains(&RSA_PSS_SCHEMES[0]));
        assert_eq!(ConfigBuilder::default().max_version, DtlsVersion::V1_2);
    }

    #[test]
    fn dtls13_has_defaults_of_its_own() {
        for is_client in [true, false] {
            let config = config().build(is_client, None).unwrap();
            assert!(config.local_cipher_suites.is_empty());
            assert_eq!(config.local_cipher_suites13, CipherSuite13::DEFAULT);
            assert_eq!(
                config.local_named_curves13,
                [X25519, X25519MlKem768, P256, P384]
            );
            assert_eq!(config.cookie_exchange, CookieExchange::Always);
            for scheme in RSA_PSS_SCHEMES {
                assert!(config.local_signature_schemes.contains(&scheme));
            }
        }
    }

    #[test]
    fn dtls12_does_not_have_the_hybrid_group() {
        let build = |max, curves: Vec<NamedCurve>| {
            let config = config().with_version_range(DtlsVersion::V1_2, max);
            config.with_named_curves(curves).build(false, None)
        };
        let both = build(DtlsVersion::V1_3, vec![X25519MlKem768, P384]).unwrap();
        assert_eq!(both.local_named_curves, [P384]);
        assert_eq!(both.local_named_curves13, [X25519MlKem768, P384]);
        let defaults = build(DtlsVersion::V1_3, vec![]).unwrap();
        assert_eq!(defaults.local_named_curves, [X25519, P256, P384]);

        // Without another group, that version is left out.
        let hybrid = build(DtlsVersion::V1_3, vec![X25519MlKem768]).unwrap();
        assert_eq!(hybrid.min_version, DtlsVersion::V1_3);
        assert_eq!(hybrid.local_named_curves13, [X25519MlKem768]);
        assert!(matches!(
            build(DtlsVersion::V1_2, vec![X25519MlKem768]),
            Err(Error::ErrNoAvailableCipherSuites)
        ));
    }

    #[test]
    fn a_list_of_suites_needs_one_of_dtls13() {
        let dtls12 = CipherSuiteId::Tls_Ecdhe_Ecdsa_With_Aes_128_Gcm_Sha256;
        let dtls13 = CipherSuiteId::Tls_Aes_256_Gcm_Sha384;
        let build = |ids| config().with_cipher_suites(ids).build(true, None);
        assert_eq!(suites(&build(vec![dtls12, dtls13]).unwrap()), [dtls13]);
        assert_eq!(
            build(vec![dtls12]).err(),
            Some(Error::ErrNoAvailableCipherSuites)
        );
    }

    #[test]
    fn what_does_not_work_is_an_error() {
        let reversed = config().with_version_range(DtlsVersion::V1_3, DtlsVersion::V1_2);
        assert!(reversed.build(true, None).is_err());
        let psk = config().with_psk(Some(Arc::new(|_: &[u8]| Ok(vec![1]))));
        assert!(psk.build(true, None).is_err());
        // The only scheme is one for certificates.
        let old = vec![SignatureSchemeId::Pkcs1WithSha256];
        let server = config().with_signature_schemes(old).build(false, None);
        assert_eq!(server.err(), Some(Error::ErrNoAvailableSignatureSchemes));
        // The key does not fit the schemes.
        let p384 = vec![SignatureSchemeId::EcdsaWithP384AndSha384];
        let server = config().with_signature_schemes(p384).build(false, None);
        assert_eq!(server.err(), Some(Error::ErrNoAvailableSignatureSchemes));
    }

    #[test]
    fn a_range_keeps_the_versions_that_work() {
        use DtlsVersion::{V1_2, V1_3};
        let both = || config().with_version_range(V1_2, V1_3);
        let range = |builder: ConfigBuilder, is_client| {
            let config = builder.build(is_client, None).unwrap();
            assert_eq!(
                config.local_cipher_suites.is_empty(),
                config.min_version == V1_3
            );
            assert_eq!(
                config.local_cipher_suites13.is_empty(),
                config.max_version == V1_2
            );
            (config.min_version, config.max_version)
        };
        let dtls12 = CipherSuiteId::Tls_Ecdhe_Ecdsa_With_Aes_128_Gcm_Sha256;
        let dtls13 = CipherSuiteId::Tls_Aes_256_Gcm_Sha384;
        for is_client in [true, false] {
            let suites = |ids| range(both().with_cipher_suites(ids), is_client);
            assert_eq!(range(both(), is_client), (V1_2, V1_3));
            assert_eq!(suites(vec![dtls12, dtls13]), (V1_2, V1_3));
            assert_eq!(suites(vec![dtls12]), (V1_2, V1_2));
            assert_eq!(suites(vec![dtls13]), (V1_3, V1_3));
        }

        let psk = both()
            .with_certificates(vec![])
            .with_cipher_suites(vec![CipherSuiteId::Tls_Psk_With_Aes_128_Gcm_Sha256])
            .with_psk(Some(Arc::new(|_: &[u8]| Ok(vec![1]))))
            .with_psk_identity_hint(Some(vec![1]));
        assert_eq!(range(psk, true), (V1_2, V1_2));
        // This suite needs an RSA key, which the server does not have.
        let rsa = CipherSuiteId::Tls_Ecdhe_Rsa_With_Aes_128_Gcm_Sha256;
        let server = both().with_cipher_suites(vec![rsa, dtls13]);
        assert_eq!(range(server, false), (V1_3, V1_3));
        let nothing = both().with_cipher_suites(vec![rsa]).build(false, None);
        assert_eq!(nothing.err(), Some(Error::ErrNoAvailableCipherSuites));
    }

    #[test]
    fn a_server_may_have_a_p384_key() {
        let provider = crypto::default_provider().unwrap();
        let certificate = Certificate::generate_self_signed_with_alg(
            vec!["localhost".to_owned()],
            KeyScheme::EcdsaP384Sha384,
            provider.crypto(),
        );
        let server = config().with_certificates(vec![certificate.unwrap()]);
        server.build(false, None).unwrap();
    }
}

#[test]
fn test_insecure_skip_verify_omits_default_localhost_sni() -> Result<()> {
    use crate::content::Content;
    use crate::extension::Extension;
    use crate::flight::Flight;
    use crate::flight::flight1::Flight1;
    use crate::flight::flight3::Flight3;
    use crate::handshake::HandshakeMessage;
    use crate::handshake::handshake_cache::HandshakeCache;
    use crate::state::State;
    use std::net::SocketAddr;

    let provider = crypto::default_provider().map_err(crypto_error)?;

    // With insecure_skip_verify = true and no server_name, ClientHello must omit SNI.
    let no_sni_cfg = ConfigBuilder::default()
        .with_crypto_provider(provider.clone())
        .with_insecure_skip_verify(true)
        .build(true, None)?;
    assert!(no_sni_cfg.server_name.is_empty());

    let remote: SocketAddr = "203.0.113.10:5000".parse().unwrap();
    let no_sni_with_addr = ConfigBuilder::default()
        .with_crypto_provider(provider.clone())
        .with_insecure_skip_verify(true)
        .build(true, Some(remote))?;
    assert!(no_sni_with_addr.server_name.is_empty());

    // Explicit server_name must still be preserved even when insecure_skip_verify = true.
    let explicit_cfg = ConfigBuilder::default()
        .with_crypto_provider(provider.clone())
        .with_insecure_skip_verify(true)
        .with_server_name("custom.example".to_owned())
        .build(true, None)?;
    assert_eq!(explicit_cfg.server_name, "custom.example");

    let cache = HandshakeCache::new();
    let mut state1 = State::new(provider.clone(), true);
    let pkts1 = Flight1 {}
        .generate(&mut state1, &cache, &no_sni_cfg)
        .expect("Flight1 generate must succeed");
    assert!(!pkts1.is_empty());
    match &pkts1[0].record.content {
        Content::Handshake(hs) => match &hs.handshake_message {
            HandshakeMessage::ClientHello(ch) => {
                assert!(
                    !ch.extensions
                        .iter()
                        .any(|e| matches!(e, Extension::ServerName(_))),
                    "Flight1 ClientHello must omit SNI when insecure_skip_verify = true"
                );
            }
            other => panic!("expected ClientHello, got {other:?}"),
        },
        other => panic!("expected Handshake content, got {other:?}"),
    }

    let mut state3 = State::new(provider.clone(), true);
    state3.cookie = vec![1, 2, 3, 4];
    let pkts3 = Flight3 {}
        .generate(&mut state3, &cache, &no_sni_cfg)
        .expect("Flight3 generate must succeed");
    assert!(!pkts3.is_empty());
    match &pkts3[0].record.content {
        Content::Handshake(hs) => match &hs.handshake_message {
            HandshakeMessage::ClientHello(ch) => {
                assert!(
                    !ch.extensions
                        .iter()
                        .any(|e| matches!(e, Extension::ServerName(_))),
                    "Flight3 ClientHello must omit SNI when insecure_skip_verify = true"
                );
            }
            other => panic!("expected ClientHello, got {other:?}"),
        },
        other => panic!("expected Handshake content, got {other:?}"),
    }

    // Strict verification mode retains existing fallback behavior.
    let strict_no_addr = ConfigBuilder::default()
        .with_crypto_provider(provider.clone())
        .build(true, None)?;
    assert_eq!(strict_no_addr.server_name, "localhost");

    let strict_with_addr = ConfigBuilder::default()
        .with_crypto_provider(provider)
        .build(true, Some(remote))?;
    assert_eq!(strict_with_addr.server_name, "203.0.113.10");

    Ok(())
}
