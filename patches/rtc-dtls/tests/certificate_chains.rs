//! Certificate chains checked against configured certificate authorities, by the client and by the
//! server. WebRTC does not use this: it compares the fingerprint in the SDP.

use crypto::{RTCCrypto, SignatureScheme, SigningKey, default_provider};
use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, IsCa, Issuer, KeyIdMethod,
};
use rtc_dtls::{
    config::{ClientAuthType, ConfigBuilder},
    crypto::Certificate,
    endpoint::{Endpoint, EndpointEvent},
};
use rustls::pki_types::CertificateDer;
use shared::TransportProtocol;
use std::{
    net::SocketAddr,
    sync::{Arc, Mutex},
    time::Instant,
};

type TestResult = Result<(), Box<dyn std::error::Error>>;

const HOST: &str = "dtls.example";

/// A provider key with which rcgen signs.
#[derive(Clone)]
struct Key {
    key: Arc<dyn SigningKey>,
    scheme: SignatureScheme,
    public_key: Vec<u8>,
}

impl Key {
    fn new(scheme: SignatureScheme, key: Arc<dyn SigningKey>) -> Self {
        let public_key = key.public_key().bytes.to_vec();
        Self {
            key,
            scheme,
            public_key,
        }
    }

    fn generate(crypto: &dyn RTCCrypto, scheme: SignatureScheme) -> Self {
        Self::new(scheme, crypto.generate_signing_key(scheme).unwrap())
    }
}

impl rcgen::PublicKeyData for Key {
    fn der_bytes(&self) -> &[u8] {
        &self.public_key
    }

    fn algorithm(&self) -> &'static rcgen::SignatureAlgorithm {
        match self.scheme {
            SignatureScheme::EcdsaP256Sha256 => &rcgen::PKCS_ECDSA_P256_SHA256,
            SignatureScheme::EcdsaP384Sha384 => &rcgen::PKCS_ECDSA_P384_SHA384,
            SignatureScheme::Ed25519 => &rcgen::PKCS_ED25519,
            SignatureScheme::RsaPkcs1Sha256 => &rcgen::PKCS_RSA_SHA256,
            scheme => panic!("no certificates with {scheme:?} here"),
        }
    }
}

impl rcgen::SigningKey for Key {
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, rcgen::Error> {
        self.key
            .sign(self.scheme, message)
            .map_err(|_| rcgen::Error::RemoteKeyError)
    }
}

fn params(name: &str, serial: u8) -> CertificateParams {
    let mut params = CertificateParams::default();
    params.distinguished_name = DistinguishedName::new();
    params.distinguished_name.push(DnType::CommonName, name);
    params.serial_number = Some(vec![serial].into());
    params.key_identifier_method = KeyIdMethod::PreSpecified(vec![serial; 20]);
    params
}

struct Authority {
    params: CertificateParams,
    key: Key,
    certificate: CertificateDer<'static>,
}

impl Authority {
    fn params(name: &str, serial: u8) -> CertificateParams {
        let mut params = params(name, serial);
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params
    }

    fn root(name: &str, key: Key) -> Self {
        let params = Self::params(name, 1);
        let certificate = params.self_signed(&key).unwrap().der().to_owned();
        Self {
            params,
            key,
            certificate,
        }
    }

    fn intermediate(&self, name: &str, key: Key) -> Self {
        let params = Self::params(name, 2);
        let certificate = self.sign(&params, &key);
        Self {
            params,
            key,
            certificate,
        }
    }

    fn sign(&self, params: &CertificateParams, key: &Key) -> CertificateDer<'static> {
        let issuer = Issuer::from_params(&self.params, &self.key);
        params.signed_by(key, &issuer).unwrap().der().to_owned()
    }

    /// A certificate for `HOST` with the certificates in `intermediates` behind it.
    fn issue(
        &self,
        crypto: &dyn RTCCrypto,
        change: impl FnOnce(&mut CertificateParams),
        intermediates: &[&Authority],
    ) -> Certificate {
        let key = Key::generate(crypto, SignatureScheme::EcdsaP256Sha256);
        let mut params = params("end entity", 3);
        params.subject_alt_names = CertificateParams::new(vec![HOST.to_owned()])
            .unwrap()
            .subject_alt_names;
        change(&mut params);
        let mut chain = vec![self.sign(&params, &key)];
        chain.extend(intermediates.iter().map(|ca| ca.certificate.clone()));
        Certificate::from_signing_key(chain, key.key)
    }

    fn roots(&self) -> Vec<CertificateDer<'static>> {
        vec![self.certificate.clone()]
    }
}

fn config() -> ConfigBuilder {
    ConfigBuilder::default()
        .with_crypto_provider(default_provider().unwrap())
        .with_server_name(HOST.to_owned())
}

/// Runs a handshake and returns the first error of either side.
fn handshake(client: ConfigBuilder, server: ConfigBuilder) -> TestResult {
    let client_addr: SocketAddr = "127.0.0.1:44021".parse()?;
    let server_addr: SocketAddr = "127.0.0.1:44022".parse()?;
    let mut client_endpoint = Endpoint::new(client_addr, TransportProtocol::UDP, None);
    let mut server_endpoint = Endpoint::new(
        server_addr,
        TransportProtocol::UDP,
        Some(Arc::new(server.build(false, None)?)),
    );
    let now = Instant::now();
    client_endpoint.connect(now, server_addr, Arc::new(client.build(true, None)?), None)?;

    let mut completed = 0;
    for _ in 0..8 {
        while let Some(packet) = client_endpoint.poll_transmit() {
            let events = server_endpoint.read(now, client_addr, None, packet.message)?;
            completed += events
                .iter()
                .filter(|event| matches!(event, EndpointEvent::HandshakeComplete))
                .count();
        }
        while let Some(packet) = server_endpoint.poll_transmit() {
            let events = client_endpoint.read(now, server_addr, None, packet.message)?;
            completed += events
                .iter()
                .filter(|event| matches!(event, EndpointEvent::HandshakeComplete))
                .count();
        }
    }
    if completed == 2 {
        Ok(())
    } else {
        Err(format!("{completed} of 2 sides completed the handshake").into())
    }
}

/// The error of a client that trusts `roots` and connects to a server with `certificate`.
fn client_error(roots: Vec<CertificateDer<'static>>, certificate: Certificate) -> String {
    handshake(
        config().with_roots_cas(roots),
        config().with_certificates(vec![certificate]),
    )
    .unwrap_err()
    .to_string()
}

fn p256_root(name: &str) -> Authority {
    let provider = default_provider().unwrap();
    Authority::root(
        name,
        Key::generate(provider.crypto(), SignatureScheme::EcdsaP256Sha256),
    )
}

#[test]
fn client_accepts_a_chain_to_its_root() -> TestResult {
    let provider = default_provider()?;
    let crypto = provider.crypto();
    let rsa = pem::parse(include_str!("data/rsa-2048.pkcs8.pem"))?.into_contents();
    let rsa = Key::new(
        SignatureScheme::RsaPkcs1Sha256,
        crypto.import_signing_key(SignatureScheme::RsaPkcs1Sha256, &rsa)?,
    );
    for key in [
        Key::generate(crypto, SignatureScheme::EcdsaP256Sha256),
        Key::generate(crypto, SignatureScheme::EcdsaP384Sha384),
        Key::generate(crypto, SignatureScheme::Ed25519),
        rsa,
    ] {
        let root = Authority::root("root", key.clone());
        let intermediate = root.intermediate("intermediate", key);

        for (certificate, length) in [
            (root.issue(crypto, |_| {}, &[]), 1),
            (intermediate.issue(crypto, |_| {}, &[&intermediate]), 2),
        ] {
            let chain_lengths = Arc::new(Mutex::new(vec![]));
            let seen = chain_lengths.clone();
            handshake(
                config()
                    .with_roots_cas(root.roots())
                    .with_verify_peer_certificate(Some(Arc::new(move |_, chain| {
                        seen.lock().unwrap().push(chain.len());
                        Ok(())
                    }))),
                config().with_certificates(vec![certificate]),
            )?;
            assert_eq!(*chain_lengths.lock().unwrap(), [length]);
        }
    }
    Ok(())
}

#[test]
fn client_refuses_a_chain_it_cannot_check() {
    let provider = default_provider().unwrap();
    let crypto = provider.crypto();
    let root = p256_root("root");
    // The same name with another key, so that only the signature tells them apart.
    let impostor = p256_root("root");
    let intermediate = root.intermediate(
        "intermediate",
        Key::generate(crypto, SignatureScheme::EcdsaP256Sha256),
    );

    let good = || root.issue(crypto, |_| {}, &[]);
    let expired = root.issue(
        crypto,
        |params| params.not_after = rcgen::date_time_ymd(2020, 1, 1),
        &[],
    );
    let other_host = root.issue(
        crypto,
        |params| {
            params.subject_alt_names = CertificateParams::new(vec!["other.example".to_owned()])
                .unwrap()
                .subject_alt_names;
        },
        &[],
    );
    let client_only = root.issue(
        crypto,
        |params| params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ClientAuth],
        &[],
    );
    let without_intermediate = intermediate.issue(crypto, |_| {}, &[]);

    for (roots, certificate, expected) in [
        (p256_root("other").roots(), good(), "UnknownIssuer"),
        (vec![], good(), "UnknownIssuer"),
        (root.roots(), without_intermediate, "UnknownIssuer"),
        (impostor.roots(), good(), "InvalidSignatureForPublicKey"),
        (root.roots(), expired, "CertExpired"),
        (root.roots(), other_host, "CertNotValidForName"),
        (root.roots(), client_only, "RequiredEkuNotFound"),
    ] {
        let error = client_error(roots, certificate);
        assert!(error.contains(expected), "{expected}: {error}");
    }
}

#[test]
fn server_checks_the_chain_of_the_client() -> TestResult {
    let provider = default_provider()?;
    let crypto = provider.crypto();
    let root = p256_root("root");
    let other = p256_root("other");
    let server = |client_auth, roots| {
        config()
            .with_certificates(vec![
                Certificate::generate_self_signed(vec![HOST.into()], crypto).unwrap(),
            ])
            .with_client_auth(client_auth)
            .with_client_cas(roots)
    };
    let client = |certificates| {
        config()
            .with_insecure_skip_verify(true)
            .with_certificates(certificates)
    };

    for client_auth in [
        ClientAuthType::VerifyClientCertIfGiven,
        ClientAuthType::RequireAndVerifyClientCert,
    ] {
        let certificate = || vec![root.issue(crypto, |_| {}, &[])];
        handshake(client(certificate()), server(client_auth, root.roots()))?;
        let error = handshake(client(certificate()), server(client_auth, other.roots()))
            .unwrap_err()
            .to_string();
        assert!(error.contains("UnknownIssuer"), "{error}");
        // Without an authority no certificate can be right, which is a mistake in the
        // configuration.
        assert!(server(client_auth, vec![]).build(false, None).is_err());
    }
    Ok(())
}

#[test]
fn an_authority_that_cannot_be_parsed_is_an_error() {
    let roots = || {
        vec![
            p256_root("root").certificate,
            CertificateDer::from(vec![0x30, 0x03, 0x02, 0x01, 0x00]),
        ]
    };
    for (name, config, is_client) in [
        ("roots_cas", config().with_roots_cas(roots()), true),
        ("client_cas", config().with_client_cas(roots()), false),
    ] {
        let certificate = Certificate::generate_self_signed(
            vec![HOST.into()],
            default_provider().unwrap().crypto(),
        );
        let config = config.with_certificates(vec![certificate.unwrap()]);
        let error = config.build(is_client, None).err().unwrap().to_string();
        assert!(
            error.contains(&format!("certificate 1 of {name}")),
            "{error}"
        );
    }
}
