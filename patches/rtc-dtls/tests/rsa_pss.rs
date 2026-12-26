//! RSA-PSS signatures in DTLS 1.2, which RFC 9846 section 4.3.3 allows once they are offered.

use crypto::{SignatureScheme as KeyScheme, default_provider};
use rtc_dtls::{
    config::{ClientAuthType, ConfigBuilder},
    crypto::{Certificate, CertificateParams},
    endpoint::{Endpoint, EndpointEvent},
    signature_hash_algorithm::SignatureSchemeId,
};
use shared::TransportProtocol;
use std::{net::SocketAddr, sync::Arc, time::Instant};

fn config() -> ConfigBuilder {
    let provider = default_provider().unwrap();
    let pem = include_str!("data/rsa-2048.pkcs8.pem");
    let der = pem::parse(pem).unwrap().into_contents();
    let key = provider
        .crypto()
        .import_signing_key(KeyScheme::RsaPkcs1Sha256, &der)
        .unwrap();
    let params = CertificateParams::new(vec!["localhost".to_owned()]).unwrap();
    let certificate = Certificate::self_signed(params, KeyScheme::RsaPkcs1Sha256, key).unwrap();
    ConfigBuilder::default()
        .with_crypto_provider(provider)
        .with_certificates(vec![certificate])
        .with_insecure_skip_verify(true)
        .with_client_auth(ClientAuthType::RequireAnyClientCert)
}

/// The number of sides that complete the handshake, and what the two sent.
fn handshake(client: ConfigBuilder, server: ConfigBuilder) -> (usize, Vec<Vec<u8>>) {
    let client_addr = SocketAddr::from(([127, 0, 0, 1], 44041));
    let server_addr = SocketAddr::from(([127, 0, 0, 1], 44042));
    let now = Instant::now();
    let server = Some(Arc::new(server.build(false, None).unwrap()));
    let mut server = Endpoint::new(server_addr, TransportProtocol::UDP, server);
    let mut client_endpoint = Endpoint::new(client_addr, TransportProtocol::UDP, None);
    let config = Arc::new(client.build(true, None).unwrap());
    client_endpoint
        .connect(now, server_addr, config, None)
        .unwrap();

    let mut events = vec![];
    let mut sent = vec![];
    for _ in 0..4 {
        while let Some(packet) = client_endpoint.poll_transmit() {
            sent.push(packet.message.to_vec());
            events.extend(
                server
                    .read(now, client_addr, None, packet.message)
                    .unwrap_or_default(),
            );
        }
        while let Some(packet) = server.poll_transmit() {
            sent.push(packet.message.to_vec());
            events.extend(
                client_endpoint
                    .read(now, server_addr, None, packet.message)
                    .unwrap_or_default(),
            );
        }
    }
    let completed = events
        .iter()
        .filter(|event| matches!(event, EndpointEvent::HandshakeComplete))
        .count();
    (completed, sent)
}

/// Whether a signature of RSA-2048 with `scheme` was sent: its code point, its length of 256.
fn has_signature(sent: &[Vec<u8>], scheme: SignatureSchemeId) -> bool {
    let mut wanted = u16::from(scheme).to_be_bytes().to_vec();
    wanted.extend([0x01, 0x00]);
    sent.iter()
        .any(|datagram| datagram.windows(4).any(|bytes| bytes == wanted))
}

#[test]
fn rsa_pss_signs_both_ways_when_configured() {
    for scheme in [
        SignatureSchemeId::PssWithSha256,
        SignatureSchemeId::PssWithSha384,
        SignatureSchemeId::PssWithSha512,
    ] {
        let config = config().with_signature_schemes(vec![scheme]);
        let (completed, sent) = handshake(config.clone(), config);
        assert_eq!(completed, 2, "{scheme:?}");
        assert!(has_signature(&sent, scheme), "{scheme:?}");
    }
}

#[test]
fn rsa_pss_is_not_offered_by_default() {
    let (completed, sent) = handshake(config(), config());
    assert_eq!(completed, 2);
    assert!(has_signature(&sent, SignatureSchemeId::Pkcs1WithSha256));

    let pss = config().with_signature_schemes(vec![SignatureSchemeId::PssWithSha256]);
    assert_eq!(handshake(config(), pss).0, 0);
}
