use super::*;
use std::sync::Arc;

#[test]
fn a_dns_host_is_a_dns_server_name() {
    let name = TurnTlsServerName::parse("turn.example.com").unwrap();
    assert!(!name.is_ip_address());
}

#[test]
fn ip_literals_are_ip_server_names() {
    assert!(
        TurnTlsServerName::parse("192.0.2.7")
            .unwrap()
            .is_ip_address()
    );
    assert!(
        TurnTlsServerName::parse("2001:db8::1")
            .unwrap()
            .is_ip_address()
    );
    assert_eq!(
        TurnTlsServerName::parse("[2001:db8::1]").unwrap(),
        TurnTlsServerName::parse("2001:db8::1").unwrap(),
    );
}

#[test]
fn hosts_that_are_not_names_are_rejected() {
    assert!(TurnTlsServerName::parse("").is_err());
    assert!(TurnTlsServerName::parse("bad host").is_err());
}

#[test]
fn trust_debug_names_only_the_variant() {
    let trust = TurnTlsTrust::Roots(vec![]);
    assert_eq!(format!("{trust:?}"), "Roots");
}

#[cfg(any(feature = "crypto-ring", feature = "crypto-aws-lc-rs"))]
#[test]
fn a_list_without_trust_anchors_is_refused() {
    assert!(matches!(
        TurnTlsConfig::new(TurnTlsTrust::Roots(vec![])),
        Err(TurnTlsConfigError::NoTrustAnchors)
    ));
}

#[cfg(any(feature = "crypto-ring", feature = "crypto-aws-lc-rs"))]
#[test]
fn a_trust_anchor_that_cannot_be_parsed_is_refused() {
    let anchor = CertificateDer::from(vec![0x30, 0x03, 0x02, 0x01, 0x00]);
    let error = TurnTlsConfig::new(TurnTlsTrust::Roots(vec![anchor])).unwrap_err();
    assert!(matches!(error, TurnTlsConfigError::InvalidTrustAnchor(_)));
    assert!(std::error::Error::source(&error).is_some());
}

#[test]
fn brackets_around_a_dns_name_are_rejected() {
    assert!(TurnTlsServerName::parse("[turn.example.com]").is_err());
}

#[test]
fn a_rustls_config_error_names_its_source_only_once() {
    let err = TurnTlsConfigError::Rustls(rustls::Error::General("inner detail".into()));
    assert!(!err.to_string().contains("inner detail"));
    let source = std::error::Error::source(&err).unwrap();
    assert!(source.to_string().contains("inner detail"));
}

#[cfg(all(
    feature = "tls-test-support",
    any(feature = "crypto-ring", feature = "crypto-aws-lc-rs")
))]
mod with_test_server {
    use super::super::config::built_in_provider;
    use super::super::test_support::{
        CORRUPT_APPLICATION_DATA_RECORD, TestCa, TestTlsClientState, TestTlsObserved, TestTlsServer,
    };
    use super::*;

    fn start(config: &TurnTlsConfig, name: &str) -> TurnTlsHandshake {
        TurnTlsHandshake::start(config, &TurnTlsServerName::parse(name).unwrap()).unwrap()
    }

    fn handshake(
        config: &TurnTlsConfig,
        name: &str,
        server: &mut TestTlsServer,
    ) -> Result<TurnTlsStream, TurnTlsClosed> {
        let mut handshake = start(config, name);
        loop {
            server.receive(&handshake.take_outgoing());
            match handshake.advance(&server.take_outgoing())? {
                HandshakeProgress::Pending(next) => handshake = next,
                HandshakeProgress::Established(mut stream) => {
                    server.receive(&stream.take_outgoing());
                    return Ok(stream);
                }
            }
        }
    }

    #[test]
    fn a_trusted_server_with_the_right_name_is_established() {
        let ca = TestCa::generate();
        let mut server = ca.server(&["turn.example.com"]);
        let stream = handshake(&ca.config(), "turn.example.com", &mut server).unwrap();
        assert!(stream.protocol_version().is_some());
        assert!(stream.cipher_suite().is_some());
    }

    #[test]
    fn a_certificate_for_another_name_is_rejected() {
        let ca = TestCa::generate();
        let mut server = ca.server(&["other.example.com"]);
        let closed = handshake(&ca.config(), "turn.example.com", &mut server).unwrap_err();
        assert!(matches!(closed, TurnTlsClosed::CertificateRejected(_)));
    }

    #[test]
    fn a_certificate_from_an_untrusted_ca_is_rejected() {
        let mut server = TestCa::generate().server(&["turn.example.com"]);
        let closed = handshake(
            &TestCa::generate().config(),
            "turn.example.com",
            &mut server,
        )
        .unwrap_err();
        assert!(matches!(closed, TurnTlsClosed::CertificateRejected(_)));
    }

    /// Answers every client with a signing key and an empty certificate chain.
    #[derive(Debug)]
    struct NoCertificate(Arc<rustls::sign::CertifiedKey>);

    impl rustls::server::ResolvesServerCert for NoCertificate {
        fn resolve(
            &self,
            _: rustls::server::ClientHello<'_>,
        ) -> Option<Arc<rustls::sign::CertifiedKey>> {
            Some(self.0.clone())
        }
    }

    /// RFC 8446 §6.2: on a fatal error an implementation "SHOULD send an appropriate fatal
    /// alert". A rejected certificate fails the handshake with the alert rustls queued, which the
    /// server receives; a server that sent the fatal alert itself gets none back.
    #[test]
    fn a_failed_handshake_hands_over_its_alert() {
        let ca = TestCa::generate();
        let mut server = ca.server(&["other.example.com"]);
        let mut handshake = start(&ca.config(), "turn.example.com");
        server.receive(&handshake.take_outgoing());
        let mut failed = match handshake.advance(&server.take_outgoing()) {
            Err(failed) => failed,
            Ok(_) => panic!("the certificate names another server"),
        };
        assert!(matches!(
            failed.reason(),
            TurnTlsClosed::CertificateRejected(_)
        ));
        assert!(matches!(
            server.observe(&failed.take_alert()).client,
            TestTlsClientState::Alerted(_)
        ));
        assert!(failed.take_alert().is_empty(), "handed over once");

        let handshake_failure_alert = [21, 3, 3, 0, 2, 2, 40];
        let mut handshake = start(&ca.config(), "turn.example.com");
        assert!(
            !handshake.take_outgoing().is_empty(),
            "the ClientHello is sent"
        );
        let mut failed = match handshake.advance(&handshake_failure_alert) {
            Err(failed) => failed,
            Ok(_) => panic!("the server sent a fatal alert"),
        };
        assert!(matches!(failed.reason(), TurnTlsClosed::Protocol(_)));
        assert!(failed.take_alert().is_empty(), "no alert answers an alert");
    }

    /// RFC 8489 §6.2.3: a client that finds the certificate "invalid or revoked" "MUST NOT
    /// proceed". `Roots` checks no revocation; a WebPKI verifier with the CA's CRL, passed as
    /// `Verifier`, rejects a revoked certificate and still accepts the others.
    #[test]
    fn a_verifier_with_a_crl_rejects_a_revoked_certificate() {
        let ca = TestCa::generate();
        let verifier = rustls::client::WebPkiServerVerifier::builder_with_provider(
            ca.roots(),
            built_in_provider(),
        )
        .with_crls(vec![ca.crl_revoking(&[7])])
        .build()
        .unwrap();
        let config = TurnTlsConfig::new(TurnTlsTrust::Verifier(verifier)).unwrap();

        let mut revoked = ca.server_with_serial(&["turn.example.com"], 7);
        assert!(matches!(
            handshake(&config, "turn.example.com", &mut revoked),
            Err(TurnTlsClosed::CertificateRejected(
                rustls::Error::InvalidCertificate(rustls::CertificateError::Revoked)
            ))
        ));
        let mut good = ca.server_with_serial(&["turn.example.com"], 8);
        assert!(handshake(&config, "turn.example.com", &mut good).is_ok());

        let mut revoked = ca.server_with_serial(&["turn.example.com"], 7);
        assert!(
            handshake(&ca.config(), "turn.example.com", &mut revoked).is_ok(),
            "Roots checks no revocation"
        );
    }

    /// A configuration built on a caller's provider uses that provider's suites: one with only
    /// TLS 1.3 suites negotiates TLS 1.3, and one with no suites is refused.
    #[test]
    fn a_config_can_be_built_on_the_callers_provider() {
        let ca = TestCa::generate();
        let mut tls13_only = (*built_in_provider()).clone();
        tls13_only
            .cipher_suites
            .retain(|suite| matches!(suite, rustls::SupportedCipherSuite::Tls13(_)));
        let config = TurnTlsConfig::with_crypto_provider(ca.trust(), Arc::new(tls13_only)).unwrap();
        let mut server = ca.server(&["turn.example.com"]);
        let stream = handshake(&config, "turn.example.com", &mut server).unwrap();
        assert_eq!(
            stream.protocol_version(),
            Some(rustls::ProtocolVersion::TLSv1_3)
        );

        let mut no_suites = (*built_in_provider()).clone();
        no_suites.cipher_suites.clear();
        assert!(matches!(
            TurnTlsConfig::with_crypto_provider(ca.trust(), Arc::new(no_suites)),
            Err(TurnTlsConfigError::Rustls(_))
        ));
        assert!(matches!(
            TurnTlsConfig::with_crypto_provider(TurnTlsTrust::Roots(vec![]), built_in_provider(),),
            Err(TurnTlsConfigError::NoTrustAnchors)
        ));
    }

    /// RFC 7443 registers "stun.turn" for TURN over TLS. It is offered only on request, and a
    /// server that selects it is reported; one without ALPN ignores the offer, and one that
    /// supports only other protocols refuses the handshake (RFC 7301 §3.2).
    #[test]
    fn the_stun_turn_alpn_is_offered_on_request() {
        let ca = TestCa::generate();
        let alpn = ca.config().with_stun_turn_alpn();

        let mut turn = ca.alpn_server(&["turn.example.com"], &[b"h2", STUN_TURN_ALPN]);
        let stream = handshake(&alpn, "turn.example.com", &mut turn).unwrap();
        assert_eq!(stream.alpn_protocol(), Some(STUN_TURN_ALPN));

        let mut turn = ca.alpn_server(&["turn.example.com"], &[STUN_TURN_ALPN]);
        let stream = handshake(&ca.config(), "turn.example.com", &mut turn).unwrap();
        assert_eq!(stream.alpn_protocol(), None, "not offered by default");

        let mut no_alpn = ca.server(&["turn.example.com"]);
        let stream = handshake(&alpn, "turn.example.com", &mut no_alpn).unwrap();
        assert_eq!(stream.alpn_protocol(), None);

        let mut https = ca.alpn_server(&["turn.example.com"], &[b"h2"]);
        let mut handshake = start(&alpn, "turn.example.com");
        assert!(matches!(
            https.try_receive(&handshake.take_outgoing()),
            Err(rustls::Error::NoApplicationProtocol)
        ));
        let refused = handshake
            .advance(&https.take_outgoing())
            .map(|_| ())
            .map_err(TurnTlsHandshakeFailed::into_reason);
        assert!(
            matches!(
                refused,
                Err(TurnTlsClosed::Protocol(rustls::Error::AlertReceived(
                    rustls::AlertDescription::NoApplicationProtocol
                )))
            ),
            "{refused:?}"
        );
    }

    #[test]
    fn a_server_that_presents_no_certificate_is_rejected() {
        let key = rcgen::KeyPair::generate().unwrap();
        let signing_key = built_in_provider()
            .key_provider
            .load_private_key(rustls::pki_types::PrivateKeyDer::Pkcs8(
                key.serialize_der().into(),
            ))
            .unwrap();
        let config = rustls::ServerConfig::builder_with_provider(built_in_provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_cert_resolver(Arc::new(NoCertificate(Arc::new(
                rustls::sign::CertifiedKey::new(Vec::new(), signing_key),
            ))));
        let mut server = rustls::ServerConnection::new(Arc::new(config)).unwrap();
        let mut handshake = start(&TestCa::generate().config(), "turn.example.com");
        let closed = loop {
            let client_flight = handshake.take_outgoing();
            let mut unread = client_flight.as_slice();
            while !unread.is_empty() {
                server.read_tls(&mut unread).unwrap();
                server.process_new_packets().unwrap();
            }
            let mut server_flight = Vec::new();
            while server.wants_write() {
                server.write_tls(&mut server_flight).unwrap();
            }
            match handshake.advance(&server_flight) {
                Ok(HandshakeProgress::Pending(next)) => handshake = next,
                Ok(HandshakeProgress::Established(_)) => panic!("no certificate was verified"),
                Err(failed) => break failed.into_reason(),
            }
        };
        assert!(
            matches!(
                closed,
                TurnTlsClosed::CertificateRejected(rustls::Error::NoCertificatesPresented)
            ),
            "{closed:?}"
        );
    }

    #[test]
    fn an_ip_literal_host_is_checked_against_the_ip_san() {
        let ca = TestCa::generate();
        assert!(handshake(&ca.config(), "192.0.2.7", &mut ca.server(&["192.0.2.7"])).is_ok());
        assert!(handshake(&ca.config(), "192.0.2.8", &mut ca.server(&["192.0.2.7"])).is_err());
    }

    /// Cargo adds up the features of all dependents, so a dependency that turns on
    /// `crypto-aws-lc-rs` must not change the backend. `crypto::default_provider` has the same
    /// order.
    #[cfg(feature = "crypto-ring")]
    #[test]
    fn ring_is_the_backend_whenever_its_feature_is_on() {
        let config = TestCa::generate().config();
        let provider = config.client_config.crypto_provider();
        assert_eq!(format!("{:?}", provider.secure_random), "Ring");
    }

    /// The key exchange group of a connection, and whether it took a second round trip.
    fn key_exchange(stream: &TurnTlsStream) -> (rustls::NamedGroup, rustls::HandshakeKind) {
        let connection = &stream.connection;
        (
            connection.negotiated_key_exchange_group().unwrap().name(),
            connection.handshake_kind().unwrap(),
        )
    }

    /// The server here also has the built-in provider, so this covers its side of our group too.
    #[test]
    fn the_key_exchange_is_post_quantum() {
        let ca = TestCa::generate();
        let mut server = ca.server(&["turn.example.com"]);
        let stream = handshake(&ca.config(), "turn.example.com", &mut server).unwrap();
        assert_eq!(
            key_exchange(&stream),
            (
                rustls::NamedGroup::X25519MLKEM768,
                rustls::HandshakeKind::Full
            )
        );
    }

    /// The implementation of `aws-lc-rs` is not ours, so this checks that both compute the same.
    #[cfg(all(feature = "crypto-ring", feature = "crypto-aws-lc-rs"))]
    #[test]
    fn the_post_quantum_key_exchange_works_with_another_implementation() {
        let ca = TestCa::generate();
        let mut server = ca.server_with_crypto_provider(
            &["turn.example.com"],
            Arc::new(rustls::crypto::aws_lc_rs::default_provider()),
        );
        let mut stream = handshake(&ca.config(), "turn.example.com", &mut server).unwrap();
        assert_eq!(
            key_exchange(&stream),
            (
                rustls::NamedGroup::X25519MLKEM768,
                rustls::HandshakeKind::Full
            )
        );
        server.send(b"hello");
        assert_eq!(stream.decrypt(&server.take_outgoing()).unwrap(), b"hello");
    }

    /// The client sends a classical key share too, so such a server needs no second round trip.
    #[test]
    fn a_server_without_the_post_quantum_group_gets_a_classical_one() {
        let ca = TestCa::generate();
        let mut provider = (*built_in_provider()).clone();
        provider
            .kx_groups
            .retain(|group| !group.name().post_quantum_secure());
        let mut server = ca.server_with_crypto_provider(&["turn.example.com"], Arc::new(provider));
        let stream = handshake(&ca.config(), "turn.example.com", &mut server).unwrap();
        let (group, kind) = key_exchange(&stream);
        assert!(!group.post_quantum_secure(), "{group:?}");
        assert_eq!(kind, rustls::HandshakeKind::Full);
    }

    #[test]
    fn a_verifier_can_replace_the_root_store() {
        let ca = TestCa::generate();
        let verifier = rustls::client::WebPkiServerVerifier::builder_with_provider(
            ca.roots(),
            built_in_provider(),
        )
        .build()
        .unwrap();
        let config = TurnTlsConfig::new(TurnTlsTrust::Verifier(verifier)).unwrap();
        let mut server = ca.server(&["turn.example.com"]);
        assert!(handshake(&config, "turn.example.com", &mut server).is_ok());
    }

    #[test]
    fn a_tls_1_2_server_is_established() {
        let ca = TestCa::generate();
        let mut server = ca.tls12_server(&["turn.example.com"]);
        let stream = handshake(&ca.config(), "turn.example.com", &mut server).unwrap();
        assert_eq!(
            stream.protocol_version(),
            Some(rustls::ProtocolVersion::TLSv1_2)
        );
    }

    #[test]
    fn records_split_across_reads_still_decode() {
        let ca = TestCa::generate();
        let mut server = ca.server(&["turn.example.com"]);
        let mut stream = handshake(&ca.config(), "turn.example.com", &mut server).unwrap();
        server.send(b"abc");
        let mut plaintext = Vec::new();
        for byte in server.take_outgoing() {
            plaintext.extend(stream.decrypt(&[byte]).unwrap());
        }
        assert_eq!(plaintext, b"abc");
    }

    #[test]
    fn several_records_in_one_read_all_decode() {
        let ca = TestCa::generate();
        let mut server = ca.server(&["turn.example.com"]);
        let mut stream = handshake(&ca.config(), "turn.example.com", &mut server).unwrap();
        server.send(b"one");
        server.send(b"two");
        assert_eq!(stream.decrypt(&server.take_outgoing()).unwrap(), b"onetwo");
    }

    #[test]
    fn a_message_larger_than_one_record_round_trips() {
        let ca = TestCa::generate();
        let mut server = ca.server(&["turn.example.com"]);
        let mut stream = handshake(&ca.config(), "turn.example.com", &mut server).unwrap();
        stream.encrypt(&[7u8; 65_535]).unwrap();
        assert_eq!(server.receive(&stream.take_outgoing()), [7u8; 65_535]);
    }

    #[test]
    fn a_write_beyond_the_rustls_send_buffer_limit_is_accepted() {
        let ca = TestCa::generate();
        let mut server = ca.server(&["turn.example.com"]);
        let mut stream = handshake(&ca.config(), "turn.example.com", &mut server).unwrap();
        stream.encrypt(&[7u8; 100_000]).unwrap();
        assert_eq!(server.receive(&stream.take_outgoing()), [7u8; 100_000]);
    }

    #[test]
    fn data_sent_with_the_last_handshake_bytes_is_not_lost() {
        let ca = TestCa::generate();
        let mut server = ca.server(&["turn.example.com"]);
        let mut handshake = start(&ca.config(), "turn.example.com");
        server.receive(&handshake.take_outgoing());
        server.send(b"early");
        let HandshakeProgress::Established(mut stream) =
            handshake.advance(&server.take_outgoing()).unwrap()
        else {
            panic!("the server's first flight completes a TLS 1.3 handshake");
        };
        assert_eq!(stream.decrypt(&[]).unwrap(), b"early");
    }

    #[test]
    fn a_stream_debug_shows_how_much_plaintext_is_buffered_but_not_the_bytes() {
        let ca = TestCa::generate();
        let mut server = ca.server(&["turn.example.com"]);
        let mut handshake = start(&ca.config(), "turn.example.com");
        server.receive(&handshake.take_outgoing());
        server.send(b"secret");
        let HandshakeProgress::Established(stream) =
            handshake.advance(&server.take_outgoing()).unwrap()
        else {
            panic!("the server's first flight completes a TLS 1.3 handshake");
        };
        let debug = format!("{stream:?}");
        assert!(debug.contains("buffered_plaintext: 6"), "{debug}");
        assert!(
            !debug.contains(&format!("{:?}", b"secret".to_vec())),
            "{debug}"
        );
    }

    #[test]
    fn a_failure_after_the_last_handshake_bytes_is_reported_after_their_data() {
        let ca = TestCa::generate();
        let mut server = ca.server(&["turn.example.com"]);
        let mut handshake = start(&ca.config(), "turn.example.com");
        server.receive(&handshake.take_outgoing());
        server.send(b"early");
        server.send_fatal_alert();
        let HandshakeProgress::Established(mut stream) =
            handshake.advance(&server.take_outgoing()).unwrap()
        else {
            panic!("the server's first flight completes a TLS 1.3 handshake");
        };
        assert_eq!(stream.decrypt(&[]).unwrap(), b"early");
        assert!(matches!(
            stream.decrypt(&[]),
            Err(TurnTlsClosed::Protocol(rustls::Error::AlertReceived(_)))
        ));
    }

    /// A server that closes in the same bytes as its last handshake flight is answered too: the
    /// client's `Finished` and its `close_notify` leave together.
    #[test]
    fn a_close_with_the_last_handshake_bytes_is_answered_with_a_close() {
        let ca = TestCa::generate();
        let mut server = ca.server(&["turn.example.com"]);
        let mut handshake = start(&ca.config(), "turn.example.com");
        server.receive(&handshake.take_outgoing());
        server.close();
        let HandshakeProgress::Established(mut stream) =
            handshake.advance(&server.take_outgoing()).unwrap()
        else {
            panic!("the server's first flight completes a TLS 1.3 handshake");
        };
        assert!(matches!(
            stream.decrypt(&[]),
            Err(TurnTlsClosed::PeerClosed)
        ));
        assert_eq!(
            server.observe(&stream.take_outgoing()).client,
            TestTlsClientState::ClosedCleanly
        );
    }

    #[test]
    fn decrypting_nothing_on_an_idle_stream_returns_no_plaintext() {
        let ca = TestCa::generate();
        let mut server = ca.server(&["turn.example.com"]);
        let mut stream = handshake(&ca.config(), "turn.example.com", &mut server).unwrap();
        assert!(stream.decrypt(&[]).unwrap().is_empty());
    }

    #[test]
    fn a_key_update_from_the_server_keeps_the_stream_working() {
        let ca = TestCa::generate();
        let mut server = ca.server(&["turn.example.com"]);
        let mut stream = handshake(&ca.config(), "turn.example.com", &mut server).unwrap();
        server.request_key_update();
        server.send(b"down");
        assert_eq!(stream.decrypt(&server.take_outgoing()).unwrap(), b"down");
        stream.encrypt(b"up").unwrap();
        assert_eq!(server.receive(&stream.take_outgoing()), b"up");
        server.send(b"again");
        assert_eq!(stream.decrypt(&server.take_outgoing()).unwrap(), b"again");
    }

    #[test]
    fn a_close_in_the_middle_of_the_stream_reports_peer_closed() {
        let ca = TestCa::generate();
        let mut server = ca.server(&["turn.example.com"]);
        let mut stream = handshake(&ca.config(), "turn.example.com", &mut server).unwrap();
        server.close();
        assert!(matches!(
            stream.decrypt(&server.take_outgoing()),
            Err(TurnTlsClosed::PeerClosed)
        ));
    }

    /// RFC 5246 §7.2.1: the receiver of a `close_notify` "MUST respond with a close_notify alert
    /// of its own"; RFC 8446 §6.1: each side "MUST send a close_notify alert before closing its
    /// write side". The stream answers on its own, once, under both versions.
    #[test]
    fn a_close_from_the_server_is_answered_with_a_close() {
        let ca = TestCa::generate();
        for tls12 in [true, false] {
            let mut server = if tls12 {
                ca.tls12_server(&["turn.example.com"])
            } else {
                ca.server(&["turn.example.com"])
            };
            let mut stream = handshake(&ca.config(), "turn.example.com", &mut server).unwrap();
            server.close();
            assert!(matches!(
                stream.decrypt(&server.take_outgoing()),
                Err(TurnTlsClosed::PeerClosed)
            ));
            assert_eq!(
                server.observe(&stream.take_outgoing()).client,
                TestTlsClientState::ClosedCleanly,
                "tls12={tls12}"
            );
            assert!(matches!(
                stream.decrypt(&[]),
                Err(TurnTlsClosed::PeerClosed)
            ));
            assert!(
                stream.take_outgoing().is_empty(),
                "tls12={tls12}: answered once"
            );
        }
    }

    #[test]
    fn bytes_after_a_close_are_ignored() {
        let ca = TestCa::generate();
        let mut server = ca.server(&["turn.example.com"]);
        let mut stream = handshake(&ca.config(), "turn.example.com", &mut server).unwrap();
        server.close();
        let mut received = server.take_outgoing();
        received.extend_from_slice(b"not tls");
        assert!(matches!(
            stream.decrypt(&received),
            Err(TurnTlsClosed::PeerClosed)
        ));
        assert!(matches!(
            stream.decrypt(b"not tls"),
            Err(TurnTlsClosed::PeerClosed)
        ));
    }

    #[test]
    fn plaintext_before_a_fatal_alert_is_returned_before_the_failure() {
        let ca = TestCa::generate();
        let mut server = ca.server(&["turn.example.com"]);
        let mut stream = handshake(&ca.config(), "turn.example.com", &mut server).unwrap();
        server.send(b"last");
        server.send_fatal_alert();
        assert_eq!(stream.decrypt(&server.take_outgoing()).unwrap(), b"last");
        assert!(matches!(
            stream.decrypt(&[]),
            Err(TurnTlsClosed::Protocol(rustls::Error::AlertReceived(_)))
        ));
    }

    #[test]
    fn plaintext_before_a_corrupt_record_is_returned_before_the_failure() {
        let ca = TestCa::generate();
        let mut server = ca.server(&["turn.example.com"]);
        let mut stream = handshake(&ca.config(), "turn.example.com", &mut server).unwrap();
        server.send(b"last");
        let mut received = server.take_outgoing();
        received.extend_from_slice(&CORRUPT_APPLICATION_DATA_RECORD);
        assert_eq!(stream.decrypt(&received).unwrap(), b"last");
        let failure = stream.decrypt(&[]);
        assert!(
            matches!(failure, Err(TurnTlsClosed::Protocol(_))),
            "{failure:?}"
        );
        assert!(matches!(
            stream.decrypt(&[]),
            Err(TurnTlsClosed::Protocol(_))
        ));
    }

    #[test]
    fn plaintext_before_a_close_is_returned_before_peer_closed() {
        let ca = TestCa::generate();
        let mut server = ca.server(&["turn.example.com"]);
        let mut stream = handshake(&ca.config(), "turn.example.com", &mut server).unwrap();
        server.send(b"last");
        server.close();
        assert_eq!(stream.decrypt(&server.take_outgoing()).unwrap(), b"last");
        assert!(matches!(
            stream.decrypt(&[]),
            Err(TurnTlsClosed::PeerClosed)
        ));
    }

    #[test]
    fn advancing_with_no_bytes_leaves_the_handshake_pending() {
        let ca = TestCa::generate();
        let progress = start(&ca.config(), "turn.example.com").advance(&[]);
        assert!(matches!(progress, Ok(HandshakeProgress::Pending(_))));
    }

    #[test]
    fn a_fatal_alert_during_the_handshake_is_a_protocol_error() {
        let ca = TestCa::generate();
        let handshake_failure_alert = [21, 3, 3, 0, 2, 2, 40];
        let closed = start(&ca.config(), "turn.example.com")
            .advance(&handshake_failure_alert)
            .map_err(TurnTlsHandshakeFailed::into_reason);
        assert!(matches!(
            closed,
            Err(TurnTlsClosed::Protocol(rustls::Error::AlertReceived(
                rustls::AlertDescription::HandshakeFailure
            )))
        ));
    }

    #[test]
    fn bytes_that_are_not_tls_are_a_protocol_error() {
        let ca = TestCa::generate();
        let closed = start(&ca.config(), "turn.example.com")
            .advance(b"HTTP/1.1 400 Bad Request\r\n\r\n")
            .map_err(TurnTlsHandshakeFailed::into_reason);
        assert!(matches!(closed, Err(TurnTlsClosed::Protocol(_))));
    }

    #[test]
    fn application_data_is_observed_with_the_client_open() {
        let ca = TestCa::generate();
        let mut server = ca.server(&["turn.example.com"]);
        let mut stream = handshake(&ca.config(), "turn.example.com", &mut server).unwrap();
        stream.encrypt(b"data").unwrap();
        assert_eq!(
            server.observe(&stream.take_outgoing()),
            TestTlsObserved {
                plaintext: b"data".to_vec(),
                client: TestTlsClientState::Open,
            }
        );
    }

    #[test]
    fn a_client_close_is_observed_as_closed_cleanly() {
        let ca = TestCa::generate();
        let mut server = ca.server(&["turn.example.com"]);
        let mut stream = handshake(&ca.config(), "turn.example.com", &mut server).unwrap();
        stream.close();
        assert_eq!(
            server.observe(&stream.take_outgoing()),
            TestTlsObserved {
                plaintext: Vec::new(),
                client: TestTlsClientState::ClosedCleanly,
            }
        );
    }

    #[test]
    fn plaintext_before_a_client_close_is_observed_with_the_close() {
        let ca = TestCa::generate();
        let mut server = ca.server(&["turn.example.com"]);
        let mut stream = handshake(&ca.config(), "turn.example.com", &mut server).unwrap();
        stream.encrypt(b"last").unwrap();
        stream.close();
        assert_eq!(
            server.observe(&stream.take_outgoing()),
            TestTlsObserved {
                plaintext: b"last".to_vec(),
                client: TestTlsClientState::ClosedCleanly,
            }
        );
    }

    #[test]
    fn a_client_that_rejects_a_record_is_observed_alerting() {
        let ca = TestCa::generate();
        let mut server = ca.server(&["turn.example.com"]);
        let mut stream = handshake(&ca.config(), "turn.example.com", &mut server).unwrap();
        assert!(stream.decrypt(&CORRUPT_APPLICATION_DATA_RECORD).is_err());
        assert_eq!(
            server.observe(&stream.take_outgoing()),
            TestTlsObserved {
                plaintext: Vec::new(),
                client: TestTlsClientState::Alerted(rustls::AlertDescription::BadRecordMac),
            }
        );
    }

    /// A session ticket whose `NewSessionTicket` fits rustls's handshake message limit while its
    /// records, with their headers and tags, overflow the buffer rustls joins them in, so
    /// `read_tls` fails.
    const OVERSIZED_TICKET_LEN: usize = 65_450;

    #[test]
    fn a_read_failure_is_reported_on_every_later_call() {
        let ca = TestCa::generate();
        let mut server = ca.ticket_issuing_server(&["turn.example.com"], OVERSIZED_TICKET_LEN);
        let mut stream = handshake(&ca.config(), "turn.example.com", &mut server).unwrap();
        let failure = stream.decrypt(&server.take_outgoing()).unwrap_err();
        assert!(matches!(
            failure,
            TurnTlsClosed::Protocol(rustls::Error::General(_))
        ));
        let later = stream.decrypt(&[]).unwrap_err();
        assert_eq!(format!("{later:?}"), format!("{failure:?}"));
        let sending = stream.encrypt(b"after").unwrap_err();
        assert_eq!(format!("{sending:?}"), format!("{failure:?}"));
    }

    #[test]
    fn plaintext_received_before_a_read_failure_is_returned_first() {
        let ca = TestCa::generate();
        let mut server = ca.ticket_issuing_server(&["turn.example.com"], OVERSIZED_TICKET_LEN);
        server.send(b"half-rtt");
        let mut stream = handshake(&ca.config(), "turn.example.com", &mut server).unwrap();
        assert_eq!(
            stream.decrypt(&server.take_outgoing()).unwrap(),
            b"half-rtt"
        );
        assert!(matches!(
            stream.decrypt(&[]),
            Err(TurnTlsClosed::Protocol(_))
        ));
        assert!(matches!(
            stream.decrypt(&[]),
            Err(TurnTlsClosed::Protocol(_))
        ));
    }
}

#[cfg(all(
    feature = "tls-test-support",
    any(feature = "crypto-ring", feature = "crypto-aws-lc-rs")
))]
mod allocate_through_tls {
    use super::super::test_support::{TestCa, TestTlsServer};
    use super::*;
    use crate::client::{Client, ClientConfig, Event as ClientEvent};
    use crate::server::{Authenticator, Event as ServerEvent, Server, ServerConfig};
    use bytes::BytesMut;
    use sansio::Protocol;
    use shared::turn_framing::TurnStreamDecoder;
    use shared::{FiveTuple, TransportContext, TransportMessage, TransportProtocol};
    use std::net::SocketAddr;
    use std::time::Instant;
    use stun::integrity::MessageIntegrity;

    const SERVER_ADDR: &str = "192.0.2.1:5349";
    const CLIENT_ADDR: &str = "192.0.2.10:50000";
    const RELAY_ADDR: &str = "198.51.100.1:50000";

    /// Accepts only `alice` with password `password`, and any peer.
    struct Alice;

    impl Authenticator for Alice {
        fn credential_key(&self, username: &str, realm: &str) -> Option<Vec<u8>> {
            (username == "alice").then(|| {
                MessageIntegrity::long_term_integrity_key(
                    username.into(),
                    realm.into(),
                    "password".into(),
                    crypto::default_provider().unwrap().crypto(),
                )
                .unwrap()
            })
        }

        fn allow_peer(&self, _username: &str, _peer: SocketAddr) -> bool {
            true
        }
    }

    /// A TLS-terminating front for the in-process TURN server: it decrypts the client's bytes,
    /// reassembles TURN messages from the stream, and frames and encrypts the server's replies.
    struct TlsTurnServer {
        tls: TestTlsServer,
        decoder: TurnStreamDecoder,
        turn: Server,
        frames_received: usize,
        allocated_for: Option<FiveTuple>,
    }

    impl TlsTurnServer {
        /// Decrypts TLS bytes from the client and hands every complete TURN message to the server.
        fn receive(&mut self, now: Instant, tls_bytes: &[u8]) {
            self.decoder.extend_from_slice(&self.tls.receive(tls_bytes));
            while let Some(frame) = self.decoder.next_message().unwrap() {
                self.frames_received += 1;
                self.turn
                    .handle_datagram(now, transport_presented_to_server(), &frame)
                    .unwrap();
                self.drain_events(now);
            }
        }

        /// Binds a relay for every Allocate and encrypts every reply for the client.
        fn drain_events(&mut self, now: Instant) {
            while let Some(event) = self.turn.poll_event() {
                match event {
                    ServerEvent::AllocateRelay {
                        allocation_id,
                        client,
                        ..
                    } => {
                        self.allocated_for = Some(client);
                        self.turn
                            .complete_allocate(now, allocation_id, Ok(RELAY_ADDR.parse().unwrap()))
                            .unwrap();
                    }
                    ServerEvent::SendToClient { data, .. } => self.tls.send(&data),
                    other => panic!("unexpected server event {other:?}"),
                }
            }
        }
    }

    /// The transport the front presents to the server, which accepts only UDP control: each TURN
    /// message reassembled from the TLS stream is handed over as a UDP datagram.
    fn transport_presented_to_server() -> TransportContext {
        TransportContext::new(
            SERVER_ADDR.parse().unwrap(),
            CLIENT_ADDR.parse().unwrap(),
            TransportProtocol::UDP,
        )
    }

    /// A TCP TURN client completes an Allocate with every byte carried through the TLS session,
    /// against the in-process server behind a test front that hands it each message as a UDP
    /// datagram.
    #[test]
    fn a_turn_client_allocates_through_a_tls_stream() {
        let now = Instant::now();
        let ca = TestCa::generate();
        let mut server = TlsTurnServer {
            tls: ca.server(&["turn.example.com"]),
            decoder: TurnStreamDecoder::new(),
            turn: Server::new(
                ServerConfig::default(),
                Arc::new(Alice),
                crypto::default_provider().unwrap(),
                now,
            )
            .unwrap(),
            frames_received: 0,
            allocated_for: None,
        };
        let mut client = Client::new(
            ClientConfig {
                turn_serv_addr: Some(SERVER_ADDR.parse().unwrap()),
                local_addr: CLIENT_ADDR.parse().unwrap(),
                transport_protocol: TransportProtocol::TCP,
                username: "alice".to_owned(),
                password: "password".to_owned(),
                ..Default::default()
            },
            crypto::default_provider().unwrap(),
        )
        .unwrap();
        let allocation = client.allocate(now).unwrap();

        let mut handshake = TurnTlsHandshake::start(
            &ca.config(),
            &TurnTlsServerName::parse("turn.example.com").unwrap(),
        )
        .unwrap();
        let mut stream = loop {
            server.receive(now, &handshake.take_outgoing());
            match handshake.advance(&server.tls.take_outgoing()).unwrap() {
                HandshakeProgress::Pending(next) => handshake = next,
                HandshakeProgress::Established(stream) => break stream,
            }
        };
        assert_eq!(server.frames_received, 0);

        let mut client_decoder = TurnStreamDecoder::new();
        let mut relayed = None;
        while relayed.is_none() {
            while let Some(transmit) = client.poll_write() {
                stream.encrypt(&transmit.message).unwrap();
            }
            let outgoing = stream.take_outgoing();
            assert!(
                !outgoing.is_empty(),
                "the client stalled before its Allocate succeeded"
            );
            server.receive(now, &outgoing);
            client_decoder.extend_from_slice(&stream.decrypt(&server.tls.take_outgoing()).unwrap());
            while let Some(frame) = client_decoder.next_message().unwrap() {
                client
                    .handle_read(TransportMessage::new(
                        now,
                        TransportContext::new(
                            CLIENT_ADDR.parse().unwrap(),
                            SERVER_ADDR.parse().unwrap(),
                            TransportProtocol::TCP,
                        ),
                        BytesMut::from(&frame[..]),
                    ))
                    .unwrap();
            }
            while let Some(event) = client.poll_event() {
                match event {
                    ClientEvent::AllocateResponse(id, addr) if id == allocation => {
                        relayed = Some(addr)
                    }
                    other => panic!("unexpected client event {other:?}"),
                }
            }
        }

        assert_eq!(relayed, Some(RELAY_ADDR.parse().unwrap()));
        assert_eq!(server.turn.allocation_count(), 1);
        assert_eq!(
            server.allocated_for,
            Some(FiveTuple::from(transport_presented_to_server()))
        );
    }
}
