//! Handshakes over a network without faults.

use super::*;

#[test]
fn a_handshake_takes_one_round_trip() {
    let mut net = Net::new(config(), config());
    net.start();
    net.run_until(INTERVAL, |net| net.client.is_complete);
    assert_eq!(net.now - net.started, 2 * DELAY);
    net.run_until(INTERVAL, Net::is_complete);
    assert_eq!(net.now - net.started, 3 * DELAY);
    net.run_for(DELAY);
    // ClientHello and Finished; the flight of the server and its ACK.
    assert_eq!(net.sent, [2, 2]);
    assert!(net.is_settled());
    net.exchange();
    // Nothing else is ever sent.
    net.run_for(Duration::from_secs(1000));
    assert_eq!(net.sent, [3, 3]);
    assert_eq!(net.client.poll_timeout(), None);
    assert_eq!(net.server.poll_timeout(), None);
}

#[test]
fn a_cookie_costs_one_more_round_trip() {
    let mut net = Net::new(
        config(),
        config().with_cookie_exchange(CookieExchange::Always),
    );
    net.connect();
    assert_eq!(net.now - net.started, 5 * DELAY);
    net.exchange();
}

#[test]
fn a_retry_asks_for_a_group_that_the_server_supports() {
    for cookie_exchange in [CookieExchange::Always, CookieExchange::Never] {
        let client = config().with_named_curves(vec![NamedCurve::X25519, NamedCurve::P384]);
        let server = config()
            .with_named_curves(vec![NamedCurve::P256, NamedCurve::P384])
            .with_cookie_exchange(cookie_exchange);
        let mut net = Net::new(client, server);
        net.connect();
        // Both reasons fit one HelloRetryRequest.
        assert_eq!(net.now - net.started, 5 * DELAY);
        net.exchange();
    }
}

#[test]
fn the_hybrid_group_takes_two_datagrams_but_no_round_trip() {
    let hybrid = vec![NamedCurve::X25519MlKem768, NamedCurve::X25519];
    let mut net = Net::new(config().with_named_curves(hybrid.clone()), config());
    net.connect();
    assert_eq!(net.now - net.started, 3 * DELAY);
    // Two for the ClientHello and one for the Finished.
    assert_eq!(net.sent[0], 3);
    assert!(net.largest <= 1200);
    net.exchange();

    // The default is one datagram and another group.
    let mut net = Net::new(config(), config());
    net.connect();
    assert_eq!(net.sent[0], 2);

    // A server that puts it first asks for it.
    let mut net = Net::new(config(), config().with_named_curves(hybrid));
    net.connect();
    assert_eq!(net.now - net.started, 5 * DELAY);
    net.exchange();
}

#[test]
fn a_key_share_that_is_there_is_better_than_a_round_trip() {
    let client = config().with_named_curves(vec![NamedCurve::X25519, NamedCurve::P256]);
    let server = config().with_named_curves(vec![NamedCurve::P256, NamedCurve::X25519]);
    let mut net = Net::new(client, server);
    net.connect();
    assert_eq!(net.now - net.started, 3 * DELAY);
}

#[test]
fn every_suite_works() {
    use crate::cipher_suite::CipherSuiteId;

    for id in [
        CipherSuiteId::Tls_Aes_128_Gcm_Sha256,
        CipherSuiteId::Tls_Aes_256_Gcm_Sha384,
        CipherSuiteId::Tls_ChaCha20_Poly1305_Sha256,
    ] {
        // With a retry, the hash of the first ClientHello depends on the suite.
        let server = config()
            .with_cipher_suites(vec![id])
            .with_cookie_exchange(CookieExchange::Always);
        let mut net = Net::new(config(), server);
        net.connect();
        assert_eq!(net.client.state.cipher_suite_id(), Some(id));
        net.exchange();
    }
}

#[test]
fn a_client_certificate_is_requested() {
    for (client_auth, has_certificate) in [
        (ClientAuthType::RequestClientCert, true),
        (ClientAuthType::RequestClientCert, false),
        (ClientAuthType::RequireAnyClientCert, true),
        (ClientAuthType::NoClientCert, true),
    ] {
        let mut client = config();
        if !has_certificate {
            client = client.with_certificates(vec![]);
        }
        let mut net = Net::new(client, config().with_client_auth(client_auth));
        net.connect();
        let is_expected = has_certificate && client_auth != ClientAuthType::NoClientCert;
        assert_eq!(!net.server.state.peer_certificates.is_empty(), is_expected);
        assert_eq!(net.client.state.peer_certificates.len(), 1);
        net.exchange();
    }
}

#[test]
fn a_missing_client_certificate_ends_both_sides() {
    let client = config().with_certificates(vec![]);
    let server = config().with_client_auth(ClientAuthType::RequireAnyClientCert);
    let mut net = Net::new(client, server);
    net.start();
    net.run_for(Duration::from_secs(1));
    let [(Side::Server, server), (Side::Client, client)] = &net.results[..] else {
        panic!("{:?}", net.results);
    };
    assert_eq!(*server, Error::ErrClientCertificateRequired);
    // The client was already done when it got the alert (RFC 9846 section 6.2).
    assert_eq!(*client, Error::ErrAlertFatalOrClose);
    assert!(net.client.is_complete && !net.server.is_complete);
    assert_eq!(net.client.write(net.now, &[1]), Err(Error::ErrConnClosed));
}

#[test]
fn an_srtp_profile_is_negotiated() {
    use SrtpProtectionProfile::{Srtp_Aead_Aes_128_Gcm, Srtp_Aes128_Cm_Hmac_Sha1_80};

    let client = || {
        config()
            .with_srtp_protection_profiles(vec![Srtp_Aes128_Cm_Hmac_Sha1_80, Srtp_Aead_Aes_128_Gcm])
    };
    let server = || {
        config()
            .with_srtp_protection_profiles(vec![Srtp_Aead_Aes_128_Gcm, Srtp_Aes128_Cm_Hmac_Sha1_80])
    };
    for (selection, expected) in [
        (
            SrtpProfileSelection::ClientPreference,
            Srtp_Aes128_Cm_Hmac_Sha1_80,
        ),
        (
            SrtpProfileSelection::ServerPreference,
            Srtp_Aead_Aes_128_Gcm,
        ),
    ] {
        let mut net = Net::new(client(), server().with_srtp_profile_selection(selection));
        net.connect();
        assert_eq!(net.client.state.srtp_protection_profile(), expected);
    }

    // As with DTLS 1.2, an offer that the server cannot accept is an error.
    let mut net = Net::new(client(), config());
    net.start();
    net.run_for(Duration::from_secs(1));
    assert_eq!(
        net.results,
        [
            (Side::Server, Error::ErrServerNoMatchingSrtpProfile),
            (Side::Client, Error::ErrAlertFatalOrClose)
        ]
    );
}

#[test]
fn small_datagrams_are_enough() {
    for mtu in [256, 300, 600] {
        let server = config()
            .with_mtu(mtu)
            .with_client_auth(ClientAuthType::RequireAnyClientCert);
        let mut net = Net::new(config().with_mtu(mtu), server);
        net.connect();
        assert!(net.largest <= mtu, "{} > {mtu}", net.largest);
        net.exchange();
    }
}

#[test]
fn data_written_early_is_sent_after_the_handshake() {
    let mut net = Net::new(config(), config());
    net.start();
    let now = net.now;
    net.client.write(now, b"one").unwrap();
    net.client.write(now, b"two").unwrap();
    net.server.write(now, b"three").unwrap();
    net.run_for(Duration::from_secs(1));
    let mut next = |side| net.side(side).incoming_application_data();
    assert_eq!(next(Side::Server).as_deref(), Some(&b"one"[..]));
    assert_eq!(next(Side::Server).as_deref(), Some(&b"two"[..]));
    assert_eq!(next(Side::Client).as_deref(), Some(&b"three"[..]));
}

#[test]
fn closing_is_answered() {
    let mut net = Net::new(config(), config());
    net.connect();
    net.run_for(Duration::from_secs(1));
    net.client.close();
    net.run_for(Duration::from_secs(1));
    // The answer finds a client that is closed already.
    assert_eq!(net.results, [(Side::Server, Error::ErrAlertFatalOrClose)]);
    assert!(net.server.closed_by_peer);
    assert_eq!(net.server.write(net.now, &[1]), Err(Error::ErrConnClosed));
    assert_eq!(net.server.poll_timeout(), None);
}

#[test]
fn a_record_has_a_largest_size() {
    let mut net = Net::new(config(), config());
    net.connect();
    let now = net.now;
    let too_much = vec![0; MAX_CONTENT_LENGTH + 1];
    assert_eq!(
        net.client.write(now, &too_much),
        Err(Error::ErrPacketTooBig)
    );
    net.client.write(now, &too_much[1..]).unwrap();
}

#[test]
fn a_silent_peer_ends_the_handshake() {
    let mut net =
        Net::new(config().with_maximum_retransmit_number(3), config()).with_fate(|_, _, _| vec![]);
    net.start();
    net.run_for(Duration::from_secs(100));
    assert_eq!(net.sent[0], 5, "4 ClientHellos and an alert");
    assert_eq!(net.results, [(Side::Client, Error::ErrDeadlineExceeded)]);
}

#[test]
fn a_peer_that_goes_silent_after_an_ack_ends_the_handshake() {
    let mut net = Net::new(config(), config().with_maximum_retransmit_number(2));
    net.start();
    net.run_until(INTERVAL, |net| net.client.is_complete);
    // The server gets an ACK for its whole flight, but no Finished.
    net.collect();
    net.in_flight.clear();
    net.server.flight.acknowledge_all();
    net.client.stop();
    let start = net.now;
    net.run_for(Duration::from_secs(100));
    assert_eq!(net.results, [(Side::Server, Error::ErrDeadlineExceeded)]);
    assert!(start + Duration::from_secs(100) >= net.now);
}

#[test]
fn a_state_of_dtls13_cannot_be_serialized() {
    let mut net = Net::new(config(), config());
    net.connect();
    assert_eq!(
        net.client.state.marshal_binary().err(),
        Some(Error::ErrUnsupportedProtocolVersion)
    );
}

#[test]
fn exported_keys_depend_on_the_context() {
    let mut net = Net::new(config(), config());
    net.connect();
    let export = |conn: &Conn13, label, context: &[u8]| {
        conn.state
            .export_keying_material(label, context, 32)
            .map(|key| key.as_ref().to_vec())
    };
    let key = export(&net.client, "label", b"context").unwrap();
    assert_eq!(export(&net.server, "label", b"context").unwrap(), key);
    assert_ne!(export(&net.server, "label", b"").unwrap(), key);
    assert_eq!(
        export(&net.client, "client finished", b""),
        Err(Error::ReservedExportKeyingMaterial)
    );
}

#[test]
fn handshake_keys_are_dropped_when_they_are_not_needed() {
    let mut net = Net::new(config(), config());
    net.connect();
    net.run_for(Duration::from_secs(1));
    for side in [Side::Client, Side::Server] {
        let keys = &mut net.side(side).keys;
        let sealed = keys.seal(EPOCH_HANDSHAKE, ContentType::Alert, &[1, 0]);
        assert!(sealed.is_err(), "{side:?}");
    }
    // The server can read them for a while, in case that its ACK is lost.
    let timeout = net.server.poll_timeout().unwrap();
    assert!(timeout > net.now + MAX_SEGMENT_LIFETIME);
}
