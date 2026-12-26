//! Which version two connections agree on, also over a bad network.

use super::*;
use crate::cipher_suite::CipherSuiteId;
use crate::config::{ClientAuthType, ConfigBuilder, CookieExchange};
use crate::crypto::Certificate;
use crate::curve::named_curve::NamedCurve;
use crate::extension::extension_use_srtp::SrtpProtectionProfile;
use crate::handshake::HandshakeType;
use crate::handshake::handshake_cache::HandshakeCachePullRule;
use DtlsVersion::{V1_2, V1_3};
use std::sync::OnceLock;

type Range = (DtlsVersion, DtlsVersion);

const ONLY_12: Range = (V1_2, V1_2);
const ONLY_13: Range = (V1_3, V1_3);
const BOTH: Range = (V1_2, V1_3);

const INTERVAL: Duration = Duration::from_millis(400);
const DELAY: Duration = Duration::from_millis(10);

/// Every pair of ranges with a version in common, and the version to select.
const PAIRS: [(Range, Range, DtlsVersion); 7] = [
    (BOTH, BOTH, V1_3),
    (BOTH, ONLY_12, V1_2),
    (BOTH, ONLY_13, V1_3),
    (ONLY_12, BOTH, V1_2),
    (ONLY_13, BOTH, V1_3),
    (ONLY_12, ONLY_12, V1_2),
    (ONLY_13, ONLY_13, V1_3),
];

fn config((min, max): Range) -> ConfigBuilder {
    static CERTIFICATE: OnceLock<Certificate> = OnceLock::new();
    let provider = crypto::default_provider().unwrap();
    let certificate = CERTIFICATE.get_or_init(|| {
        Certificate::generate_self_signed(vec!["localhost".to_owned()], provider.crypto()).unwrap()
    });
    ConfigBuilder::default()
        .with_crypto_provider(provider.clone())
        .with_version_range(min, max)
        .with_certificates(vec![certificate.clone()])
        .with_insecure_skip_verify(true)
        .with_flight_interval(INTERVAL)
        .with_maximum_retransmit_number(30)
        .with_srtp_protection_profiles(vec![SrtpProtectionProfile::Srtp_Aes128_Cm_Hmac_Sha1_80])
}

/// What happens to a datagram: how many copies arrive. It may change the datagram.
type Fate = Box<dyn FnMut(bool, usize, &mut Vec<u8>) -> usize>;

/// Two connections with a clock of their own.
struct Pair {
    /// The client and the server.
    conns: [DTLSConn; 2],
    now: Instant,
    started: Instant,
    fate: Fate,
    /// How many datagrams each side has sent, and all of them.
    sent: [usize; 2],
    datagrams: Vec<(bool, Vec<u8>)>,
    errors: Vec<(bool, Error)>,
}

impl Pair {
    fn new(client: ConfigBuilder, server: ConfigBuilder) -> Self {
        let client = Arc::new(client.build(true, None).unwrap());
        let server = Arc::new(server.build(false, None).unwrap());
        let now = Instant::now();
        let mut pair = Self {
            conns: [
                DTLSConn::new(client, true, None),
                DTLSConn::new(server, false, None),
            ],
            now,
            started: now,
            fate: Box::new(|_, _, _| 1),
            sent: [0; 2],
            datagrams: vec![],
            errors: vec![],
        };
        pair.conns[0].start(now).unwrap();
        pair
    }

    /// Delivers what was sent, or goes on to the next timeout. False if there is neither.
    fn step(&mut self) -> bool {
        let mut in_flight = vec![];
        for from in 0..2 {
            while let Some(datagram) = self.conns[from].outgoing_datagram() {
                let mut data = datagram.data.to_vec();
                let copies = (self.fate)(from == 0, self.sent[from], &mut data);
                self.sent[from] += 1;
                self.datagrams.push((from == 0, data.clone()));
                in_flight.extend(std::iter::repeat_n((1 - from, data), copies));
            }
        }
        if !in_flight.is_empty() {
            self.now += DELAY;
            for (to, data) in in_flight {
                if let Err(error) = self.conns[to].read(self.now, &data) {
                    self.errors.push((to == 0, error));
                }
            }
            return true;
        }
        let timeouts = self.conns.iter().filter_map(DTLSConn::poll_timeout);
        let Some(next) = timeouts.min() else {
            return false;
        };
        self.now = self.now.max(next);
        for (index, conn) in self.conns.iter_mut().enumerate() {
            if let Err(error) = conn.handle_timeout(self.now) {
                self.errors.push((index == 0, error));
            }
        }
        true
    }

    fn connect(&mut self, version: DtlsVersion, what: &str) {
        for _ in 0..2000 {
            if self.conns.iter().all(DTLSConn::is_handshake_completed) {
                break;
            }
            assert!(self.step(), "{what}: {:?}", self.errors);
        }
        assert!(self.errors.is_empty(), "{what}: {:?}", self.errors);
        let [client, server] = [0, 1].map(|index| {
            let state = self.conns[index].connection_state();
            assert_eq!(state.version(), Some(version), "{what}");
            assert_ne!(
                state.srtp_protection_profile(),
                SrtpProtectionProfile::Unsupported
            );
            let key = state.export_keying_material("EXTRACTOR-dtls_srtp", &[], 60);
            key.unwrap().as_ref().to_vec()
        });
        assert_eq!(client, server, "{what}");
    }

    fn exchange(&mut self, what: &str) {
        for from in 0..2 {
            let now = self.now;
            self.conns[from].write(now, b"application data").unwrap();
            for _ in 0..4 {
                self.step();
            }
            let received = self.conns[1 - from].incoming_application_data();
            assert_eq!(
                received.as_deref(),
                Some(&b"application data"[..]),
                "{what}"
            );
        }
    }
}

#[test]
fn the_highest_version_in_common_is_used() {
    for (client, server, version) in PAIRS {
        for cookie_exchange in [CookieExchange::Always, CookieExchange::Never] {
            for mtu in [256, 1200] {
                let what = format!("{client:?} {server:?} {cookie_exchange:?} {mtu}");
                let server = config(server)
                    .with_mtu(mtu)
                    .with_cookie_exchange(cookie_exchange)
                    .with_client_auth(ClientAuthType::RequireAnyClientCert);
                let mut pair = Pair::new(config(client).with_mtu(mtu), server);
                pair.connect(version, &what);
                // Selecting the version takes no time, and nothing has to be sent again.
                assert!(pair.now < pair.started + INTERVAL, "{what}");
                pair.exchange(&what);
            }
        }
    }
}

/// The group is in the ClientHello, which may also be answered with DTLS 1.2.
#[test]
fn the_hybrid_group_does_not_stop_dtls12() {
    let hybrid = || vec![NamedCurve::X25519MlKem768, NamedCurve::X25519];
    for (client, server, version) in PAIRS {
        let what = format!("{client:?} {server:?}");
        let client = config(client).with_named_curves(hybrid());
        let server = config(server).with_named_curves(hybrid());
        let mut pair = Pair::new(client, server);
        pair.connect(version, &what);
        assert!(pair.now < pair.started + INTERVAL, "{what}");
        pair.exchange(&what);
    }
}

/// Changes the group in the ServerKeyExchange of DTLS 1.2.
fn replace_group(datagram: &mut [u8], group: NamedCurve) -> bool {
    const HEADERS: usize = 13 + 12;
    let mut start = 0;
    while let Some(record) = datagram.get_mut(start..).filter(|it| it.len() > HEADERS) {
        if (record[0], record[13]) == (22, HandshakeType::ServerKeyExchange as u8) {
            // It comes after the type of the curve.
            record[HEADERS + 1..HEADERS + 3].copy_from_slice(&(group as u16).to_be_bytes());
            return true;
        }
        start += 13 + usize::from(u16::from_be_bytes([record[11], record[12]]));
    }
    false
}

/// The second is a group that we have, but have not offered.
#[test]
fn a_server_of_dtls12_has_to_use_a_group_for_it() {
    for (group, others) in [
        (NamedCurve::X25519MlKem768, vec![]),
        (NamedCurve::P384, vec![NamedCurve::X25519]),
    ] {
        let client = config(BOTH).with_named_curves(others);
        let mut pair = Pair::new(client, config(ONLY_12));
        pair.fate = Box::new(move |is_client, _, data| {
            if !is_client {
                replace_group(data, group);
            }
            1
        });
        while pair.errors.is_empty() && pair.step() {}
        assert_eq!(pair.errors[0], (true, Error::ErrInvalidNamedCurve));
        while pair.errors.len() < 2 && pair.step() {}
        let (is_client, alert) = pair.datagrams.last().unwrap();
        assert!(is_client);
        assert_eq!(alert[13..], [2, 47], "illegal_parameter");
    }
}

#[test]
fn no_version_in_common_is_an_error_on_both_sides() {
    for (client, server) in [(ONLY_12, ONLY_13), (ONLY_13, ONLY_12)] {
        let mut pair = Pair::new(config(client), config(server));
        while pair.errors.len() < 2 && pair.step() {}
        assert!(!pair.errors[0].0, "the server knows it first");
        assert_eq!(pair.errors[1], (true, Error::ErrAlertFatalOrClose));
    }
}

#[test]
fn the_loss_of_any_datagram_is_repaired_with_either_version() {
    for (client, server, version) in PAIRS {
        let new_pair = || {
            let server = config(server)
                .with_mtu(300)
                .with_client_auth(ClientAuthType::RequireAnyClientCert);
            Pair::new(config(client).with_mtu(300), server)
        };
        let mut whole = new_pair();
        whole.connect(version, "whole");
        for (side, sent) in whole.sent.into_iter().enumerate() {
            for lost in 0..sent {
                let what = format!("{client:?} {server:?} {side} {lost}");
                let mut pair = new_pair();
                pair.fate = Box::new(move |from_client, index, _| {
                    usize::from((from_client, index) != (side == 0, lost))
                });
                pair.connect(version, &what);
                pair.exchange(&what);
            }
        }
    }
}

#[test]
fn a_bad_network_does_not_change_the_version() {
    for (client, server, version) in PAIRS {
        for seed in 1..=60u32 {
            let mut random = seed.wrapping_mul(0x9E37_79B9) | 1;
            let mut below = move |limit: u32| {
                random ^= random << 13;
                random ^= random >> 17;
                random ^= random << 5;
                (random >> 8) % limit
            };
            let what = format!("{client:?} {server:?} {seed}");
            let mtu = [300, 1200][(seed % 2) as usize];
            let mut pair = Pair::new(config(client).with_mtu(mtu), config(server).with_mtu(mtu));
            pair.fate = Box::new(move |_, _, _| match below(100) {
                0..30 => 0,
                30..85 => 1,
                _ => 2,
            });
            pair.connect(version, &what);
        }
    }
}

/// Changes DTLS 1.3 in `supported_versions` of a ClientHello to a version that nobody knows.
fn strip_dtls13(data: &mut [u8]) -> bool {
    let offer = [0, 43, 0, 5, 4, 0xfe, 0xfc, 0xfe, 0xfd];
    let Some(start) = data.windows(offer.len()).position(|bytes| bytes == offer) else {
        return false;
    };
    data[start + 6] = 0xf0;
    true
}

#[test]
fn a_downgrade_by_an_attacker_is_noticed() {
    let mut pair = Pair::new(config(BOTH), config(BOTH));
    pair.fate = Box::new(|_, _, data| {
        strip_dtls13(data);
        1
    });
    while pair.errors.is_empty() && pair.step() {}
    assert!(pair.errors[0].0, "the client notices it");
    assert!(pair.conns[1].v12().state.cipher_suite.is_some());
    while pair.errors.len() < 2 && pair.step() {}
    let alert = &pair.datagrams.last().unwrap().1;
    assert_eq!(alert[13..], [2, 47], "illegal_parameter");
}

#[test]
fn only_a_server_with_both_versions_marks_a_downgrade() {
    for (server, is_marked) in [(ONLY_12, false), (BOTH, true)] {
        let mut pair = Pair::new(config(ONLY_12), config(server));
        pair.connect(V1_2, "");
        let random = &pair.conns[0].connection_state().remote_random;
        assert_eq!(random.is_downgrade(), is_marked);
    }
}

#[test]
fn the_second_client_hello_only_adds_the_cookie() {
    let mut pair = Pair::new(config(BOTH), config(ONLY_12));
    pair.connect(V1_2, "");
    let hellos: Vec<&[u8]> = pair
        .datagrams
        .iter()
        .filter(|(from_client, data)| *from_client && data[13] == 1)
        .map(|(_, data)| &data[..])
        .collect();
    let [first, second] = hellos[..] else {
        panic!("{} ClientHellos", hellos.len());
    };
    // The record number and the message number go on.
    assert_eq!((first[10], second[10]), (0, 1));
    assert_eq!((first[18], second[18]), (0, 1));
    // The headers, the version, the random and the empty session ID. Then comes the cookie.
    let start = 13 + 12 + 2 + 32 + 1;
    assert_eq!(first[25..start], second[25..start]);
    assert_eq!((first[start], second[start]), (0, COOKIE_LENGTH as u8));
    assert_eq!(first[start + 1..], second[start + 1 + COOKIE_LENGTH..]);
}

#[test]
fn data_written_early_survives_the_selection() {
    for (client, server, version) in PAIRS {
        let mut pair = Pair::new(config(client), config(server));
        let now = pair.now;
        pair.conns[0].write(now, b"up").unwrap();
        pair.conns[1].write(now, b"down").unwrap();
        pair.connect(version, "");
        for _ in 0..4 {
            pair.step();
        }
        let received = |conn: &mut DTLSConn| conn.incoming_application_data();
        assert_eq!(received(&mut pair.conns[1]).as_deref(), Some(&b"up"[..]));
        assert_eq!(received(&mut pair.conns[0]).as_deref(), Some(&b"down"[..]));
    }
}

#[test]
fn junk_before_the_client_hello_is_ignored() {
    for client in [ONLY_12, ONLY_13, BOTH] {
        let mut pair = Pair::new(config(client).with_mtu(300), config(BOTH));
        let now = pair.now;
        let server = &mut pair.conns[1];
        for number in 0..200u8 {
            // A fragment of a later message, an encrypted record, a wrong one and nothing.
            let mut later = vec![22, 0xfe, 0xfd, 0, 0, 0, 0, 0, 0, 1, number, 0, 13];
            later.extend([11, 0, 0, 9, 0, 1, 0, 0, 0, 0, 0, 1, number]);
            let encrypted = [&[0b0010_1110, 0, number, 0, 40][..], &[7; 40]].concat();
            for junk in [&later[..], &encrypted, &[number; 60], &[]] {
                server.read(now, junk).unwrap();
            }
        }
        assert!(server.outgoing_datagram().is_none());
        assert!(server.poll_timeout().is_none());
        let version = if client == ONLY_12 { V1_2 } else { V1_3 };
        pair.connect(version, "");
    }
}

#[test]
fn a_server_can_be_closed_before_it_knows_the_version() {
    let mut pair = Pair::new(config(BOTH), config(BOTH));
    let now = pair.now;
    let server = &mut pair.conns[1];
    assert!(!server.is_handshake_completed());
    assert_eq!(server.connection_state().version(), None);
    assert_eq!(server.update_keys(now), Err(Error::HandshakeInProgress));
    server.close();
    assert!(server.outgoing_datagram().is_some());
    assert_eq!(server.write(now, &[1]), Err(Error::ErrConnClosed));
}

#[test]
fn a_pre_shared_key_needs_dtls12() {
    let psk = |builder: ConfigBuilder| {
        builder
            .with_certificates(vec![])
            .with_cipher_suites(vec![CipherSuiteId::Tls_Psk_With_Aes_128_Gcm_Sha256])
            .with_psk(Some(Arc::new(|_: &[u8]| Ok(vec![7; 16]))))
            .with_psk_identity_hint(Some(b"hint".to_vec()))
    };
    let mut pair = Pair::new(psk(config(BOTH)), psk(config(BOTH)));
    pair.connect(V1_2, "");
}

/// A DTLS 1.2 ServerHello alone in a datagram, from a server that asks for no cookie.
fn server_hello_of_dtls12() -> Vec<u8> {
    let body = crate::handshake13::message::ServerHello {
        legacy_version: 0xfefd,
        random: [7; 32],
        legacy_session_id_echo: vec![],
        cipher_suite: 0xc02b,
        legacy_compression_method: 0,
        extensions: vec![],
    }
    .encode()
    .unwrap();
    let length = body.len() as u8;
    let mut datagram = vec![22, 0xfe, 0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 12 + length];
    datagram.extend([2, 0, 0, length, 0, 0, 0, 0, 0, 0, 0, length]);
    datagram.extend(body);
    datagram
}

#[test]
fn a_client_repeats_its_hello_until_all_of_the_answer_is_there() {
    for was_retransmitted in [false, true] {
        let mut pair = Pair::new(config(BOTH), config(ONLY_12));
        let client = &mut pair.conns[0];
        let first = client.outgoing_datagram().unwrap().data;
        let mut now = pair.now;
        let mut interval = INTERVAL;
        if was_retransmitted {
            now = client.poll_timeout().unwrap();
            client.handle_timeout(now).unwrap();
            client.outgoing_datagram().unwrap();
            interval *= 2;
        }

        client.read(now, &server_hello_of_dtls12()).unwrap();
        assert!(client.outgoing_datagram().is_none());
        // It is a part of what both sides sign.
        let rule = HandshakeCachePullRule {
            typ: HandshakeType::ClientHello,
            epoch: 0,
            is_client: true,
            optional: false,
        };
        let transcript = client.v12().cache.pull_and_merge(&[rule]);
        assert_eq!(transcript, first[13..]);
        assert_eq!(
            client.v12().current_retransmit_count,
            usize::from(was_retransmitted)
        );
        // The timer goes on from what the first version has learned about the network.
        assert_eq!(client.poll_timeout(), Some(now + interval));
        client.handle_timeout(now + interval).unwrap();
        let again = client.outgoing_datagram().unwrap().data;
        assert_eq!(again[13..], first[13..]);
        assert_eq!(again[10], 1 + u8::from(was_retransmitted));
        assert!(client.outgoing_datagram().is_none());
    }
}

#[test]
fn a_client_sends_no_ack_before_it_knows_the_version() {
    let mut pair = Pair::new(config(BOTH), config(ONLY_12));
    let now = pair.now;
    let client = &mut pair.conns[0];
    client.outgoing_datagram().unwrap();
    // A part of the Certificate comes before the ServerHello, and an encrypted record as well.
    let encrypted = [&[0b0010_1110, 0, 0, 0, 40][..], &[7; 40]].concat();
    for early in [forged_fragment(1, 0), encrypted] {
        client.read(now, &early).unwrap();
        assert_eq!(client.poll_timeout(), Some(now + INTERVAL));
        assert!(client.outgoing_datagram().is_none());
    }
    client.read(now, &server_hello_of_dtls12()).unwrap();
    assert!(client.outgoing_datagram().is_none());
    assert_eq!(client.v12().current_flight.to_string(), "Flight 1");
}

/// A part of a handshake message, with something after it that is not a record.
fn forged_fragment(sequence: u8, offset: u8) -> Vec<u8> {
    let mut datagram = vec![22, 0xfe, 0xfd, 0, 0, 0, 0, 0, 0, 9, sequence, 0, 13];
    datagram.extend([11, 0, 2, 0, 0, sequence, 0, 0, offset, 0, 0, 1, 0]);
    datagram.extend([0; 20]);
    datagram
}

#[test]
fn a_flood_before_the_answer_changes_nothing() {
    for (server, version) in [(ONLY_12, V1_2), (ONLY_13, V1_3)] {
        let mut pair = Pair::new(config(BOTH), config(server));
        let now = pair.now;
        let undecided_len = |pair: &Pair| match &pair.conns[0].protocol {
            Protocol::V13(client) => client.undecided_len(),
            _ => panic!("the version is not known yet"),
        };
        for number in 0..=255u8 {
            pair.conns[0].read(now, &[number; 1000]).unwrap();
        }
        assert_eq!(undecided_len(&pair), 0);
        if version == V1_2 {
            // The numbers of forged records move the replay window of DTLS 1.2, with or without this
            // selection. So only the junk has to be harmless.
            pair.connect(version, "");
            continue;
        }
        for number in 0..200u8 {
            let forged = forged_fragment(5 + number / 20, number);
            pair.conns[0].read(now, &forged).unwrap();
        }
        assert_eq!(undecided_len(&pair), MAX_EARLY_RECORDS);
        pair.connect(version, "");
    }
}

#[test]
fn a_client_of_dtls12_waits_for_the_rest_of_the_answer() {
    let mut pair = Pair::new(config(ONLY_12), config(ONLY_12));
    let now = pair.now;
    let client = &mut pair.conns[0];
    client.outgoing_datagram().unwrap();
    // A part of the Certificate, without what comes before it.
    client.read(now, &forged_fragment(1, 0)[..26]).unwrap();
    assert!(client.outgoing_datagram().is_none());
    client.read(now, &server_hello_of_dtls12()).unwrap();
    assert!(client.outgoing_datagram().is_none());
    assert_eq!(client.poll_timeout(), Some(now + INTERVAL));
}

#[test]
fn damaged_datagrams_never_panic() {
    let ranges = [ONLY_12, ONLY_13, BOTH];
    for seed in 1..=600u32 {
        let mut random = seed.wrapping_mul(0x9E37_79B9) | 1;
        let mut below = move |limit: usize| {
            random ^= random << 13;
            random ^= random >> 17;
            random ^= random << 5;
            (random >> 8) as usize % limit
        };
        let [client, server] = [0, 1].map(|_| config(ranges[below(3)]).with_mtu(300));
        let mut pair = Pair::new(client, server);
        pair.fate = Box::new(move |_, _, data| {
            if below(3) == 0 {
                for _ in 0..=below(4) {
                    let position = below(data.len());
                    data[position] = below(256) as u8;
                }
                data.truncate(data.len() - below(data.len()) / 4);
            }
            1
        });
        for _ in 0..60 {
            if !pair.step() {
                break;
            }
        }
    }
}
