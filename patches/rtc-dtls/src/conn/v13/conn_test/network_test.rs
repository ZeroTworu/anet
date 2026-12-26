//! Handshakes over a network that loses, delays, repeats and reorders datagrams.

use super::*;

/// Client authentication, a retry and small datagrams give as many records as possible.
fn long_handshake(mtu: usize) -> Net {
    long_handshake_with(mtu, vec![])
}

fn long_handshake_with(mtu: usize, named_curves: Vec<NamedCurve>) -> Net {
    let client = config()
        .with_named_curves(named_curves)
        .with_mtu(mtu)
        .with_maximum_retransmit_number(40);
    let server = config()
        .with_mtu(mtu)
        .with_maximum_retransmit_number(40)
        .with_client_auth(ClientAuthType::RequireAnyClientCert)
        .with_cookie_exchange(CookieExchange::Always);
    Net::new(client, server)
}

#[test]
fn the_loss_of_any_datagram_is_repaired() {
    let hybrid = vec![NamedCurve::X25519MlKem768, NamedCurve::X25519];
    for (mtu, named_curves) in [
        (256, vec![]),
        (1200, vec![]),
        (256, hybrid.clone()),
        (1200, hybrid),
    ] {
        let new_handshake = || long_handshake_with(mtu, named_curves.clone());
        let mut whole = new_handshake();
        whole.connect();
        whole.run_for(Duration::from_secs(10));
        for side in [Side::Client, Side::Server] {
            for lost in 0..whole.sent[side as usize] {
                let mut net = new_handshake().with_fate(move |from, index, _| {
                    if (from, index) == (side, lost) {
                        vec![]
                    } else {
                        vec![DELAY]
                    }
                });
                net.connect();
                let time = net.now - net.started;
                assert!(time < 3 * INTERVAL, "{mtu} {side:?} {lost}: {time:?}");
                net.exchange();
                net.run_for(Duration::from_secs(10));
                assert!(net.is_settled(), "{mtu} {side:?} {lost}");
            }
        }
    }
}

#[test]
fn a_bad_network_only_takes_longer() {
    for seed in 1..=300u64 {
        let mut random = Random::new(seed);
        let mtu = [256, 400, 1200][random.below(3) as usize];
        let loss = random.below(40);
        let named_curves = match random.below(2) {
            0 => vec![],
            _ => vec![NamedCurve::X25519MlKem768, NamedCurve::X25519],
        };
        let mut net = long_handshake_with(mtu, named_curves).with_fate(move |_, _, _| {
            let copies = 1 + usize::from(random.below(100) < 15);
            (0..copies)
                .filter_map(|_| {
                    let is_lost = random.below(100) < loss;
                    let delay = Duration::from_millis(5 + random.below(150));
                    (!is_lost).then_some(delay)
                })
                .collect()
        });
        net.connect();
        net.run_for(Duration::from_secs(600));
        assert!(net.results.is_empty(), "{seed}: {:?}", net.results);
        assert!(net.is_settled(), "{seed}");
        assert!(net.largest <= mtu, "{seed}");

        net.fate = Box::new(|_, _, _| vec![DELAY]);
        net.exchange();
    }
}

#[test]
fn a_repeated_client_hello_repeats_the_retry_but_not_quickly() {
    let mut net = long_handshake(1200);
    net.start();
    net.collect();
    let hello = net.in_flight.remove(0).data;
    let now = net.now;
    net.server.read(now, &hello).unwrap();
    let retry = net.server.outgoing_datagram().unwrap().data;
    // There is no timer for it.
    assert!(net.server.flight.poll_timeout().is_none());

    net.server.read(now, &hello).unwrap();
    assert!(net.server.outgoing_datagram().is_none());
    net.server.read(now + INTERVAL, &hello).unwrap();
    let repeated = net.server.outgoing_datagram().unwrap().data;
    assert_eq!(repeated.len(), retry.len());
}

#[test]
fn forged_datagrams_do_no_harm() {
    let mut net = long_handshake(1200);
    net.start();
    let mut random = Random::new(7);
    let mut seen: Vec<Vec<u8>> = vec![];
    while !net.is_complete() {
        net.collect();
        for datagram in &net.in_flight {
            seen.push(datagram.data.clone());
        }
        // Damaged copies of what was sent before, but not of what is still expected in plaintext.
        for side in [Side::Client, Side::Server] {
            if !net.side(side).peer_encrypts {
                continue;
            }
            for _ in 0..5 {
                let mut forged = seen[random.below(seen.len() as u64) as usize].clone();
                let position = random.below(forged.len() as u64) as usize;
                forged[position] ^= 1 << random.below(8);
                let now = net.now;
                net.side(side).read(now, &forged).unwrap();
            }
        }
        assert!(net.step(net.now + Duration::from_secs(60)));
        assert!(net.results.is_empty(), "{:?}", net.results);
    }
    net.run_for(Duration::from_secs(60));
    net.exchange();
}

#[test]
fn a_plaintext_alert_is_ignored_once_the_peer_encrypts() {
    let mut net = Net::new(config(), config());
    net.connect();
    // A fatal handshake_failure in epoch 0.
    let alert = [21, 0xfe, 0xfd, 0, 0, 0, 0, 0, 0, 0, 9, 0, 2, 2, 40];
    let now = net.now;
    net.client.read(now, &alert).unwrap();
    net.server.read(now, &alert).unwrap();
    net.run_for(Duration::from_secs(1));
    net.exchange();
}

#[test]
fn early_records_are_limited() {
    let mut net = Net::new(config(), config());
    net.start();
    let now = net.now;
    // Records of epoch 2 before the ServerHello.
    for number in 0..200u8 {
        let mut record = vec![0b0010_1110, 0, number, 0, 40];
        record.extend([number; 40]);
        net.client.read(now, &record).unwrap();
    }
    assert_eq!(
        net.client.early_records.len(),
        crate::conn::MAX_EARLY_RECORDS
    );
    net.run_until(Duration::from_secs(10), Net::is_complete);
    assert!(net.client.early_records.is_empty());
    net.run_for(Duration::from_secs(1));
    net.exchange();
}

#[test]
fn replayed_datagrams_deliver_nothing_twice() {
    let mut net = Net::new(config(), config()).with_fate(|_, _, _| vec![DELAY, 2 * DELAY]);
    net.connect();
    net.run_for(Duration::from_secs(1));
    let now = net.now;
    net.client.write(now, b"once").unwrap();
    net.run_for(Duration::from_secs(1));
    assert!(net.server.incoming_application_data().is_some());
    assert!(net.server.incoming_application_data().is_none());
}

#[test]
fn a_slow_network_is_remembered_for_the_next_flight() {
    // The first ClientHello is lost, so the second one has a longer interval.
    let mut net = Net::new(config(), config()).with_fate(|from, index, _| {
        if (from, index) == (Side::Client, 0) {
            vec![]
        } else {
            vec![DELAY]
        }
    });
    net.start();
    net.run_until(Duration::from_secs(5), |net| net.client.is_complete);
    assert_eq!(net.client.flight.interval(), 2 * INTERVAL);
    assert_eq!(net.server.flight.interval(), INTERVAL);
}

#[test]
fn a_gap_is_reported_at_once() {
    // The server sends its retry, and then a flight of three datagrams. The client gets the last
    // one of these and knows that one is missing.
    let mut net = long_handshake(256).with_fate(|from, index, _| {
        if (from, index) == (Side::Server, 2) {
            vec![]
        } else {
            vec![DELAY]
        }
    });
    net.connect();
    let time = net.now - net.started;
    // No timer was needed, only the way there and back.
    assert!(time <= 7 * DELAY, "{time:?}");
}

#[test]
fn a_repeated_client_hello_repeats_the_flight_of_the_server() {
    let mut net = Net::new(config(), config());
    net.start();
    net.collect();
    let hello = net.in_flight.remove(0).data;
    let now = net.now;
    net.server.read(now, &hello).unwrap();
    let count = |net: &mut Net| std::iter::from_fn(|| net.server.outgoing_datagram()).count();
    let flight = count(&mut net);
    assert!(flight > 0);
    net.server.read(now + INTERVAL / 10, &hello).unwrap();
    assert_eq!(count(&mut net), 0, "that is too early");
    net.server.read(now + INTERVAL / 2, &hello).unwrap();
    assert_eq!(count(&mut net), flight);
}

#[test]
fn a_part_of_the_next_flight_acknowledges_ours() {
    // Of the last flight of the client, only the first datagram arrives.
    let mut net = long_handshake(256);
    net.start();
    net.run_until(Duration::from_secs(5), |net| net.client.is_complete);
    assert!(!net.server.flight.is_acknowledged());
    net.collect();
    net.in_flight.truncate(1);
    assert!(net.step(net.now + DELAY));
    assert!(!net.server.is_complete);
    assert!(net.server.flight.is_acknowledged());
}
