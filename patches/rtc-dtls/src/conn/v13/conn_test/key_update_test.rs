//! KeyUpdate and the other messages after the handshake.

use super::*;
use crate::record13::keys::EPOCH_APPLICATION;

fn connected() -> Net {
    let mut net = Net::new(config(), config());
    net.connect();
    net.run_for(Duration::from_secs(1));
    net
}

fn epochs(net: &Net) -> [u64; 4] {
    [&net.client, &net.server]
        .map(|conn| [conn.keys.write_epoch(), conn.keys.read_epoch()])
        .concat()
        .try_into()
        .unwrap()
}

#[test]
fn an_update_changes_both_directions() {
    let mut net = connected();
    for round in 1..=10 {
        let now = net.now;
        let updating = if round % 2 == 0 {
            Side::Client
        } else {
            Side::Server
        };
        net.side(updating).update_keys(now).unwrap();
        net.run_for(Duration::from_secs(1));
        assert_eq!(epochs(&net), [EPOCH_APPLICATION + round; 4]);
        net.exchange();
    }
    assert!(net.is_settled());
}

#[test]
fn updates_that_cross_both_count() {
    let mut net = connected();
    let now = net.now;
    net.client.update_keys(now).unwrap();
    net.server.update_keys(now).unwrap();
    net.run_for(Duration::from_secs(5));
    // Each answers the request of the other one with one more.
    assert_eq!(epochs(&net), [EPOCH_APPLICATION + 2; 4]);
    net.exchange();
}

#[test]
fn an_update_survives_losses_and_data_goes_on() {
    for seed in 1..=100 {
        let mut net = connected();
        let mut random = Random::new(seed);
        net.fate = Box::new(move |_, _, _| {
            if random.below(3) == 0 {
                vec![DELAY]
            } else {
                vec![]
            }
        });
        let now = net.now;
        net.client.update_keys(now).unwrap();
        // The old keys are used until the ACK arrives.
        net.client.write(now, b"data").unwrap();
        assert_eq!(net.client.keys.write_epoch(), EPOCH_APPLICATION);
        net.run_for(Duration::from_secs(7200));
        assert_eq!(epochs(&net), [EPOCH_APPLICATION + 1; 4], "{seed}");
        assert!(net.is_settled(), "{seed}");
        net.fate = Box::new(|_, _, _| vec![DELAY]);
        while net.server.incoming_application_data().is_some() {}
        net.exchange();
    }
}

#[test]
fn updates_need_a_complete_handshake() {
    let mut net = Net::new(config(), config());
    net.start();
    let now = net.now;
    assert_eq!(net.client.update_keys(now), Err(Error::HandshakeInProgress));
    net.run_for(Duration::from_secs(1));
    net.client.close();
    assert_eq!(net.client.update_keys(now), Err(Error::ErrConnClosed));
}

/// Sends a handshake message with the application keys, as a peer of another make could.
fn send(net: &mut Net, from: Side, handshake_type: HandshakeType, body: Vec<u8>) {
    let now = net.now;
    let conn = net.side(from);
    let mut flight = ReliableFlight::new(INTERVAL, None);
    let sequence = conn.take_message_sequence().unwrap();
    let epoch = conn.keys.write_epoch();
    flight.push(epoch, sequence, handshake_type, body).unwrap();
    conn.flight = flight;
    conn.flush(now).unwrap();
}

#[test]
fn tickets_are_acknowledged_and_ignored() {
    // Lifetime, age_add, nonce, ticket and extensions.
    let ticket = vec![0, 0, 0, 60, 1, 2, 3, 4, 1, 0, 0, 2, 7, 7, 0, 0];
    let mut net = connected();
    send(
        &mut net,
        Side::Server,
        HandshakeType::NewSessionTicket,
        ticket.clone(),
    );
    net.run_for(DELAY * 2);
    assert!(net.server.flight.is_acknowledged());
    net.exchange();

    send(
        &mut net,
        Side::Client,
        HandshakeType::NewSessionTicket,
        ticket,
    );
    net.run_for(Duration::from_secs(1));
    assert_eq!(net.results.len(), 2, "a client must not send one");
}

#[test]
fn other_messages_end_the_connection() {
    for (handshake_type, body) in [
        (HandshakeType::Finished, vec![0; 32]),
        (HandshakeType::ClientHello, vec![0; 32]),
        (HandshakeType::KeyUpdate, vec![2]),
        (HandshakeType::KeyUpdate, vec![]),
        // Authentication after the handshake was not offered (RFC 9846 section 4.7.2).
        (HandshakeType::CertificateRequest, vec![0, 0, 0]),
    ] {
        let mut net = connected();
        send(&mut net, Side::Server, handshake_type, body);
        net.run_for(Duration::from_secs(1));
        assert_eq!(net.results.len(), 2, "{handshake_type}: {:?}", net.results);
        assert_eq!(net.results[1], (Side::Server, Error::ErrAlertFatalOrClose));
    }
}

#[test]
fn keys_are_updated_before_they_are_used_up() {
    let mut net = connected();
    net.client.keys.almost_use_up();
    let now = net.now;
    net.client.write(now, b"1").unwrap();
    assert!(net.client.key_update.is_none());
    net.client.write(now, b"2").unwrap();
    assert!(net.client.key_update.is_some());
    net.run_for(Duration::from_secs(1));
    // Only one direction needs it.
    let [old, new] = [EPOCH_APPLICATION, EPOCH_APPLICATION + 1];
    assert_eq!(epochs(&net), [new, old, old, new]);
}

#[test]
fn many_forged_records_lead_to_one_update() {
    let mut net = connected();
    net.client.keys.almost_use_up();
    let now = net.now;
    net.server.write(now, b"data").unwrap();
    let mut forged = net.server.outgoing_datagram().unwrap().data.to_vec();
    *forged.last_mut().unwrap() ^= 1;
    for _ in 0..10 {
        net.client.read(now, &forged).unwrap();
        net.run_for(DELAY / 5);
        let now = net.now;
        net.client.read(now, &forged).unwrap();
    }
    net.run_for(Duration::from_secs(1));
    // The client updates its keys to make the server update the ones that are attacked.
    assert_eq!(epochs(&net), [EPOCH_APPLICATION + 1; 4]);
    net.exchange();
}

#[test]
fn nothing_follows_a_key_update_in_its_record() {
    let key_update = (24, vec![0]);
    let ticket = (4, vec![0, 0, 0, 60, 1, 2, 3, 4, 1, 0, 0, 2, 7, 7, 0, 0]);
    for (epoch_offset, messages) in [
        (0, vec![&key_update]),
        (0, vec![&key_update, &key_update]),
        (0, vec![&key_update, &ticket]),
        (1, vec![&key_update]),
    ] {
        let mut net = connected();
        if epoch_offset == 1 {
            // The old read keys still work after an update, but they are not for new messages.
            let now = net.now;
            net.server.want_key_update(now, false);
            net.server.flush(now).unwrap();
            net.collect();
            net.run_for(DELAY);
        }
        let conn = &mut net.server;
        let mut content = vec![];
        for (handshake_type, body) in &messages {
            let sequence = conn.take_message_sequence().unwrap();
            let length = body.len() as u8;
            // Each message is in one fragment.
            content.extend([*handshake_type, 0, 0, length]);
            content.extend(sequence.to_be_bytes());
            content.extend([0, 0, 0, 0, 0, length]);
            content.extend(body);
        }
        let (_, record) = conn
            .keys
            .seal(EPOCH_APPLICATION, ContentType::Handshake, &content)
            .unwrap();
        let now = net.now;
        let result = net.client.read(now, &record);
        let is_fine = messages.len() == 1 && epoch_offset == 0;
        assert_eq!(result.is_ok(), is_fine, "{epoch_offset} {messages:?}");
    }
}

#[test]
fn each_record_is_acknowledged_once_after_the_handshake() {
    let mut net = connected();
    let mut sizes = vec![];
    for _ in 0..3 {
        let ticket = vec![0, 0, 0, 60, 1, 2, 3, 4, 1, 0, 0, 2, 7, 7, 0, 0];
        send(
            &mut net,
            Side::Server,
            HandshakeType::NewSessionTicket,
            ticket,
        );
        let before = net.sent_bytes[Side::Client as usize];
        net.run_for(Duration::from_secs(1));
        sizes.push(net.sent_bytes[Side::Client as usize] - before);
    }
    assert!(sizes[0] > 0);
    assert_eq!(sizes, [sizes[0]; 3]);
}

#[test]
fn an_update_waits_until_the_handshake_is_acknowledged() {
    let mut net = Net::new(config(), config());
    net.start();
    net.run_until(INTERVAL, |net| net.client.is_complete);
    let now = net.now;
    net.client.update_keys(now).unwrap();
    assert!(net.client.key_update.is_none());
    net.run_for(Duration::from_secs(1));
    assert_eq!(epochs(&net), [EPOCH_APPLICATION + 1; 4]);
    net.exchange();
}
