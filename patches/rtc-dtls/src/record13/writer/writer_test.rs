use super::*;
use crate::handshake::HandshakeType;
use crate::record13::cipher_suite::CipherSuite13;
use crate::record13::header::FirstRecord;
use crate::reliability::flight::ReliableFlight;
use crypto::SecretVec;
use std::time::{Duration, Instant};

fn keys() -> TrafficKeys {
    let provider = crypto::default_provider().unwrap();
    let mut keys = TrafficKeys::new(64);
    keys.install_write(
        provider.crypto(),
        CipherSuite13::AES_128_GCM_SHA256,
        2,
        SecretVec::new(vec![1; 32]),
    )
    .unwrap();
    keys
}

/// The lengths of the records in a datagram.
fn records(mut datagram: &[u8]) -> Vec<usize> {
    let mut lengths = vec![];
    while let Some(first) = FirstRecord::parse(datagram) {
        lengths.push(first.len());
        datagram = &datagram[first.len()..];
    }
    assert!(datagram.is_empty());
    lengths
}

#[test]
fn a_record_of_the_offered_size_fills_the_datagram() {
    for epoch in [0, 2] {
        let mut keys = keys();
        let mut writer = RecordWriter::new(&mut keys, 500);
        writer.write(epoch, &[1; 100]).unwrap();
        let room = writer.room(epoch);
        writer.write(epoch, &vec![1; room]).unwrap();
        assert_eq!(writer.room(epoch), 0);
        // The next one does not fit any more.
        writer.write(epoch, &[1]).unwrap();
        let datagrams = writer.finish();
        assert_eq!(datagrams.len(), 2);
        assert_eq!(datagrams[0].data.len(), 500);
        assert_eq!(records(&datagrams[0].data).len(), 2);
        assert_eq!(records(&datagrams[1].data).len(), 1);
    }
}

#[test]
fn a_record_that_is_too_large_is_alone() {
    let mut keys = keys();
    let mut writer = RecordWriter::new(&mut keys, 50);
    for len in [1, 100, 1] {
        writer
            .write_record(2, ContentType::ApplicationData, &vec![1; len])
            .unwrap();
    }
    let sizes: Vec<usize> = writer
        .finish()
        .iter()
        .map(|datagram| datagram.data.len())
        .collect();
    assert_eq!(sizes, [23, 122, 23]);
}

#[test]
fn the_room_is_that_of_a_record() {
    let mut keys = keys();
    let writer = RecordWriter::new(&mut keys, 60_000);
    assert_eq!(writer.room(2), MAX_CONTENT_LENGTH);
    let writer = RecordWriter::new(&mut keys, 10);
    assert_eq!(writer.room(2), 0);
    assert!(writer.finish().is_empty());
}

/// The first flight of a server has plaintext and encrypted records in one datagram, and only
/// those of the handshake are marked as such.
#[test]
fn a_flight_goes_into_datagrams_of_the_mtu() {
    const MTU: usize = 300;
    let mut flight = ReliableFlight::new(Duration::from_secs(1), None);
    for (sequence, (epoch, length)) in [(0, 90), (2, 40), (2, 900), (2, 32)].iter().enumerate() {
        flight
            .push(
                *epoch,
                sequence as u16,
                HandshakeType::Certificate,
                vec![0; *length],
            )
            .unwrap();
    }
    let mut keys = keys();
    let mut writer = RecordWriter::new(&mut keys, MTU);
    flight.transmit(Instant::now(), &mut writer).unwrap();
    writer.write_record(2, ContentType::Ack, &[0, 0]).unwrap();
    let datagrams = writer.finish();
    let count = datagrams.len();
    for (index, datagram) in datagrams.into_iter().enumerate() {
        if index + 1 < count {
            assert_eq!(datagram.data.len(), MTU, "datagram {index}");
        }
        assert!(datagram.data.len() <= MTU);
        records(&datagram.data);
        let parts: Vec<bool> = datagram.into_parts().map(|(part, _)| part).collect();
        let expected: &[bool] = if index + 1 < count {
            &[true]
        } else {
            &[true, false]
        };
        assert_eq!(parts, expected);
    }
}
