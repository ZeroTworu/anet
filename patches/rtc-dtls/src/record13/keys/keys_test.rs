use super::*;
use crate::crypto::crypto_error;
use crate::record_layer::record_layer_header::MAX_SEQUENCE_NUMBER;
use std::sync::Arc;

const SUITE: CipherSuite13 = CipherSuite13::AES_128_GCM_SHA256;

struct Pair {
    provider: Arc<dyn crypto::RTCCryptoProvider>,
    sender: TrafficKeys,
    receiver: TrafficKeys,
    now: Instant,
}

impl Pair {
    /// Both in `epoch`.
    fn new(epoch: u64) -> Self {
        let mut pair = Self {
            provider: crypto::default_provider().unwrap(),
            sender: TrafficKeys::new(64),
            receiver: TrafficKeys::new(64),
            now: Instant::now(),
        };
        pair.install(epoch);
        pair
    }

    fn install(&mut self, epoch: u64) {
        let crypto = self.provider.crypto();
        let secret = SecretVec::new(vec![epoch as u8; 32]);
        self.sender
            .install_write(crypto, SUITE, epoch, secret.clone())
            .unwrap();
        self.receiver
            .install_read(crypto, SUITE, epoch, secret)
            .unwrap();
    }

    fn update(&mut self) {
        self.sender.update_write(self.provider.crypto()).unwrap();
        self.receiver.update_read(self.provider.crypto()).unwrap();
    }

    fn seal(&mut self) -> Vec<u8> {
        let epoch = self.sender.write_epoch();
        self.sender
            .seal(epoch, ContentType::Handshake, b"content")
            .unwrap()
            .1
    }

    /// The epoch and sequence number of a record, if it is decrypted.
    fn open(&mut self, record: &[u8]) -> std::result::Result<(u64, u64), OpenError> {
        let first = FirstRecord::parse(record).ok_or(OpenError::Dropped)?;
        self.receiver
            .open(self.now, &first, &mut record.to_vec())
            .map(|opened| (opened.number.epoch, opened.number.sequence_number))
    }
}

#[test]
fn records_are_numbered_from_zero_in_each_epoch() {
    let mut pair = Pair::new(EPOCH_HANDSHAKE);
    for number in 0..3 {
        let record = pair.seal();
        assert_eq!(pair.open(&record), Ok((EPOCH_HANDSHAKE, number)));
    }
    pair.install(EPOCH_APPLICATION);
    let record = pair.seal();
    assert_eq!(pair.open(&record), Ok((EPOCH_APPLICATION, 0)));
    pair.update();
    let record = pair.seal();
    assert_eq!(pair.open(&record), Ok((EPOCH_APPLICATION + 1, 0)));
}

#[test]
fn a_record_gives_its_type_and_content() {
    let mut pair = Pair::new(EPOCH_APPLICATION);
    let (number, mut record) = pair
        .sender
        .seal(EPOCH_APPLICATION, ContentType::ApplicationData, b"data")
        .unwrap();
    // More of the datagram comes after it.
    record.extend([1, 2, 3]);
    let first = FirstRecord::parse(&record).unwrap();
    let opened = pair.receiver.open(pair.now, &first, &mut record).unwrap();
    assert_eq!(
        opened,
        Opened {
            number,
            content_type: ContentType::ApplicationData,
            content: b"data",
        }
    );
}

#[test]
fn plaintext_records_are_epoch_0() {
    let mut keys = TrafficKeys::new(64);
    for sequence_number in 0..3 {
        let (number, record) = keys
            .seal(EPOCH_PLAINTEXT, ContentType::Handshake, &[7; 20])
            .unwrap();
        assert_eq!(
            number,
            RecordNumber {
                epoch: 0,
                sequence_number
            }
        );
        let first = FirstRecord::parse(&record).unwrap();
        assert_eq!((first.header_len, first.body_len), (13, 20));
        assert_eq!(record[13..], [7; 20]);
    }
    keys.next_plaintext_number = MAX_SEQUENCE_NUMBER;
    let mut seal = || keys.seal(EPOCH_PLAINTEXT, ContentType::Alert, &[2, 40]);
    assert!(seal().is_ok());
    assert!(matches!(seal(), Err(Error::ErrSequenceNumberOverflow)));
}

#[test]
fn a_repeated_record_is_dropped() {
    let mut pair = Pair::new(EPOCH_APPLICATION);
    let records: Vec<Vec<u8>> = (0..100).map(|_| pair.seal()).collect();
    assert_eq!(pair.open(&records[1]), Ok((3, 1)));
    assert_eq!(pair.open(&records[1]), Err(OpenError::Dropped));
    // An earlier one that is late is fine, as long as the window reaches back to it.
    assert_eq!(pair.open(&records[0]), Ok((3, 0)));
    assert_eq!(pair.open(&records[0]), Err(OpenError::Dropped));
    assert_eq!(pair.open(&records[99]), Ok((3, 99)));
    assert_eq!(pair.open(&records[36]), Ok((3, 36)));
    assert_eq!(pair.open(&records[35]), Err(OpenError::Dropped));
    // None of them counts as forged.
    assert_eq!(pair.receiver.read[0].failed, 0);
}

#[test]
fn a_forged_record_changes_nothing_but_the_count() {
    let mut pair = Pair::new(EPOCH_APPLICATION);
    let record = pair.seal();
    let mut forged = record.clone();
    *forged.last_mut().unwrap() ^= 1;
    for failed in 1..5 {
        assert_eq!(pair.open(&forged), Err(OpenError::Dropped));
        assert_eq!(pair.receiver.read[0].failed, failed);
        assert_eq!(pair.receiver.read[0].highest, None);
    }
    assert_eq!(pair.open(&record), Ok((3, 0)));
}

#[test]
fn a_record_of_a_wrong_length_is_dropped() {
    let mut pair = Pair::new(EPOCH_APPLICATION);
    for len in 0..16 {
        let mut record = vec![0b0010_1111, 0, 0, 0, len];
        record.resize(5 + usize::from(len), 0);
        assert_eq!(pair.open(&record), Err(OpenError::Dropped), "{len}");
    }
    let len = 16384 + 257;
    let mut record = vec![0b0010_1111, 0, 0];
    record.extend((len as u16).to_be_bytes());
    record.resize(5 + len, 0);
    assert_eq!(pair.open(&record), Err(OpenError::Dropped));
    // Nothing was decrypted.
    assert_eq!(pair.receiver.read[0].failed, 0);
}

#[test]
fn a_record_of_an_unknown_epoch_has_no_keys() {
    let mut pair = Pair::new(EPOCH_HANDSHAKE);
    let crypto = pair.provider.crypto();
    let secret = SecretVec::new(vec![3; 32]);
    pair.sender
        .install_write(crypto, SUITE, 3, secret.clone())
        .unwrap();
    let early = pair.seal();
    assert_eq!(pair.open(&early), Err(OpenError::NoKeys));
    // It can be decrypted later.
    pair.receiver
        .install_read(pair.provider.crypto(), SUITE, 3, secret)
        .unwrap();
    assert_eq!(pair.open(&early), Ok((3, 0)));
}

#[test]
fn old_records_are_sent_again_with_their_keys() {
    let mut pair = Pair::new(EPOCH_HANDSHAKE);
    pair.install(EPOCH_APPLICATION);
    let (number, record) = pair
        .sender
        .seal(EPOCH_HANDSHAKE, ContentType::Handshake, b"again")
        .unwrap();
    assert_eq!(number.epoch, EPOCH_HANDSHAKE);
    assert_eq!(pair.open(&record), Ok((EPOCH_HANDSHAKE, 0)));

    pair.sender.drop_write(EPOCH_HANDSHAKE);
    assert!(
        pair.sender
            .seal(EPOCH_HANDSHAKE, ContentType::Handshake, b"again")
            .is_err()
    );
    let (_, record) = pair
        .sender
        .seal(EPOCH_APPLICATION, ContentType::Ack, &[0, 0])
        .unwrap();
    pair.receiver.drop_read(EPOCH_HANDSHAKE);
    assert_eq!(pair.open(&record), Ok((EPOCH_APPLICATION, 0)));
    assert_eq!(pair.receiver.read.len(), 1);
}

#[test]
fn application_data_needs_application_keys() {
    let mut pair = Pair::new(EPOCH_HANDSHAKE);
    let (_, record) = pair
        .sender
        .seal(EPOCH_HANDSHAKE, ContentType::ApplicationData, b"early")
        .unwrap();
    let Err(OpenError::Protocol(error)) = pair.open(&record) else {
        panic!("accepted");
    };
    assert_eq!(error.description, AlertDescription::UnexpectedMessage);
}

#[test]
fn old_read_keys_are_dropped_after_the_new_ones_are_used() {
    let mut pair = Pair::new(EPOCH_APPLICATION);
    let late = [pair.seal(), pair.seal()];
    // The peer has not switched yet, so there is no hurry.
    pair.update();
    assert_eq!(pair.receiver.poll_timeout(), None);

    let new = pair.seal();
    assert_eq!(pair.open(&new), Ok((4, 0)));
    let deadline = pair.now + MAX_SEGMENT_LIFETIME;
    assert_eq!(pair.receiver.poll_timeout(), Some(deadline));
    pair.now = deadline - Duration::from_millis(1);
    let new = pair.seal();
    assert_eq!(pair.open(&new), Ok((4, 1)));
    assert_eq!(pair.receiver.poll_timeout(), Some(deadline));
    assert_eq!(pair.open(&late[0]), Ok((3, 0)));

    // Also when nobody called handle_timeout.
    pair.now = deadline;
    assert_eq!(pair.open(&late[1]), Err(OpenError::NoKeys));
    assert_eq!(pair.receiver.poll_timeout(), None);
}

#[test]
fn read_keys_can_have_a_deadline() {
    let mut pair = Pair::new(EPOCH_HANDSHAKE);
    pair.install(EPOCH_APPLICATION);
    let deadline = pair.now + 2 * MAX_SEGMENT_LIFETIME;
    pair.receiver.expire_read(EPOCH_HANDSHAKE, deadline);
    // Application data does not bring it forward.
    let record = pair.seal();
    assert_eq!(pair.open(&record), Ok((EPOCH_APPLICATION, 0)));
    assert_eq!(pair.receiver.poll_timeout(), Some(deadline));
    pair.receiver.handle_timeout(deadline);
    assert_eq!(pair.receiver.read.len(), 1);
    assert_eq!(pair.receiver.read_epoch(), EPOCH_APPLICATION);
}

#[test]
fn epochs_that_look_the_same_are_not_kept_together() {
    let mut pair = Pair::new(EPOCH_HANDSHAKE);
    pair.install(EPOCH_APPLICATION);
    let old = pair.seal();
    for epoch in 4..12 {
        pair.update();
        let mut bits: Vec<u64> = pair
            .receiver
            .read
            .iter()
            .map(|read| read.keys.epoch % 4)
            .collect();
        bits.sort_unstable();
        bits.dedup();
        assert_eq!(bits.len(), pair.receiver.read.len());
        assert!(pair.receiver.read.len() <= 3);
        assert_eq!(pair.receiver.read_epoch(), epoch);
        let record = pair.seal();
        assert_eq!(pair.open(&record), Ok((epoch, 0)));
    }
    // Epoch 3 ends in the same bits as epoch 11.
    assert_eq!(pair.open(&old), Err(OpenError::Dropped));
}

#[test]
fn an_update_drops_the_older_write_keys() {
    let mut pair = Pair::new(EPOCH_HANDSHAKE);
    pair.install(EPOCH_APPLICATION);
    pair.update();
    assert_eq!(pair.sender.write.len(), 1);
    assert_eq!(pair.sender.write_epoch(), 4);
}

#[test]
fn write_epochs_end_at_48_bits() {
    let mut pair = Pair::new(EPOCH_APPLICATION);
    let crypto = pair.provider.crypto();
    pair.sender.write[0].keys.epoch = MAX_WRITE_EPOCH - 1;
    assert!(pair.sender.can_update_write());
    pair.sender.update_write(crypto).unwrap();
    assert!(!pair.sender.can_update_write());
    assert!(pair.sender.update_write(crypto).is_err());
    // A receiver does not enforce that (RFC 9147 section 8).
    pair.receiver.read[0].keys.epoch = MAX_WRITE_EPOCH;
    pair.receiver.update_read(crypto).unwrap();
    pair.receiver.read.last_mut().unwrap().keys.epoch = u64::MAX;
    assert!(pair.receiver.update_read(crypto).is_err());
}

#[test]
fn a_key_encrypts_a_limited_number_of_records() {
    let mut pair = Pair::new(EPOCH_APPLICATION);
    pair.sender.write[0].sealed = KEY_UPDATE_AFTER_SEALED - 1;
    assert!(!pair.sender.is_write_update_due());
    pair.seal();
    assert!(pair.sender.is_write_update_due());

    pair.sender.write[0].sealed = SUITE.max_sealed - 1;
    pair.seal();
    assert!(
        pair.sender
            .seal(EPOCH_APPLICATION, ContentType::ApplicationData, &[])
            .is_err()
    );
    pair.update();
    assert!(!pair.sender.is_write_update_due());
    pair.seal();
}

#[test]
fn chacha20_has_no_limit_before_the_sequence_number_ends() {
    let provider = crypto::default_provider().map_err(crypto_error).unwrap();
    let mut keys = TrafficKeys::new(64);
    keys.install_write(
        provider.crypto(),
        CipherSuite13::CHACHA20_POLY1305_SHA256,
        3,
        SecretVec::new(vec![1; 32]),
    )
    .unwrap();
    keys.write[0].sealed = 1 << 60;
    keys.write[0].next_sequence_number = Some(u64::MAX);
    assert!(!keys.is_write_update_due());
    let (number, _) = keys.seal(3, ContentType::Alert, &[1, 0]).unwrap();
    assert_eq!(number.sequence_number, u64::MAX);
    assert!(matches!(
        keys.seal(3, ContentType::Alert, &[1, 0]),
        Err(Error::ErrSequenceNumberOverflow)
    ));
}

#[test]
fn the_highest_sequence_number_can_be_read() {
    let mut pair = Pair::new(EPOCH_APPLICATION);
    pair.sender.write[0].next_sequence_number = Some(u64::MAX - 1);
    pair.receiver.read[0].highest = Some(u64::MAX - 2);
    let records = [pair.seal(), pair.seal()];
    assert_eq!(pair.open(&records[1]), Ok((3, u64::MAX)));
    assert_eq!(pair.open(&records[0]), Ok((3, u64::MAX - 1)));
    assert_eq!(pair.open(&records[1]), Err(OpenError::Dropped));
}

#[test]
fn too_many_forged_records_end_the_connection() {
    let mut pair = Pair::new(EPOCH_APPLICATION);
    let mut forged = pair.seal();
    *forged.last_mut().unwrap() ^= 1;
    pair.receiver.read[0].failed = KEY_UPDATE_AFTER_FAILED - 1;
    assert!(!pair.receiver.is_read_update_due());
    assert_eq!(pair.open(&forged), Err(OpenError::Dropped));
    assert!(pair.receiver.is_read_update_due());

    pair.receiver.read[0].failed = MAX_FAILED - 1;
    assert_eq!(pair.open(&forged), Err(OpenError::TooManyFailures));

    // With newer keys, only those of the old epoch are given up.
    pair.receiver.read[0].failed = MAX_FAILED - 1;
    pair.update();
    assert!(!pair.receiver.is_read_update_due());
    assert_eq!(pair.open(&forged), Err(OpenError::Dropped));
    assert_eq!(pair.open(&forged), Err(OpenError::NoKeys));
    let record = pair.seal();
    assert_eq!(pair.open(&record), Ok((4, 0)));
}
