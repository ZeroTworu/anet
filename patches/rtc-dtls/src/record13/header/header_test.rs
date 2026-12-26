use super::*;

fn plaintext(first: u8, len: u16, body: usize) -> Vec<u8> {
    let mut record = vec![first, 0xfe, 0xfd, 0, 0, 0, 0, 0, 0, 1, 2];
    record.extend(len.to_be_bytes());
    record.resize(RECORD_LAYER_HEADER_SIZE + body, 0);
    record
}

#[test]
fn the_first_byte_decides_the_kind_of_record() {
    for first in 0..=u8::MAX {
        let mut datagram = plaintext(first, 20, 20);
        datagram.resize(64, 0);
        let kind = FirstRecord::parse(&datagram).map(|record| record.header);
        match first {
            21 | 22 | 26 => assert!(matches!(kind, Some(RecordHeader::Plaintext(_))), "{first}"),
            // With a length, `datagram` is too short: its bytes are 0xfd and 0 or 0 and 0.
            32..=47 => assert!(
                matches!(kind, Some(RecordHeader::Ciphertext(_)) | None),
                "{first}"
            ),
            // 48 to 63 have a connection ID.
            _ => assert_eq!(kind, None, "{first}"),
        }
    }
}

#[test]
fn plaintext_header_is_read_back() -> Result<()> {
    let mut datagram = plaintext_header(ContentType::Handshake, 0x0102_0304_0506, 3)?.to_vec();
    assert_eq!(
        datagram,
        [22, 0xfe, 0xfd, 0, 0, 1, 2, 3, 4, 5, 6, 0, 3],
        "RFC 9147 section 4"
    );
    datagram.extend([7, 8, 9, 22]);

    let record = FirstRecord::parse(&datagram).unwrap();
    assert_eq!(
        record.header,
        RecordHeader::Plaintext(PlaintextHeader {
            content_type: ContentType::Handshake,
            epoch: 0,
            sequence_number: 0x0102_0304_0506,
        })
    );
    assert_eq!(
        (record.header_len, record.body_len, record.len()),
        (13, 3, 16)
    );
    Ok(())
}

#[test]
fn the_version_of_a_plaintext_record_is_ignored() {
    let mut datagram = plaintext(22, 4, 4);
    datagram[1..3].copy_from_slice(&[0x12, 0x34]);
    assert!(FirstRecord::parse(&datagram).is_some());
}

#[test]
fn the_epoch_of_a_plaintext_record_is_kept_apart_from_its_number() {
    let mut datagram = plaintext(22, 4, 4);
    datagram[3..5].copy_from_slice(&[0, 1]);
    let RecordHeader::Plaintext(header) = FirstRecord::parse(&datagram).unwrap().header else {
        panic!("not a plaintext record");
    };
    assert_eq!((header.epoch, header.sequence_number), (1, 0x0102));
}

#[test]
fn plaintext_numbers_end_at_48_bits() {
    assert!(plaintext_header(ContentType::Alert, MAX_SEQUENCE_NUMBER, 2).is_ok());
    assert!(matches!(
        plaintext_header(ContentType::Alert, MAX_SEQUENCE_NUMBER + 1, 2),
        Err(Error::ErrSequenceNumberOverflow)
    ));
}

#[test]
fn unified_header_is_read_back() -> Result<()> {
    let mut datagram = unified_header(6, 0x1_2345, 3)?.to_vec();
    assert_eq!(datagram, [0b0010_1110, 0x23, 0x45, 0, 3]);
    datagram.extend([1, 2, 3, 0xff]);

    let record = FirstRecord::parse(&datagram).unwrap();
    assert_eq!(
        record.header,
        RecordHeader::Ciphertext(UnifiedHeader {
            epoch_bits: 2,
            sequence_number_len: 2,
        })
    );
    assert_eq!((record.header_len, record.body_len), (5, 3));
    Ok(())
}

#[test]
fn short_unified_headers_are_read() {
    // Both short: the record takes the rest of the datagram.
    let record = FirstRecord::parse(&[0b0010_0011, 9, 1, 2, 3]).unwrap();
    assert_eq!(
        record,
        FirstRecord {
            header: RecordHeader::Ciphertext(UnifiedHeader {
                epoch_bits: 3,
                sequence_number_len: 1,
            }),
            header_len: 2,
            body_len: 3,
        }
    );
    // A short number with a length, and a long one without.
    let record = FirstRecord::parse(&[0b0010_0100, 9, 0, 1, 5, 6]).unwrap();
    assert_eq!((record.header_len, record.body_len), (4, 1));
    let record = FirstRecord::parse(&[0b0010_1000, 9, 9, 5, 6]).unwrap();
    assert_eq!((record.header_len, record.body_len), (3, 2));
}

#[test]
fn a_connection_id_is_refused() {
    assert_eq!(FirstRecord::parse(&[0b0011_1100; 64]), None);
}

#[test]
fn a_record_past_the_end_of_the_datagram_is_refused() {
    assert_eq!(FirstRecord::parse(&[]), None);
    let plaintext = plaintext(22, 4, 4);
    let ciphertext = [0b0010_1100, 0, 0, 0, 4, 1, 2, 3, 4];
    for datagram in [plaintext.as_slice(), &ciphertext] {
        assert!(FirstRecord::parse(datagram).is_some());
        for len in 0..datagram.len() {
            assert_eq!(FirstRecord::parse(&datagram[..len]), None, "{len}");
        }
    }
}

#[test]
fn the_first_record_of_an_epoch_has_the_number_on_the_wire() {
    for number in [0, 1, 0x7fff, 0x8000, 0xffff] {
        let wire = (number as u16).to_be_bytes();
        assert_eq!(full_sequence_number(None, &wire), number);
    }
    assert_eq!(full_sequence_number(None, &[0xff]), 0xff);
}

#[test]
fn numbers_are_the_closest_to_the_next_one() {
    // (highest so far, on the wire, full)
    for (highest, wire, full) in [
        (0, 1, 1),
        (0xfffe, 0xffff, 0xffff),
        (0xffff, 0, 0x1_0000),
        (0xfff0, 5, 0x1_0005),
        (0x1_0005, 0xfff0, 0xfff0),
        // As far ahead and as far back as 16 bits can tell. The next number is 0x2_0000.
        (0x1_ffff, 0x7fff, 0x2_7fff),
        (0x1_ffff, 0x8000, 0x2_8000),
        (0x1_ffff, 0x8001, 0x1_8001),
        // There is no number below 0.
        (0, 0xffff, 0xffff),
        // Nor above 64 bits.
        (u64::MAX - 1, 0xffff, u64::MAX),
        (u64::MAX, 0xfffe, u64::MAX - 1),
        (u64::MAX, 0, u64::MAX - 0xffff),
    ] {
        assert_eq!(
            full_sequence_number(Some(highest), &(wire as u16).to_be_bytes()),
            full,
            "{wire:#x} after {highest:#x}"
        );
    }
    assert_eq!(full_sequence_number(Some(0x1ff), &[0x10]), 0x210);
    assert_eq!(full_sequence_number(Some(0x200), &[0xf0]), 0x1f0);
}

#[test]
fn every_near_number_is_found() {
    for highest in [0u64, 300, 0xffff, 0x1_0000, 0x12_3456_789a] {
        let next = highest + 1;
        for number in next.saturating_sub(0x7fff)..=next + 0x8000 {
            let wire = (number as u16).to_be_bytes();
            assert_eq!(full_sequence_number(Some(highest), &wire), number);
        }
        for number in next.saturating_sub(0x7f)..=next + 0x80 {
            let wire = [number as u8];
            assert_eq!(full_sequence_number(Some(highest), &wire), number);
        }
    }
}

#[test]
fn epochs_match_by_their_low_two_bits() {
    assert!(epoch_matches(2, 2) && epoch_matches(6, 2) && epoch_matches(3, 3));
    assert!(!epoch_matches(3, 2) && !epoch_matches(4, 3));
}
