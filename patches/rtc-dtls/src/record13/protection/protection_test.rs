use super::*;
use crate::handshake13::rfc8448::{bytes, simple};
use crate::record13::header::{FirstRecord, RecordHeader};

const SUITES: [CipherSuite13; 3] = [
    CipherSuite13::AES_128_GCM_SHA256,
    CipherSuite13::AES_256_GCM_SHA384,
    CipherSuite13::CHACHA20_POLY1305_SHA256,
];

/// Keys from a traffic secret of 0, 1, 2 and so on.
fn keys(suite: CipherSuite13, epoch: u64) -> EpochKeys {
    let provider = crypto::default_provider().unwrap();
    let len = if suite == CipherSuite13::AES_256_GCM_SHA384 {
        48
    } else {
        32
    };
    let secret = SecretVec::new((0..len).collect());
    EpochKeys::new(provider.crypto(), suite, epoch, &secret).unwrap()
}

fn open(keys: &mut EpochKeys, highest: Option<u64>, record: &[u8]) -> Option<(u64, Vec<u8>)> {
    let first = FirstRecord::parse(record)?;
    let RecordHeader::Ciphertext(header) = first.header else {
        return None;
    };
    keys.open(header, first.header_len, highest, &mut record.to_vec())
        .map(|(number, inner)| (number, inner.to_vec()))
}

/// Records made with OpenSSL's AES and with ChaCha20-Poly1305, GCM and HKDF written in Python:
/// "hello" as application data in epoch 3 with the number 0x12345.
#[test]
fn records_match_those_of_another_implementation() {
    for (suite, record) in SUITES.into_iter().zip([
        "2f40e40016819e4510d92324badbe2d7ba7fda4af7b08bd6f599fe",
        "2f475800160d165eacc3a2cdfcdf260a539b577dd4e8e472a9154c",
        "2f337f0016c6e7a12873fd465b1d20a3de910dc1ac067b13b18e27",
    ]) {
        let mut keys = keys(suite, 3);
        let sealed = keys
            .seal(0x12345, ContentType::ApplicationData, b"hello")
            .unwrap();
        assert_eq!(sealed, bytes(record), "{:?}", suite.id);
        assert_eq!(
            open(&mut keys, Some(0x12340), &sealed),
            Some((0x12345, b"hello\x17".to_vec()))
        );
    }
}

/// The key and IV of RFC 8448 section 3 show that the labels are right.
#[test]
fn keys_are_those_of_rfc_8448() -> Result<()> {
    let provider = crypto::default_provider().map_err(crypto_error)?;
    let crypto = provider.crypto();
    let suite = CipherSuite13 {
        kdf: crate::handshake13::key_schedule::Kdf::TLS13_SHA256,
        ..CipherSuite13::AES_128_GCM_SHA256
    };
    let secret = SecretVec::new(bytes(simple::SERVER_HANDSHAKE_TRAFFIC_SECRET));
    let mut keys = EpochKeys::new(crypto, suite, 2, &secret)?;
    assert_eq!(keys.iv.to_vec(), bytes(simple::SERVER_HANDSHAKE_IV));

    let mut data = *b"some data";
    let mut tag = [0; TAG_SIZE];
    keys.aead
        .seal_in_place(&keys.iv, &[], &mut data, &mut tag)
        .map_err(crypto_error)?;
    crypto
        .new_aead(suite.aead, &bytes(simple::SERVER_HANDSHAKE_KEY))
        .and_then(|mut aead| aead.open_in_place(&keys.iv, &[], &mut data, &tag))
        .map_err(crypto_error)?;
    assert_eq!(&data, b"some data");
    Ok(())
}

#[test]
fn the_sizes_are_those_that_are_planned_with() {
    let mut keys = keys(CipherSuite13::AES_128_GCM_SHA256, 2);
    for len in [0, 1, 1000, MAX_CONTENT_LENGTH] {
        let content = vec![1; len];
        let record = keys.seal(0, ContentType::Handshake, &content).unwrap();
        assert_eq!(record.len(), CIPHERTEXT_OVERHEAD + len);
        assert!(is_valid_ciphertext_len(record.len() - UNIFIED_HEADER_SIZE));
    }
    assert!(matches!(
        keys.seal(0, ContentType::Handshake, &vec![0; MAX_CONTENT_LENGTH + 1]),
        Err(Error::ErrPacketTooBig)
    ));
}

#[test]
fn a_change_of_any_bit_is_noticed() {
    for suite in SUITES {
        let mut keys = keys(suite, 3);
        let record = keys.seal(300, ContentType::Alert, &[1, 0]).unwrap();
        for bit in 0..record.len() * 8 {
            let mut damaged = record.clone();
            damaged[bit / 8] ^= 1 << (bit % 8);
            assert_eq!(open(&mut keys, Some(299), &damaged), None, "bit {bit}");
        }
        assert!(open(&mut keys, Some(299), &record).is_some());
    }
}

#[test]
fn a_number_out_of_reach_is_not_decrypted() {
    let mut keys = keys(CipherSuite13::AES_128_GCM_SHA256, 3);
    let record = keys
        .seal(0x1_0000, ContentType::ApplicationData, b"x")
        .unwrap();
    assert!(open(&mut keys, None, &record).is_none());
    assert!(open(&mut keys, Some(0x8000), &record).is_some());
}

/// A peer may send a short number, leave out the length, or both.
#[test]
fn the_short_headers_are_decrypted() -> Result<()> {
    for suite in SUITES {
        let mut keys = keys(suite, 3);
        for (first, has_length) in [(0b0010_0011, false), (0b0010_0111, true)] {
            let mut body = b"short\x17".to_vec();
            let mut header = vec![first, 0x34];
            if has_length {
                header.extend((body.len() as u16 + 16).to_be_bytes());
            }
            let mut tag = [0; TAG_SIZE];
            keys.aead
                .seal_in_place(
                    &record_nonce(&keys.iv, 0x1234),
                    &header,
                    &mut body,
                    &mut tag,
                )
                .map_err(crypto_error)?;
            body.extend(tag);
            let mut sample = [0; SAMPLE_SIZE];
            sample.copy_from_slice(&body[..SAMPLE_SIZE]);
            keys.mask
                .apply(&sample, &mut header[1..2])
                .map_err(crypto_error)?;
            header.extend(body);
            assert_eq!(
                open(&mut keys, Some(0x1230), &header),
                Some((0x1234, b"short\x17".to_vec()))
            );
        }
    }
    Ok(())
}

#[test]
fn padding_is_removed() {
    assert_eq!(
        split_inner_plaintext(&[1, 0, 2, 0, 23]),
        Ok((ContentType::ApplicationData, &[1, 0, 2, 0][..]))
    );
    assert_eq!(
        split_inner_plaintext(&[1, 22, 0, 0, 0]),
        Ok((ContentType::Handshake, &[1][..]))
    );
    // Application data may be empty. An ACK as well, as far as the record goes.
    for content_type in [ContentType::ApplicationData, ContentType::Ack] {
        assert_eq!(
            split_inner_plaintext(&[content_type as u8, 0]),
            Ok((content_type, &[][..]))
        );
    }
}

#[test]
fn a_wrong_inner_plaintext_ends_the_connection() {
    use AlertDescription::{RecordOverflow, UnexpectedMessage};

    let mut longest = vec![1; MAX_CONTENT_LENGTH + 1];
    longest[MAX_CONTENT_LENGTH] = 23;
    assert!(split_inner_plaintext(&longest).is_ok());
    longest.push(0);
    for (inner, alert) in [
        (&[][..], UnexpectedMessage),
        (&[0, 0, 0], UnexpectedMessage),
        (&[21], UnexpectedMessage),
        (&[22, 0], UnexpectedMessage),
        // ChangeCipherSpec, Heartbeat, and return routability check (RFC 9853).
        (&[1, 20], UnexpectedMessage),
        (&[1, 24], UnexpectedMessage),
        (&[1, 27], UnexpectedMessage),
        (&longest, RecordOverflow),
    ] {
        assert_eq!(split_inner_plaintext(inner).unwrap_err().description, alert);
    }
}
