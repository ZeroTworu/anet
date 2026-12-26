//! Record headers: which record a datagram starts with, and where its content is.

#[cfg(test)]
mod header_test;

use crate::content::ContentType;
use crate::record_layer::record_layer_header::{
    DTLS1_2MAJOR, DTLS1_2MINOR, MAX_SEQUENCE_NUMBER, RECORD_LAYER_HEADER_SIZE,
};
use shared::error::{Error, Result};

/// Length of the unified headers we send: always with 16 bits of sequence number and a length.
pub(crate) const UNIFIED_HEADER_SIZE: usize = 5;

// The first byte of a unified header: 0 0 1 C S L E E.
const FIXED_BITS_MASK: u8 = 0b1110_0000;
const FIXED_BITS: u8 = 0b0010_0000;
const CONNECTION_ID_BIT: u8 = 0b0001_0000;
const SEQUENCE_NUMBER_BIT: u8 = 0b0000_1000;
const LENGTH_BIT: u8 = 0b0000_0100;
const EPOCH_BITS: u8 = 0b0000_0011;

/// The header of a DTLSPlaintext record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct PlaintextHeader {
    /// Alert, handshake or ACK.
    pub(crate) content_type: ContentType,
    /// Has to be 0. A record of DTLS 1.2 may have another one.
    pub(crate) epoch: u16,
    pub(crate) sequence_number: u64,
}

/// The unified header of a DTLSCiphertext record, as it is on the wire.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct UnifiedHeader {
    /// The low two bits of the epoch.
    pub(crate) epoch_bits: u8,
    /// Length of the sequence number, 1 or 2 bytes. It comes after the first byte.
    pub(crate) sequence_number_len: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RecordHeader {
    Plaintext(PlaintextHeader),
    Ciphertext(UnifiedHeader),
}

/// The first record of a datagram.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct FirstRecord {
    pub(crate) header: RecordHeader,
    pub(crate) header_len: usize,
    /// Length of what comes after the header.
    pub(crate) body_len: usize,
}

impl FirstRecord {
    /// Reads the header at the start of `datagram`, chosen by the first byte (RFC 9147 section
    /// 4.1).
    ///
    /// Gives `None` if there is no telling where the record ends. The rest of the datagram is of
    /// no use then.
    pub(crate) fn parse(datagram: &[u8]) -> Option<Self> {
        match *datagram.first()? {
            21 | 22 | 26 => Self::parse_plaintext(datagram),
            first if first & FIXED_BITS_MASK == FIXED_BITS => {
                Self::parse_ciphertext(first, datagram)
            }
            _ => None,
        }
    }

    fn parse_plaintext(datagram: &[u8]) -> Option<Self> {
        // The version is ignored for all purposes (RFC 9147 section 4).
        let [
            content_type,
            _,
            _,
            epoch_0,
            epoch_1,
            sequence_number @ ..,
            len_0,
            len_1,
        ] = *datagram.first_chunk::<RECORD_LAYER_HEADER_SIZE>()?;
        let sequence_number: [u8; 6] = sequence_number;
        let mut number = [0; 8];
        number[2..].copy_from_slice(&sequence_number);
        Self {
            header: RecordHeader::Plaintext(PlaintextHeader {
                content_type: content_type.into(),
                epoch: u16::from_be_bytes([epoch_0, epoch_1]),
                sequence_number: u64::from_be_bytes(number),
            }),
            header_len: RECORD_LAYER_HEADER_SIZE,
            body_len: usize::from(u16::from_be_bytes([len_0, len_1])),
        }
        .within(datagram)
    }

    fn parse_ciphertext(first: u8, datagram: &[u8]) -> Option<Self> {
        // We never negotiate a connection ID, so its length is unknown.
        if first & CONNECTION_ID_BIT != 0 {
            return None;
        }
        let sequence_number_len = if first & SEQUENCE_NUMBER_BIT != 0 {
            2
        } else {
            1
        };
        let mut header_len = 1 + sequence_number_len;
        let body_len = if first & LENGTH_BIT != 0 {
            let len = datagram.get(header_len..header_len + 2)?;
            header_len += 2;
            usize::from(u16::from_be_bytes([len[0], len[1]]))
        } else {
            datagram.len().checked_sub(header_len)?
        };
        Self {
            header: RecordHeader::Ciphertext(UnifiedHeader {
                epoch_bits: first & EPOCH_BITS,
                sequence_number_len,
            }),
            header_len,
            body_len,
        }
        .within(datagram)
    }

    fn within(self, datagram: &[u8]) -> Option<Self> {
        (self.len() <= datagram.len()).then_some(self)
    }

    /// Length of the whole record.
    pub(crate) fn len(&self) -> usize {
        self.header_len + self.body_len
    }
}

/// The header of a DTLSPlaintext record in epoch 0.
///
/// # Errors
///
/// Fails if the sequence number is over 48 bits (RFC 9147 section 4) or the content is too long.
pub(crate) fn plaintext_header(
    content_type: ContentType,
    sequence_number: u64,
    content_len: usize,
) -> Result<[u8; RECORD_LAYER_HEADER_SIZE]> {
    if sequence_number > MAX_SEQUENCE_NUMBER {
        return Err(Error::ErrSequenceNumberOverflow);
    }
    let content_len = u16::try_from(content_len).map_err(|_| Error::ErrLengthMismatch)?;
    let mut header = [0; RECORD_LAYER_HEADER_SIZE];
    // The sequence number is written with the epoch in front of it, which is 0.
    header[3..11].copy_from_slice(&sequence_number.to_be_bytes());
    header[0] = content_type as u8;
    header[1] = DTLS1_2MAJOR;
    header[2] = DTLS1_2MINOR;
    header[11..].copy_from_slice(&content_len.to_be_bytes());
    Ok(header)
}

/// The unified header of a record we send, before the sequence number is encrypted.
///
/// # Errors
///
/// Fails if the body is too long.
pub(crate) fn unified_header(
    epoch: u64,
    sequence_number: u64,
    body_len: usize,
) -> Result<[u8; UNIFIED_HEADER_SIZE]> {
    let body_len = u16::try_from(body_len).map_err(|_| Error::ErrLengthMismatch)?;
    let [.., epoch] = epoch.to_be_bytes();
    let [.., number_0, number_1] = sequence_number.to_be_bytes();
    let [len_0, len_1] = body_len.to_be_bytes();
    Ok([
        FIXED_BITS | SEQUENCE_NUMBER_BIT | LENGTH_BIT | (epoch & EPOCH_BITS),
        number_0,
        number_1,
        len_0,
        len_1,
    ])
}

/// Whether `epoch` ends in the bits of a unified header.
pub(crate) fn epoch_matches(epoch: u64, epoch_bits: u8) -> bool {
    epoch & u64::from(EPOCH_BITS) == u64::from(epoch_bits)
}

/// The full sequence number of a record: of those that end in what is on the wire, the one closest
/// to `highest` plus one (RFC 9147 section 4.2.2).
///
/// `highest` is the highest number of the epoch that was decrypted so far. `wire` holds 1 or 2
/// bytes. If two are equally close, the higher one is taken: a gap is more likely than a record
/// that late.
pub(crate) fn full_sequence_number(highest: Option<u64>, wire: &[u8]) -> u64 {
    let window = 1u64 << (8 * wire.len());
    let low = wire
        .iter()
        .fold(0, |low, byte| (low << 8) | u64::from(*byte));
    let expected = highest.map_or(0, |highest| highest.saturating_add(1));
    let same_window = (expected & !(window - 1)) | low;
    [
        same_window.checked_add(window),
        Some(same_window),
        same_window.checked_sub(window),
    ]
    .into_iter()
    .flatten()
    .min_by_key(|candidate| candidate.abs_diff(expected))
    .unwrap_or(same_window)
}
