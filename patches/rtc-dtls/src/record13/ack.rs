//! The content of an ACK record (RFC 9147 section 7).

#[cfg(test)]
mod ack_test;

use super::RecordNumber;
use crate::alert::{AlertDescription, ProtocolError, ProtocolResult};

/// Length of the list's own length.
const LIST_HEADER_SIZE: usize = 2;
const RECORD_NUMBER_SIZE: usize = 16;

/// How many record numbers fit an ACK with `content_len` bytes of content.
pub(crate) fn capacity(content_len: usize) -> usize {
    content_len
        .min(LIST_HEADER_SIZE + usize::from(u16::MAX))
        .saturating_sub(LIST_HEADER_SIZE)
        / RECORD_NUMBER_SIZE
}

/// The content of an ACK for `numbers`, which are in increasing order. It may be empty. Those past
/// the 4095 that a list can hold are left out.
pub(crate) fn encode(numbers: &[RecordNumber]) -> Vec<u8> {
    let numbers = &numbers[..numbers.len().min(capacity(usize::MAX))];
    let len = numbers.len() * RECORD_NUMBER_SIZE;
    let mut content = Vec::with_capacity(LIST_HEADER_SIZE + len);
    content.extend((len as u16).to_be_bytes());
    for number in numbers {
        content.extend(number.epoch.to_be_bytes());
        content.extend(number.sequence_number.to_be_bytes());
    }
    content
}

/// The record numbers in an ACK. Their order is not checked, as it makes no difference.
///
/// # Errors
///
/// Fails with `decode_error` if the content is malformed.
pub(crate) fn decode(content: &[u8]) -> ProtocolResult<Vec<RecordNumber>> {
    let malformed = ProtocolError::new(AlertDescription::DecodeError, "malformed ACK");
    let Some((len, list)) = content.split_first_chunk::<LIST_HEADER_SIZE>() else {
        return Err(malformed);
    };
    if usize::from(u16::from_be_bytes(*len)) != list.len()
        || !list.len().is_multiple_of(RECORD_NUMBER_SIZE)
    {
        return Err(malformed);
    }
    let number = |bytes: &[u8]| {
        bytes
            .iter()
            .fold(0, |number, byte| (number << 8) | u64::from(*byte))
    };
    Ok(list
        .chunks_exact(RECORD_NUMBER_SIZE)
        .map(|entry| RecordNumber {
            epoch: number(&entry[..8]),
            sequence_number: number(&entry[8..]),
        })
        .collect())
}
