//! The record layer of DTLS 1.3 (RFC 9147 section 4).

pub(crate) mod ack;
pub(crate) mod cipher_suite;
pub(crate) mod header;
pub(crate) mod keys;
pub(crate) mod protection;
pub(crate) mod writer;

/// Most bytes of content in a record (RFC 9846 section 5.1).
pub(crate) const MAX_CONTENT_LENGTH: usize = 1 << 14;

/// Identifies a record of one direction (RFC 9147 section 4). The order is that of an ACK.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) struct RecordNumber {
    pub(crate) epoch: u64,
    pub(crate) sequence_number: u64,
}
