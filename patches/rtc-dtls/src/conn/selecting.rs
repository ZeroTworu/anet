//! A server that allows both versions, until the ClientHello tells which one it is.

use super::Undecided;
use crate::config::{DtlsVersion, HandshakeConfig};
use crate::content::ContentType;
use crate::fragment_buffer::{FragmentBuffer, ReassembledMessage};
use crate::handshake::HandshakeType;
use crate::handshake13::message::ClientHello;
use crate::handshake13::server::offered_versions;
use crate::handshake13::{VERSION_DTLS12, VERSION_DTLS13};
use crate::record13::header::{FirstRecord, RecordHeader};
use crate::state::State;
use std::sync::Arc;

/// It only reads. The connection of the right version reads everything again, so it starts as if
/// the version had been known from the beginning.
pub(crate) struct Selecting {
    pub(crate) config: Arc<HandshakeConfig>,
    /// That of a connection where nothing has happened yet.
    pub(crate) state: State,
    fragments: FragmentBuffer,
    /// The parts of the ClientHello, which can be longer than one datagram.
    pub(super) undecided: Undecided,
    /// Application data that was written before.
    pub(crate) early_writes: Vec<Vec<u8>>,
}

impl Selecting {
    pub(crate) fn new(config: Arc<HandshakeConfig>) -> Self {
        Self {
            state: State::new(config.provider().clone(), false),
            config,
            fragments: FragmentBuffer::with_window(),
            undecided: Undecided::default(),
            early_writes: vec![],
        }
    }

    /// Reads a datagram, and gives the version once it is known.
    pub(crate) fn read(&mut self, datagram: &[u8]) -> Option<DtlsVersion> {
        let mut rest = datagram;
        while let Some(first) = FirstRecord::parse(rest) {
            let (record, next) = rest.split_at(first.len());
            rest = next;
            let RecordHeader::Plaintext(header) = &first.header else {
                continue;
            };
            match header.content_type {
                ContentType::Handshake if header.epoch == 0 => {
                    let content = &record[first.header_len..];
                    let Ok(stored) = self.fragments.push_content(0, content) else {
                        continue;
                    };
                    if stored.is_new && stored.last_message_sequence == 0 {
                        self.undecided.push(record);
                    }
                    if let Some(message) = self.fragments.pop_message() {
                        return Some(select(&message));
                    }
                }
                // It ends either version in the same way.
                ContentType::Alert if header.epoch == 0 => return Some(DtlsVersion::V1_3),
                _ => {}
            }
        }
        None
    }
}

/// The version for the first message of a client: the highest that both sides allow (RFC 9846
/// section 4.3.1). If there is none, or the message is wrong, DTLS 1.3 has the right alert.
fn select(message: &ReassembledMessage) -> DtlsVersion {
    if message.handshake_type != HandshakeType::ClientHello {
        return DtlsVersion::V1_3;
    }
    match ClientHello::decode(&message.body).and_then(|hello| offered_versions(&hello)) {
        // Only DTLS 1.3 and later have the extension.
        Ok(None) => DtlsVersion::V1_2,
        Ok(Some(versions))
            if versions.contains(&VERSION_DTLS12) && !versions.contains(&VERSION_DTLS13) =>
        {
            DtlsVersion::V1_2
        }
        _ => DtlsVersion::V1_3,
    }
}
