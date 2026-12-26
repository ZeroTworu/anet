//! The handshake messages that both sides have seen (RFC 9846 section 4.1).

#[cfg(all(test, any(feature = "crypto-ring", feature = "crypto-aws-lc-rs")))]
mod transcript_test;

use super::key_schedule::Kdf;
use crate::handshake::HandshakeType;
use crypto::RTCCrypto;
use shared::error::{Error, Result};

/// Most bytes of messages in a handshake. Certificate chains are the only large ones.
const MAX_LENGTH: usize = 256 * 1024;

/// The messages of a handshake, each with the header of TLS: type and length, but none of the
/// fields that DTLS adds (RFC 9147 section 5.2).
#[derive(Default)]
pub(crate) struct Transcript {
    messages: Vec<u8>,
}

impl Transcript {
    /// # Errors
    ///
    /// Fails if the handshake gets too large.
    pub(crate) fn add(&mut self, handshake_type: HandshakeType, body: &[u8]) -> Result<()> {
        let new_size = self.messages.len() + 4 + body.len();
        if new_size > MAX_LENGTH {
            return Err(Error::ErrFragmentBufferOverflow {
                new_size,
                max_size: MAX_LENGTH,
            });
        }
        // MAX_LENGTH fits 24 bits.
        let mut header = (body.len() as u32).to_be_bytes();
        header[0] = handshake_type as u8;
        self.messages.extend(header);
        self.messages.extend(body);
        Ok(())
    }

    /// Replaces the first ClientHello by its hash. Has to be done when there is a
    /// HelloRetryRequest, before that is added.
    pub(crate) fn hash_first_client_hello(
        &mut self,
        crypto: &dyn RTCCrypto,
        kdf: Kdf,
    ) -> Result<()> {
        let hash = self.hash(crypto, kdf)?;
        self.messages.clear();
        self.add(HandshakeType::MessageHash, &hash)
    }

    /// The hash of all messages so far.
    pub(crate) fn hash(&self, crypto: &dyn RTCCrypto, kdf: Kdf) -> Result<Vec<u8>> {
        kdf.hash(crypto, &self.messages)
    }
}
