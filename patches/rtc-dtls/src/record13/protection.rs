//! Encrypting and decrypting one record (RFC 9147 sections 4.2.3 and 4.5).

#[cfg(all(test, any(feature = "crypto-ring", feature = "crypto-aws-lc-rs")))]
mod protection_test;

use super::MAX_CONTENT_LENGTH;
use super::cipher_suite::CipherSuite13;
use super::header::{UNIFIED_HEADER_SIZE, UnifiedHeader, full_sequence_number, unified_header};
use crate::alert::{AlertDescription, ProtocolError, ProtocolResult};
use crate::content::ContentType;
use crate::crypto::crypto_error;
use crypto::{AeadCipher, RTCCrypto, RecordNumberMask, SecretVec, record_nonce};
use shared::error::{Error, Result};

const TAG_SIZE: usize = 16;
/// The part of the ciphertext that the mask of the record number is made from.
const SAMPLE_SIZE: usize = 16;

/// What a record adds to its content: the header, the content type and the tag.
pub(crate) const CIPHERTEXT_OVERHEAD: usize = UNIFIED_HEADER_SIZE + 1 + TAG_SIZE;

/// Most bytes after the header of a record (RFC 9846 section 5.2).
const MAX_CIPHERTEXT_LENGTH: usize = MAX_CONTENT_LENGTH + 256;

/// The keys of one direction in one epoch.
pub(crate) struct EpochKeys {
    pub(crate) epoch: u64,
    aead: Box<dyn AeadCipher>,
    mask: Box<dyn RecordNumberMask>,
    iv: [u8; 12],
}

impl EpochKeys {
    /// Derives the keys from a traffic secret (RFC 9846 section 7.3, RFC 9147 section 4.2.3).
    pub(crate) fn new(
        crypto: &dyn RTCCrypto,
        suite: CipherSuite13,
        epoch: u64,
        traffic_secret: &SecretVec,
    ) -> Result<Self> {
        let expand = |label: &[u8], len| {
            suite
                .kdf
                .expand_label(crypto, traffic_secret, label, &[], len)
        };
        let key = expand(b"key", suite.key_len)?;
        let mask_key = expand(b"sn", suite.key_len)?;
        let mut iv = [0; 12];
        iv.copy_from_slice(expand(b"iv", 12)?.as_ref());
        let aead = crypto
            .new_aead(suite.aead, key.as_ref())
            .map_err(crypto_error)?;
        debug_assert_eq!(aead.tag_len(), TAG_SIZE);
        Ok(Self {
            epoch,
            aead,
            mask: crypto
                .new_record_number_mask(suite.mask, mask_key.as_ref())
                .map_err(crypto_error)?,
            iv,
        })
    }

    /// Makes a record, without padding.
    ///
    /// # Errors
    ///
    /// Fails if the content is too long, or if the provider fails.
    pub(crate) fn seal(
        &mut self,
        sequence_number: u64,
        content_type: ContentType,
        content: &[u8],
    ) -> Result<Vec<u8>> {
        if content.len() > MAX_CONTENT_LENGTH {
            return Err(Error::ErrPacketTooBig);
        }
        let mut header = unified_header(self.epoch, sequence_number, content.len() + 1 + TAG_SIZE)?;

        let mut record = Vec::with_capacity(CIPHERTEXT_OVERHEAD + content.len());
        record.extend(header);
        record.extend(content);
        record.push(content_type as u8);
        let mut tag = [0; TAG_SIZE];
        // The additional data is the header with the number as it is (RFC 9147 section 4).
        self.aead
            .seal_in_place(
                &record_nonce(&self.iv, sequence_number),
                &header,
                &mut record[UNIFIED_HEADER_SIZE..],
                &mut tag,
            )
            .map_err(crypto_error)?;
        record.extend(tag);

        // The type and the tag alone are longer than the sample.
        let mut sample = [0; SAMPLE_SIZE];
        sample.copy_from_slice(&record[UNIFIED_HEADER_SIZE..][..SAMPLE_SIZE]);
        self.mask
            .apply(&sample, &mut header[1..3])
            .map_err(crypto_error)?;
        record[1..3].copy_from_slice(&header[1..3]);
        Ok(record)
    }

    /// Decrypts a record in place. `highest` is the highest sequence number so far.
    ///
    /// Gives the sequence number and the encoded DTLSInnerPlaintext, or `None` if the record
    /// cannot be decrypted. `record` is spoilt then.
    pub(crate) fn open<'a>(
        &mut self,
        header: UnifiedHeader,
        header_len: usize,
        highest: Option<u64>,
        record: &'a mut [u8],
    ) -> Option<(u64, &'a [u8])> {
        let (header_bytes, body) = record.split_at_mut_checked(header_len)?;
        let mut sample = [0; SAMPLE_SIZE];
        sample.copy_from_slice(body.get(..SAMPLE_SIZE)?);
        let (content, tag) = body.split_at_mut_checked(body.len().checked_sub(TAG_SIZE)?)?;

        let number = header_bytes.get_mut(1..=header.sequence_number_len)?;
        self.mask.apply(&sample, number).ok()?;
        let sequence_number = full_sequence_number(highest, number);
        self.aead
            .open_in_place(
                &record_nonce(&self.iv, sequence_number),
                header_bytes,
                content,
                tag,
            )
            .ok()?;
        Some((sequence_number, content))
    }
}

/// Whether the body of a record has a length that a peer may send. Others are dropped (RFC 9147
/// sections 4.2.3 and 4.5.2).
pub(crate) fn is_valid_ciphertext_len(len: usize) -> bool {
    (SAMPLE_SIZE..=MAX_CIPHERTEXT_LENGTH).contains(&len)
}

/// Finds the type and the content in a DTLSInnerPlaintext, which may be padded with zeros.
///
/// # Errors
///
/// Fails if the sender, which has the keys, made a wrong record: `record_overflow` if it is too
/// long, and `unexpected_message` if there is no type, one that was not negotiated, or no
/// content where there has to be some (RFC 9846 sections 5 and 5.4).
pub(crate) fn split_inner_plaintext(inner: &[u8]) -> ProtocolResult<(ContentType, &[u8])> {
    if inner.len() > MAX_CONTENT_LENGTH + 1 {
        return Err(ProtocolError::new(
            AlertDescription::RecordOverflow,
            "record too long",
        ));
    }
    let unexpected = |reason| ProtocolError::new(AlertDescription::UnexpectedMessage, reason);
    let Some(end) = inner.iter().rposition(|byte| *byte != 0) else {
        return Err(unexpected("record without a content type"));
    };
    let content = &inner[..end];
    let content_type = ContentType::from(inner[end]);
    match content_type {
        ContentType::Alert | ContentType::Handshake if content.is_empty() => {
            Err(unexpected("empty alert or handshake record"))
        }
        ContentType::Alert
        | ContentType::Handshake
        | ContentType::ApplicationData
        | ContentType::Ack => Ok((content_type, content)),
        ContentType::ChangeCipherSpec | ContentType::Invalid => {
            Err(unexpected("unexpected content type"))
        }
    }
}
