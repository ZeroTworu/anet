//! Putting records into datagrams.

#[cfg(all(test, any(feature = "crypto-ring", feature = "crypto-aws-lc-rs")))]
mod writer_test;

use super::keys::{EPOCH_PLAINTEXT, TrafficKeys};
use super::protection::CIPHERTEXT_OVERHEAD;
use super::{MAX_CONTENT_LENGTH, RecordNumber};
use crate::conn::Datagram;
use crate::content::ContentType;
use crate::record_layer::record_layer_header::RECORD_LAYER_HEADER_SIZE;
use crate::reliability::flight::RecordSink;
use shared::error::Result;

/// Writes records and joins them into datagrams of the MTU.
pub(crate) struct RecordWriter<'a> {
    keys: &'a mut TrafficKeys,
    maximum_transmission_unit: usize,
    datagrams: Vec<Datagram>,
    current: Datagram,
}

impl<'a> RecordWriter<'a> {
    pub(crate) fn new(keys: &'a mut TrafficKeys, maximum_transmission_unit: usize) -> Self {
        Self {
            keys,
            maximum_transmission_unit,
            datagrams: vec![],
            current: Datagram::default(),
        }
    }

    /// Writes a record. One that does not fit gets its own datagram.
    ///
    /// # Errors
    ///
    /// Fails if the record cannot be made. What was written before stays.
    pub(crate) fn write_record(
        &mut self,
        epoch: u64,
        content_type: ContentType,
        content: &[u8],
    ) -> Result<RecordNumber> {
        let (number, record) = self.keys.seal(epoch, content_type, content)?;
        if self.current.data.len() + record.len() > self.maximum_transmission_unit {
            self.next_datagram();
        }
        self.current
            .push(content_type == ContentType::Handshake, &record);
        Ok(number)
    }

    pub(crate) fn finish(mut self) -> Vec<Datagram> {
        self.next_datagram();
        self.datagrams
    }
}

impl RecordSink for RecordWriter<'_> {
    fn room(&self, epoch: u64) -> usize {
        let overhead = if epoch == EPOCH_PLAINTEXT {
            RECORD_LAYER_HEADER_SIZE
        } else {
            CIPHERTEXT_OVERHEAD
        };
        self.maximum_transmission_unit
            .saturating_sub(self.current.data.len() + overhead)
            .min(MAX_CONTENT_LENGTH)
    }

    fn next_datagram(&mut self) {
        if !self.current.data.is_empty() {
            self.datagrams.push(std::mem::take(&mut self.current));
        }
    }

    fn write(&mut self, epoch: u64, content: &[u8]) -> Result<RecordNumber> {
        self.write_record(epoch, ContentType::Handshake, content)
    }
}
