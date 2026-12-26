#[cfg(test)]
mod fragment_buffer_test;

use crate::content::*;
use crate::handshake::HandshakeType;
use crate::handshake::handshake_header::*;
use crate::record_layer::record_layer_header::*;
use shared::error::*;

use std::collections::HashMap;

// Everything below is reachable by an unauthenticated sender, so every dimension of the buffer is
// bounded: total bytes, message sequence numbers, message length, and fragments per message.

/// Most bytes of fragment data held at once.
const FRAGMENT_BUFFER_MAX_SIZE: usize = 2_000_000;

/// Message sequence numbers accepted in one handshake. The longest DTLS 1.2 flight sequence uses
/// 7 per sender, and retransmissions reuse their numbers.
///
/// This is an absolute bound rather than a cap on how many messages may be buffered: with the
/// latter, junk under arbitrary sequence numbers could occupy every slot and lock the genuine
/// messages out.
///
/// DTLS 1.3 has messages after the handshake as well, so there it is counted from the message that
/// is due.
pub(crate) const MAX_HANDSHAKE_MESSAGES: u16 = 32;

/// Longest handshake message reassembled. Certificate chains are the only large ones, and other
/// stacks stop at 16 to 128 KiB.
pub(crate) const MAX_HANDSHAKE_MESSAGE_LENGTH: usize = 128 * 1024;

/// Most fragments buffered for one message. Peers fragment at the path MTU, so a message of
/// [`MAX_HANDSHAKE_MESSAGE_LENGTH`] takes about 110 of them.
pub(crate) const MAX_FRAGMENTS_PER_MESSAGE: usize = 256;

struct Fragment {
    offset: usize,
    data: Vec<u8>,
}

impl Fragment {
    fn end(&self) -> usize {
        self.offset + self.data.len()
    }
}

/// A message being reassembled.
struct FragmentedMessage {
    handshake_type: HandshakeType,
    length: u32,
    epoch: u64,
    /// Sorted by offset. No fragment contains another, so they are sorted by end as well.
    fragments: Vec<Fragment>,
}

impl FragmentedMessage {
    /// Whether a fragment belongs to this message.
    fn is_part(&self, epoch: u64, header: &HandshakeHeader) -> bool {
        self.handshake_type == header.handshake_type
            && self.length == header.length
            && self.epoch == epoch
    }

    /// Adds a non-empty fragment, unless it is redundant or the message is at its fragment cap.
    fn insert(&mut self, offset: usize, data: &[u8]) {
        let end = offset + data.len();
        // A retransmission must not use up the cap.
        if self
            .fragments
            .iter()
            .any(|f| f.offset <= offset && end <= f.end())
        {
            return;
        }
        self.fragments
            .retain(|f| f.offset < offset || end < f.end());
        if self.fragments.len() >= MAX_FRAGMENTS_PER_MESSAGE {
            return;
        }
        let index = self.fragments.partition_point(|f| f.offset < offset);
        self.fragments.insert(
            index,
            Fragment {
                offset,
                data: data.to_vec(),
            },
        );
    }

    fn size(&self) -> usize {
        self.fragments.iter().map(|f| f.data.len()).sum()
    }

    /// How much of the message there is without a gap.
    fn covered(&self) -> usize {
        let mut covered = 0;
        for f in &self.fragments {
            if f.offset > covered {
                break;
            }
            covered = f.end();
        }
        covered
    }

    fn is_complete(&self) -> bool {
        self.covered() == self.length as usize
    }

    /// Whether all of the range was received.
    fn contains(&self, offset: usize, end: usize) -> bool {
        let mut covered = offset;
        for f in &self.fragments {
            if f.offset <= covered {
                covered = covered.max(f.end());
            }
        }
        covered >= end
    }

    /// Appends the body of a complete message to `out`. Fragments may overlap, as they do when a
    /// peer retransmits with a smaller MTU [RFC6347 Section-4.2.3].
    fn append_to(&self, out: &mut Vec<u8>) {
        let mut covered = 0;
        for f in &self.fragments {
            out.extend_from_slice(&f.data[covered - f.offset..]);
            covered = f.end();
        }
    }
}

/// A handshake message put together from its fragments.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct ReassembledMessage {
    pub(crate) handshake_type: HandshakeType,
    pub(crate) message_sequence: u16,
    /// The epoch of its records.
    pub(crate) epoch: u64,
    pub(crate) body: Vec<u8>,
}

/// What a DTLS 1.3 handshake record brought.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Stored {
    /// Whether all of it is held or was processed before. Only then may the record be acknowledged
    /// (RFC 9147 section 7).
    pub(crate) is_complete: bool,
    /// Whether some of it was not received before.
    pub(crate) is_new: bool,
    /// Whether something before it is missing.
    pub(crate) is_out_of_order: bool,
    /// The highest message sequence number in it.
    pub(crate) last_message_sequence: u16,
}

pub(crate) struct FragmentBuffer {
    // map of MessageSequenceNumbers to the messages being reassembled
    cache: HashMap<u16, FragmentedMessage>,

    // bytes of fragment data in cache
    size: usize,

    // wider than the field on the wire, so that it can go past the last one
    current_message_sequence_number: u32,

    // whether the limit on sequence numbers moves along, as in DTLS 1.3
    has_window: bool,
}

impl FragmentBuffer {
    pub fn new() -> Self {
        FragmentBuffer {
            cache: HashMap::new(),
            size: 0,
            current_message_sequence_number: 0,
            has_window: false,
        }
    }

    /// For DTLS 1.3, where messages may still come after the handshake.
    pub(crate) fn with_window() -> Self {
        Self {
            has_window: true,
            ..Self::new()
        }
    }

    // Attempts to push a DTLS packet to the FragmentBuffer
    // when it returns true the packet is a handshake record, and it shouldn't be handled further.
    // Fragments that are stale or past a limit are dropped, as if they had been lost.
    // when an error returns, the record is malformed or doesn't fit, and none of it was buffered
    pub fn push(&mut self, buf: &[u8]) -> Result<bool> {
        let mut reader = buf;
        let record_layer_header = RecordLayerHeader::unmarshal(&mut reader)?;

        // Fragment isn't a handshake, we don't need to handle it
        if record_layer_header.content_type != ContentType::Handshake {
            return Ok(false);
        }

        let new_size = self.size + buf.len();
        if new_size >= FRAGMENT_BUFFER_MAX_SIZE {
            return Err(Error::ErrFragmentBufferOverflow {
                new_size,
                max_size: FRAGMENT_BUFFER_MAX_SIZE,
            });
        }

        // Validate the whole record before buffering any of it.
        let fragments = parse_fragments(reader)?;
        for (header, data) in fragments {
            self.insert(record_layer_header.epoch.into(), &header, data);
        }

        Ok(true)
    }

    /// Stores the content of a DTLS 1.3 handshake record.
    ///
    /// # Errors
    ///
    /// Fails with `ErrFragmentBufferOverflow` if it does not fit, and otherwise if it is malformed.
    /// None of it is stored then.
    pub(crate) fn push_content(&mut self, epoch: u64, content: &[u8]) -> Result<Stored> {
        let fragments = parse_fragments(content)?;
        if fragments.is_empty() {
            return Err(Error::ErrEmptyFragment);
        }
        let new_size = self.size + content.len();
        if new_size >= FRAGMENT_BUFFER_MAX_SIZE {
            return Err(Error::ErrFragmentBufferOverflow {
                new_size,
                max_size: FRAGMENT_BUFFER_MAX_SIZE,
            });
        }
        let mut stored = Stored {
            is_complete: true,
            is_new: false,
            is_out_of_order: false,
            last_message_sequence: 0,
        };
        for (header, data) in fragments {
            let was_held = self.holds(epoch, &header);
            stored.is_out_of_order |= !was_held && self.is_ahead(&header);
            self.insert(epoch, &header, data);
            let is_held = self.holds(epoch, &header);
            stored.last_message_sequence =
                stored.last_message_sequence.max(header.message_sequence);
            stored.is_complete &= is_held;
            stored.is_new |= is_held && !was_held;
        }
        Ok(stored)
    }

    /// The highest message sequence number in the content of a DTLS 1.3 handshake record, if all its
    /// messages were taken before.
    pub(crate) fn last_processed(&self, content: &[u8]) -> Option<u16> {
        let fragments = parse_fragments(content).ok()?;
        fragments
            .iter()
            .map(|(header, _)| header.message_sequence)
            .max()
            .filter(|last| u32::from(*last) < self.current_message_sequence_number)
    }

    /// The sequence number of the message that is due.
    pub(crate) fn next_message_sequence(&self) -> u32 {
        self.current_message_sequence_number
    }

    /// Whether the content of a fragment is there, or its message was already taken.
    fn holds(&self, epoch: u64, header: &HandshakeHeader) -> bool {
        if u32::from(header.message_sequence) < self.current_message_sequence_number {
            return true;
        }
        let offset = header.fragment_offset as usize;
        self.cache
            .get(&header.message_sequence)
            .is_some_and(|message| {
                message.is_part(epoch, header)
                    && message.contains(offset, offset + header.fragment_length as usize)
                    // An empty part of a message is worth nothing.
                    && (header.fragment_length > 0 || message.length == 0)
            })
    }

    /// Whether a fragment leaves a gap to what is there.
    fn is_ahead(&self, header: &HandshakeHeader) -> bool {
        let message_sequence = u32::from(header.message_sequence);
        // Those before it may be complete, and not yet taken.
        let mut due = self.current_message_sequence_number;
        while due < message_sequence
            && u16::try_from(due)
                .ok()
                .and_then(|due| self.cache.get(&due))
                .is_some_and(FragmentedMessage::is_complete)
        {
            due += 1;
        }
        let covered = self
            .cache
            .get(&header.message_sequence)
            .map_or(0, FragmentedMessage::covered);
        message_sequence > due
            || (message_sequence == due && header.fragment_offset as usize > covered)
    }

    fn insert(&mut self, epoch: u64, header: &HandshakeHeader, data: &[u8]) {
        let seq_num = u32::from(header.message_sequence);
        let first = if self.has_window {
            self.current_message_sequence_number
        } else {
            0
        };
        if seq_num < self.current_message_sequence_number
            || seq_num >= first + u32::from(MAX_HANDSHAKE_MESSAGES)
        {
            return;
        }
        let seq_num = header.message_sequence;
        // Carries nothing, unless the message itself is empty.
        if data.is_empty() && header.length != 0 {
            return;
        }

        // What came without encryption, or with less, must not keep the message out.
        if self.has_window
            && let Some(old) = self.cache.get(&seq_num)
            && old.epoch < epoch
        {
            self.size -= old.size();
            self.cache.remove(&seq_num);
        }

        let message = self
            .cache
            .entry(seq_num)
            .or_insert_with(|| FragmentedMessage {
                handshake_type: header.handshake_type,
                length: header.length,
                epoch,
                fragments: vec![],
            });
        // Every fragment of a message repeats its type and length [RFC6347 Section-4.2.3].
        // Requiring one epoch keeps plaintext from completing a message that started encrypted.
        if !message.is_part(epoch, header) || data.is_empty() {
            return;
        }

        let old_size = message.size();
        message.insert(header.fragment_offset as usize, data);
        self.size = self.size - old_size + message.size();
    }

    /// The next message, with its header, and its epoch.
    pub fn pop(&mut self) -> Result<(Vec<u8>, u16)> {
        let message = self.pop_message().ok_or(Error::ErrEmptyFragment)?;
        let length = message.body.len() as u32;
        let header = HandshakeHeader {
            handshake_type: message.handshake_type,
            length,
            message_sequence: message.message_sequence,
            fragment_offset: 0,
            fragment_length: length,
        };
        let mut content = Vec::with_capacity(HANDSHAKE_HEADER_LENGTH + message.body.len());
        header.marshal(&mut content)?;
        content.extend(message.body);

        // It came from a record header of DTLS 1.2, which has 16 bits for it.
        Ok((content, message.epoch as u16))
    }

    /// The next message, if all of it is there.
    pub(crate) fn pop_message(&mut self) -> Option<ReassembledMessage> {
        let message_sequence = u16::try_from(self.current_message_sequence_number).ok()?;
        if !self.cache.get(&message_sequence)?.is_complete() {
            return None;
        }
        let message = self.cache.remove(&message_sequence)?;
        self.size -= message.size();
        self.current_message_sequence_number += 1;

        let mut body = Vec::with_capacity(message.length as usize);
        message.append_to(&mut body);
        Some(ReassembledMessage {
            handshake_type: message.handshake_type,
            message_sequence,
            epoch: message.epoch,
            body,
        })
    }
}

/// Splits the body of a handshake record into its fragments.
fn parse_fragments(mut buf: &[u8]) -> Result<Vec<(HandshakeHeader, &[u8])>> {
    let mut fragments = vec![];
    while !buf.is_empty() {
        let header = HandshakeHeader::unmarshal(&mut buf)?;
        let length = header.length as usize;
        let fragment_length = header.fragment_length as usize;
        if length > MAX_HANDSHAKE_MESSAGE_LENGTH
            || header.fragment_offset as usize + fragment_length > length
            || fragment_length > buf.len()
        {
            return Err(Error::ErrLengthMismatch);
        }
        let (data, rest) = buf.split_at(fragment_length);
        fragments.push((header, data));
        buf = rest;
    }
    Ok(fragments)
}
