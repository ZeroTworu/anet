//! When to send an ACK and what goes into it (RFC 9147 section 7.1), and which ones to believe.

#[cfg(test)]
mod ack_test;

use crate::alert::{AlertDescription, ProtocolError, ProtocolResult};
use crate::record13::{RecordNumber, ack};
use std::time::{Duration, Instant};

/// Most record numbers that are kept. It is as many as fit an ACK of about 1000 bytes.
const MAX_NUMBERS: usize = 64;

struct Received {
    number: RecordNumber,
    was_acknowledged: bool,
}

/// The records of the peer that are to be acknowledged.
#[derive(Default)]
pub(crate) struct AckScheduler {
    /// In the order they came.
    received: Vec<Received>,
    due: Option<Instant>,
    /// Until when the peer is not told again that its records cannot be decrypted.
    quiet_until: Option<Instant>,
}

impl AckScheduler {
    /// Notes a record whose handshake content was processed or stored, now or earlier. No other
    /// record may be acknowledged (RFC 9147 section 7).
    pub(crate) fn add(&mut self, number: RecordNumber) {
        if self
            .received
            .iter()
            .any(|received| received.number == number)
        {
            return;
        }
        if self.received.len() == MAX_NUMBERS {
            let index = self
                .received
                .iter()
                .position(|received| received.was_acknowledged)
                .unwrap_or(0);
            self.received.remove(index);
        }
        self.received.push(Received {
            number,
            was_acknowledged: false,
        });
    }

    /// Sends an ACK at once: something is missing, or nothing else will answer.
    pub(crate) fn send_now(&mut self, now: Instant) {
        self.due = Some(now);
    }

    /// Sends an ACK if the rest of the flight does not come soon. `interval` is that of our own
    /// retransmissions.
    pub(crate) fn send_later(&mut self, now: Instant, interval: Duration) {
        if self.due.is_none() {
            self.due = now.checked_add(interval / 4);
        }
    }

    /// Tells the peer that there are no keys yet for what it sent, because something before was
    /// lost. The ACK is empty if nothing of the flight has come. As anyone can send such a record,
    /// this is done once per interval.
    pub(crate) fn send_for_undecryptable(&mut self, now: Instant, interval: Duration) {
        if self.quiet_until.is_none_or(|until| until <= now) {
            self.quiet_until = now.checked_add(interval);
            self.send_now(now);
        }
    }

    /// Forgets what was in an ACK. After the handshake, each record is acknowledged once, unless it
    /// comes again.
    pub(crate) fn forget_acknowledged(&mut self) {
        self.received.retain(|received| !received.was_acknowledged);
    }

    /// The flight is answered, which acknowledges it, or the next one has begun.
    pub(crate) fn clear(&mut self) {
        self.received.clear();
        self.due = None;
    }

    /// When [`Self::take`] gives an ACK.
    pub(crate) fn poll_timeout(&self) -> Option<Instant> {
        self.due
    }

    /// The numbers for an ACK in increasing order, if it is time for one. They fit `content_len`
    /// bytes. Those that were not in an ACK before go first, then the newest.
    pub(crate) fn take(&mut self, now: Instant, content_len: usize) -> Option<Vec<RecordNumber>> {
        self.due.take_if(|due| *due <= now)?;
        // An ACK without numbers would tell the peer that nothing has come.
        let count = ack::capacity(content_len).max(1);
        let mut chosen: Vec<&mut Received> = self.received.iter_mut().rev().collect();
        // The sort is stable.
        chosen.sort_by_key(|received| received.was_acknowledged);
        chosen.truncate(count);
        let mut numbers: Vec<RecordNumber> = chosen
            .into_iter()
            .map(|received| {
                received.was_acknowledged = true;
                received.number
            })
            .collect();
        numbers.sort_unstable();
        Some(numbers)
    }
}

/// The record numbers of an ACK that came in a record of `epoch`, or `None` if it is to be ignored.
///
/// # Errors
///
/// Fails if the peer made a wrong ACK: with `decode_error` if it is malformed, and during the
/// handshake with `illegal_parameter` if it names a record of a higher epoch than its own (RFC
/// 9147 section 7). Later on that is fine, as both directions have their own epoch.
///
/// A plaintext ACK is ignored instead, because anyone can send it. It can only be about plaintext
/// records.
pub(crate) fn read_ack(
    epoch: u64,
    content: &[u8],
    is_handshake_complete: bool,
) -> ProtocolResult<Option<Vec<RecordNumber>>> {
    let numbers = ack::decode(content);
    if epoch == 0 {
        return Ok(numbers
            .ok()
            .filter(|numbers| numbers.iter().all(|number| number.epoch == 0)));
    }
    let numbers = numbers?;
    if !is_handshake_complete && numbers.iter().any(|number| number.epoch > epoch) {
        return Err(ProtocolError::new(
            AlertDescription::IllegalParameter,
            "ACK in a lower epoch than the record",
        ));
    }
    Ok(Some(numbers))
}
