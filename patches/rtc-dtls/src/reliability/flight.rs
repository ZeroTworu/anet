//! Sending a flight until all of it has arrived (RFC 9147 sections 5.8 and 7.2).

#[cfg(test)]
mod flight_test;

use super::ranges::Ranges;
use crate::handshake::HandshakeType;
use crate::handshake::handshake_header::{HANDSHAKE_HEADER_LENGTH, HandshakeHeader};
use crate::record13::RecordNumber;
use shared::error::{Error, Result};
use std::collections::VecDeque;
use std::ops::Range;
use std::time::{Duration, Instant};

/// The interval between retransmissions is not doubled beyond this (RFC 9147 section 5.8.2).
pub(crate) const MAX_INTERVAL: Duration = Duration::from_secs(60);

/// Most records in one transmission (RFC 9147 section 5.8.3).
const MAX_RECORDS_PER_TRANSMISSION: usize = 10;

/// How many records are remembered, to know what an ACK is about. If one is forgotten, the worst
/// is that its content is sent again.
const MAX_REMEMBERED_RECORDS: usize = 256;

/// A smaller part of a message is not worth a record at the end of a datagram.
const MIN_FRAGMENT_LENGTH: usize = 32;

/// Longest body that a handshake header can tell the length of.
const MAX_BODY_LENGTH: usize = (1 << 24) - 1;

/// Where a flight goes.
pub(crate) trait RecordSink {
    /// How much content a record of `epoch` may have to still fit the current datagram.
    fn room(&self, epoch: u64) -> usize;

    /// Starts a new datagram, unless the current one is empty.
    fn next_datagram(&mut self);

    /// Writes a handshake record. A record that does not fit gets its own datagram.
    fn write(&mut self, epoch: u64, content: &[u8]) -> Result<RecordNumber>;
}

struct OutMessage {
    handshake_type: HandshakeType,
    message_sequence: u16,
    /// The epoch it is always sent in (RFC 9147 section 4.2.1).
    epoch: u64,
    body: Vec<u8>,
    /// What the peer has not acknowledged. An empty body counts as one byte, so that it can be
    /// missing as well.
    missing: Ranges,
    /// The part of `missing` that is still to be sent in this round.
    queued: Ranges,
}

impl OutMessage {
    /// The content of a record with this part of the message.
    fn fragment(&self, part: &Range<usize>) -> Result<Vec<u8>> {
        let data = &self.body[part.start..part.end.min(self.body.len())];
        let mut content = Vec::with_capacity(HANDSHAKE_HEADER_LENGTH + data.len());
        HandshakeHeader {
            handshake_type: self.handshake_type,
            length: self.body.len() as u32,
            message_sequence: self.message_sequence,
            fragment_offset: part.start as u32,
            fragment_length: data.len() as u32,
        }
        .marshal(&mut content)?;
        content.extend(data);
        Ok(content)
    }

    /// Queues what is missing of `part`.
    fn queue(&mut self, part: &Range<usize>) {
        for missing in self.missing.intersection(part) {
            self.queued.insert(missing);
        }
    }
}

struct SentRecord {
    number: RecordNumber,
    message: usize,
    part: Range<usize>,
    /// Whether it may still arrive: it was neither acknowledged nor given up.
    is_outstanding: bool,
}

/// Messages that are sent again until the peer has them.
pub(crate) struct ReliableFlight {
    messages: Vec<OutMessage>,
    /// In the order of sending.
    sent: VecDeque<SentRecord>,
    interval: Duration,
    /// How often the timer has expired since the peer last showed that something arrived.
    attempts: usize,
    max_attempts: Option<usize>,
    /// Whether there is a timer. Without it, the flight is sent again only if the peer repeats its
    /// own.
    has_timer: bool,
    /// Whether [`Self::transmit`] has something to do.
    is_ready: bool,
    last_sent: Option<Instant>,
    /// When to go on before the timer expires: with the next records of a large flight, or because
    /// the peer misses something.
    early: Option<Instant>,
    /// When everything missing is sent again.
    retransmit: Option<Instant>,
    /// Whether the peer already caused a retransmission since the timer last expired.
    has_repeated: bool,
    has_acknowledgement: bool,
    was_retransmitted: bool,
}

impl ReliableFlight {
    /// An empty flight. The first retransmission is after `interval`. After `max_attempts` of
    /// them without any progress, [`Self::handle_timeout`] fails.
    pub(crate) fn new(interval: Duration, max_attempts: Option<usize>) -> Self {
        Self {
            messages: vec![],
            sent: VecDeque::new(),
            interval,
            attempts: 0,
            max_attempts,
            has_timer: true,
            is_ready: false,
            last_sent: None,
            early: None,
            retransmit: None,
            has_repeated: false,
            has_acknowledgement: false,
            was_retransmitted: false,
        }
    }

    /// An empty flight that is sent again only when the peer repeats its own: a HelloRetryRequest,
    /// whose sender must not keep resending to an address that may be forged.
    pub(crate) fn only_repeated(interval: Duration) -> Self {
        Self {
            has_timer: false,
            ..Self::new(interval, None)
        }
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.messages.is_empty()
    }

    /// Starts the timer again from `now`, if it runs.
    pub(crate) fn restart_timer(&mut self, now: Instant) {
        if self.retransmit.is_some() {
            self.retransmit = now.checked_add(self.interval).or(self.retransmit);
        }
    }

    /// Adds a message, which the next [`Self::transmit`] sends.
    ///
    /// # Errors
    ///
    /// Fails if the body is too long.
    pub(crate) fn push(
        &mut self,
        epoch: u64,
        message_sequence: u16,
        handshake_type: HandshakeType,
        body: Vec<u8>,
    ) -> Result<()> {
        if body.len() > MAX_BODY_LENGTH {
            return Err(Error::ErrPacketTooBig);
        }
        let mut all = Ranges::default();
        all.insert(0..body.len().max(1));
        self.messages.push(OutMessage {
            handshake_type,
            message_sequence,
            epoch,
            body,
            missing: all.clone(),
            queued: all,
        });
        self.is_ready = true;
        Ok(())
    }

    /// Whether the peer has all of it.
    pub(crate) fn is_acknowledged(&self) -> bool {
        self.messages
            .iter()
            .all(|message| message.missing.is_empty())
    }

    /// The current interval. The next flight starts with it, unless this one arrived the first
    /// time (RFC 9147 section 5.8.2).
    pub(crate) fn interval(&self) -> Duration {
        self.interval
    }

    pub(crate) fn was_retransmitted(&self) -> bool {
        self.was_retransmitted
    }

    /// How long to wait for what may just be late: the same as for an ACK (RFC 9147 section 7.1).
    fn short_delay(&self) -> Duration {
        self.interval / 4
    }

    /// Sends what is due, but only a part of a large flight. Has to be called after
    /// everything else that changes the flight.
    ///
    /// # Errors
    ///
    /// Fails if `sink` does.
    pub(crate) fn transmit(&mut self, now: Instant, sink: &mut impl RecordSink) -> Result<()> {
        if !std::mem::take(&mut self.is_ready) {
            return Ok(());
        }
        let mut records = 0;
        for (index, message) in self.messages.iter_mut().enumerate() {
            while records < MAX_RECORDS_PER_TRANSMISSION
                && let Some(queued) = message.queued.first()
            {
                let least = HANDSHAKE_HEADER_LENGTH + queued.len().min(MIN_FRAGMENT_LENGTH);
                if sink.room(message.epoch) < least {
                    sink.next_datagram();
                }
                // If even that is too small, the record gets larger than the MTU.
                let len = sink.room(message.epoch).max(least) - HANDSHAKE_HEADER_LENGTH;
                let part = queued.start..queued.end.min(queued.start + len);

                let number = sink.write(message.epoch, &message.fragment(&part)?)?;
                records += 1;
                message.queued.remove(&part);
                if self.sent.len() == MAX_REMEMBERED_RECORDS {
                    self.sent.pop_front();
                }
                self.sent.push_back(SentRecord {
                    number,
                    message: index,
                    part,
                    is_outstanding: true,
                });
            }
        }
        if records > 0 {
            self.last_sent = Some(now);
            self.retransmit = now.checked_add(self.interval).filter(|_| self.has_timer);
        }
        self.early = if self.has_queued() {
            now.checked_add(self.short_delay())
        } else {
            None
        };
        Ok(())
    }

    fn has_queued(&self) -> bool {
        self.messages
            .iter()
            .any(|message| !message.queued.is_empty())
    }

    /// Starts to send everything again that is missing.
    fn retransmit_missing(&mut self) {
        for message in &mut self.messages {
            message.queued = message.missing.clone();
        }
        for record in &mut self.sent {
            record.is_outstanding = false;
        }
        self.was_retransmitted = true;
        self.is_ready = true;
    }

    /// Handles the record numbers of an ACK. Unknown ones are ignored.
    pub(crate) fn handle_ack(&mut self, now: Instant, numbers: &[RecordNumber]) {
        if self.is_acknowledged() || !self.has_timer {
            return;
        }
        if numbers.is_empty() {
            // The peer cannot decrypt what it got, as something before it was lost.
            self.repeat(now);
            return;
        }

        let mut numbers = numbers.to_vec();
        numbers.sort_unstable();
        let mut newest = None;
        let mut has_progress = false;
        for (index, record) in self.sent.iter_mut().enumerate() {
            if numbers.binary_search(&record.number).is_err() {
                continue;
            }
            newest = Some(index);
            record.is_outstanding = false;
            let message = &mut self.messages[record.message];
            has_progress |= message.missing.intersection(&record.part).next().is_some();
            message.missing.remove(&record.part);
            message.queued.remove(&record.part);
        }
        let Some(newest) = newest.filter(|_| has_progress) else {
            return;
        };
        self.has_acknowledgement = true;
        self.attempts = 0;
        self.has_repeated = false;
        if self.is_acknowledged() {
            self.stop();
            return;
        }

        // What was sent before a record that has arrived is lost. That way, several ACKs in a row
        // do not send anything twice.
        for record in self.sent.iter_mut().take(newest) {
            if std::mem::take(&mut record.is_outstanding) {
                self.messages[record.message].queue(&record.part);
                self.was_retransmitted = true;
            }
        }
        self.retransmit = now.checked_add(self.interval);
        if self.has_queued() {
            self.is_ready = true;
            self.early = None;
        } else {
            // The rest was sent last and may be on its way.
            self.schedule_early(now);
        }
    }

    /// The peer has sent its last flight again, so it probably did not get this one (RFC 9147
    /// section 5.8.1).
    pub(crate) fn handle_repeated_flight(&mut self, now: Instant) {
        // Just after sending, it was the network that repeated it, or it was on its way.
        let is_recent = self
            .last_sent
            .is_some_and(|sent| now.saturating_duration_since(sent) < self.short_delay());
        if self.has_acknowledgement || is_recent {
            return;
        }
        if self.has_timer {
            self.repeat(now);
        } else if !self.is_acknowledged() {
            // It is smaller than what it answers.
            self.retransmit_missing();
        }
    }

    /// Sends everything again before the timer expires. As anyone can cause that, it is done only
    /// once until then.
    fn repeat(&mut self, now: Instant) {
        if self.last_sent.is_some()
            && !self.is_acknowledged()
            && !std::mem::replace(&mut self.has_repeated, true)
        {
            self.schedule_early(now);
        }
    }

    /// Goes on when the last transmission is a short time ago.
    fn schedule_early(&mut self, now: Instant) {
        let earliest = self
            .last_sent
            .and_then(|sent| sent.checked_add(self.short_delay()));
        if earliest.is_none_or(|earliest| earliest <= now) {
            self.early = None;
            self.retransmit_missing();
        } else {
            self.early = earliest;
        }
    }

    /// The peer has everything, as it has answered.
    pub(crate) fn acknowledge_all(&mut self) {
        for message in &mut self.messages {
            message.missing = Ranges::default();
            message.queued = Ranges::default();
        }
        self.stop();
    }

    fn stop(&mut self) {
        self.is_ready = false;
        self.early = None;
        self.retransmit = None;
        self.sent.clear();
    }

    /// When [`Self::handle_timeout`] has to be called.
    pub(crate) fn poll_timeout(&self) -> Option<Instant> {
        self.early.into_iter().chain(self.retransmit).min()
    }

    /// Does what is due at `now`. After it, [`Self::transmit`] sends the records.
    ///
    /// # Errors
    ///
    /// Fails if there is no answer after the last attempt.
    pub(crate) fn handle_timeout(&mut self, now: Instant) -> Result<()> {
        if self.retransmit.is_some_and(|deadline| deadline <= now) {
            if self.max_attempts.is_some_and(|max| self.attempts >= max) {
                self.stop();
                return Err(Error::ErrDeadlineExceeded);
            }
            self.attempts += 1;
            if self.interval < MAX_INTERVAL {
                self.interval = (self.interval * 2).min(MAX_INTERVAL);
            }
            self.early = None;
            self.retransmit = None;
            self.has_repeated = false;
            self.retransmit_missing();
        } else if self.early.is_some_and(|deadline| deadline <= now) {
            self.early = None;
            if self.has_queued() {
                self.is_ready = true;
            } else {
                self.retransmit_missing();
            }
        }
        Ok(())
    }
}
