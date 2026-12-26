//! The connection of DTLS 1.3: what comes in, what goes out, and when.

#[cfg(all(test, any(feature = "crypto-ring", feature = "crypto-aws-lc-rs")))]
mod conn_test;

use super::v12::{Conn12, SentClientHello};
use super::{Datagram, Undecided, early_queue_has_room};
use crate::alert::{AlertDescription, AlertLevel};
use crate::config::{DtlsVersion, HandshakeConfig};
use crate::content::ContentType;
use crate::fragment_buffer::{FragmentBuffer, ReassembledMessage, Stored};
use crate::handshake::HandshakeType;
use crate::handshake13::client::ClientHandshake;
use crate::handshake13::common::{Action, Failure, StepResult, unexpected};
use crate::handshake13::message::Message;
use crate::handshake13::server::ServerHandshake;
use crate::record13::header::{FirstRecord, RecordHeader};
use crate::record13::keys::{
    EPOCH_HANDSHAKE, EPOCH_PLAINTEXT, MAX_SEGMENT_LIFETIME, OpenError, Opened, TrafficKeys,
};
use crate::record13::protection::CIPHERTEXT_OVERHEAD;
use crate::record13::writer::RecordWriter;
use crate::record13::{MAX_CONTENT_LENGTH, RecordNumber, ack};
use crate::reliability::ack::{AckScheduler, read_ack};
use crate::reliability::flight::{MAX_INTERVAL, ReliableFlight};
use crate::state::{Established13, State};
use bytes::BytesMut;
use log::{debug, warn};
use shared::error::{Error, Result};
use std::collections::VecDeque;
use std::sync::Arc;
use std::time::{Duration, Instant};

enum Handshake {
    Client(Box<ClientHandshake>),
    Server(Box<ServerHandshake>),
}

impl Handshake {
    fn handle(
        &mut self,
        state: &mut State,
        handshake_type: HandshakeType,
        body: &[u8],
    ) -> StepResult<Vec<Action>> {
        match self {
            Self::Client(client) => client.handle(state, handshake_type, body),
            Self::Server(server) => server.handle(state, handshake_type, body),
        }
    }
}

/// One DTLS 1.3 association.
pub(crate) struct Conn13 {
    config: Arc<HandshakeConfig>,
    state: State,
    /// `None` for a client that has not started, and once the handshake is complete.
    handshake: Option<Handshake>,
    is_complete: bool,
    closed: bool,
    pub(crate) closed_by_peer: bool,
    /// Whether an error has ended the connection.
    pub(crate) failed: bool,

    keys: TrafficKeys,
    /// Whether there are read keys that the early records were not tried with.
    has_new_read_keys: bool,
    /// Whether the peer has sent an encrypted record, so that its plaintext ones are forged.
    peer_encrypts: bool,
    fragments: FragmentBuffer,
    acks: AckScheduler,
    /// Where the current flight of the peer begins. Messages before it are of the previous one,
    /// which our own flight has answered.
    peer_flight_start: u32,

    /// Our last flight of the handshake.
    flight: ReliableFlight,
    next_message_sequence: u32,
    /// Our KeyUpdate, until it is acknowledged.
    key_update: Option<ReliableFlight>,
    /// Whether another KeyUpdate has to be sent, and whether it asks the peer for one as well.
    wanted_key_update: Option<bool>,
    /// The last read epoch that the peer was asked to end because of failed records.
    asked_to_replace: u64,

    /// When the handshake fails if nothing more of it arrives. An ACK stops our retransmissions,
    /// so without this a peer could go silent after one.
    give_up: Option<Instant>,

    /// The parts of the server's answer, for a client that allows DTLS 1.2 and does not know the
    /// version yet.
    undecided: Option<Undecided>,
    /// Whether the server has selected DTLS 1.2. Then this connection is over, and
    /// [`Self::into_dtls12`] gives the next one.
    pub(crate) must_use_dtls12: bool,

    /// Records that cannot be decrypted yet.
    early_records: VecDeque<Vec<u8>>,
    incoming_data: VecDeque<BytesMut>,
    /// Application data that was written during the handshake.
    early_writes: VecDeque<Vec<u8>>,
    outgoing: VecDeque<Datagram>,
}

impl Conn13 {
    pub(crate) fn new(config: Arc<HandshakeConfig>, is_client: bool) -> Self {
        let handshake =
            (!is_client).then(|| Handshake::Server(Box::new(ServerHandshake::new(config.clone()))));
        Self {
            state: State::new(config.provider().clone(), is_client),
            handshake,
            is_complete: false,
            closed: false,
            closed_by_peer: false,
            failed: false,
            keys: TrafficKeys::new(config.replay_protection_window),
            has_new_read_keys: false,
            peer_encrypts: false,
            fragments: FragmentBuffer::with_window(),
            acks: AckScheduler::default(),
            peer_flight_start: 0,
            flight: ReliableFlight::new(config.retransmit_interval, None),
            next_message_sequence: 0,
            key_update: None,
            wanted_key_update: None,
            asked_to_replace: EPOCH_PLAINTEXT,
            give_up: None,
            undecided: (is_client && config.min_version == DtlsVersion::V1_2)
                .then(Undecided::default),
            must_use_dtls12: false,
            early_records: VecDeque::new(),
            incoming_data: VecDeque::new(),
            early_writes: VecDeque::new(),
            outgoing: VecDeque::new(),
            config,
        }
    }

    pub(crate) fn config(&self) -> &Arc<HandshakeConfig> {
        &self.config
    }

    /// Sends the ClientHello of a client.
    pub(crate) fn start(&mut self, now: Instant) -> Result<()> {
        if !self.state.is_client || self.handshake.is_some() || self.is_complete {
            return Ok(());
        }
        let (client, actions) = ClientHandshake::start(self.config.clone())?;
        self.handshake = Some(Handshake::Client(Box::new(client)));
        self.expect_progress(now);
        self.apply(now, actions)?;
        self.flush(now)
    }

    /// Feeds one received datagram into the connection.
    ///
    /// Records that are damaged or forged are ignored (RFC 9147 section 4.5.2).
    ///
    /// # Errors
    ///
    /// Fails if the peer broke the protocol, sent a fatal alert or closed the connection.
    pub(crate) fn read(&mut self, now: Instant, datagram: &[u8]) -> Result<()> {
        if self.closed {
            return Ok(());
        }
        let result = self.read_all(now, datagram);
        if self.must_use_dtls12 {
            return Ok(());
        }
        self.finish_event(now, result)
    }

    #[cfg(test)]
    pub(crate) fn undecided_len(&self) -> usize {
        self.undecided
            .as_ref()
            .map_or(0, |undecided| undecided.records.len())
    }

    /// The connection that goes on with DTLS 1.2, as if it had received everything itself.
    ///
    /// # Errors
    ///
    /// Fails if the server has not selected DTLS 1.2. The other result is that of reading `datagram`,
    /// which told that.
    pub(crate) fn into_dtls12(self, now: Instant, datagram: &[u8]) -> Result<(Conn12, Result<()>)> {
        let Some(Handshake::Client(client)) = &self.handshake else {
            return Err(Error::ErrInvalidFsmTransition);
        };
        let sent = SentClientHello {
            hello: client.hello().clone(),
            next_record_number: self.keys.next_plaintext_number(),
            interval: self.flight.interval(),
            was_retransmitted: self.flight.was_retransmitted(),
        };
        let mut conn = Conn12::after_client_hello(self.config.clone(), now, sent)?;
        for data in &self.early_writes {
            conn.write(data)?;
        }
        let undecided = self.undecided.unwrap_or_default();
        let result = undecided.read_again(datagram, |data| conn.read(now, data));
        Ok((conn, result))
    }

    fn read_all(&mut self, now: Instant, datagram: &[u8]) -> StepResult<()> {
        self.read_records(now, &mut datagram.to_vec())?;
        while std::mem::take(&mut self.has_new_read_keys) {
            // Those that still have no keys come back into the queue.
            for mut record in std::mem::take(&mut self.early_records) {
                self.read_records(now, &mut record)?;
            }
        }
        Ok(())
    }

    /// Sends what an event led to. If it was a failure, that is the alert.
    fn finish_event(&mut self, now: Instant, result: StepResult<()>) -> Result<()> {
        let result = result.and_then(|()| Ok(self.flush(now)?));
        result.map_err(|failure| {
            debug!("{}: closed: {}", self.name(), failure.error);
            if let Some(alert) = failure.alert {
                self.send_alert(alert);
            }
            if self.closed_by_peer {
                self.stop();
            } else {
                self.fail();
            }
            failure.error
        })
    }

    /// Ends the connection because of an error.
    pub(crate) fn fail(&mut self) {
        self.failed = true;
        self.stop();
    }

    fn read_records(&mut self, now: Instant, mut datagram: &mut [u8]) -> StepResult<()> {
        while let Some(first) = FirstRecord::parse(datagram) {
            let (record, rest) = datagram.split_at_mut(first.len());
            self.read_record(now, &first, record)?;
            if self.must_use_dtls12 {
                break;
            }
            datagram = rest;
        }
        Ok(())
    }

    fn read_record(
        &mut self,
        now: Instant,
        first: &FirstRecord,
        record: &mut [u8],
    ) -> StepResult<()> {
        if let RecordHeader::Plaintext(header) = &first.header {
            if header.epoch == 0 && !self.peer_encrypts {
                let number = RecordNumber {
                    epoch: EPOCH_PLAINTEXT,
                    sequence_number: header.sequence_number,
                };
                return self.read_plaintext(now, number, header.content_type, first, record);
            }
            return Ok(());
        }

        match self.keys.open(now, first, record) {
            Ok(opened) => {
                self.peer_encrypts = true;
                self.read_protected(now, &opened)
            }
            Err(OpenError::Dropped) => {
                // Once for each epoch is enough, as the request arrives for certain.
                let epoch = self.keys.read_epoch();
                if self.is_complete
                    && self.keys.is_read_update_due()
                    && self.asked_to_replace != epoch
                {
                    self.asked_to_replace = epoch;
                    self.want_key_update(now, true);
                }
                Ok(())
            }
            Err(OpenError::NoKeys) => {
                self.queue_early_record(now, record);
                Ok(())
            }
            Err(OpenError::TooManyFailures) => Err(Failure::protocol(
                AlertDescription::BadRecordMac,
                "too many records that cannot be decrypted",
            )),
            Err(OpenError::Protocol(error)) => Err(error.into()),
        }
    }

    /// Keeps a record of the handshake that came before its keys.
    fn queue_early_record(&mut self, now: Instant, record: &[u8]) {
        if self.is_complete || self.flight.is_empty() {
            return;
        }
        if early_queue_has_room(self.early_records.iter().map(Vec::len), record.len()) {
            self.early_records.push_back(record.to_vec());
        }
        // Something before it is missing, and the peer should not wait for its timer.
        self.acks
            .send_for_undecryptable(now, self.flight.interval());
    }

    /// Handles a record that anyone could have sent. What is wrong with it is ignored, except in
    /// a message that the handshake waits for.
    fn read_plaintext(
        &mut self,
        now: Instant,
        number: RecordNumber,
        content_type: ContentType,
        first: &FirstRecord,
        record: &[u8],
    ) -> StepResult<()> {
        let content = &record[first.header_len..];
        match content_type {
            ContentType::Handshake if self.keys.read_epoch() == EPOCH_PLAINTEXT => {
                if let Ok(stored) = self.fragments.push_content(EPOCH_PLAINTEXT, content) {
                    if stored.is_new
                        && let Some(undecided) = &mut self.undecided
                    {
                        undecided.push(record);
                    }
                    return self.read_handshake(now, number, stored);
                }
            }
            // From here on, there is nothing new in plaintext.
            ContentType::Handshake => {
                if let Some(last) = self.fragments.last_processed(content)
                    && u32::from(last) < self.peer_flight_start
                {
                    self.flight.handle_repeated_flight(now);
                }
            }
            // After the ServerHello, the server encrypts its alerts and ACKs.
            _ if self.state.is_client && self.keys.read_epoch() != EPOCH_PLAINTEXT => {}
            ContentType::Alert => {
                if let [_, description] = content {
                    return self.read_alert((*description).into());
                }
            }
            ContentType::Ack => self.read_ack(now, number.epoch, content)?,
            _ => {}
        }
        Ok(())
    }

    fn read_protected(&mut self, now: Instant, opened: &Opened<'_>) -> StepResult<()> {
        match opened.content_type {
            ContentType::Alert => {
                let [_, description] = opened.content else {
                    return Err(Failure::protocol(
                        AlertDescription::DecodeError,
                        "malformed alert",
                    ));
                };
                self.read_alert((*description).into())
            }
            ContentType::Ack => self.read_ack(now, opened.number.epoch, opened.content),
            ContentType::ApplicationData => {
                self.incoming_data.push_back(BytesMut::from(opened.content));
                Ok(())
            }
            ContentType::Handshake => {
                match self
                    .fragments
                    .push_content(opened.number.epoch, opened.content)
                {
                    Ok(stored) => self.read_handshake(now, opened.number, stored),
                    // It is not acknowledged, so it comes again.
                    Err(Error::ErrFragmentBufferOverflow { .. }) => Ok(()),
                    Err(error) => Err(Failure::new(AlertDescription::DecodeError, error)),
                }
            }
            // `open` gives no others.
            ContentType::ChangeCipherSpec | ContentType::Invalid => Ok(()),
        }
    }

    /// The level does not matter in DTLS 1.3 (RFC 9846 section 6).
    fn read_alert(&mut self, description: AlertDescription) -> StepResult<()> {
        debug!("{}: <- alert {description}", self.name());
        if description == AlertDescription::UserCanceled {
            // A close_notify follows.
            return Ok(());
        }
        let alert = (description == AlertDescription::CloseNotify).then(|| {
            self.closed_by_peer = true;
            AlertDescription::CloseNotify
        });
        Err(Failure {
            alert,
            error: Error::ErrAlertFatalOrClose,
        })
    }

    fn read_ack(&mut self, now: Instant, epoch: u64, content: &[u8]) -> StepResult<()> {
        let Some(numbers) = read_ack(epoch, content, self.is_complete)? else {
            return Ok(());
        };
        self.flight.handle_ack(now, &numbers);
        if self.is_complete && self.flight.is_acknowledged() {
            self.drop_handshake_flight();
        }
        if let Some(key_update) = &mut self.key_update {
            key_update.handle_ack(now, &numbers);
            if key_update.is_acknowledged() {
                self.key_update = None;
                self.keys.update_write(self.config.provider().crypto())?;
            }
        }
        self.send_key_update(now);
        Ok(())
    }

    /// The peer has our last flight, so nothing of the handshake is sent or received any more.
    fn drop_handshake_flight(&mut self) {
        self.flight.acknowledge_all();
        self.keys.drop_write(EPOCH_HANDSHAKE);
        if self.state.is_client {
            self.keys.drop_read(EPOCH_HANDSHAKE);
        }
    }

    /// Goes on after a handshake record was stored.
    fn read_handshake(
        &mut self,
        now: Instant,
        number: RecordNumber,
        stored: Stored,
    ) -> StepResult<()> {
        if u32::from(stored.last_message_sequence) < self.peer_flight_start {
            // It is acknowledged by our own flight, which did not arrive.
            self.flight.handle_repeated_flight(now);
            return Ok(());
        }
        if stored.is_complete {
            self.acks.add(number);
        }
        if self.is_complete || stored.is_out_of_order || !stored.is_new {
            self.acks.send_now(now);
        } else {
            self.acks.send_later(now, self.flight.interval());
        }
        if number.epoch != EPOCH_PLAINTEXT && !self.is_complete {
            // The peer has begun its next flight (RFC 9147 section 7).
            self.flight.acknowledge_all();
        }

        while let Some(message) = self.fragments.pop_message() {
            debug!(
                "{}: <- {} (epoch: {}, seq: {})",
                self.name(),
                message.handshake_type,
                message.epoch,
                message.message_sequence
            );
            let Some(handshake) = &mut self.handshake else {
                self.read_post_handshake(now, &message, stored.last_message_sequence)?;
                continue;
            };
            let is_hello = matches!(
                message.handshake_type,
                HandshakeType::ClientHello
                    | HandshakeType::ServerHello
                    | HandshakeType::HelloVerifyRequest
            );
            let epoch = if is_hello {
                EPOCH_PLAINTEXT
            } else {
                EPOCH_HANDSHAKE
            };
            if message.epoch != epoch {
                return Err(unexpected());
            }
            let actions =
                handshake.handle(&mut self.state, message.handshake_type, &message.body)?;
            if matches!(actions[..], [Action::UseDtls12]) {
                self.must_use_dtls12 = true;
                return Ok(());
            }
            self.undecided = None;
            self.flight.acknowledge_all();
            self.expect_progress(now);
            self.apply(now, actions)?;
        }
        Ok(())
    }

    /// Handles a message after the handshake. `last` is the last message in the record that it
    /// was completed by.
    fn read_post_handshake(
        &mut self,
        now: Instant,
        message: &ReassembledMessage,
        last: u16,
    ) -> StepResult<()> {
        match Message::decode(message.handshake_type, &message.body)? {
            Message::KeyUpdate { update_requested } => {
                // Nothing may follow it with the old keys (RFC 9846 section 5.1).
                if message.epoch != self.keys.read_epoch() || last > message.message_sequence {
                    return Err(Failure::protocol(
                        AlertDescription::UnexpectedMessage,
                        "KeyUpdate that does not end its epoch",
                    ));
                }
                self.keys.update_read(self.config.provider().crypto())?;
                if update_requested {
                    self.want_key_update(now, false);
                }
                Ok(())
            }
            // There is nothing to resume with it.
            Message::NewSessionTicket(_) if self.state.is_client => Ok(()),
            _ => Err(unexpected()),
        }
    }

    /// Updates the write keys, now or when the last update is through.
    fn want_key_update(&mut self, now: Instant, request_peer: bool) {
        self.wanted_key_update = Some(self.wanted_key_update.unwrap_or(false) || request_peer);
        self.send_key_update(now);
    }

    /// Queues the KeyUpdate that is wanted. There may be only one at a time, and everything before
    /// it has to be acknowledged (RFC 9147 section 8).
    fn send_key_update(&mut self, now: Instant) {
        if !self.is_complete || !self.flight.is_acknowledged() || self.key_update.is_some() {
            return;
        }
        let Some(update_requested) = self.wanted_key_update.take() else {
            return;
        };
        if !self.keys.can_update_write() {
            // The peer has to live with that (RFC 9147 section 8).
            return;
        }
        let mut flight = ReliableFlight::new(self.config.retransmit_interval, None);
        let queued = Message::KeyUpdate { update_requested }
            .encode()
            .and_then(|body| {
                let sequence = self.take_message_sequence()?;
                flight.push(
                    self.keys.write_epoch(),
                    sequence,
                    HandshakeType::KeyUpdate,
                    body,
                )
            });
        match queued {
            Ok(()) => self.key_update = Some(flight),
            // The connection works until the keys reach their limit.
            Err(error) => warn!("{}: no KeyUpdate at {now:?}: {error}", self.name()),
        }
    }

    fn take_message_sequence(&mut self) -> Result<u16> {
        let sequence = u16::try_from(self.next_message_sequence)
            .map_err(|_| Error::ErrSequenceNumberOverflow)?;
        self.next_message_sequence += 1;
        Ok(sequence)
    }

    /// Does what a step of the handshake asks for.
    fn apply(&mut self, now: Instant, actions: Vec<Action>) -> Result<()> {
        let provider = self.config.provider().clone();
        let crypto = provider.crypto();
        let mut is_new_flight = true;
        for action in actions {
            match action {
                Action::Send {
                    epoch,
                    handshake_type,
                    body,
                } => {
                    if std::mem::take(&mut is_new_flight) {
                        let interval = self.next_interval();
                        let attempts = Some(self.config.maximum_retransmit_number);
                        self.begin_flight(ReliableFlight::new(interval, attempts));
                    }
                    let sequence = self.take_message_sequence()?;
                    debug!("{}: -> {handshake_type} (epoch: {epoch})", self.name());
                    self.flight.push(epoch, sequence, handshake_type, body)?;
                }
                Action::UseDtls12 => return Err(Error::ErrInvalidFsmTransition),
                Action::SendRetry { body } => {
                    self.begin_flight(ReliableFlight::only_repeated(self.next_interval()));
                    let sequence = self.take_message_sequence()?;
                    debug!("{}: -> HelloRetryRequest", self.name());
                    self.flight.push(
                        EPOCH_PLAINTEXT,
                        sequence,
                        HandshakeType::ServerHello,
                        body,
                    )?;
                }
                Action::Write {
                    epoch,
                    suite,
                    secret,
                } => self.keys.install_write(crypto, suite, epoch, secret)?,
                Action::Read {
                    epoch,
                    suite,
                    secret,
                } => {
                    self.keys.install_read(crypto, suite, epoch, secret)?;
                    self.has_new_read_keys = true;
                }
                Action::Complete {
                    suite,
                    exporter_secret,
                } => {
                    self.state.established13 = Some(Established13 {
                        suite,
                        exporter_secret,
                    });
                    self.complete(now);
                }
            }
        }
        Ok(())
    }

    fn begin_flight(&mut self, flight: ReliableFlight) {
        self.flight = flight;
        self.acks.clear();
        self.peer_flight_start = self.fragments.next_message_sequence();
    }

    /// The interval of the last flight, if the network has turned out to be slow or lossy (RFC
    /// 9147 section 5.8.2).
    fn next_interval(&self) -> Duration {
        if self.flight.was_retransmitted() {
            self.flight.interval()
        } else {
            self.config.retransmit_interval
        }
    }

    fn complete(&mut self, now: Instant) {
        self.is_complete = true;
        self.handshake = None;
        self.give_up = None;
        if !self.state.is_client {
            // Our flight is answered, and the last one of the client has no other answer than an
            // ACK. If that is lost, the client sends its flight again (RFC 9147 section 5.8.1).
            self.drop_handshake_flight();
            self.acks.send_now(now);
            if let Some(deadline) = now.checked_add(2 * MAX_SEGMENT_LIFETIME) {
                self.keys.expire_read(EPOCH_HANDSHAKE, deadline);
            }
        }
    }

    /// Sets the time when the handshake fails without another message: as long as it takes for a
    /// flight to use up its attempts.
    fn expect_progress(&mut self, now: Instant) {
        self.give_up = time_for_attempts(
            self.config.retransmit_interval,
            self.config.maximum_retransmit_number,
        )
        .and_then(|time| now.checked_add(time));
    }

    /// Makes datagrams of everything that is due.
    fn flush(&mut self, now: Instant) -> Result<()> {
        if self.undecided.is_some() {
            // A server with DTLS 1.2 does not know them, and may end the handshake.
            self.acks.clear();
        }
        let mtu = self.config.maximum_transmission_unit;
        // An ACK of the handshake must not have a lower epoch than the records it is about (RFC
        // 9147 section 7), and afterwards it has to have the highest one.
        let epoch = self.keys.write_epoch();
        let ack = self.acks.take(now, mtu.saturating_sub(CIPHERTEXT_OVERHEAD));
        if self.is_complete {
            self.acks.forget_acknowledged();
        }

        let mut writer = RecordWriter::new(&mut self.keys, mtu);
        let write = || {
            self.flight.transmit(now, &mut writer)?;
            if let Some(key_update) = &mut self.key_update {
                key_update.transmit(now, &mut writer)?;
            }
            if let Some(numbers) = ack {
                writer.write_record(epoch, ContentType::Ack, &ack::encode(&numbers))?;
            }
            if self.is_complete {
                for data in self.early_writes.drain(..) {
                    writer.write_record(epoch, ContentType::ApplicationData, &data)?;
                }
            }
            Ok(())
        };
        let result = write();
        self.outgoing.extend(writer.finish());
        result
    }

    /// Sends an alert, in a record of its own (RFC 9846 section 5.1).
    fn send_alert(&mut self, description: AlertDescription) {
        debug!("{}: -> alert {description}", self.name());
        let level = match description {
            AlertDescription::CloseNotify => AlertLevel::Warning,
            _ => AlertLevel::Fatal,
        };
        let epoch = self.keys.write_epoch();
        let mut writer = RecordWriter::new(&mut self.keys, self.config.maximum_transmission_unit);
        let content = [level as u8, description as u8];
        if let Err(error) = writer.write_record(epoch, ContentType::Alert, &content) {
            warn!("no alert sent: {error}");
        }
        self.outgoing.extend(writer.finish());
    }

    /// Ends the connection. Only what is in the queues is still handed out.
    fn stop(&mut self) {
        self.closed = true;
        self.handshake = None;
        self.flight.acknowledge_all();
        self.key_update = None;
        self.wanted_key_update = None;
        self.acks.clear();
        self.give_up = None;
        self.early_records.clear();
        self.early_writes.clear();
    }

    pub(crate) fn incoming_application_data(&mut self) -> Option<BytesMut> {
        self.incoming_data.pop_front()
    }

    pub(crate) fn outgoing_datagram(&mut self) -> Option<Datagram> {
        self.outgoing.pop_front()
    }

    /// Sends application data, or keeps it until the handshake is complete.
    ///
    /// # Errors
    ///
    /// Fails if the connection is closed, the data does not fit a record, or the keys have
    /// reached their limit.
    pub(crate) fn write(&mut self, now: Instant, data: &[u8]) -> Result<()> {
        if self.closed {
            return Err(Error::ErrConnClosed);
        }
        if data.len() > MAX_CONTENT_LENGTH {
            return Err(Error::ErrPacketTooBig);
        }
        if !self.is_complete {
            self.early_writes.push_back(data.to_vec());
            return Ok(());
        }
        let epoch = self.keys.write_epoch();
        let mut writer = RecordWriter::new(&mut self.keys, self.config.maximum_transmission_unit);
        let result = writer.write_record(epoch, ContentType::ApplicationData, data);
        self.outgoing.extend(writer.finish());
        result?;
        if self.keys.is_write_update_due() && self.key_update.is_none() {
            self.want_key_update(now, false);
            self.flush(now)?;
        }
        Ok(())
    }

    /// Changes the keys of both directions.
    ///
    /// # Errors
    ///
    /// Fails if the handshake is not complete, or the connection is closed.
    pub(crate) fn update_keys(&mut self, now: Instant) -> Result<()> {
        if self.closed {
            return Err(Error::ErrConnClosed);
        }
        if !self.is_complete {
            return Err(Error::HandshakeInProgress);
        }
        self.want_key_update(now, true);
        self.flush(now)
    }

    pub(crate) fn close(&mut self) {
        if !self.closed {
            self.send_alert(AlertDescription::CloseNotify);
            self.stop();
        }
    }

    pub(crate) fn poll_timeout(&self) -> Option<Instant> {
        if self.closed {
            return None;
        }
        [
            self.flight.poll_timeout(),
            self.key_update
                .as_ref()
                .and_then(ReliableFlight::poll_timeout),
            self.acks.poll_timeout(),
            self.keys.poll_timeout(),
            self.give_up,
        ]
        .into_iter()
        .flatten()
        .min()
    }

    /// Does everything that is due at `now`.
    ///
    /// # Errors
    ///
    /// Fails if the peer does not answer during the handshake.
    pub(crate) fn handle_timeout(&mut self, now: Instant) -> Result<()> {
        if self.closed {
            return Ok(());
        }
        let result = self.handle_deadlines(now);
        self.finish_event(now, result)
    }

    fn handle_deadlines(&mut self, now: Instant) -> StepResult<()> {
        let no_answer = |error| Failure::new(AlertDescription::HandshakeFailure, error);
        if self.give_up.is_some_and(|deadline| deadline <= now) {
            return Err(no_answer(Error::ErrDeadlineExceeded));
        }
        self.keys.handle_timeout(now);
        if let Err(error) = self.flight.handle_timeout(now) {
            if !self.is_complete {
                return Err(no_answer(error));
            }
            // Only the ACKs are missing. The connection may work all the same, and if it does not,
            // others find out, such as the consent checks of ICE.
            self.drop_handshake_flight();
            self.send_key_update(now);
        }
        if let Some(key_update) = &mut self.key_update {
            key_update.handle_timeout(now)?;
        }
        Ok(())
    }

    /// Starts the retransmission timer again from `now`, if it runs.
    pub(crate) fn restart_retransmit_timer(&mut self, now: Instant) {
        self.flight.restart_timer(now);
    }

    pub(crate) fn connection_state(&self) -> &State {
        &self.state
    }

    pub(crate) fn is_handshake_completed(&self) -> bool {
        self.is_complete
    }

    fn name(&self) -> &'static str {
        if self.state.is_client {
            "client"
        } else {
            "server"
        }
    }
}

/// How long a flight waits in total, with its first transmission and `retransmissions` more.
/// `None` if that is forever.
fn time_for_attempts(first_interval: Duration, retransmissions: usize) -> Option<Duration> {
    let mut interval = first_interval;
    let mut total = first_interval;
    for attempt in 0..retransmissions {
        if interval >= MAX_INTERVAL {
            let left = u32::try_from(retransmissions - attempt).ok()?;
            return total.checked_add(interval.checked_mul(left)?);
        }
        interval = (interval * 2).min(MAX_INTERVAL);
        total += interval;
    }
    Some(total)
}
