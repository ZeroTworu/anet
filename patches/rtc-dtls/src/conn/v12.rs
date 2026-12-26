//! The connection of DTLS 1.2: its handshake state machine and its record layer.

#[cfg(test)]
mod conn_test;

use crate::alert::*;
use crate::application_data::*;
use crate::content::*;
use crate::extension::extension_use_srtp::*;
use crate::flight::flight0::*;
use crate::flight::flight1::*;
use crate::flight::flight5::*;
use crate::flight::flight6::*;
use crate::flight::*;
use crate::fragment_buffer::*;
use crate::handshake::handshake_cache::*;
use crate::handshake::handshake_header::{HANDSHAKE_HEADER_LENGTH, HandshakeHeader};
use crate::handshake::*;
use crate::handshake13::message::ClientHello;
use crate::handshaker::*;
use crate::negotiation::ClientOffer;
use crate::record_layer::record_layer_header::*;
use crate::record_layer::*;
use crate::state::*;
use std::collections::VecDeque;

use shared::{error::*, replay_detector::*};

use super::{Datagram, early_queue_has_room};
use crate::config::HandshakeConfig;
use bytes::BytesMut;
use log::*;
use std::io::BufWriter;
use std::sync::Arc;
use std::time::{Duration, Instant};

/// The shortest piece a handshake message is split into, however small the MTU. Without it, an MTU
/// that barely holds the headers would need more pieces than a peer reassembles.
const MIN_FRAGMENT_LENGTH: usize = 24;

/// What a client has done before the server has selected DTLS 1.2.
pub(crate) struct SentClientHello {
    pub(crate) hello: ClientHello,
    pub(crate) next_record_number: u64,
    pub(crate) interval: Duration,
    pub(crate) was_retransmitted: bool,
}

/// One DTLS 1.2 association: the handshake state machine plus the record layer around it.
pub(crate) struct Conn12 {
    is_client: bool,
    maximum_transmission_unit: usize,
    pub(crate) maximum_retransmit_number: usize,
    replay_protection_window: usize,
    replay_detector: Vec<Box<dyn ReplayDetector>>,
    incoming_decrypted_packets: VecDeque<BytesMut>, // Decrypted Application Data or error, pull by calling `Read`
    incoming_encrypted_packets: VecDeque<Vec<u8>>,
    fragment_buffer: FragmentBuffer,
    pub(crate) cache: HandshakeCache, // caching of handshake messages for verifyData generation
    pub(crate) outgoing_packets: VecDeque<Packet>,
    outgoing_queued_packets: VecDeque<Packet>,
    outgoing_datagrams: VecDeque<Datagram>,

    pub(crate) state: State, // Internal state

    pub(crate) handshake_completed_at: Option<Instant>,
    connection_closed_by_user: bool,
    // closeLock              sync.Mutex
    closed: bool, //  *closer.Closer
    /// The peer sent close_notify. Its reply has been queued; the connection is finished.
    pub(crate) closed_by_peer: bool,
    /// Whether an error has ended the connection.
    pub(crate) failed: bool,
    //handshakeLoopsFinished sync.WaitGroup

    //readDeadline  :deadline.Deadline,
    //writeDeadline :deadline.Deadline,

    //log logging.LeveledLogger
    /*
    reading               chan struct{}
    handshakeRecv         chan chan struct{}
    cancelHandshaker      func()
    cancelHandshakeReader func()
    */
    pub(crate) current_handshake_state: HandshakeState,
    pub(crate) current_retransmit_timer: Option<Instant>,
    pub(crate) current_retransmit_interval: Duration,
    pub(crate) current_retransmit_count: usize,

    pub(crate) current_flight: Box<dyn Flight>,
    pub(crate) flights: Option<Vec<Packet>>,
    pub(crate) handshake_config: Arc<HandshakeConfig>,
    pub(crate) retransmit: bool,
    pub(crate) handshake_rx: Option<()>,
    pub(crate) prev_flight_recv_range: Option<(u16, u16)>,
    pub(crate) repeated_flight_seqs: std::collections::HashSet<u16>,
    /// Whether the datagram most recently passed to [`Self::read`] carried an accepted handshake
    /// record. After completion, only an authenticated repeat of the peer's Finished is accepted.
    /// Reset on every `read`, unlike the sticky `handshake_rx`, so a completed association can tell
    /// an RFC 6347 §4.2.4 last-flight repeat from ordinary post-handshake application data.
    pub(crate) received_handshake_in_last_datagram: bool,
}

impl Conn12 {
    /// Creates a connection in the given role, ready to handshake.
    ///
    /// # Errors
    ///
    /// Fails if the configuration is invalid — no certificate for a server, or an unusable cipher
    /// suite list.
    pub(crate) fn new(
        handshake_config: Arc<HandshakeConfig>,
        is_client: bool,
        initial_state: Option<State>,
    ) -> Self {
        let (state, flight, initial_fsm_state) = if let Some(state) = initial_state {
            let flight = if is_client {
                Box::new(Flight5 {}) as Box<dyn Flight>
            } else {
                Box::new(Flight6 {}) as Box<dyn Flight>
            };

            (state, flight, HandshakeState::Finished)
        } else {
            let flight = if is_client {
                Box::new(Flight1 {}) as Box<dyn Flight>
            } else {
                Box::new(Flight0 {}) as Box<dyn Flight>
            };

            (
                State::new(handshake_config.crypto_provider.clone(), is_client),
                flight,
                HandshakeState::Preparing,
            )
        };

        Self {
            is_client,
            maximum_transmission_unit: handshake_config.maximum_transmission_unit,
            maximum_retransmit_number: handshake_config.maximum_retransmit_number,
            replay_protection_window: handshake_config.replay_protection_window,
            replay_detector: vec![],
            incoming_decrypted_packets: VecDeque::new(),
            incoming_encrypted_packets: VecDeque::new(),
            fragment_buffer: FragmentBuffer::new(),
            outgoing_packets: VecDeque::new(),
            outgoing_queued_packets: VecDeque::new(),
            outgoing_datagrams: VecDeque::new(),

            cache: HandshakeCache::new(),
            state,
            handshake_completed_at: None,
            connection_closed_by_user: false,
            closed: false,
            closed_by_peer: false,
            failed: false,

            current_handshake_state: initial_fsm_state,
            current_retransmit_timer: None,
            current_retransmit_interval: handshake_config.retransmit_interval,
            current_retransmit_count: 0,

            current_flight: flight,
            flights: None,
            handshake_config,
            retransmit: false,
            handshake_rx: None,
            prev_flight_recv_range: None,
            repeated_flight_seqs: std::collections::HashSet::new(),
            received_handshake_in_last_datagram: false,
        }
    }

    /// Goes on for a client that has sent a ClientHello for both versions, after the server has
    /// selected this one.
    ///
    /// # Errors
    ///
    /// Fails if the ClientHello cannot be repeated.
    pub(crate) fn after_client_hello(
        config: Arc<HandshakeConfig>,
        now: Instant,
        sent: SentClientHello,
    ) -> Result<Self> {
        let mut conn = Self::new(config, true, None);
        let offer = ClientOffer::from_sent(&sent.hello)?;
        let mut handshake = Handshake::new(HandshakeMessage::ClientHello(offer.hello(&[])));
        handshake.handshake_header.length =
            handshake.size() as u32 - HANDSHAKE_HEADER_LENGTH as u32;
        let mut raw = vec![];
        handshake.marshal(&mut raw)?;
        conn.cache.push(raw, 0, 0, HandshakeType::ClientHello, true);
        conn.flights = Some(vec![Packet {
            record: RecordLayer::new(PROTOCOL_VERSION1_2, 0, Content::Handshake(handshake)),
            should_encrypt: false,
            reset_local_sequence_number: false,
        }]);

        conn.state.named_curve = super::DEFAULT_NAMED_CURVE;
        conn.state.local_random = offer.random().clone();
        conn.state.client_offer = Some(offer);
        conn.state.handshake_send_sequence = 1;
        conn.state.local_sequence_number = vec![sent.next_record_number];

        conn.current_handshake_state = HandshakeState::Waiting;
        conn.retransmit = true;
        conn.current_retransmit_interval = sent.interval;
        conn.current_retransmit_count = usize::from(sent.was_retransmitted);
        conn.current_retransmit_timer = Some(conn.retransmit_deadline(now)?);
        Ok(conn)
    }

    pub(crate) fn has_complete_repeated_peer_flight(&self) -> bool {
        self.prev_flight_recv_range.is_some_and(|(start, end)| {
            start < end && (start..end).all(|seq| self.repeated_flight_seqs.contains(&seq))
        })
    }

    // Read reads data from the connection.
    /// Takes the next decrypted application payload, if one is ready.
    pub(crate) fn incoming_application_data(&mut self) -> Option<BytesMut> {
        if !self.is_handshake_completed() {
            None
        } else {
            self.incoming_decrypted_packets.pop_front()
        }
    }

    /// Takes the next datagram the caller should send.
    pub(crate) fn outgoing_datagram(&mut self) -> Option<Datagram> {
        if let Err(err) = self.handle_outgoing_packets() {
            warn!(
                "handle_outgoing_packets [{}] with error {}",
                srv_cli_str(self.is_client),
                err
            );
        }
        self.outgoing_datagrams.pop_front()
    }

    // Write writes p to the DTLS connection
    /// Queues `p` as application data, encrypting it once the handshake has completed.
    ///
    /// # Errors
    ///
    /// Fails if the connection is closed or the handshake has not finished.
    pub(crate) fn write(&mut self, p: &[u8]) -> Result<()> {
        if self.is_connection_closed() {
            return Err(Error::ErrConnClosed);
        }

        let pkt = Packet {
            record: RecordLayer::new(
                PROTOCOL_VERSION1_2,
                self.get_local_epoch(),
                Content::ApplicationData(ApplicationData {
                    data: BytesMut::from(p),
                }),
            ),
            should_encrypt: true,
            reset_local_sequence_number: false,
        };

        if self.is_handshake_completed() {
            self.write_packets(vec![pkt]);
        } else {
            self.outgoing_queued_packets.push_back(pkt);
        }

        Ok(())
    }

    // Close closes the connection.
    /// Begins an orderly shutdown by queueing a `close_notify` alert.
    pub(crate) fn close(&mut self) {
        if !self.closed {
            self.closed = true;

            // Discard error from notify() to return non-error on the first user call of Close()
            // even if the underlying connection is already closed.
            self.notify(AlertLevel::Warning, AlertDescription::CloseNotify);
        }
    }

    /// connection_state returns basic DTLS details about the connection.
    /// Note that this replaced the `Export` function of v1.
    pub(crate) fn connection_state(&self) -> &State {
        &self.state
    }

    /// selected_srtp_protection_profile returns the SRTPProtectionProfile
    /// negotiated via the `use_srtp` extension
    /// ([`SrtpProtectionProfile::Unsupported`] when SRTP is not negotiated).
    pub(crate) fn selected_srtp_protection_profile(&self) -> SrtpProtectionProfile {
        self.state.srtp_protection_profile
    }

    pub(crate) fn notify(&mut self, level: AlertLevel, desc: AlertDescription) {
        self.write_packets(vec![Packet {
            record: RecordLayer::new(
                PROTOCOL_VERSION1_2,
                self.get_local_epoch(),
                Content::Alert(Alert {
                    alert_level: level,
                    alert_description: desc,
                }),
            ),
            // Everything after our ChangeCipherSpec is encrypted, also before the handshake ends.
            should_encrypt: self.get_local_epoch() != 0,
            reset_local_sequence_number: false,
        }]);
    }

    pub(crate) fn write_packets(&mut self, pkts: Vec<Packet>) {
        for pkt in pkts {
            self.outgoing_packets.push_back(pkt);
        }
    }

    fn handle_outgoing_packets(&mut self) -> Result<()> {
        if self.is_handshake_completed() {
            while let Some(mut pkt) = self.outgoing_queued_packets.pop_front() {
                pkt.record.record_layer_header.epoch = self.get_local_epoch();
                self.write_packets(vec![pkt]);
            }
        }

        let mut records = vec![];
        while let Some(p) = self.outgoing_packets.pop_front() {
            if let Content::Handshake(h) = &p.record.content {
                let mut handshake_raw = vec![];
                {
                    let mut writer = BufWriter::<&mut Vec<u8>>::new(handshake_raw.as_mut());
                    p.record.marshal(&mut writer)?;
                }
                debug!(
                    "Send [handshake:{}] -> {} (epoch: {}, seq: {})",
                    srv_cli_str(self.is_client),
                    h.handshake_header.handshake_type,
                    p.record.record_layer_header.epoch,
                    h.handshake_header.message_sequence
                );
                self.cache.push(
                    handshake_raw[RECORD_LAYER_HEADER_SIZE..].to_vec(),
                    p.record.record_layer_header.epoch,
                    h.handshake_header.message_sequence,
                    h.handshake_header.handshake_type,
                    self.is_client,
                );

                let fragments = self.process_handshake_packet(&p, h)?;
                records.extend(fragments.into_iter().map(|fragment| (true, fragment)));
            } else {
                /*if let Content::Alert(a) = &p.record.content {
                    if a.alert_description == AlertDescription::CloseNotify {
                        closed = true;
                    }
                }*/

                // It goes with the handshake message that follows it.
                let is_handshake = matches!(p.record.content, Content::ChangeCipherSpec(_));
                records.push((is_handshake, self.process_packet(p)?));
            }
        }

        self.outgoing_datagrams
            .extend(compact_records(&records, self.maximum_transmission_unit));

        Ok(())
    }

    fn process_packet(&mut self, mut p: Packet) -> Result<Vec<u8>> {
        let epoch = p.record.record_layer_header.epoch as usize;
        let seq = {
            while self.state.local_sequence_number.len() <= epoch {
                self.state.local_sequence_number.push(0);
            }

            self.state.local_sequence_number[epoch] += 1;
            self.state.local_sequence_number[epoch] - 1
        };
        //debug!("{}: seq = {}", srv_cli_str(is_client), seq);

        if seq > MAX_SEQUENCE_NUMBER {
            // RFC 6347 Section 4.1.0
            // The implementation must either abandon an association or rehandshake
            // prior to allowing the sequence number to wrap.
            return Err(Error::ErrSequenceNumberOverflow);
        }
        p.record.record_layer_header.sequence_number = seq;

        // Marshal straight into the Vec: `BufWriter` would heap-allocate an
        // 8 KiB staging buffer for every outbound record.
        let mut raw_packet = vec![];
        p.record.marshal(&mut raw_packet)?;

        if p.should_encrypt
            && let Some(cipher_suite) = &mut self.state.cipher_suite
        {
            raw_packet = cipher_suite.encrypt(&p.record.record_layer_header, &raw_packet)?;
        }

        Ok(raw_packet)
    }

    fn process_handshake_packet(&mut self, p: &Packet, h: &Handshake) -> Result<Vec<Vec<u8>>> {
        let mut raw_packets = vec![];

        let handshake_fragments = Conn12::fragment_handshake(self.maximum_transmission_unit, h)?;

        let epoch = p.record.record_layer_header.epoch as usize;

        while self.state.local_sequence_number.len() <= epoch {
            self.state.local_sequence_number.push(0);
        }

        for handshake_fragment in &handshake_fragments {
            let seq = {
                self.state.local_sequence_number[epoch] += 1;
                self.state.local_sequence_number[epoch] - 1
            };
            //debug!("seq = {}", seq);
            if seq > MAX_SEQUENCE_NUMBER {
                return Err(Error::ErrSequenceNumberOverflow);
            }

            let record_layer_header = RecordLayerHeader {
                protocol_version: p.record.record_layer_header.protocol_version,
                content_type: p.record.record_layer_header.content_type,
                content_len: handshake_fragment.len() as u16,
                epoch: p.record.record_layer_header.epoch,
                sequence_number: seq,
            };

            let mut record_layer_header_bytes = vec![];
            {
                let mut writer = BufWriter::<&mut Vec<u8>>::new(record_layer_header_bytes.as_mut());
                record_layer_header.marshal(&mut writer)?;
            }

            //p.record.record_layer_header = record_layer_header;

            let mut raw_packet = vec![];
            raw_packet.extend_from_slice(&record_layer_header_bytes);
            raw_packet.extend_from_slice(handshake_fragment);
            if p.should_encrypt
                && let Some(cipher_suite) = &mut self.state.cipher_suite
            {
                raw_packet = cipher_suite.encrypt(&record_layer_header, &raw_packet)?;
            }

            raw_packets.push(raw_packet);
        }

        Ok(raw_packets)
    }

    fn fragment_handshake(maximum_transmission_unit: usize, h: &Handshake) -> Result<Vec<Vec<u8>>> {
        let mut content = vec![];
        {
            let mut writer = BufWriter::<&mut Vec<u8>>::new(content.as_mut());
            h.handshake_message.marshal(&mut writer)?;
        }

        let mut fragmented_handshakes = vec![];

        // Of the messages of a DTLS 1.2 handshake, only Finished is encrypted, and it is too short to
        // be split. So no room is needed for what encryption adds.
        let maximum_fragment_length = maximum_transmission_unit
            .saturating_sub(RECORD_LAYER_HEADER_SIZE + HANDSHAKE_HEADER_LENGTH)
            .max(MIN_FRAGMENT_LENGTH);
        let mut content_fragments = split_bytes(&content, maximum_fragment_length);
        if content_fragments.is_empty() {
            content_fragments = vec![vec![]];
        }

        let mut offset = 0;
        for content_fragment in &content_fragments {
            let content_fragment_len = content_fragment.len();

            let handshake_header_fragment = HandshakeHeader {
                handshake_type: h.handshake_header.handshake_type,
                length: h.handshake_header.length,
                message_sequence: h.handshake_header.message_sequence,
                fragment_offset: offset as u32,
                fragment_length: content_fragment_len as u32,
            };

            offset += content_fragment_len;

            let mut handshake_header_fragment_raw = vec![];
            {
                let mut writer =
                    BufWriter::<&mut Vec<u8>>::new(handshake_header_fragment_raw.as_mut());
                handshake_header_fragment.marshal(&mut writer)?;
            }

            let mut fragmented_handshake = vec![];
            fragmented_handshake.extend_from_slice(&handshake_header_fragment_raw);
            fragmented_handshake.extend_from_slice(content_fragment);

            fragmented_handshakes.push(fragmented_handshake);
        }

        Ok(fragmented_handshakes)
    }

    pub(crate) fn set_handshake_completed(&mut self, now: Instant) {
        self.handshake_completed_at = Some(now);
        // Handshake records are no longer reassembled, so release whatever is left.
        self.fragment_buffer = FragmentBuffer::new();
    }

    pub(crate) fn is_handshake_completed(&self) -> bool {
        self.handshake_completed_at.is_some()
    }

    /// Feeds one received datagram into the connection, and goes on with the handshake.
    ///
    /// What there is to send, an alert included, comes from [`Self::outgoing_datagram`]
    /// whether or not this fails.
    ///
    /// # Errors
    ///
    /// Fails if a record is malformed, the peer sent a fatal alert or closed the connection, or
    /// the handshake cannot go on.
    pub(crate) fn read(&mut self, now: Instant, buf: &[u8]) -> Result<()> {
        if self.closed {
            return Ok(());
        }
        self.read_records(buf)?;
        if !self.is_handshake_completed() {
            self.handshake(now)?;
            // Drain any queued future-epoch packets (e.g. Finished that arrived
            // before ChangeCipherSpec bumped remote_epoch). If draining sets
            // handshake_rx, run handshake() again so the FSM can advance.
            let is_handshake = self.handle_incoming_queued_packets()?;
            if is_handshake && !self.is_handshake_completed() {
                self.handshake(now)?;
            }
        } else if self.received_handshake_in_last_datagram {
            // RFC 6347 4.2.4: this datagram carried an authenticated repeat of the peer's
            // Finished, so our final flight may have been lost and has to be sent again.
            // The gate is this datagram's accepted handshake record, not
            // the sticky `handshake_rx` flag, so ordinary post-handshake application data can
            // never provoke a spurious flight (certificate included, for a client). The
            // association is complete, so the FSM above is skipped, and `send()` never arms
            // `current_retransmit_timer` on the completed path, so `handle_timeout` cannot fire
            // for it either. `handshake_timeout`'s Finished branch regenerates the flight — with
            // fresh record sequence numbers, since a verbatim replay would be dropped by the
            // peer's replay window (4.1.2.6) — during the recovery window.
            // Clear `handshake_rx` first so
            // that retransmission re-sends the buffered flight instead of re-parsing the whole
            // transcript in `finish()`.
            self.handshake_rx = None;
            self.handshake_timeout(now)?;
        }
        Ok(())
    }

    /// When the connection next needs [`Self::handle_timeout`].
    pub(crate) fn poll_timeout(&self) -> Option<Instant> {
        self.current_retransmit_timer
    }

    /// Does what is due at `now`: sends the last handshake flight again if the peer has not
    /// answered it in time.
    ///
    /// What there is to send comes from [`Self::outgoing_datagram`] whether or not this fails.
    ///
    /// # Errors
    ///
    /// Fails if the handshake has exhausted its retransmissions.
    pub(crate) fn handle_timeout(&mut self, now: Instant) -> Result<()> {
        if self.poll_timeout().is_none_or(|deadline| now < deadline) {
            return Ok(());
        }
        self.current_retransmit_timer = None;
        if self.is_handshake_completed() {
            return Ok(());
        }
        self.handshake_timeout(now)
    }

    /// Starts the retransmission timer again from `now`, if it runs.
    pub(crate) fn restart_retransmit_timer(&mut self, now: Instant) {
        // If the new deadline overflows, keep the previous timer. The
        // driver can then observe the error through handle_timeout.
        if self.current_retransmit_timer.is_some()
            && let Ok(deadline) = self.retransmit_deadline(now)
        {
            self.current_retransmit_timer = Some(deadline);
        }
    }

    /// Takes in the records of one received datagram.
    ///
    /// Records whether this datagram carried a handshake record in
    /// `received_handshake_in_last_datagram`, which a completed association uses to tell an
    /// RFC 6347 §4.2.4 last-flight repeat from ordinary post-handshake application data.
    ///
    /// # Errors
    ///
    /// Fails if the record is malformed or fails authentication.
    fn read_records(&mut self, buf: &[u8]) -> Result<()> {
        // Per RFC 6347: buffer future-epoch packets only until Finished is received
        // (i.e. until handshake completes). After that, discard them.
        let enqueue = !self.is_handshake_completed();
        self.received_handshake_in_last_datagram = false;
        for pkt in unpack_datagram(buf)? {
            let (hs, alert, err) = self.handle_incoming_packet(pkt, enqueue);
            self.end_on_alert(alert, err)?;

            if hs {
                self.received_handshake_in_last_datagram = true;
                self.handshake_rx = Some(());
            }
        }

        Ok(())
    }

    /// Sends the alert that a record led to, if any, and ends the connection with it.
    ///
    /// # Errors
    ///
    /// Fails if the connection is over.
    fn end_on_alert(&mut self, alert: Option<Alert>, err: Option<Error>) -> Result<()> {
        if let Some(alert) = alert {
            self.notify(alert.alert_level, alert.alert_description);
            if alert.alert_description == AlertDescription::CloseNotify {
                // It is only sent here as the reply to the peer's own.
                self.closed_by_peer = true;
            } else {
                self.fail();
            }
            return Err(Error::ErrAlertFatalOrClose);
        }
        match err {
            Some(err) => {
                self.fail();
                Err(err)
            }
            None => Ok(()),
        }
    }

    /// Ends the connection because of an error. Only what is queued is still handed out, such as
    /// the alert (RFC 5246 Section 7.2.2).
    pub(crate) fn fail(&mut self) {
        self.failed = true;
        self.closed = true;
        self.current_retransmit_timer = None;
        self.flights = None;
        self.outgoing_queued_packets.clear();
        self.incoming_encrypted_packets.clear();
    }

    pub(crate) fn handle_incoming_queued_packets(&mut self) -> Result<bool> {
        // Drain queued future-epoch packets once the cipher suite is initialized,
        // which may happen before handshake_completed (e.g. Finished arrived before
        // ChangeCipherSpec bumped remote_epoch, so Finished was queued).
        let cipher_ready = self
            .state
            .cipher_suite
            .as_ref()
            .is_some_and(|cs| cs.is_initialized());
        let mut is_handshake = false;
        if cipher_ready {
            while let Some(p) = self.incoming_encrypted_packets.pop_front() {
                let (hs, alert, err) = self.handle_incoming_packet(p, false); // don't re-enqueue
                if hs {
                    is_handshake = true;
                    self.handshake_rx = Some(());
                }
                self.end_on_alert(alert, err)?;
            }
        }

        Ok(is_handshake)
    }

    /// Holds a record that can't be decrypted yet, unless the queue is full.
    ///
    /// Dropping is safe for a genuine record: the peer retransmits its flight, and by then the
    /// cipher suite is initialized, the queue is drained, and nothing needs to be queued.
    fn enqueue_encrypted_packet(&mut self, pkt: Vec<u8>) {
        if early_queue_has_room(
            self.incoming_encrypted_packets.iter().map(Vec::len),
            pkt.len(),
        ) {
            self.incoming_encrypted_packets.push_back(pkt);
        } else {
            debug!(
                "{}: early record queue is full, dropping packet",
                srv_cli_str(self.is_client)
            );
        }
    }

    fn handle_incoming_packet(
        &mut self,
        mut pkt: Vec<u8>,
        enqueue: bool,
    ) -> (bool, Option<Alert>, Option<Error>) {
        // Parse the 13-byte header from the slice directly: `BufReader` would
        // heap-allocate an 8 KiB buffer for every inbound record.
        let mut reader = pkt.as_slice();
        let h = match RecordLayerHeader::unmarshal(&mut reader) {
            Ok(h) => h,
            Err(err) => {
                // Decode error must be silently discarded
                // [RFC6347 Section-4.1.2.7]
                debug!(
                    "{}: discarded broken packet: {}",
                    srv_cli_str(self.is_client),
                    err
                );
                return (false, None, None);
            }
        };

        // ChangeCipherSpec isn't authenticated, so anyone can send one. The only one there is, as
        // renegotiation isn't supported, is that of the handshake, from epoch 0 to epoch 1. Any
        // other must not change the epoch, take up a replay detector, or be answered by an alert.
        if h.content_type == ContentType::ChangeCipherSpec
            && (h.epoch != 0 || self.is_handshake_completed())
        {
            debug!(
                "{}: discarded unexpected ChangeCipherSpec (epoch: {}, seq: {})",
                srv_cli_str(self.is_client),
                h.epoch,
                h.sequence_number,
            );
            return (false, None, None);
        }

        // Validate epoch
        let epoch = self.state.remote_epoch;
        if h.epoch > epoch {
            if h.epoch > epoch + 1 {
                debug!(
                    "{}: discarded future packet (epoch: {}, seq: {})",
                    srv_cli_str(self.is_client),
                    h.epoch,
                    h.sequence_number,
                );
                return (false, None, None);
            }
            if enqueue {
                debug!(
                    "{}: received packet of next epoch, queuing packet",
                    srv_cli_str(self.is_client)
                );
                self.enqueue_encrypted_packet(pkt);
            }
            return (false, None, None);
        }

        // Once the handshake has completed, a genuine peer only sends old-epoch handshake
        // records, to repeat its final flight (RFC 6347 4.2.4 retransmission relies on them).
        // Any other old-epoch record is plaintext that can only be forged or stale: acting on it
        // (an alert, or our fatal alert answering bad ApplicationData, ChangeCipherSpec or an
        // undecodable record) would let anyone spoofing the peer's address tear down the
        // association without keys. So it is silently discarded [RFC6347 Section-4.1.2.7].
        // Before the handshake completes, old epochs must be accepted [RFC6347 Section-4.1].
        if h.epoch < epoch
            && self.is_handshake_completed()
            && h.content_type != ContentType::Handshake
        {
            debug!(
                "{}: discarded {:?} record from old epoch {} (current: {}, seq: {})",
                srv_cli_str(self.is_client),
                h.content_type,
                h.epoch,
                epoch,
                h.sequence_number,
            );
            return (false, None, None);
        }

        // Anti-replay protection
        while self.replay_detector.len() <= h.epoch as usize {
            self.replay_detector
                .push(Box::new(SlidingWindowDetector::new(
                    self.replay_protection_window,
                    MAX_SEQUENCE_NUMBER,
                )));
        }

        let ok = self.replay_detector[h.epoch as usize].check(h.sequence_number);
        if !ok {
            debug!(
                "{}: discarded duplicated packet (epoch: {}, seq: {})",
                srv_cli_str(self.is_client),
                h.epoch,
                h.sequence_number,
            );
            return (false, None, None);
        }

        // Decrypt
        if h.epoch != 0 {
            let invalid_cipher_suite = {
                if let Some(cipher_suite) = &self.state.cipher_suite {
                    !cipher_suite.is_initialized()
                } else {
                    true
                }
            };
            if invalid_cipher_suite {
                if enqueue {
                    debug!(
                        "{}: handshake not finished, queuing packet",
                        srv_cli_str(self.is_client)
                    );
                    self.enqueue_encrypted_packet(pkt);
                }
                return (false, None, None);
            }

            if let Some(cipher_suite) = &mut self.state.cipher_suite {
                pkt = match cipher_suite.decrypt(&pkt) {
                    Ok(pkt) => pkt,
                    Err(err) => {
                        debug!("{}: decrypt failed: {}", srv_cli_str(self.is_client), err);

                        // During a PSK handshake, a decrypt failure means a key mismatch, so
                        // alert. Afterwards, anyone can forge such a record, so silently
                        // discard it [RFC6347 Section-4.1.2.7].
                        if cipher_suite.is_psk() && !self.is_handshake_completed() {
                            return (
                                false,
                                Some(Alert {
                                    alert_level: AlertLevel::Fatal,
                                    alert_description: AlertDescription::UnknownPskIdentity,
                                }),
                                None,
                            );
                        } else {
                            return (false, None, None);
                        }
                    }
                };
            }
        }

        // Once complete, neither plaintext handshake records nor a new transcript
        // may trigger a last-flight retransmission. Authenticate a repeat and match it
        // against the Finished already received before signaling the endpoint.
        if self.is_handshake_completed() && h.content_type == ContentType::Handshake {
            let repeats_finished = h.epoch != 0
                && self.cache.matches_received_finished(
                    &pkt[RECORD_LAYER_HEADER_SIZE..],
                    h.epoch,
                    !self.is_client,
                );
            if repeats_finished {
                self.replay_detector[h.epoch as usize].accept();
            }
            return (repeats_finished, None, None);
        }

        let is_handshake = match self.fragment_buffer.push(&pkt) {
            Ok(is_handshake) => is_handshake,
            Err(err) => {
                // Decode error must be silently discarded
                // [RFC6347 Section-4.1.2.7]
                debug!(
                    "{}: defragment failed: {}",
                    srv_cli_str(self.is_client),
                    err
                );
                return (false, None, None);
            }
        };
        if is_handshake {
            self.replay_detector[h.epoch as usize].accept();
            if self.current_handshake_state == HandshakeState::Waiting {
                self.cache.match_repeated_messages(
                    &pkt[RECORD_LAYER_HEADER_SIZE..],
                    h.epoch,
                    !self.is_client,
                    None,
                    Some(&mut self.repeated_flight_seqs),
                );
            }
            while let Ok((out, epoch)) = self.fragment_buffer.pop() {
                //log::debug!("Extension Debug: out.len()={}", out.len());
                let mut reader = out.as_slice();
                let raw_handshake = match Handshake::unmarshal(&mut reader) {
                    Ok(rh) => {
                        debug!(
                            "Recv [handshake:{}] -> {} (epoch: {}, seq: {})",
                            srv_cli_str(self.is_client),
                            rh.handshake_header.handshake_type,
                            h.epoch,
                            rh.handshake_header.message_sequence
                        );
                        rh
                    }
                    Err(err) => {
                        debug!(
                            "{}: handshake parse failed: {}",
                            srv_cli_str(self.is_client),
                            err
                        );
                        // The handshake cannot go on without its Hello [RFC5246 Section-7.2.2].
                        if matches!(
                            out.first().copied().map(HandshakeType::from),
                            Some(HandshakeType::ClientHello | HandshakeType::ServerHello)
                        ) {
                            return (
                                false,
                                Some(Alert {
                                    alert_level: AlertLevel::Fatal,
                                    alert_description: AlertDescription::DecodeError,
                                }),
                                Some(err),
                            );
                        }
                        continue;
                    }
                };

                self.cache.push(
                    out,
                    epoch,
                    raw_handshake.handshake_header.message_sequence,
                    raw_handshake.handshake_header.handshake_type,
                    !self.is_client,
                );
            }

            return (true, None, None);
        }

        let mut reader = pkt.as_slice();
        let r = match RecordLayer::unmarshal(&mut reader) {
            Ok(r) => r,
            Err(err) => {
                return (
                    false,
                    Some(Alert {
                        alert_level: AlertLevel::Fatal,
                        alert_description: AlertDescription::DecodeError,
                    }),
                    Some(err),
                );
            }
        };

        match r.content {
            Content::Alert(a) => {
                debug!("{}: <- {}", srv_cli_str(self.is_client), a);
                self.replay_detector[h.epoch as usize].accept();
                if a.alert_description == AlertDescription::CloseNotify {
                    // Respond with a close_notify [RFC5246 Section 7.2.1]
                    let reply = Alert {
                        alert_level: AlertLevel::Warning,
                        alert_description: AlertDescription::CloseNotify,
                    };
                    return (false, Some(reply), None);
                }
                // A fatal alert ends the connection at once, and has no reply. After a warning,
                // the connection can go on [RFC5246 Section 7.2.2].
                let err =
                    (a.alert_level == AlertLevel::Fatal).then_some(Error::ErrAlertFatalOrClose);
                return (false, None, err);
            }
            Content::ChangeCipherSpec(_) => {
                let invalid_cipher_suite = {
                    if let Some(cipher_suite) = &self.state.cipher_suite {
                        !cipher_suite.is_initialized()
                    } else {
                        true
                    }
                };

                if invalid_cipher_suite {
                    if enqueue {
                        debug!(
                            "{}: CipherSuite not initialized, queuing packet",
                            srv_cli_str(self.is_client)
                        );
                        self.enqueue_encrypted_packet(pkt);
                    }
                    return (false, None, None);
                }

                debug!(
                    "{}: <- ChangeCipherSpec (epoch: {})",
                    srv_cli_str(self.is_client),
                    h.epoch
                );

                if epoch == 0 {
                    self.state.remote_epoch = 1;
                    self.replay_detector[h.epoch as usize].accept();
                }
            }
            Content::ApplicationData(a) => {
                if h.epoch == 0 {
                    warn!(
                        "{}: <- Unexpected ApplicationData Message",
                        srv_cli_str(self.is_client),
                    );
                    return (
                        false,
                        Some(Alert {
                            alert_level: AlertLevel::Fatal,
                            alert_description: AlertDescription::UnexpectedMessage,
                        }),
                        Some(Error::ErrApplicationDataEpochZero),
                    );
                }

                // Not delivered until the handshake completes, so bounded until then.
                if !self.is_handshake_completed()
                    && !early_queue_has_room(
                        self.incoming_decrypted_packets.iter().map(BytesMut::len),
                        a.data.len(),
                    )
                {
                    debug!(
                        "{}: early application data queue is full, dropping packet",
                        srv_cli_str(self.is_client)
                    );
                    return (false, None, None);
                }

                self.replay_detector[h.epoch as usize].accept();

                self.incoming_decrypted_packets.push_back(a.data);
            }
            _ => {
                warn!(
                    "{}: <- Unexpected Handshake Message",
                    srv_cli_str(self.is_client),
                );
                return (
                    false,
                    Some(Alert {
                        alert_level: AlertLevel::Fatal,
                        alert_description: AlertDescription::UnexpectedMessage,
                    }),
                    Some(Error::ErrUnhandledContextType),
                );
            }
        };

        (false, None, None)
    }

    fn is_connection_closed(&self) -> bool {
        self.closed
    }

    pub(crate) fn set_local_epoch(&mut self, epoch: u16) {
        self.state.local_epoch = epoch;
    }

    pub(crate) fn get_local_epoch(&self) -> u16 {
        self.state.local_epoch
    }
}

/// Joins `records`, each with whether it belongs to the handshake, into datagrams of the MTU.
fn compact_records(records: &[(bool, Vec<u8>)], maximum_transmission_unit: usize) -> Vec<Datagram> {
    let mut datagrams = vec![];
    let mut current = Datagram::default();

    for (is_handshake, record) in records {
        if !current.data.is_empty()
            && current.data.len() + record.len() >= maximum_transmission_unit
        {
            datagrams.push(std::mem::take(&mut current));
        }
        current.push(*is_handshake, record);
    }

    if !current.data.is_empty() {
        datagrams.push(current);
    }

    datagrams
}

fn split_bytes(bytes: &[u8], split_len: usize) -> Vec<Vec<u8>> {
    let mut splits = vec![];
    let num_bytes = bytes.len();
    for i in (0..num_bytes).step_by(split_len) {
        let mut j = i + split_len;
        if j > num_bytes {
            j = num_bytes;
        }

        splits.push(bytes[i..j].to_vec());
    }

    splits
}
