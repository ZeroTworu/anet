use crate::alert::Alert;
use crate::conn::v12::Conn12;
use crate::content::*;
use shared::error::*;

use log::*;
use std::fmt;
use std::time::{Duration, Instant};

/// RFC 6347 §4.2.4.1 recommends at least 60 seconds for the backoff ceiling.
const BACKOFF_CEILING: Duration = Duration::from_secs(60);

/// Twice the default TCP MSL (RFC 6347 §4.2.4 and RFC 9293 §3.4.2).
const FINAL_FLIGHT_RECOVERY: Duration = Duration::from_secs(2 * 120);

//use std::io::BufWriter;

// [RFC6347 Section-4.2.4]
//                      +-----------+
//                +---> | PREPARING | <--------------------+
//                |     +-----------+                      |
//                |           |                            |
//                |           | Buffer next flight         |
//                |           |                            |
//                |          \|/                           |
//                |     +-----------+                      |
//                |     |  SENDING  |<------------------+  | Send
//                |     +-----------+                   |  | HelloRequest
//        Receive |           |                         |  |
//           next |           | Send flight             |  | or
//         flight |  +--------+                         |  |
//                |  |        | Set retransmit timer    |  | Receive
//                |  |       \|/                        |  | HelloRequest
//                |  |  +-----------+                   |  | Send
//                +--)--|  WAITING  |-------------------+  | ClientHello
//                |  |  +-----------+   Timer expires   |  |
//                |  |         |                        |  |
//                |  |         +------------------------+  |
//        Receive |  | Send           Read retransmit      |
//           last |  | last                                |
//         flight |  | flight                              |
//                |  |                                     |
//               \|/\|/                                    |
//            +-----------+                                |
//            | FINISHED  | -------------------------------+
//            +-----------+
//                 |  /|\
//                 |   |
//                 +---+
//              Read retransmit
//           Retransmit last flight

#[derive(Copy, Clone, PartialEq)]
pub(crate) enum HandshakeState {
    Errored,
    Preparing,
    Sending,
    Waiting,
    Finished,
}

impl fmt::Display for HandshakeState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            HandshakeState::Errored => write!(f, "Errored"),
            HandshakeState::Preparing => write!(f, "Preparing"),
            HandshakeState::Sending => write!(f, "Sending"),
            HandshakeState::Waiting => write!(f, "Waiting"),
            HandshakeState::Finished => write!(f, "Finished"),
        }
    }
}

pub(crate) fn srv_cli_str(is_client: bool) -> String {
    if is_client {
        return "client".to_owned();
    }
    "server".to_owned()
}

impl Conn12 {
    /// Goes on with the handshake as far as possible. An error ends the connection.
    pub(crate) fn handshake(&mut self, now: Instant) -> Result<()> {
        let result = self.advance_handshake(now);
        if result.is_err() {
            self.fail();
        }
        result
    }

    /// Sends the alert of a flight that cannot be parsed or generated, and gives the error.
    fn flight_error(&mut self, alert: Option<Alert>, err: Option<Error>) -> Error {
        if let Some(alert) = alert {
            self.notify(alert.alert_level, alert.alert_description);
        }
        err.unwrap_or_else(|| Error::Other(format!("{} failed", self.current_flight)))
    }

    fn advance_handshake(&mut self, now: Instant) -> Result<()> {
        loop {
            debug!(
                "[handshake:{}] {}: {}",
                srv_cli_str(self.state.is_client),
                self.current_flight,
                self.current_handshake_state
            );

            if self.current_handshake_state == HandshakeState::Finished
                && !self.is_handshake_completed()
            {
                self.set_handshake_completed(now);
                debug!(
                    "[handshake:{}] is completed",
                    srv_cli_str(self.state.is_client),
                );
                return Ok(());
            }

            let previous_handshake_state = self.current_handshake_state;
            self.current_handshake_state = match previous_handshake_state {
                HandshakeState::Preparing => self.prepare()?,
                HandshakeState::Sending => self.send(now)?,
                HandshakeState::Waiting => self.wait()?,
                HandshakeState::Finished => self.finish()?,
                // The peer has not answered any of the retransmissions.
                HandshakeState::Errored => return Err(Error::ErrDeadlineExceeded),
            };

            if previous_handshake_state == self.current_handshake_state
                && matches!(
                    previous_handshake_state,
                    HandshakeState::Waiting | HandshakeState::Finished
                )
            {
                // Wait for a timeout or an incoming packet. `Finished` self transitions for the same
                // reason `Waiting` does, and has to terminate for a stronger one: an association
                // re-entered here after completing (the RFC 6347 4.2.4 last flight retransmission)
                // has already passed the loop head guard, which only returns while
                // `!is_handshake_completed()`. `send()` queues the flight and yields `Finished`,
                // `finish()` yields `Finished` again, and without this the loop would spin.
                return Ok(());
            }
        }
    }

    fn prepare(&mut self) -> Result<HandshakeState> {
        self.flights = None;

        // RFC 6347 §4.2.4.1 retains the backed-off timeout across flights
        // until one exchange succeeds without retransmission.
        if self.current_retransmit_count == 0 {
            self.current_retransmit_interval = self.handshake_config.retransmit_interval;
        }
        self.current_retransmit_count = 0;
        self.repeated_flight_seqs.clear();
        self.retransmit = self.current_flight.has_retransmit();

        let result =
            self.current_flight
                .generate(&mut self.state, &self.cache, &self.handshake_config);

        match result {
            Err((alert, err)) => return Err(self.flight_error(alert, err)),
            Ok(pkts) => self.flights = Some(pkts),
        };

        let epoch = self.handshake_config.initial_epoch;
        let mut next_epoch = epoch;
        if let Some(pkts) = &mut self.flights {
            for p in pkts {
                p.record.record_layer_header.epoch += epoch;
                if p.record.record_layer_header.epoch > next_epoch {
                    next_epoch = p.record.record_layer_header.epoch;
                }
                if let Content::Handshake(h) = &mut p.record.content {
                    h.handshake_header.message_sequence = self.state.handshake_send_sequence as u16;
                    self.state.handshake_send_sequence += 1;
                }
            }
        }
        if epoch != next_epoch {
            debug!(
                "[handshake:{}] -> changeCipherSpec (epoch: {})",
                srv_cli_str(self.state.is_client),
                next_epoch
            );
            self.set_local_epoch(next_epoch);
        }

        Ok(HandshakeState::Sending)
    }

    pub(crate) fn retransmit_deadline(&self, now: Instant) -> Result<Instant> {
        now.checked_add(self.current_retransmit_interval)
            .ok_or_else(|| {
                Error::Other("DTLS retransmission deadline exceeds Instant range".into())
            })
    }

    fn send(&mut self, now: Instant) -> Result<HandshakeState> {
        // A Sending reached after the association has completed is an RFC 6347 4.2.4
        // retransmission of our own last flight (the peer repeated its final flight), so it returns
        // to Finished and never re-arms the receive timer. Only `Flight6` (the server) overrides
        // `is_last_send_flight`, so on its own that check would send the client — whose last flight
        // is `Flight5` — back into Waiting, where a failed `Flight5::parse` would strand a completed
        // association forever. Gating on completion keeps both roles terminal here.
        let next = if self.current_flight.is_last_send_flight() || self.is_handshake_completed() {
            HandshakeState::Finished
        } else {
            // Neither the initial server wait nor HelloVerifyRequest has a
            // retransmission timer (RFC 6347 §§3.2.1 and 4.2.4).
            if self.retransmit
                && self
                    .flights
                    .as_ref()
                    .is_some_and(|flight| !flight.is_empty())
            {
                self.current_retransmit_timer = Some(self.retransmit_deadline(now)?);
            }
            HandshakeState::Waiting
        };
        if let Some(pkts) = self.flights.clone() {
            self.write_packets(pkts);
        }
        Ok(next)
    }
    fn trigger_retransmit(&mut self) -> HandshakeState {
        if !self.retransmit {
            return HandshakeState::Sending;
        }
        if self.current_retransmit_count >= self.maximum_retransmit_number {
            warn!(
                "[handshake:{}] {} current_retransmit_count {} >= maximum_retransmit_number {}, HandshakeState::Errored",
                srv_cli_str(self.state.is_client),
                self.current_flight,
                self.current_retransmit_count,
                self.maximum_retransmit_number,
            );
            self.current_retransmit_timer = None;
            HandshakeState::Errored
        } else {
            self.current_retransmit_count += 1;
            // Both timer expiry and a repeated peer flight indicate loss. Never
            // shorten an explicitly configured interval longer than the ceiling.
            if self.current_retransmit_interval < BACKOFF_CEILING {
                self.current_retransmit_interval =
                    (self.current_retransmit_interval * 2).min(BACKOFF_CEILING);
            }
            HandshakeState::Sending
        }
    }

    fn wait(&mut self) -> Result<HandshakeState> {
        if self.handshake_rx.take().is_some() {
            debug!(
                "[handshake:{}] {} received handshake packets",
                srv_cli_str(self.state.is_client),
                self.current_flight
            );
            let prev_recv_seq = self.state.handshake_recv_sequence;
            let result = self.current_flight.parse(
                /*&mut self.handle_queue_tx,*/ &mut self.state,
                &self.cache,
                &self.handshake_config,
            );
            match result {
                Err((alert, err)) => {
                    debug!(
                        "[handshake:{}] {} result alert:{:?}, err:{:?}",
                        srv_cli_str(self.state.is_client),
                        self.current_flight,
                        alert,
                        err
                    );

                    // With neither, the flight is only incomplete.
                    if alert.is_some() || err.is_some() {
                        return Err(self.flight_error(alert, err));
                    }
                    if self.has_complete_repeated_peer_flight() {
                        self.repeated_flight_seqs.clear();
                        return Ok(self.trigger_retransmit());
                    }
                }
                Ok(next_flight) => {
                    // A partial or repeated flight must not cancel retransmission.
                    // Only a complete next flight advances the handshake (RFC 6347 4.2.4).
                    self.current_retransmit_timer = None;
                    let new_recv_seq = self.state.handshake_recv_sequence;
                    if new_recv_seq > prev_recv_seq
                        && let (Ok(start), Ok(end)) =
                            (u16::try_from(prev_recv_seq), u16::try_from(new_recv_seq))
                    {
                        self.prev_flight_recv_range = Some((start, end));
                    }
                    self.repeated_flight_seqs.clear();
                    debug!(
                        "[handshake:{}] {} -> {}",
                        srv_cli_str(self.state.is_client),
                        self.current_flight,
                        next_flight
                    );
                    if next_flight.is_last_recv_flight()
                        && self.current_flight.to_string() == next_flight.to_string()
                    {
                        return Ok(HandshakeState::Finished);
                    }
                    self.current_flight = next_flight;
                    return Ok(HandshakeState::Preparing);
                }
            }
        }

        Ok(HandshakeState::Waiting)
    }
    fn finish(&mut self) -> Result<HandshakeState> {
        if self.handshake_rx.take().is_some() {
            debug!(
                "[handshake:{}] {} received handshake packets",
                srv_cli_str(self.state.is_client),
                self.current_flight
            );
            self.current_retransmit_timer = None;
            let result = self.current_flight.parse(
                /*&mut self.handle_queue_tx,*/ &mut self.state,
                &self.cache,
                &self.handshake_config,
            );
            if let Err((alert, err)) = result {
                if let Some(alert) = alert {
                    self.notify(alert.alert_level, alert.alert_description);
                }
                if let Some(err) = err {
                    return Err(err);
                }
            };
        }

        Ok(HandshakeState::Finished)
    }

    pub(crate) fn handshake_timeout(&mut self, now: Instant) -> Result<()> {
        let next_handshake_state = if self.current_handshake_state == HandshakeState::Waiting {
            debug!(
                "[handshake:{}] {} retransmit_timer",
                srv_cli_str(self.state.is_client),
                self.current_flight
            );
            debug!(
                "[handshake:{}] {} current_retransmit_count {} vs maximum_retransmit_number {}",
                srv_cli_str(self.state.is_client),
                self.current_flight,
                self.current_retransmit_count,
                self.maximum_retransmit_number,
            );
            Some(self.trigger_retransmit())
        } else if self.current_handshake_state == HandshakeState::Finished {
            // Only the sender of the handshake's final flight owes this response.
            // The endpoint admits one request per fresh, authenticated repeat of
            // Finished. Never spend the active handshake budget or extend the window.
            if self.current_flight.is_last_send_flight() {
                self.handshake_completed_at
                    .filter(|at| now.saturating_duration_since(*at) <= FINAL_FLIGHT_RECOVERY)
                    .map(|_| HandshakeState::Sending)
            } else if self.current_retransmit_count < self.maximum_retransmit_number {
                // Bound optional replies from the other side to prevent an endless
                // exchange of Finished messages between two completed peers.
                self.current_retransmit_count += 1;
                Some(HandshakeState::Sending)
            } else {
                None
            }
        } else {
            None
        };

        if let Some(next_handshake_state) = next_handshake_state {
            self.current_handshake_state = next_handshake_state;
            self.handshake(now)
        } else {
            Ok(())
        }
    }
}
