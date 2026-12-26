//! The DTLS association.
//!
//! [`DTLSConn`](crate::conn::DTLSConn) joins the handshake state machine to the record layer for one peer: inbound
//! datagrams go in through [`read`](crate::conn::DTLSConn::read), application data comes out through
//! [`incoming_application_data`](crate::conn::DTLSConn::incoming_application_data), and whatever should go on
//! the wire is collected from [`outgoing_raw_packet`](crate::conn::DTLSConn::outgoing_raw_packet).
//!
//! Normally an application drives [`Endpoint`](crate::endpoint::Endpoint) instead, which owns one
//! of these per remote address.

mod selecting;
pub(crate) mod v12;
mod v13;
#[cfg(all(test, any(feature = "crypto-ring", feature = "crypto-aws-lc-rs")))]
mod version_test;

use crate::config::{DtlsVersion, HandshakeConfig};
use crate::curve::named_curve::NamedCurve;
use crate::state::State;
use bytes::BytesMut;
use selecting::Selecting;
use shared::error::{Error, Result};
use std::collections::VecDeque;
use std::sync::Arc;
use std::time::{Duration, Instant};
use v12::Conn12;
use v13::Conn13;

pub(crate) const INITIAL_TICKER_INTERVAL: Duration = Duration::from_secs(1);
pub(crate) const COOKIE_LENGTH: usize = 20;
pub(crate) const DEFAULT_NAMED_CURVE: NamedCurve = NamedCurve::X25519;
pub(crate) const INBOUND_BUFFER_SIZE: usize = 8192;
// Default replay protection window is specified by RFC 6347 Section 4.1.2.6
pub(crate) const DEFAULT_REPLAY_PROTECTION_WINDOW: usize = 64;
/// Most records held in each queue that fills while the handshake is running: records that can't
/// be decrypted yet, and application data that can't be delivered yet. Until the handshake
/// completes the sender is unauthenticated. Anything past the bounds is dropped, as if lost.
pub(crate) const MAX_EARLY_RECORDS: usize = 64;
/// Most bytes held in each of the queues [`MAX_EARLY_RECORDS`] describes.
pub(crate) const MAX_EARLY_BYTES: usize = 128 * 1024;
/// How many times a handshake flight may be retransmitted before the handshake fails.
///
/// Zero means "no retries at all": the first firing of the retransmit timer ends the handshake,
/// so any reply slower than one `retransmit_interval` is fatal. That is almost never what a
/// caller wants, and it is what `ConfigBuilder::build` accidentally used between P7 and this
/// constant being introduced.
pub(crate) const DEFAULT_MAXIMUM_RETRANSMIT_NUMBER: usize = 7;

pub(crate) static INVALID_KEYING_LABELS: &[&str] = &[
    "client finished",
    "server finished",
    "master secret",
    "key expansion",
];

/// A datagram to send, which knows where its handshake records are.
///
/// The records themselves do not always show it: DTLS 1.3 encrypts their type.
#[derive(Default)]
pub(crate) struct Datagram {
    pub(crate) data: BytesMut,
    /// The length of each part, and whether it is of the handshake.
    parts: Vec<(bool, usize)>,
}

impl Datagram {
    /// Adds a record. Adjacent records of the handshake make up one part.
    pub(crate) fn push(&mut self, is_handshake: bool, record: &[u8]) {
        self.data.extend_from_slice(record);
        match self.parts.last_mut() {
            Some((true, len)) if is_handshake => *len += record.len(),
            _ => self.parts.push((is_handshake, record.len())),
        }
    }

    /// Takes the datagram apart, with whether each part is of the handshake.
    pub(crate) fn into_parts(self) -> impl Iterator<Item = (bool, BytesMut)> {
        let Self { mut data, parts } = self;
        parts
            .into_iter()
            .map(move |(is_handshake, len)| (is_handshake, data.split_to(len)))
    }
}

/// One DTLS association. Which protocol it speaks is decided when it is created.
pub struct DTLSConn {
    protocol: Protocol,
}

enum Protocol {
    /// A server that waits for the ClientHello to know the version.
    Selecting(Box<Selecting>),
    V12(Box<Conn12>),
    V13(Box<Conn13>),
}

impl DTLSConn {
    /// Creates a connection in the given role, ready to handshake.
    ///
    /// An `initial_state` is that of a DTLS 1.2 handshake which has completed before.
    pub fn new(
        handshake_config: Arc<HandshakeConfig>,
        is_client: bool,
        initial_state: Option<State>,
    ) -> Self {
        let allows = |version| {
            handshake_config.min_version <= version && version <= handshake_config.max_version
        };
        let protocol = if initial_state.is_none() && allows(DtlsVersion::V1_3) {
            if is_client || !allows(DtlsVersion::V1_2) {
                Protocol::V13(Box::new(Conn13::new(handshake_config, is_client)))
            } else {
                Protocol::Selecting(Box::new(Selecting::new(handshake_config)))
            }
        } else {
            Protocol::V12(Box::new(Conn12::new(
                handshake_config,
                is_client,
                initial_state,
            )))
        };
        Self { protocol }
    }

    /// Begins the handshake: a client gets its ClientHello to send.
    pub(crate) fn start(&mut self, now: Instant) -> Result<()> {
        match &mut self.protocol {
            Protocol::Selecting(_) => Ok(()),
            Protocol::V12(conn) => conn.handshake(now),
            Protocol::V13(conn) => conn.start(now),
        }
    }

    /// Feeds one received datagram into the connection, and goes on with the handshake.
    ///
    /// What there is to send, an alert included, comes from [`Self::outgoing_raw_packet`]
    /// whether or not this fails.
    ///
    /// # Errors
    ///
    /// Fails if a record is malformed, the peer sent a fatal alert or closed the connection, or
    /// the handshake cannot go on.
    pub fn read(&mut self, now: Instant, buf: &[u8]) -> Result<()> {
        match &mut self.protocol {
            Protocol::Selecting(selecting) => match selecting.read(buf) {
                Some(version) => self.use_version(now, version, buf),
                None => Ok(()),
            },
            Protocol::V12(conn) => conn.read(now, buf),
            Protocol::V13(conn) => {
                let result = conn.read(now, buf);
                if conn.must_use_dtls12 {
                    self.fall_back(now, buf)
                } else {
                    result
                }
            }
        }
    }

    /// Goes on with the version for the ClientHello of a client, which is read again.
    fn use_version(&mut self, now: Instant, version: DtlsVersion, datagram: &[u8]) -> Result<()> {
        let Protocol::Selecting(selecting) = &mut self.protocol else {
            return Ok(());
        };
        let config = selecting.config.clone();
        let undecided = std::mem::take(&mut selecting.undecided);
        let writes = std::mem::take(&mut selecting.early_writes);
        self.protocol = match version {
            DtlsVersion::V1_2 => Protocol::V12(Box::new(Conn12::new(config, false, None))),
            DtlsVersion::V1_3 => Protocol::V13(Box::new(Conn13::new(config, false))),
        };
        for data in writes {
            self.write(now, &data)?;
        }
        undecided.read_again(datagram, |data| self.read(now, data))
    }

    /// Goes on with DTLS 1.2 after a server has selected it.
    fn fall_back(&mut self, now: Instant, datagram: &[u8]) -> Result<()> {
        let config = match &self.protocol {
            Protocol::V13(conn) => conn.config().clone(),
            _ => return Ok(()),
        };
        // Something has to be there while the connection is taken apart. It stays if that fails.
        let mut failed = Conn13::new(config, true);
        failed.fail();
        let failed = Protocol::V13(Box::new(failed));
        let Protocol::V13(conn) = std::mem::replace(&mut self.protocol, failed) else {
            return Ok(());
        };
        let (conn, result) = conn.into_dtls12(now, datagram)?;
        self.protocol = Protocol::V12(Box::new(conn));
        result
    }

    /// Takes the next decrypted application payload, if one is ready.
    pub fn incoming_application_data(&mut self) -> Option<BytesMut> {
        match &mut self.protocol {
            Protocol::Selecting(_) => None,
            Protocol::V12(conn) => conn.incoming_application_data(),
            Protocol::V13(conn) => conn.incoming_application_data(),
        }
    }

    /// Takes the next datagram the caller should send.
    pub fn outgoing_raw_packet(&mut self) -> Option<BytesMut> {
        self.outgoing_datagram().map(|datagram| datagram.data)
    }

    /// As [`Self::outgoing_raw_packet`], with what the datagram is made of.
    pub(crate) fn outgoing_datagram(&mut self) -> Option<Datagram> {
        match &mut self.protocol {
            Protocol::Selecting(_) => None,
            Protocol::V12(conn) => conn.outgoing_datagram(),
            Protocol::V13(conn) => conn.outgoing_datagram(),
        }
    }

    /// Queues `p` as application data, encrypting it once the handshake has completed.
    ///
    /// # Errors
    ///
    /// Fails if the connection is closed. With DTLS 1.3, it also fails if `p` is longer than 2^14
    /// bytes, or if the keys have reached their limit and the peer does not answer an update.
    pub fn write(&mut self, now: Instant, p: &[u8]) -> Result<()> {
        match &mut self.protocol {
            Protocol::Selecting(selecting) => {
                selecting.early_writes.push(p.to_vec());
                Ok(())
            }
            Protocol::V12(conn) => conn.write(p),
            Protocol::V13(conn) => conn.write(now, p),
        }
    }

    /// Changes the keys of both directions (RFC 9147 section 8). DTLS 1.3 does that by itself
    /// before they reach their limits.
    ///
    /// # Errors
    ///
    /// Fails with DTLS 1.2, which cannot do that, or if the handshake is not complete.
    pub fn update_keys(&mut self, now: Instant) -> Result<()> {
        match &mut self.protocol {
            Protocol::Selecting(_) => Err(Error::HandshakeInProgress),
            Protocol::V12(_) => Err(Error::ErrUnsupportedProtocolVersion),
            Protocol::V13(conn) => conn.update_keys(now),
        }
    }

    /// Begins an orderly shutdown by queueing a `close_notify` alert.
    pub fn close(&mut self) {
        match &mut self.protocol {
            Protocol::Selecting(selecting) => {
                // Either version closes in the same way.
                let mut conn = Conn13::new(selecting.config.clone(), false);
                conn.close();
                self.protocol = Protocol::V13(Box::new(conn));
            }
            Protocol::V12(conn) => conn.close(),
            Protocol::V13(conn) => conn.close(),
        }
    }

    /// When the connection next needs [`Self::handle_timeout`].
    pub fn poll_timeout(&self) -> Option<Instant> {
        match &self.protocol {
            Protocol::Selecting(_) => None,
            Protocol::V12(conn) => conn.poll_timeout(),
            Protocol::V13(conn) => conn.poll_timeout(),
        }
    }

    /// Does what is due at `now`, such as sending a handshake flight again.
    ///
    /// What there is to send comes from [`Self::outgoing_raw_packet`] whether or not this fails.
    ///
    /// # Errors
    ///
    /// Fails if the handshake has exhausted its retransmissions.
    pub fn handle_timeout(&mut self, now: Instant) -> Result<()> {
        match &mut self.protocol {
            Protocol::Selecting(_) => Ok(()),
            Protocol::V12(conn) => conn.handle_timeout(now),
            Protocol::V13(conn) => conn.handle_timeout(now),
        }
    }

    /// Starts the retransmission timer again from `now`, if it runs.
    pub(crate) fn restart_retransmit_timer(&mut self, now: Instant) {
        match &mut self.protocol {
            Protocol::Selecting(_) => {}
            Protocol::V12(conn) => conn.restart_retransmit_timer(now),
            Protocol::V13(conn) => conn.restart_retransmit_timer(now),
        }
    }

    /// What has been negotiated so far.
    pub fn connection_state(&self) -> &State {
        match &self.protocol {
            Protocol::Selecting(selecting) => &selecting.state,
            Protocol::V12(conn) => conn.connection_state(),
            Protocol::V13(conn) => conn.connection_state(),
        }
    }

    pub(crate) fn is_handshake_completed(&self) -> bool {
        match &self.protocol {
            Protocol::Selecting(_) => false,
            Protocol::V12(conn) => conn.is_handshake_completed(),
            Protocol::V13(conn) => conn.is_handshake_completed(),
        }
    }

    /// Whether the peer sent close_notify. The reply is queued, and the connection is finished.
    pub(crate) fn is_closed_by_peer(&self) -> bool {
        match &self.protocol {
            Protocol::Selecting(_) => false,
            Protocol::V12(conn) => conn.closed_by_peer,
            Protocol::V13(conn) => conn.closed_by_peer,
        }
    }

    /// Whether an error has ended the connection, such as a fatal alert of the peer.
    pub(crate) fn has_failed(&self) -> bool {
        match &self.protocol {
            Protocol::Selecting(_) => false,
            Protocol::V12(conn) => conn.failed,
            Protocol::V13(conn) => conn.failed,
        }
    }

    #[cfg(test)]
    pub(crate) fn v12(&self) -> &Conn12 {
        match &self.protocol {
            Protocol::V12(conn) => conn,
            _ => panic!("not DTLS 1.2"),
        }
    }

    #[cfg(test)]
    pub(crate) fn v12_mut(&mut self) -> &mut Conn12 {
        match &mut self.protocol {
            Protocol::V12(conn) => conn,
            _ => panic!("not DTLS 1.2"),
        }
    }
}

/// What has arrived before the version was known: the records with parts of a handshake message. The
/// connection of the right version reads them again.
#[derive(Default)]
struct Undecided {
    records: VecDeque<Vec<u8>>,
}

impl Undecided {
    /// Keeps a record. The oldest ones make room for it, as the peer sends them again if they are
    /// missing.
    fn push(&mut self, record: &[u8]) {
        while !early_queue_has_room(self.records.iter().map(Vec::len), record.len())
            && self.records.pop_front().is_some()
        {}
        self.records.push_back(record.to_vec());
    }

    /// Reads them, and then all of the datagram that told the version. The result is that of the
    /// latter.
    fn read_again(self, datagram: &[u8], mut read: impl FnMut(&[u8]) -> Result<()>) -> Result<()> {
        for record in &self.records {
            // They were fine before, and must not keep the last one from being read.
            let _ = read(record);
        }
        read(datagram)
    }
}

/// Whether a queue holding records of the sizes in `queued` may take one more of `size` bytes.
fn early_queue_has_room(queued: impl ExactSizeIterator<Item = usize>, size: usize) -> bool {
    queued.len() < MAX_EARLY_RECORDS && queued.sum::<usize>() + size <= MAX_EARLY_BYTES
}
