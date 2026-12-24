#[cfg(test)]
mod carrier_test;

use crate::content::ContentType;
use crate::record_layer::record_layer_header::{RECORD_LAYER_HEADER_SIZE, RecordLayerHeader};
use bytes::BytesMut;
use shared::{TransportContext, TransportMessage};
use std::collections::VecDeque;
use std::time::Instant;

/// Who resends a handshake flight the peer has not answered.
///
/// Exhaustive: the owner is DTLS itself or something outside it, a binary choice.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HandshakeRetransmission {
    /// The DTLS retransmission timer (RFC 6347 §4.2.4), as without a carrier.
    Timer,
    /// A carrier outside DTLS, such as ICE connectivity checks under SPED, resends each flight
    /// until the peer acknowledges it. The timer is idle. The endpoint sends handshake and
    /// ChangeCipherSpec records to
    /// [`Endpoint::poll_handshake_flight`](crate::endpoint::Endpoint::poll_handshake_flight)
    /// and other records to [`Endpoint::poll_transmit`](crate::endpoint::Endpoint::poll_transmit).
    Carrier,
}

/// The datagrams one read or connect produced for one peer, in sending order.
type HandshakeFlight = TransportMessage<Vec<BytesMut>>;

/// The endpoint's retransmission owner, with the flights only a carrier has.
pub(crate) enum Retransmission {
    Timer,
    Carrier { flights: VecDeque<HandshakeFlight> },
}

impl Retransmission {
    /// Changes the owner. Handing back to the timer returns the flights the carrier has not
    /// taken, for the endpoint to send as ordinary transmits.
    pub(crate) fn set(
        &mut self,
        owner: HandshakeRetransmission,
    ) -> Option<VecDeque<HandshakeFlight>> {
        match (std::mem::replace(self, Self::Timer), owner) {
            (Self::Timer, HandshakeRetransmission::Timer) => None,
            (Self::Timer, HandshakeRetransmission::Carrier) => {
                *self = Self::Carrier {
                    flights: VecDeque::new(),
                };
                None
            }
            (carrier @ Self::Carrier { .. }, HandshakeRetransmission::Carrier) => {
                *self = carrier;
                None
            }
            (Self::Carrier { flights }, HandshakeRetransmission::Timer) => Some(flights),
        }
    }

    /// Takes the next flight for the carrier; none under the timer.
    pub(crate) fn poll_flight(&mut self) -> Option<HandshakeFlight> {
        match self {
            Self::Timer => None,
            Self::Carrier { flights } => flights.pop_front(),
        }
    }

    /// The deadline the endpoint should report for a connection whose own timer says `timer`:
    /// none while the carrier owns retransmission.
    pub(crate) fn timer_deadline(&self, timer: Option<Instant>) -> Option<Instant> {
        match self {
            Self::Timer => timer,
            Self::Carrier { .. } => None,
        }
    }

    /// Queues the datagrams one read or connect produced: as ordinary transmits under the
    /// timer, or just the handshake records as one flight under a carrier.
    pub(crate) fn route(
        &mut self,
        transmits: &mut VecDeque<TransportMessage<BytesMut>>,
        now: Instant,
        transport: TransportContext,
        datagrams: Vec<BytesMut>,
    ) {
        match self {
            Self::Timer => route_to(transmits, now, transport, datagrams),
            Self::Carrier { flights } => {
                let mut flight = Vec::new();
                for mut data in datagrams {
                    while !data.is_empty() {
                        let len = handshake_prefix(&data);
                        if len > 0 {
                            flight.push(data.split_to(len));
                        } else {
                            // Alerts and application records do not supersede a
                            // pending flight. Keep them on the normal transmit path.
                            let len = record(&data).map_or(data.len(), |(_, len)| len);
                            transmits.push_back(TransportMessage {
                                now,
                                transport,
                                message: data.split_to(len),
                            });
                        }
                    }
                }
                if !flight.is_empty() {
                    flights.push_back(TransportMessage {
                        now,
                        transport,
                        message: flight,
                    });
                }
            }
        }
    }
}

// The connection can compact several DTLS 1.2 records into one datagram.
// Preserve adjacent handshake records (including CCS) as a single packet.
fn handshake_prefix(data: &[u8]) -> usize {
    let mut offset = 0;
    while let Some((ContentType::Handshake | ContentType::ChangeCipherSpec, len)) =
        record(&data[offset..])
    {
        offset += len;
    }
    offset
}

fn record(mut data: &[u8]) -> Option<(ContentType, usize)> {
    let header = RecordLayerHeader::unmarshal(&mut data).ok()?;
    let len = usize::from(header.content_len);
    (len <= data.len()).then_some((header.content_type, RECORD_LAYER_HEADER_SIZE + len))
}

/// Queues datagrams as ordinary transmits, as without a carrier.
pub(crate) fn route_to(
    transmits: &mut VecDeque<TransportMessage<BytesMut>>,
    now: Instant,
    transport: TransportContext,
    datagrams: Vec<BytesMut>,
) {
    transmits.extend(datagrams.into_iter().map(|message| TransportMessage {
        now,
        transport,
        message,
    }));
}
