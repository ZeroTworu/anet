//! Getting the handshake messages of DTLS 1.3 across: which parts to send again, and what to
//! acknowledge (RFC 9147 sections 5.8 and 7).
//!
//! Nothing here reads a clock or waits. The connection passes the time in and asks when it has to
//! come back.

pub(crate) mod ack;
pub(crate) mod flight;
mod ranges;
