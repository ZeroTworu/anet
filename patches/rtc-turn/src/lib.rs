#![warn(rust_2018_idioms)]
#![warn(missing_docs)]
#![allow(dead_code)]

//! TURN for the Sans-I/O WebRTC stack.
//!
//! Traversal Using Relays around NAT ([RFC 5766]) with IPv6 support ([RFC 6156]). TURN is
//! ICE's fallback: when no direct path between two peers can be found, each relays its
//! media through a server, which allocates a public address on their behalf.
//!
//! # Structure
//!
//! * [`client`] — the Sans-I/O client: allocate a relayed address, create permissions,
//!   bind channels, and send or receive through the allocation. It owns no sockets.
//! * [`proto`] — the TURN-specific STUN attributes and methods (`ALLOCATE`,
//!   `CREATE-PERMISSION`, `CHANNEL-BIND`, `XOR-RELAYED-ADDRESS`, ChannelData framing),
//!   built on [`rtc-stun`].
//! * [`server`] — a bounded Sans-I/O UDP server: the host owns relay sockets, feeds it
//!   datagrams and time, and consumes allocation, release and forwarding events.
//!
//! # Example
//!
//! A client is configured with the server to allocate from and the long-term credentials to
//! authenticate with; driving it is then a matter of feeding it datagrams and polling for
//! [`Event`](client::Event)s:
//!
//! ```
//! use rtc_turn::client::ClientConfig;
//! use shared::TransportProtocol;
//!
//! // The client does no I/O, so the application looks up the name of the server. The STUN server
//! // is only for Binding requests, and the retransmission timeout has a default.
//! let server = "192.0.2.1:3478".parse().unwrap();
//! let config = ClientConfig::default()
//!     .with_turn_serv_addr(server)
//!     .with_local_addr("0.0.0.0:0".parse().unwrap())
//!     .with_transport_protocol(TransportProtocol::UDP)
//!     .with_username("user".to_owned())
//!     .with_password("pass".to_owned())
//!     .with_realm("example.com".to_owned());
//! assert_eq!(config.turn_serv_addr, Some(server));
//! ```
//!
//! Most applications do not depend on this crate directly — [`rtc-ice`] gathers relay
//! candidates through it, and the [`rtc`](https://docs.rs/rtc) crate drives that.
//! Applications hosting a TURN server use [`server::Server`] directly; see
//! `examples/turn_server_udp.rs` for a runtime-independent UDP host.
//!
//! [RFC 5766]: https://datatracker.ietf.org/doc/html/rfc5766
//! [RFC 6156]: https://datatracker.ietf.org/doc/html/rfc6156
//! [`rtc-stun`]: https://docs.rs/rtc-stun
//! [`rtc-ice`]: https://docs.rs/rtc-ice

/// The Sans-I/O TURN client: allocate a relayed address and send through it.
/// The crypto provider API.
///
/// Re-exported because this crate's public constructors take an
/// [`Arc<dyn RTCCryptoProvider>`](crypto::RTCCryptoProvider), which a caller must be able to name
/// without adding — and version-matching — a direct `rtc-crypto` dependency.
pub use crypto;

pub mod client;
/// The TURN-specific STUN attributes, methods and ChannelData framing.
pub mod proto;
pub mod server;
/// TURN over TLS (`turns:`), behind the `tls` feature: trust, server names, the rustls client
/// config, and the Sans-I/O handshake and stream session.
#[cfg(feature = "tls")]
pub mod tls;

/// Compile-time marker verifying that the workspace is linked against the patched
/// `patches/rtc-turn` crate rather than upstream `crates.io` `rtc-turn`.
pub const ANET_RTC_TURN_PATCHED: bool = true;
