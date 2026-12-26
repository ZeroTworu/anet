use crate::carrier::HandshakeRetransmission;
use crate::config::{ConfigBuilder, HandshakeConfig};
use crate::crypto::Certificate;
use crate::endpoint::{Endpoint, EndpointEvent};
use shared::TransportProtocol;
use shared::error::Result;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

const INTERVAL: Duration = Duration::from_secs(1);
const MAX_ROUNDS: usize = 16;

fn client_addr() -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 1], 5444))
}

fn server_addr() -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 1], 5445))
}

fn config(is_client: bool, mtu: usize) -> Result<Arc<HandshakeConfig>> {
    let provider =
        crypto::default_provider().expect("a built-in crypto provider is enabled for tests");
    let certificate =
        Certificate::generate_self_signed(vec!["localhost".to_owned()], provider.crypto())?;
    Ok(Arc::new(
        ConfigBuilder::default()
            .with_crypto_provider(provider)
            .with_certificates(vec![certificate])
            .with_insecure_skip_verify(true)
            .with_flight_interval(INTERVAL)
            .with_mtu(mtu)
            .build(is_client, None)?,
    ))
}

/// A client and a server endpoint, each with retransmission owned by `owner`, and the
/// client's ClientHello queued at `start`.
struct Pair {
    client: Endpoint,
    server: Endpoint,
    start: Instant,
}

impl Pair {
    fn connect(owner: HandshakeRetransmission, mtu: usize) -> Result<Self> {
        let start = Instant::now();
        let mut client = Endpoint::new(client_addr(), TransportProtocol::UDP, None);
        let mut server = Endpoint::new(
            server_addr(),
            TransportProtocol::UDP,
            Some(config(false, mtu)?),
        );
        client.set_handshake_retransmission(start, owner);
        server.set_handshake_retransmission(start, owner);
        client.connect(start, server_addr(), config(true, mtu)?, None)?;
        Ok(Self {
            client,
            server,
            start,
        })
    }
}

/// Delivers every flight `source` has for its carrier to `destination`, one datagram per
/// read, and returns the flights delivered and whether `destination` completed its handshake.
fn carry(
    source: &mut Endpoint,
    destination: &mut Endpoint,
    source_addr: SocketAddr,
    now: Instant,
) -> Result<(Vec<usize>, bool)> {
    let mut sizes = Vec::new();
    let mut completed = false;
    while let Some(flight) = source.poll_handshake_flight() {
        assert_eq!(flight.now, now);
        let datagrams = flight.message;
        assert!(
            !datagrams.is_empty(),
            "a step that sent nothing is no flight"
        );
        sizes.push(datagrams.len());
        for datagram in datagrams {
            for event in destination.read(now, source_addr, None, datagram)? {
                completed |= matches!(event, EndpointEvent::HandshakeComplete);
            }
        }
    }
    Ok((sizes, completed))
}

/// With the carrier owning retransmission the handshake runs on flights alone, with no
/// transmits and no timer, and one handshake step is one flight however many datagrams the
/// MTU splits it into.
#[test]
fn test_carrier_owned_handshake_completes_through_flights_alone() -> Result<()> {
    let mut pair = Pair::connect(HandshakeRetransmission::Carrier, 300)?;
    let now = pair.start;
    let (mut client_done, mut server_done) = (false, false);
    let (mut client_flights, mut server_flights) = (Vec::new(), Vec::new());
    for _ in 0..MAX_ROUNDS {
        let (sizes, done) = carry(&mut pair.client, &mut pair.server, client_addr(), now)?;
        client_flights.extend(sizes);
        server_done |= done;
        let (sizes, done) = carry(&mut pair.server, &mut pair.client, server_addr(), now)?;
        server_flights.extend(sizes);
        client_done |= done;
        assert!(pair.client.poll_transmit().is_none());
        assert!(pair.server.poll_transmit().is_none());
        assert_eq!(pair.client.poll_timeout(&server_addr()), None);
        assert_eq!(pair.server.poll_timeout(&client_addr()), None);
        if client_done && server_done {
            break;
        }
    }
    assert!(client_done && server_done, "handshake did not complete");
    // ClientHello, ClientHello with cookie, client finished flight; HelloVerifyRequest, then
    // ServerHello..ServerHelloDone split by the 300-byte MTU, server finished flight.
    assert_eq!(client_flights.len(), 3, "{client_flights:?}");
    assert_eq!(server_flights.len(), 3, "{server_flights:?}");
    assert_eq!(server_flights[0], 1);
    assert!(
        server_flights[1] > 1,
        "server flight was {server_flights:?}"
    );
    Ok(())
}

#[test]
fn test_handing_back_to_timer_arms_it_from_then_and_retransmits() -> Result<()> {
    let mut pair = Pair::connect(HandshakeRetransmission::Carrier, 1200)?;
    let hello = pair
        .client
        .poll_handshake_flight()
        .expect("the ClientHello goes to the carrier")
        .message;
    let selected = pair.start + Duration::from_secs(5);

    // While the carrier owns retransmission, a timeout long past the interval resends nothing.
    pair.client.handle_timeout(server_addr(), selected)?;
    assert!(pair.client.poll_transmit().is_none());
    assert!(pair.client.poll_handshake_flight().is_none());

    pair.client
        .set_handshake_retransmission(selected, HandshakeRetransmission::Timer);
    assert_eq!(
        pair.client.poll_timeout(&server_addr()),
        Some(selected + INTERVAL)
    );
    pair.client
        .handle_timeout(server_addr(), selected + INTERVAL)?;
    let resent = pair
        .client
        .poll_transmit()
        .expect("the timer resends the ClientHello");
    assert_eq!(resent.message.len(), hello[0].len());
    assert!(pair.client.poll_handshake_flight().is_none());

    let handoff = selected + INTERVAL * 2;
    pair.client
        .set_handshake_retransmission(handoff, HandshakeRetransmission::Carrier);
    pair.client
        .set_handshake_retransmission(handoff, HandshakeRetransmission::Timer);
    assert_eq!(
        pair.client.poll_timeout(&server_addr()),
        Some(handoff + INTERVAL * 2),
        "handing back the timer must preserve backoff"
    );
    Ok(())
}

#[test]
fn test_handing_back_leaves_a_completed_handshake_unarmed() -> Result<()> {
    let mut pair = Pair::connect(HandshakeRetransmission::Carrier, 1200)?;
    let now = pair.start;
    for _ in 0..MAX_ROUNDS {
        carry(&mut pair.client, &mut pair.server, client_addr(), now)?;
        carry(&mut pair.server, &mut pair.client, server_addr(), now)?;
    }
    pair.client
        .set_handshake_retransmission(now, HandshakeRetransmission::Timer);
    pair.server
        .set_handshake_retransmission(now, HandshakeRetransmission::Timer);
    assert_eq!(pair.client.poll_timeout(&server_addr()), None);
    assert_eq!(pair.server.poll_timeout(&client_addr()), None);
    Ok(())
}

#[test]
fn alerts_do_not_replace_a_pending_finished_flight() {
    use super::Retransmission;
    use crate::conn::Datagram;
    use bytes::BytesMut;
    use shared::TransportContext;
    use std::collections::VecDeque;
    let now = Instant::now();
    let mut owner = Retransmission::Carrier {
        flights: VecDeque::new(),
    };
    let mut direct = VecDeque::new();
    let record = |kind| BytesMut::from(&[kind, 0xfe, 0xfd, 0, 1, 0, 0, 0, 0, 0, 1, 0, 1, 1][..]);
    let mut finished = record(20);
    finished.extend_from_slice(&record(22));
    let datagram = |records: &[(bool, u8)]| {
        let mut datagram = Datagram::default();
        for (is_handshake, kind) in records {
            datagram.push(*is_handshake, &record(*kind));
        }
        datagram
    };
    let mixed = datagram(&[(true, 20), (true, 22), (false, 21)]);
    owner.route(&mut direct, now, TransportContext::default(), vec![mixed]);
    owner.route(
        &mut direct,
        now,
        TransportContext::default(),
        vec![datagram(&[(false, 21), (false, 23)])],
    );
    assert_eq!(owner.poll_flight().unwrap().message, vec![finished]);
    assert!(
        owner.poll_flight().is_none(),
        "an alert cannot supersede Finished"
    );
    assert_eq!(
        direct.into_iter().map(|d| d.message).collect::<Vec<_>>(),
        vec![record(21), record(21), record(23)]
    );
}

#[test]
fn timer_overflow_is_recoverable_even_on_carrier_handoff() -> Result<()> {
    // Move the injected clock to within a second of this platform's Instant limit.
    let mut pair = Pair::connect(HandshakeRetransmission::Carrier, 1200)?;
    let mut now = pair.start;
    for bit in (0..64).rev() {
        if let Some(next) = now.checked_add(Duration::from_secs(1u64 << bit)) {
            now = next;
        }
    }
    assert!(now.checked_add(INTERVAL).is_none());
    pair.client
        .set_handshake_retransmission(now, HandshakeRetransmission::Timer);
    // Handoff cannot report an error. Keep the old deadline due so the driver
    // can observe a regular error on its next timeout instead of stalling.
    assert_eq!(
        pair.client.poll_timeout(&server_addr()),
        Some(pair.start + INTERVAL)
    );
    assert!(pair.client.handle_timeout(server_addr(), now).is_err());
    assert_eq!(pair.client.poll_timeout(&server_addr()), None);

    let mut client = Endpoint::new(client_addr(), TransportProtocol::UDP, None);
    assert!(
        client
            .connect(now, server_addr(), config(true, 1200)?, None)
            .is_err()
    );
    assert!(client.poll_transmit().is_none());
    Ok(())
}
