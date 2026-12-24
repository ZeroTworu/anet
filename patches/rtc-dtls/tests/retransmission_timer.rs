use crypto::default_provider;
use rtc_dtls::{
    config::{ClientAuthType, ConfigBuilder, VerifyPeerCertificateFn},
    crypto::Certificate,
    endpoint::{Endpoint, EndpointEvent},
};
use shared::{TransportProtocol, error::Error};
use std::{
    net::SocketAddr,
    sync::Arc,
    time::{Duration, Instant},
};

type TestResult = Result<(), Box<dyn std::error::Error>>;

struct Association {
    client: Endpoint,
    server: Endpoint,
    client_addr: SocketAddr,
    server_addr: SocketAddr,
    start: Instant,
}

impl Association {
    /// Starts a mutually authenticated handshake; the ClientHello is queued.
    fn connect() -> Result<Self, Box<dyn std::error::Error>> {
        Self::connect_with_server_verifier(None)
    }

    fn connect_with_server_verifier(
        verifier: Option<VerifyPeerCertificateFn>,
    ) -> Result<Self, Box<dyn std::error::Error>> {
        Self::connect_with(verifier, None)
    }

    /// Like [`Self::connect`], with the client's MTU set so its flights are fragmented.
    fn connect_with_client_mtu(mtu: usize) -> Result<Self, Box<dyn std::error::Error>> {
        Self::connect_with(None, Some(mtu))
    }

    fn connect_with(
        verifier: Option<VerifyPeerCertificateFn>,
        client_mtu: Option<usize>,
    ) -> Result<Self, Box<dyn std::error::Error>> {
        let provider = default_provider()?;
        let certificate =
            Certificate::generate_self_signed(vec!["localhost".into()], provider.crypto())?;
        let configuration = ConfigBuilder::default()
            .with_crypto_provider(provider)
            .with_certificates(vec![certificate])
            // Self-signed peers keep this packet-loss regression independent of a CA.
            .with_insecure_skip_verify(true)
            .with_client_auth(ClientAuthType::RequireAnyClientCert);
        let client_addr: SocketAddr = "127.0.0.1:44001".parse()?;
        let server_addr: SocketAddr = "127.0.0.1:44002".parse()?;
        let mut client = Endpoint::new(client_addr, TransportProtocol::UDP, None);
        let server = Endpoint::new(
            server_addr,
            TransportProtocol::UDP,
            Some(Arc::new(
                configuration
                    .clone()
                    .with_verify_peer_certificate(verifier)
                    .build(false, None)?,
            )),
        );
        let start = Instant::now();

        let client_configuration = match client_mtu {
            Some(mtu) => configuration.with_mtu(mtu),
            None => configuration,
        };
        client.connect(
            start,
            server_addr,
            Arc::new(client_configuration.build(true, None)?),
            None,
        )?;

        Ok(Self {
            client,
            server,
            client_addr,
            server_addr,
            start,
        })
    }
}

fn transfer(
    source: &mut Endpoint,
    destination: &mut Endpoint,
    source_addr: SocketAddr,
    now: Instant,
) -> Result<bool, Box<dyn std::error::Error>> {
    let mut completed = false;

    while let Some(packet) = source.poll_transmit() {
        completed |= destination
            .read(now, source_addr, packet.transport.ecn, packet.message)?
            .iter()
            .any(|event| matches!(event, EndpointEvent::HandshakeComplete));
    }

    Ok(completed)
}

#[test]
fn lost_server_flight_recovers_after_repeated_client_hello() -> TestResult {
    recover_lost_flight(LostFlight::Server)
}

#[test]
fn lost_client_certificate_flight_recovers_after_repeated_server_flight() -> TestResult {
    recover_lost_flight(LostFlight::ClientCertificate)
}

#[test]
fn rejected_client_certificate_cancels_retransmission() -> TestResult {
    let Association {
        mut client,
        mut server,
        client_addr,
        server_addr,
        start,
    } = Association::connect_with_server_verifier(Some(Arc::new(|_, _| {
        Err(Error::ErrInvalidCertificate)
    })))?;

    // ClientHello -> HelloVerifyRequest -> ClientHello -> server flight.
    transfer(&mut client, &mut server, client_addr, start)?;
    transfer(&mut server, &mut client, server_addr, start)?;
    transfer(&mut client, &mut server, client_addr, start)?;
    transfer(&mut server, &mut client, server_addr, start)?;

    let deadline = server
        .poll_timeout(&client_addr)
        .expect("the server is waiting for the client certificate flight");
    let error = transfer(&mut client, &mut server, client_addr, start)
        .expect_err("the server verifier must reject the client certificate");
    assert!(matches!(
        error.downcast_ref::<Error>(),
        Some(Error::ErrInvalidCertificate)
    ));

    // Drain the fatal alert before checking for any later handshake output.
    assert!(server.poll_transmit().is_some(), "a fatal alert is queued");
    while server.poll_transmit().is_some() {}

    assert_eq!(
        server.poll_timeout(&client_addr),
        None,
        "a fatal handshake error must cancel the retransmission deadline"
    );
    server.handle_timeout(client_addr, deadline + Duration::from_secs(1))?;
    assert!(
        server.poll_transmit().is_none(),
        "the rejected handshake must not retransmit its previous flight"
    );
    assert_eq!(server.poll_timeout(&client_addr), None);
    Ok(())
}

#[derive(Clone, Copy)]
enum LostFlight {
    Server,
    ClientCertificate,
}

fn recover_lost_flight(lost_flight: LostFlight) -> TestResult {
    let drop_client_flight = matches!(lost_flight, LostFlight::ClientCertificate);
    let Association {
        mut client,
        mut server,
        client_addr,
        server_addr,
        start,
    } = Association::connect()?;

    // ClientHello -> HelloVerifyRequest -> ClientHello with the cookie.
    transfer(&mut client, &mut server, client_addr, start)?;
    transfer(&mut server, &mut client, server_addr, start)?;
    transfer(&mut client, &mut server, client_addr, start)?;

    let mut client_completed = false;
    let mut server_completed = false;

    if drop_client_flight {
        client_completed |= transfer(&mut server, &mut client, server_addr, start)?;
    }

    // Lose one complete flight. Receiving the peer's repeated previous flight
    // must not disable our retransmission while waiting for its next flight.
    let lost_sender = if drop_client_flight {
        &mut client
    } else {
        &mut server
    };
    let mut dropped = 0;

    while lost_sender.poll_transmit().is_some() {
        dropped += 1;
    }

    assert!(dropped > 0, "a handshake flight must actually be lost");

    for tick in 1..=50 {
        let now = start + Duration::from_millis(tick * 100);

        // Deliver the peer's repeated previous flight before our own timer:
        // the precise race that cancels retransmission on the affected side.
        if drop_client_flight {
            if server
                .poll_timeout(&client_addr)
                .is_some_and(|deadline| deadline <= now)
            {
                server.handle_timeout(client_addr, now)?;
            }
            client_completed |= transfer(&mut server, &mut client, server_addr, now)?;
        }
        if client
            .poll_timeout(&server_addr)
            .is_some_and(|deadline| deadline <= now)
        {
            client.handle_timeout(server_addr, now)?;
        }
        server_completed |= transfer(&mut client, &mut server, client_addr, now)?;
        if server
            .poll_timeout(&client_addr)
            .is_some_and(|deadline| deadline <= now)
        {
            server.handle_timeout(client_addr, now)?;
        }
        client_completed |= transfer(&mut server, &mut client, server_addr, now)?;

        if client_completed && server_completed {
            break;
        }
    }
    assert!(
        client_completed && server_completed,
        "DTLS must recover a lost flight after the peer repeats its previous flight (lost client flight: {drop_client_flight})"
    );

    client.write(
        start + Duration::from_secs(5),
        server_addr,
        b"direct after packet loss",
    )?;
    let response = client
        .poll_transmit()
        .expect("an established association sends application data");
    let replay = response.message.clone();
    let events = server.read(
        start + Duration::from_secs(5),
        client_addr,
        response.transport.ecn,
        response.message,
    )?;
    let application_delivered = events.iter().any(|event| {
        matches!(event, EndpointEvent::ApplicationData(data) if data.as_ref() == b"direct after packet loss")
    });
    assert!(
        application_delivered,
        "the recovered DTLS association delivers application data"
    );
    assert!(
        server
            .read(start + Duration::from_secs(5), client_addr, None, replay)?
            .is_empty(),
        "retransmission recovery must preserve application replay protection"
    );
    Ok(())
}

fn drain_transmits(
    endpoint: &mut Endpoint,
) -> Vec<(Option<shared::EcnCodepoint>, bytes::BytesMut)> {
    let mut out = vec![];
    while let Some(msg) = endpoint.poll_transmit() {
        out.push((msg.transport.ecn, msg.message));
    }
    out
}

fn split_dtls_records(
    datagrams: &[(Option<shared::EcnCodepoint>, bytes::BytesMut)],
) -> Vec<(Option<shared::EcnCodepoint>, bytes::BytesMut)> {
    let mut records = vec![];
    for (ecn, message) in datagrams {
        let mut slice = message.as_ref();
        while slice.len() >= 13 {
            let len = u16::from_be_bytes([slice[11], slice[12]]) as usize;
            let total = 13 + len;
            records.push((*ecn, bytes::BytesMut::from(&slice[..total])));
            slice = &slice[total..];
        }
    }
    records
}

fn record_seq_numbers(
    datagrams: &[(Option<shared::EcnCodepoint>, bytes::BytesMut)],
) -> Vec<(u16, u64)> {
    let mut seqs = vec![];
    for (_, message) in datagrams {
        let mut slice = message.as_ref();
        while slice.len() >= 13 {
            let epoch = u16::from_be_bytes([slice[3], slice[4]]);
            let mut seq_bytes = [0u8; 8];
            seq_bytes[2..8].copy_from_slice(&slice[5..11]);
            let seq = u64::from_be_bytes(seq_bytes);
            let len = u16::from_be_bytes([slice[11], slice[12]]) as usize;
            seqs.push((epoch, seq));
            slice = &slice[13 + len..];
        }
    }
    seqs
}

#[test]
fn server_retransmits_immediately_on_repeated_client_hello_before_deadline() -> TestResult {
    let Association {
        mut client,
        mut server,
        client_addr,
        server_addr,
        start,
    } = Association::connect()?;

    // ClientHello -> HelloVerifyRequest -> ClientHello with cookie.
    transfer(&mut client, &mut server, client_addr, start)?;
    transfer(&mut server, &mut client, server_addr, start)?;
    transfer(&mut client, &mut server, client_addr, start)?;

    // Lose the server's Flight 4.
    let original_server_flight = drain_transmits(&mut server);
    assert!(!original_server_flight.is_empty());

    let server_deadline = server
        .poll_timeout(&client_addr)
        .expect("server waiting for client certificate flight must arm retransmit timer");
    let before_deadline = start + Duration::from_millis(100);
    assert!(before_deadline < server_deadline);

    // Client retransmits Flight 3 (ClientHello with cookie) before server's deadline.
    let client_deadline = client.poll_timeout(&server_addr).expect("client timer");
    client.handle_timeout(server_addr, client_deadline)?;
    let client_repeat = drain_transmits(&mut client);
    assert!(!client_repeat.is_empty());

    for (ecn, message) in client_repeat {
        server.read(before_deadline, client_addr, ecn, message)?;
    }

    // Server must immediately retransmit Flight 4 without advancing to `server_deadline`.
    let immediate_retransmit = drain_transmits(&mut server);
    assert!(
        !immediate_retransmit.is_empty(),
        "waiting server must retransmit immediately on repeated ClientHello before its deadline"
    );
    assert_ne!(
        record_seq_numbers(&original_server_flight),
        record_seq_numbers(&immediate_retransmit),
        "immediate retransmission must use fresh record sequence numbers"
    );
    assert_eq!(
        server.poll_timeout(&client_addr),
        Some(before_deadline + Duration::from_secs(2)),
        "a peer-triggered retransmission must also back off"
    );

    // Deliver the retransmitted Flight 4 and drive completion.
    for (ecn, message) in immediate_retransmit {
        client.read(before_deadline, server_addr, ecn, message)?;
    }
    let server_completed = transfer(&mut client, &mut server, client_addr, before_deadline)?;
    let client_completed = transfer(&mut server, &mut client, server_addr, before_deadline)?;
    assert!(server_completed && client_completed);
    Ok(())
}

#[test]
fn client_retransmits_immediately_only_after_complete_repeated_server_flight() -> TestResult {
    let Association {
        mut client,
        mut server,
        client_addr,
        server_addr,
        start,
    } = Association::connect()?;

    // ClientHello -> HelloVerifyRequest -> ClientHello -> ServerHello..ServerHelloDone.
    transfer(&mut client, &mut server, client_addr, start)?;
    transfer(&mut server, &mut client, server_addr, start)?;
    transfer(&mut client, &mut server, client_addr, start)?;
    transfer(&mut server, &mut client, server_addr, start)?;

    // Lose the client's Flight 5.
    let original_client_flight = drain_transmits(&mut client);
    assert!(!original_client_flight.is_empty());

    let client_deadline = client
        .poll_timeout(&server_addr)
        .expect("client waiting for server Finished must arm retransmit timer");
    let before_deadline = start + Duration::from_millis(100);
    assert!(before_deadline < client_deadline);

    // Server retransmits Flight 4 before client's deadline.
    let server_deadline = server.poll_timeout(&client_addr).expect("server timer");
    server.handle_timeout(client_addr, server_deadline)?;
    let mut server_records = split_dtls_records(&drain_transmits(&mut server));
    assert!(server_records.len() >= 2, "Flight 4 spans multiple records");

    // Deliver all but the last record: incomplete repeated flight must NOT retransmit.
    let (last_ecn, last_msg) = server_records.pop().unwrap();
    for (ecn, message) in server_records {
        client.read(before_deadline, server_addr, ecn, message)?;
        assert!(
            client.poll_transmit().is_none(),
            "incomplete repeated server flight must not trigger immediate retransmit"
        );
    }

    // Deliver the final record completing Flight 4: client must retransmit Flight 5 at once.
    client.read(before_deadline, server_addr, last_ecn, last_msg)?;
    let immediate_retransmit = drain_transmits(&mut client);
    assert!(
        !immediate_retransmit.is_empty(),
        "complete repeated server flight must trigger immediate Flight 5 retransmit"
    );
    assert_ne!(
        record_seq_numbers(&original_client_flight),
        record_seq_numbers(&immediate_retransmit),
        "immediate Flight 5 retransmission must use fresh record sequence numbers"
    );

    for (ecn, message) in immediate_retransmit {
        server.read(before_deadline, client_addr, ecn, message)?;
    }
    let client_completed = transfer(&mut server, &mut client, server_addr, before_deadline)?;
    assert!(client_completed);
    Ok(())
}

#[test]
fn immediate_retransmit_respects_maximum_retransmit_limit() -> TestResult {
    let Association {
        mut client,
        mut server,
        client_addr,
        server_addr,
        start,
    } = Association::connect()?;

    transfer(&mut client, &mut server, client_addr, start)?;
    transfer(&mut server, &mut client, server_addr, start)?;
    transfer(&mut client, &mut server, client_addr, start)?;
    // Lose Server's Flight 4, and consume 1 server timer retransmit so server hits its limit first.
    let _ = drain_transmits(&mut server);
    let server_deadline = server.poll_timeout(&client_addr).expect("server timer");
    server.handle_timeout(client_addr, server_deadline)?;
    let _ = drain_transmits(&mut server);

    let now = start + Duration::from_millis(50);
    // Repeat Client's Flight 3 up to DEFAULT_MAXIMUM_RETRANSMIT_NUMBER + 1 times.
    let mut hit_limit = false;
    for i in 0..=10 {
        let client_deadline = client.poll_timeout(&server_addr).expect("client timer");
        client.handle_timeout(server_addr, client_deadline)?;
        let repeat = drain_transmits(&mut client);
        for (ecn, message) in repeat {
            if let Err(err) = server.read(now + Duration::from_millis(i), client_addr, ecn, message)
            {
                assert!(matches!(err, Error::ErrInvalidFsmTransition));
                hit_limit = true;
                break;
            }
        }
        let _ = drain_transmits(&mut server);
        if hit_limit {
            break;
        }
    }
    assert!(
        hit_limit,
        "repeated peer flights must exhaust maximum_retransmit_number"
    );
    Ok(())
}

/// A ClientHello with a cookie that arrives in fragments must not be answered before it is
/// complete.
///
/// RFC 6347 section 4.2.4: partial reads, whether partial messages or only some of the
/// messages in a flight, do not cause state transitions. The server waiting for the cookie
/// ClientHello used to fall back to parsing its first fragment as a fresh ClientHello and
/// answer it with another HelloVerifyRequest.
#[test]
fn server_does_not_answer_a_fragmented_client_hello_until_it_is_complete() -> TestResult {
    let Association {
        mut client,
        mut server,
        client_addr,
        server_addr,
        start,
    } = Association::connect_with_client_mtu(120)?;

    // ClientHello -> HelloVerifyRequest.
    transfer(&mut client, &mut server, client_addr, start)?;
    transfer(&mut server, &mut client, server_addr, start)?;

    // The ClientHello with the cookie no longer fits in one record.
    let records = split_dtls_records(&drain_transmits(&mut client));
    assert!(
        records.len() > 1,
        "an MTU of 120 must fragment the ClientHello with the cookie"
    );

    let mut records = records.into_iter();
    let (ecn, first) = records.next().expect("at least two records");
    server.read(start, client_addr, ecn, first)?;
    let early = drain_transmits(&mut server);
    assert!(
        early.is_empty(),
        "the server answered the first fragment of the ClientHello with {} datagram(s)",
        early.len()
    );

    for (ecn, record) in records {
        server.read(start, client_addr, ecn, record)?;
    }
    let server_flight = drain_transmits(&mut server);
    assert!(
        !server_flight.is_empty(),
        "the server answers the ClientHello once it is complete"
    );
    for (ecn, message) in server_flight {
        client.read(start, server_addr, ecn, message)?;
    }

    let server_completed = transfer(&mut client, &mut server, client_addr, start)?;
    let client_completed = transfer(&mut server, &mut client, server_addr, start)?;
    assert!(server_completed && client_completed);
    Ok(())
}

/// A lost HelloVerifyRequest is sent again when the client repeats its ClientHello.
///
/// RFC 6347 section 3.2.1: the HelloVerifyRequest has no retransmit timer of its own, so the
/// server's only way to resend it is to answer the repeated ClientHello. Since the
/// HelloVerifyRequest flight no longer falls back to parsing a fresh ClientHello, this relies
/// on the repeated-flight detection.
#[test]
fn lost_hello_verify_request_is_sent_again_for_the_repeated_client_hello() -> TestResult {
    let Association {
        mut client,
        mut server,
        client_addr,
        server_addr,
        start,
    } = Association::connect()?;

    // ClientHello reaches the server; its HelloVerifyRequest is lost.
    transfer(&mut client, &mut server, client_addr, start)?;
    assert!(!drain_transmits(&mut server).is_empty());

    assert_eq!(
        server.poll_timeout(&client_addr),
        None,
        "HelloVerifyRequest has no retransmission timer"
    );

    // The client's timer repeats the ClientHello.
    let deadline = client
        .poll_timeout(&server_addr)
        .expect("client waiting for HelloVerifyRequest must arm retransmit timer");
    client.handle_timeout(server_addr, deadline)?;
    let repeat = drain_transmits(&mut client);
    assert!(!repeat.is_empty(), "the client repeats its ClientHello");
    for (ecn, message) in repeat {
        server.read(deadline, client_addr, ecn, message)?;
    }

    let resent = drain_transmits(&mut server);
    assert!(
        !resent.is_empty(),
        "the server must answer the repeated ClientHello with a HelloVerifyRequest"
    );
    for (ecn, message) in resent {
        client.read(deadline, server_addr, ecn, message)?;
    }

    let mut completed = false;
    for _ in 0..3 {
        completed |= transfer(&mut client, &mut server, client_addr, deadline)?;
        completed |= transfer(&mut server, &mut client, server_addr, deadline)?;
    }
    assert!(
        completed,
        "the handshake completes after the HelloVerifyRequest is resent"
    );
    Ok(())
}

#[test]
fn configured_maximum_retransmit_number_controls_handshake_retry_budget() -> TestResult {
    let provider = default_provider()?;
    let certificate =
        Certificate::generate_self_signed(vec!["localhost".into()], provider.crypto())?;
    let base_config = ConfigBuilder::default()
        .with_crypto_provider(provider)
        .with_certificates(vec![certificate])
        .with_insecure_skip_verify(true)
        .with_client_auth(ClientAuthType::RequireAnyClientCert);

    let client_addr: SocketAddr = "127.0.0.1:44011".parse()?;
    let server_addr: SocketAddr = "127.0.0.1:44012".parse()?;
    let flight_interval = Duration::from_millis(250);

    let mut client = Endpoint::new(client_addr, TransportProtocol::UDP, None);
    let mut server = Endpoint::new(
        server_addr,
        TransportProtocol::UDP,
        Some(Arc::new(base_config.clone().build(false, None)?)),
    );

    let start = Instant::now();
    client.connect(
        start,
        server_addr,
        Arc::new(
            base_config
                .clone()
                .with_flight_interval(flight_interval)
                .with_maximum_retransmit_number(10)
                .build(true, None)?,
        ),
        None,
    )?;

    // Drop the initial ClientHello and the first 9 retransmits (more than the default 7).
    let _ = drain_transmits(&mut client);
    let mut now = start;
    for millis in [250, 500, 1000, 2000, 4000, 8000, 16000, 32000, 60000] {
        let deadline = client.poll_timeout(&server_addr).expect("client timer");
        assert_eq!(deadline, now + Duration::from_millis(millis));
        now = deadline;
        client.handle_timeout(server_addr, deadline)?;
        assert!(
            !drain_transmits(&mut client).is_empty(),
            "client must keep retransmitting within the configured 10-retry budget"
        );
    }

    // Deliver the 10th retransmit and finish the handshake.
    let deadline = client.poll_timeout(&server_addr).expect("10th retry timer");
    assert_eq!(deadline, now + Duration::from_secs(60));
    now = deadline;
    client.handle_timeout(server_addr, now)?;
    transfer(&mut client, &mut server, client_addr, now)?;
    transfer(&mut server, &mut client, server_addr, now)?;
    assert_eq!(
        client.poll_timeout(&server_addr),
        Some(now + Duration::from_secs(60)),
        "the cookie-bearing ClientHello retains the backed-off interval"
    );

    transfer(&mut client, &mut server, client_addr, now)?;
    transfer(&mut server, &mut client, server_addr, now)?;
    assert_eq!(
        client.poll_timeout(&server_addr),
        Some(now + flight_interval),
        "a loss-free exchange restores the configured initial interval"
    );
    assert!(transfer(&mut client, &mut server, client_addr, now)?);
    assert!(transfer(&mut server, &mut client, server_addr, now)?);

    // Explicitly passing `0` disables retransmissions so the first timeout fails.
    let mut zero_retry_client = Endpoint::new(client_addr, TransportProtocol::UDP, None);
    zero_retry_client.connect(
        start,
        server_addr,
        Arc::new(
            base_config
                .with_maximum_retransmit_number(0)
                .build(true, None)?,
        ),
        None,
    )?;
    let _ = drain_transmits(&mut zero_retry_client);
    let first_deadline = zero_retry_client
        .poll_timeout(&server_addr)
        .expect("zero-retry client timer");
    let err = zero_retry_client
        .handle_timeout(server_addr, first_deadline)
        .expect_err("zero retries must fail on first timeout");
    assert!(matches!(err, Error::ErrInvalidFsmTransition));

    Ok(())
}

#[test]
fn default_retransmissions_back_off_and_stop_after_seven_retries() -> TestResult {
    let Association {
        mut client,
        server_addr,
        start,
        ..
    } = Association::connect()?;
    let mut now = start;
    assert!(!drain_transmits(&mut client).is_empty());
    for seconds in [1, 2, 4, 8, 16, 32, 60] {
        now += Duration::from_secs(seconds);
        assert_eq!(client.poll_timeout(&server_addr), Some(now));
        client.handle_timeout(server_addr, now - Duration::from_millis(1))?;
        assert!(client.poll_transmit().is_none());
        client.handle_timeout(server_addr, now)?;
        assert!(!drain_transmits(&mut client).is_empty());
    }
    now += Duration::from_secs(60);
    assert_eq!(client.poll_timeout(&server_addr), Some(now));
    assert!(client.handle_timeout(server_addr, now).is_err());
    assert!(client.poll_transmit().is_none());
    assert_eq!(client.poll_timeout(&server_addr), None);
    Ok(())
}

#[test]
fn a_late_timeout_does_not_shorten_a_long_configured_interval() -> TestResult {
    let interval = Duration::from_secs(90);
    let config = ConfigBuilder::default()
        .with_crypto_provider(default_provider()?)
        .with_flight_interval(interval)
        .build(true, None)?;
    let server_addr = "127.0.0.1:44022".parse()?;
    let mut client = Endpoint::new("127.0.0.1:44021".parse()?, TransportProtocol::UDP, None);
    let start = Instant::now();
    client.connect(start, server_addr, Arc::new(config), None)?;
    assert_eq!(client.poll_timeout(&server_addr), Some(start + interval));
    let late = start + interval + Duration::from_secs(5);
    client.handle_timeout(server_addr, late)?;
    assert_eq!(client.poll_timeout(&server_addr), Some(late + interval));
    Ok(())
}
