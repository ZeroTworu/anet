//! DTLS 1.3 through the public API, without a network or a clock.

use crypto::default_provider;
use rtc_dtls::{
    config::{ConfigBuilder, DtlsVersion},
    crypto::Certificate,
    endpoint::{Endpoint, EndpointEvent},
};
use shared::TransportProtocol;
use std::{
    net::SocketAddr,
    sync::Arc,
    time::{Duration, Instant},
};

fn config(version: DtlsVersion) -> ConfigBuilder {
    let provider = default_provider().unwrap();
    let certificate =
        Certificate::generate_self_signed(vec!["localhost".to_owned()], provider.crypto());
    ConfigBuilder::default()
        .with_crypto_provider(provider)
        .with_version_range(version, version)
        .with_certificates(vec![certificate.unwrap()])
        .with_insecure_skip_verify(true)
}

struct Pair {
    client: Endpoint,
    server: Endpoint,
    client_addr: SocketAddr,
    server_addr: SocketAddr,
    now: Instant,
}

impl Pair {
    fn new(client: DtlsVersion, server: DtlsVersion) -> Self {
        let client_addr = SocketAddr::from(([127, 0, 0, 1], 44051));
        let server_addr = SocketAddr::from(([127, 0, 0, 1], 44052));
        let now = Instant::now();
        let server = Some(Arc::new(config(server).build(false, None).unwrap()));
        let server = Endpoint::new(server_addr, TransportProtocol::UDP, server);
        let mut endpoint = Endpoint::new(client_addr, TransportProtocol::UDP, None);
        let config = Arc::new(config(client).build(true, None).unwrap());
        endpoint.connect(now, server_addr, config, None).unwrap();
        Self {
            client: endpoint,
            server,
            client_addr,
            server_addr,
            now,
        }
    }

    /// Exchanges datagrams until there are none, and gives the events of the client and the server.
    fn run(&mut self) -> [Vec<EndpointEvent>; 2] {
        let mut events = [vec![], vec![]];
        loop {
            let to_server = self.client.poll_transmit();
            let to_client = self.server.poll_transmit();
            if to_server.is_none() && to_client.is_none() {
                return events;
            }
            if let Some(packet) = to_server {
                let read = self
                    .server
                    .read(self.now, self.client_addr, None, packet.message);
                events[1].extend(read.unwrap_or_default());
            }
            if let Some(packet) = to_client {
                let read = self
                    .client
                    .read(self.now, self.server_addr, None, packet.message);
                events[0].extend(read.unwrap_or_default());
            }
        }
    }
}

fn data(events: &[EndpointEvent]) -> Vec<&[u8]> {
    events
        .iter()
        .filter_map(|event| match event {
            EndpointEvent::ApplicationData(data) => Some(&data[..]),
            _ => None,
        })
        .collect()
}

#[test]
fn two_endpoints_connect_update_their_keys_and_close() {
    let mut pair = Pair::new(DtlsVersion::V1_3, DtlsVersion::V1_3);
    for events in pair.run() {
        assert!(matches!(events[..], [EndpointEvent::HandshakeComplete]));
    }
    let state = pair.client.get_connection_state(pair.server_addr).unwrap();
    assert_eq!(state.version(), Some(DtlsVersion::V1_3));
    assert!(state.cipher_suite_id().is_some());

    for _ in 0..3 {
        pair.client
            .write(pair.now, pair.server_addr, b"up")
            .unwrap();
        pair.server
            .write(pair.now, pair.client_addr, b"down")
            .unwrap();
        let [client, server] = pair.run();
        assert_eq!(
            (data(&client), data(&server)),
            (vec![&b"down"[..]], vec![&b"up"[..]])
        );
        pair.client.update_keys(pair.now, pair.server_addr).unwrap();
        pair.run();
    }

    // Everything is acknowledged, so there is nothing left to send again.
    pair.now += Duration::from_secs(3600);
    pair.client
        .handle_timeout(pair.server_addr, pair.now)
        .unwrap();
    pair.server
        .handle_timeout(pair.client_addr, pair.now)
        .unwrap();
    assert!(pair.client.poll_transmit().is_none());
    assert!(pair.server.poll_transmit().is_none());

    pair.client.close(pair.now).unwrap();
    pair.run();
    assert!(pair.server.get_connection_state(pair.client_addr).is_none());
}

#[test]
fn versions_have_to_match() {
    for (client, server) in [
        (DtlsVersion::V1_3, DtlsVersion::V1_2),
        (DtlsVersion::V1_2, DtlsVersion::V1_3),
    ] {
        let mut pair = Pair::new(client, server);
        assert!(pair.run().iter().all(Vec::is_empty));
    }
}

#[test]
fn dtls12_has_no_key_update() {
    let mut pair = Pair::new(DtlsVersion::V1_2, DtlsVersion::V1_2);
    pair.run();
    let state = pair.client.get_connection_state(pair.server_addr).unwrap();
    assert_eq!(state.version(), Some(DtlsVersion::V1_2));
    assert!(pair.client.update_keys(pair.now, pair.server_addr).is_err());
}
