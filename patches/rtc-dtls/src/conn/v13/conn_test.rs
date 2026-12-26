use super::*;
use crate::config::{
    ClientAuthType, ConfigBuilder, CookieExchange, DtlsVersion, SrtpProfileSelection,
};
use crate::crypto::Certificate;
use crate::curve::named_curve::NamedCurve;
use crate::extension::extension_use_srtp::SrtpProtectionProfile;
use std::sync::OnceLock;

mod handshake_test;
mod key_update_test;
mod network_test;

const INTERVAL: Duration = Duration::from_millis(400);
const DELAY: Duration = Duration::from_millis(20);

fn certificate() -> Certificate {
    static CERTIFICATE: OnceLock<Certificate> = OnceLock::new();
    CERTIFICATE
        .get_or_init(|| {
            let provider = crypto::default_provider().unwrap();
            Certificate::generate_self_signed(vec!["localhost".to_owned()], provider.crypto())
                .unwrap()
        })
        .clone()
}

/// A configuration for DTLS 1.3 without a cookie, as with ICE.
fn config() -> ConfigBuilder {
    ConfigBuilder::default()
        .with_crypto_provider(crypto::default_provider().unwrap())
        .with_version_range(DtlsVersion::V1_3, DtlsVersion::V1_3)
        .with_cookie_exchange(CookieExchange::Never)
        .with_certificates(vec![certificate()])
        .with_insecure_skip_verify(true)
        .with_flight_interval(INTERVAL)
}

/// A small generator (xorshift64*), so that a seed always gives the same network.
struct Random(u64);

impl Random {
    fn new(seed: u64) -> Self {
        Self(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15))
    }

    fn below(&mut self, limit: u64) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        (self.0.wrapping_mul(0x2545_F491_4F6C_DD1D) >> 33) % limit
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Side {
    Client,
    Server,
}

struct InFlight {
    arrival: Instant,
    order: usize,
    to: Side,
    data: Vec<u8>,
}

/// When a datagram arrives: not at all, once, or several times.
type Fate = Box<dyn FnMut(Side, usize, &[u8]) -> Vec<Duration>>;

/// Two connections and the network between them, with a clock of its own.
struct Net {
    client: Conn13,
    server: Conn13,
    now: Instant,
    started: Instant,
    in_flight: Vec<InFlight>,
    fate: Fate,
    /// How many datagrams each side has sent.
    sent: [usize; 2],
    sent_bytes: [usize; 2],
    largest: usize,
    results: Vec<(Side, Error)>,
}

impl Net {
    fn new(client: ConfigBuilder, server: ConfigBuilder) -> Self {
        let client = Arc::new(client.build(true, None).unwrap());
        let server = Arc::new(server.build(false, None).unwrap());
        let now = Instant::now();
        Self {
            client: Conn13::new(client, true),
            server: Conn13::new(server, false),
            now,
            started: now,
            in_flight: vec![],
            fate: Box::new(|_, _, _| vec![DELAY]),
            sent: [0; 2],
            sent_bytes: [0; 2],
            largest: 0,
            results: vec![],
        }
    }

    fn with_fate(
        mut self,
        fate: impl FnMut(Side, usize, &[u8]) -> Vec<Duration> + 'static,
    ) -> Self {
        self.fate = Box::new(fate);
        self
    }

    fn side(&mut self, side: Side) -> &mut Conn13 {
        match side {
            Side::Client => &mut self.client,
            Side::Server => &mut self.server,
        }
    }

    /// Hands what both sides send to the network.
    fn collect(&mut self) {
        for from in [Side::Client, Side::Server] {
            while let Some(datagram) = self.side(from).outgoing_datagram() {
                let data = datagram.data.to_vec();
                let index = self.sent[from as usize];
                self.sent[from as usize] += 1;
                self.sent_bytes[from as usize] += data.len();
                self.largest = self.largest.max(data.len());
                let to = match from {
                    Side::Client => Side::Server,
                    Side::Server => Side::Client,
                };
                for delay in (self.fate)(from, index, &data) {
                    self.in_flight.push(InFlight {
                        arrival: self.now + delay,
                        order: self.in_flight.len(),
                        to,
                        data: data.clone(),
                    });
                }
            }
        }
    }

    /// Goes on to the next event, but not beyond `end`. False if there is none.
    fn step(&mut self, end: Instant) -> bool {
        self.collect();
        let arrival = self.in_flight.iter().map(|datagram| datagram.arrival).min();
        let timeouts = [self.client.poll_timeout(), self.server.poll_timeout()];
        let Some(next) = timeouts.into_iter().flatten().chain(arrival).min() else {
            return false;
        };
        if next > end {
            return false;
        }
        self.now = self.now.max(next);
        if arrival == Some(next) {
            let index = self
                .in_flight
                .iter()
                .enumerate()
                .min_by_key(|(_, datagram)| (datagram.arrival, datagram.order))
                .map(|(index, _)| index)
                .unwrap();
            let datagram = self.in_flight.remove(index);
            let now = self.now;
            if let Err(error) = self.side(datagram.to).read(now, &datagram.data) {
                self.results.push((datagram.to, error));
            }
        } else {
            for side in [Side::Client, Side::Server] {
                let now = self.now;
                if self.side(side).poll_timeout() == Some(next)
                    && let Err(error) = self.side(side).handle_timeout(now)
                {
                    self.results.push((side, error));
                }
            }
        }
        true
    }

    fn start(&mut self) {
        self.client.start(self.now).unwrap();
    }

    /// Runs until nothing happens any more, or for `time`.
    fn run_for(&mut self, time: Duration) {
        let end = self.now + time;
        let mut steps = 0;
        while self.step(end) {
            steps += 1;
            assert!(steps < 100_000, "it does not end");
        }
        self.now = end;
    }

    fn run_until(&mut self, limit: Duration, done: impl Fn(&Self) -> bool) {
        let end = self.now + limit;
        while !done(self) {
            assert!(
                self.step(end),
                "not done after {limit:?}: {:?}",
                self.results
            );
        }
    }

    fn is_complete(&self) -> bool {
        self.client.is_complete && self.server.is_complete
    }

    /// Runs the handshake and checks its result.
    fn connect(&mut self) {
        self.start();
        self.run_until(Duration::from_secs(600), Self::is_complete);
        assert!(self.results.is_empty(), "{:?}", self.results);
        let [client, server] = [&self.client, &self.server].map(Conn13::connection_state);
        assert_eq!(client.version(), Some(DtlsVersion::V1_3));
        assert_eq!(client.cipher_suite_id(), server.cipher_suite_id());
        assert_eq!(
            client.srtp_protection_profile(),
            server.srtp_protection_profile()
        );
        let export = |state: &State| {
            state
                .export_keying_material("EXTRACTOR-dtls_srtp", &[], 60)
                .unwrap()
        };
        assert_eq!(export(client).as_ref(), export(server).as_ref());
    }

    /// Sends data both ways, and checks that it arrives without delay.
    fn exchange(&mut self) {
        for (from, to) in [(Side::Client, Side::Server), (Side::Server, Side::Client)] {
            let now = self.now;
            self.side(from).write(now, b"application data").unwrap();
            self.collect();
            self.run_for(2 * DELAY);
            let received = self.side(to).incoming_application_data();
            assert_eq!(received.as_deref(), Some(&b"application data"[..]));
            assert_eq!(self.side(to).incoming_application_data(), None);
        }
    }

    /// Whether nothing is kept for a retransmission.
    fn is_settled(&self) -> bool {
        [&self.client, &self.server].into_iter().all(|conn| {
            conn.flight.is_acknowledged()
                && conn.key_update.is_none()
                && conn.acks.poll_timeout().is_none()
        })
    }
}
