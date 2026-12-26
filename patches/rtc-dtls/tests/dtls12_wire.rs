//! What a DTLS 1.2 handshake sends, byte for byte, compared with recordings in `tests/data/wire`.
//!
//! They were made with the code from before DTLS 1.3 was prepared, and are not to change with it.
//! After a change to DTLS 1.2 that is meant, `RECORD_DTLS_WIRE=1` writes them again.
//!
//! The crypto provider of the test gives the same random bytes, key shares and signatures each
//! time. The seconds in the random value of a Hello are the only thing left of the real clock, so
//! they count as zero, in the recording as in all that is computed from them.

use bytes::BytesMut;
use crypto::{
    ActiveKeyExchange, AeadAlgorithm, AeadCipher, CbcAlgorithm, CbcCipher, CryptoAlgorithm,
    CryptoError, HashAlgorithm, HmacAlgorithm, KeyExchangeAlgorithm, Mac, PublicKey,
    PublicKeyEncoding, RTCCrypto, RTCCryptoProvider, RTCRandom, SecretVec, SignatureScheme,
    SigningKey, default_provider,
};
use rtc_dtls::{
    carrier::HandshakeRetransmission,
    cipher_suite::CipherSuiteId,
    config::{ClientAuthType, ConfigBuilder, ExtendedMasterSecretType},
    crypto::Certificate,
    endpoint::{Endpoint, EndpointEvent},
    extension::extension_use_srtp::SrtpProtectionProfile,
};
use shared::TransportProtocol;
use std::{
    fmt::Write as _,
    fs,
    net::SocketAddr,
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicU8, Ordering},
    },
    time::{Duration, Instant},
};

const RECORD_HEADER: usize = 13;
const HANDSHAKE_HEADER: usize = 12;
const HANDSHAKE: u8 = 22;
const CLIENT_HELLO: u8 = 1;
const SERVER_HELLO: u8 = 2;

/// Sets the seconds in the Hellos of a transcript to zero.
fn without_time(transcript: &[u8]) -> Vec<u8> {
    let mut transcript = transcript.to_vec();
    let mut at = 0;
    while at + HANDSHAKE_HEADER <= transcript.len() {
        let length = u32::from_be_bytes([
            0,
            transcript[at + 1],
            transcript[at + 2],
            transcript[at + 3],
        ]) as usize;
        if matches!(transcript[at], CLIENT_HELLO | SERVER_HELLO) {
            let time = at + HANDSHAKE_HEADER + 2;
            transcript[time..time + 4].fill(0);
        }
        at += HANDSHAKE_HEADER + length;
    }
    transcript
}

/// What a signature is for: the transcript, or the two random values and the server's key share.
fn signed_without_time(message: &[u8]) -> Vec<u8> {
    if message[0] == CLIENT_HELLO {
        return without_time(message);
    }
    let mut message = message.to_vec();
    message[..4].fill(0);
    message[32..36].fill(0);
    message
}

/// A provider without chance, and otherwise the default one.
struct Fixed {
    inner: Arc<dyn RTCCryptoProvider>,
    next: AtomicU8,
}

impl Fixed {
    fn new(first: u8) -> Arc<Self> {
        Arc::new(Self {
            inner: default_provider().unwrap(),
            next: AtomicU8::new(first),
        })
    }
}

impl RTCCryptoProvider for Fixed {
    fn name(&self) -> &'static str {
        "fixed"
    }

    fn crypto(&self) -> &dyn RTCCrypto {
        self
    }

    fn random(&self) -> &dyn RTCRandom {
        self
    }
}

impl RTCRandom for Fixed {
    fn fill(&self, output: &mut [u8]) -> Result<(), CryptoError> {
        for byte in output {
            *byte = self.next.fetch_add(1, Ordering::Relaxed);
        }
        Ok(())
    }
}

impl RTCCrypto for Fixed {
    fn supports(&self, algorithm: CryptoAlgorithm) -> bool {
        self.inner.crypto().supports(algorithm)
    }

    fn hash(&self, algorithm: HashAlgorithm, data: &[u8]) -> Result<Vec<u8>, CryptoError> {
        self.inner.crypto().hash(algorithm, &without_time(data))
    }

    fn new_hmac(&self, algorithm: HmacAlgorithm, key: &[u8]) -> Result<Box<dyn Mac>, CryptoError> {
        self.inner.crypto().new_hmac(algorithm, key)
    }

    fn tls12_prf(
        &self,
        hash: HmacAlgorithm,
        secret: &[u8],
        label: &[u8],
        seed: &[&[u8]],
        len: usize,
    ) -> Result<SecretVec, CryptoError> {
        let mut seed = seed.concat();
        if label == b"master secret" || label == b"key expansion" {
            seed[..4].fill(0);
            seed[32..36].fill(0);
        }
        self.inner
            .crypto()
            .tls12_prf(hash, secret, label, &[&seed], len)
    }

    fn new_aead(
        &self,
        algorithm: AeadAlgorithm,
        key: &[u8],
    ) -> Result<Box<dyn AeadCipher>, CryptoError> {
        self.inner.crypto().new_aead(algorithm, key)
    }

    fn new_cbc(
        &self,
        algorithm: CbcAlgorithm,
        key: &[u8],
    ) -> Result<Box<dyn CbcCipher>, CryptoError> {
        self.inner.crypto().new_cbc(algorithm, key)
    }

    fn start_key_exchange(
        &self,
        algorithm: KeyExchangeAlgorithm,
    ) -> Result<Box<dyn ActiveKeyExchange>, CryptoError> {
        let length = self
            .inner
            .crypto()
            .start_key_exchange(algorithm)?
            .public_key()
            .len();
        let mut public_key = vec![0; length];
        self.fill(&mut public_key)?;
        Ok(Box::new(FixedKeyExchange {
            algorithm,
            public_key,
        }))
    }

    fn verify_signature(
        &self,
        scheme: SignatureScheme,
        _public_key: PublicKey<'_>,
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), CryptoError> {
        if fixed_signature(scheme, message)? == signature {
            Ok(())
        } else {
            Err(CryptoError::InvalidSignature)
        }
    }
}

struct FixedKeyExchange {
    algorithm: KeyExchangeAlgorithm,
    public_key: Vec<u8>,
}

impl ActiveKeyExchange for FixedKeyExchange {
    fn algorithm(&self) -> KeyExchangeAlgorithm {
        self.algorithm
    }

    fn public_key(&self) -> &[u8] {
        &self.public_key
    }

    /// The sum of the two public keys, the same on both sides.
    fn complete(self: Box<Self>, peer_public_key: &[u8]) -> Result<SecretVec, CryptoError> {
        let shared: Vec<u8> = self
            .public_key
            .iter()
            .zip(peer_public_key)
            .map(|(a, b)| a.wrapping_add(*b))
            .collect();
        Ok(shared.into())
    }
}

/// A hash in the place of a signature, as long as one of RSA-2048.
fn fixed_signature(scheme: SignatureScheme, message: &[u8]) -> Result<Vec<u8>, CryptoError> {
    let mut signed = format!("{scheme:?}").into_bytes();
    signed.extend(signed_without_time(message));
    let provider = default_provider()?;
    Ok(provider
        .crypto()
        .hash(HashAlgorithm::Sha256, &signed)?
        .repeat(8))
}

struct FixedKey(&'static [SignatureScheme]);

impl SigningKey for FixedKey {
    fn supports(&self, scheme: SignatureScheme) -> bool {
        self.0.contains(&scheme)
    }

    fn public_key(&self) -> PublicKey<'_> {
        PublicKey::new(PublicKeyEncoding::EcUncompressedPoint, &[4; 65])
    }

    fn sign(&self, scheme: SignatureScheme, message: &[u8]) -> Result<Vec<u8>, CryptoError> {
        fixed_signature(scheme, message)
    }
}

fn certificate(pem: &str, index: usize, schemes: &'static [SignatureScheme]) -> Certificate {
    let der = pem::parse_many(pem).unwrap()[index].contents().to_vec();
    Certificate::from_signing_key(vec![der.into()], Arc::new(FixedKey(schemes)))
}

fn p256_certificate() -> Certificate {
    certificate(
        include_str!("data/chains/ecdsa-p256-sha384.pem"),
        0,
        &[SignatureScheme::EcdsaP256Sha256],
    )
}

fn rsa_certificate() -> Certificate {
    certificate(
        include_str!("data/chains/rsa-pkcs1-sha384.pem"),
        1,
        &[
            SignatureScheme::RsaPkcs1Sha256,
            SignatureScheme::RsaPkcs1Sha384,
            SignatureScheme::RsaPkcs1Sha512,
        ],
    )
}

fn client() -> ConfigBuilder {
    ConfigBuilder::default()
        .with_crypto_provider(Fixed::new(0x10))
        .with_insecure_skip_verify(true)
        .with_server_name("dtls.example".to_owned())
}

fn server() -> ConfigBuilder {
    ConfigBuilder::default().with_crypto_provider(Fixed::new(0x90))
}

#[derive(Clone, Copy, PartialEq)]
enum Side {
    Client,
    Server,
}

/// Two endpoints on a virtual clock, and the record of all that they do.
struct Wire {
    client: Endpoint,
    server: Endpoint,
    start: Instant,
    now: Instant,
    log: String,
}

impl Wire {
    fn client_addr() -> SocketAddr {
        SocketAddr::from(([127, 0, 0, 1], 44031))
    }

    fn server_addr() -> SocketAddr {
        SocketAddr::from(([127, 0, 0, 1], 44032))
    }

    fn connect(client: ConfigBuilder, server: ConfigBuilder, carrier: bool) -> Self {
        let now = Instant::now();
        let mut wire = Self {
            client: Endpoint::new(Self::client_addr(), TransportProtocol::UDP, None),
            server: Endpoint::new(
                Self::server_addr(),
                TransportProtocol::UDP,
                Some(Arc::new(server.build(false, None).unwrap())),
            ),
            start: now,
            now,
            log: String::new(),
        };
        if carrier {
            for side in [Side::Client, Side::Server] {
                wire.endpoint(side)
                    .set_handshake_retransmission(now, HandshakeRetransmission::Carrier);
            }
        }
        wire.client
            .connect(
                now,
                Self::server_addr(),
                Arc::new(client.build(true, None).unwrap()),
                None,
            )
            .unwrap();
        wire
    }

    fn endpoint(&mut self, side: Side) -> &mut Endpoint {
        match side {
            Side::Client => &mut self.client,
            Side::Server => &mut self.server,
        }
    }

    fn peer_addr(side: Side) -> SocketAddr {
        match side {
            Side::Client => Self::server_addr(),
            Side::Server => Self::client_addr(),
        }
    }

    fn note(&mut self, side: Side, what: &str) {
        let name = match side {
            Side::Client => "client",
            Side::Server => "server",
        };
        writeln!(self.log, "{name} {what}").unwrap();
    }

    fn note_datagram(&mut self, side: Side, kind: &str, datagram: &[u8]) {
        let mut shown = datagram.to_vec();
        let mut at = 0;
        while at + RECORD_HEADER <= shown.len() {
            let length = usize::from(u16::from_be_bytes([shown[at + 11], shown[at + 12]]));
            let body = at + RECORD_HEADER;
            let plain = shown[at + 3..at + 5] == [0, 0];
            let first_fragment = length > HANDSHAKE_HEADER && shown[body + 6..body + 9] == [0; 3];
            if shown[at] == HANDSHAKE
                && plain
                && first_fragment
                && matches!(shown[body], CLIENT_HELLO | SERVER_HELLO)
            {
                let time = body + HANDSHAKE_HEADER + 2;
                shown[time..time + 4].fill(0);
            }
            at = body + length;
        }
        let hex: String = shown.iter().map(|byte| format!("{byte:02x}")).collect();
        self.note(side, &format!("{kind} {hex}"));
    }

    /// Takes what `side` has to send, and when it wants to be called again.
    fn sent(&mut self, side: Side) -> Vec<BytesMut> {
        let mut sent = vec![];
        while let Some(flight) = self.endpoint(side).poll_handshake_flight() {
            for datagram in flight.message {
                self.note_datagram(side, "carries", &datagram);
                sent.push(datagram);
            }
        }
        while let Some(packet) = self.endpoint(side).poll_transmit() {
            self.note_datagram(side, "sends", &packet.message);
            sent.push(packet.message);
        }
        let start = self.start;
        let timeout = self
            .endpoint(side)
            .poll_timeout(&Self::peer_addr(side))
            .map(|at| at.duration_since(start).as_millis());
        self.note(side, &format!("timeout {timeout:?}"));
        sent
    }

    fn receive(&mut self, side: Side, datagrams: Vec<BytesMut>) {
        let now = self.now;
        for datagram in datagrams {
            match self
                .endpoint(side)
                .read(now, Self::peer_addr(side), None, datagram)
            {
                Ok(events) => {
                    for event in events {
                        let event = match event {
                            EndpointEvent::HandshakeComplete => "is connected".to_owned(),
                            EndpointEvent::ApplicationData(data) => format!("reads {data:?}"),
                            EndpointEvent::PeerClosed => "is closed by its peer".to_owned(),
                            _ => "has an unknown event".to_owned(),
                        };
                        self.note(side, &event);
                    }
                }
                Err(error) => self.note(side, &format!("fails: {error}")),
            }
        }
    }

    fn transfer(&mut self, from: Side) {
        let to = match from {
            Side::Client => Side::Server,
            Side::Server => Side::Client,
        };
        let datagrams = self.sent(from);
        self.receive(to, datagrams);
    }

    fn lose(&mut self, from: Side) {
        self.sent(from);
        self.note(from, "loses it");
    }

    fn wait(&mut self, side: Side, time: Duration) {
        self.now += time;
        let now = self.now;
        let result = self
            .endpoint(side)
            .handle_timeout(Self::peer_addr(side), now);
        self.note(side, &format!("waits {time:?}: {result:?}"));
    }

    /// Data in both directions, and an orderly end.
    fn use_and_close(&mut self) {
        let now = self.now;
        self.client
            .write(now, Self::server_addr(), b"from the client")
            .unwrap();
        self.transfer(Side::Client);
        self.server
            .write(now, Self::client_addr(), b"from the server")
            .unwrap();
        self.transfer(Side::Server);
        self.client.stop(now, Self::server_addr());
        self.transfer(Side::Client);
        self.transfer(Side::Server);
    }

    #[track_caller]
    fn compare(self, name: &str) {
        for side in ["client", "server"] {
            assert!(self.log.contains(&format!("{side} is connected")));
        }
        let path =
            Path::new(env!("CARGO_MANIFEST_DIR")).join(format!("tests/data/wire/{name}.txt"));
        if std::env::var_os("RECORD_DTLS_WIRE").is_some() {
            fs::write(path, self.log).unwrap();
            return;
        }
        let recorded = fs::read_to_string(path).unwrap();
        for (number, (now, before)) in self.log.lines().zip(recorded.lines()).enumerate() {
            assert_eq!(now, before, "{name}, line {}", number + 1);
        }
        assert_eq!(self.log.lines().count(), recorded.lines().count(), "{name}");
    }
}

fn handshake(wire: &mut Wire) {
    for _ in 0..3 {
        wire.transfer(Side::Client);
        wire.transfer(Side::Server);
    }
}

/// As in WebRTC: both sides have a certificate, and SRTP keys come from the handshake.
fn webrtc() -> (ConfigBuilder, ConfigBuilder) {
    let with = |config: ConfigBuilder| {
        config
            .with_certificates(vec![p256_certificate()])
            .with_client_auth(ClientAuthType::RequireAnyClientCert)
            .with_extended_master_secret(ExtendedMasterSecretType::Require)
            .with_srtp_protection_profiles(vec![
                SrtpProtectionProfile::Srtp_Aead_Aes_128_Gcm,
                SrtpProtectionProfile::Srtp_Aes128_Cm_Hmac_Sha1_80,
            ])
    };
    (with(client()), with(server()))
}

#[test]
fn webrtc_handshake() {
    let (client, server) = webrtc();
    let mut wire = Wire::connect(client, server, false);
    handshake(&mut wire);
    wire.use_and_close();
    wire.compare("webrtc");
}

#[test]
fn small_mtu() {
    let (client, server) = webrtc();
    let mut wire = Wire::connect(client.with_mtu(300), server.with_mtu(300), false);
    handshake(&mut wire);
    wire.compare("small_mtu");
}

#[test]
fn every_flight_is_lost_once() {
    let (client, server) = webrtc();
    let mut wire = Wire::connect(client, server, false);
    wire.lose(Side::Client);
    wire.wait(Side::Client, Duration::from_secs(1));
    wire.transfer(Side::Client);
    // The HelloVerifyRequest, which only comes again when asked for.
    wire.lose(Side::Server);
    wire.wait(Side::Client, Duration::from_secs(2));
    wire.transfer(Side::Client);
    wire.transfer(Side::Server);
    wire.transfer(Side::Client);
    wire.lose(Side::Server);
    wire.wait(Side::Server, Duration::from_secs(1));
    wire.transfer(Side::Server);
    wire.lose(Side::Client);
    wire.wait(Side::Client, Duration::from_secs(4));
    wire.transfer(Side::Client);
    wire.lose(Side::Server);
    wire.wait(Side::Client, Duration::from_secs(8));
    wire.transfer(Side::Client);
    wire.transfer(Side::Server);
    wire.use_and_close();
    wire.compare("loss");
}

#[test]
fn a_carrier_takes_the_handshake() {
    let (client, server) = webrtc();
    let mut wire = Wire::connect(client, server, true);
    handshake(&mut wire);
    wire.use_and_close();
    wire.compare("carrier");
}

/// Data written early leaves in one datagram with the end of the handshake, unless a carrier takes
/// the handshake.
#[test]
fn data_written_during_the_handshake() {
    for (carrier, name) in [(false, "early_data"), (true, "early_data_carrier")] {
        let (client, server) = webrtc();
        let mut wire = Wire::connect(client, server, carrier);
        wire.transfer(Side::Client);
        let now = wire.now;
        for data in [b"first", b"other"] {
            wire.server.write(now, Wire::client_addr(), data).unwrap();
            wire.client.write(now, Wire::server_addr(), data).unwrap();
        }
        handshake(&mut wire);
        handshake(&mut wire);
        wire.use_and_close();
        wire.compare(name);
    }
}

#[test]
fn rsa_and_cbc_without_a_client_certificate() {
    let suites = vec![CipherSuiteId::Tls_Ecdhe_Rsa_With_Aes_256_Cbc_Sha];
    let mut wire = Wire::connect(
        client().with_cipher_suites(suites.clone()),
        server()
            .with_cipher_suites(suites)
            .with_certificates(vec![rsa_certificate()]),
        false,
    );
    handshake(&mut wire);
    wire.use_and_close();
    wire.compare("rsa_cbc");
}

#[test]
fn pre_shared_key() {
    let with = |config: ConfigBuilder, hint: &[u8]| {
        config
            .with_cipher_suites(vec![CipherSuiteId::Tls_Psk_With_Aes_128_Ccm_8])
            .with_psk(Some(Arc::new(|_| Ok(vec![0xab; 16]))))
            .with_psk_identity_hint(Some(hint.to_vec()))
    };
    let mut wire = Wire::connect(
        with(client(), b"the client"),
        with(server(), b"the server"),
        false,
    );
    handshake(&mut wire);
    wire.use_and_close();
    wire.compare("psk");
}
