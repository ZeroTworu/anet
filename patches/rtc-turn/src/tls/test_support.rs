//! An in-memory certificate authority and TLS server for testing TURN over TLS clients.

use super::config::built_in_provider;
use super::{TurnTlsConfig, TurnTlsTrust};
use rcgen::{
    BasicConstraints, CertificateParams, CertificateRevocationListParams, IsCa, Issuer,
    KeyIdMethod, KeyPair, RevocationReason, RevokedCertParams, SerialNumber, date_time_ymd,
};
use rustls::pki_types::{
    CertificateDer, CertificateRevocationListDer, PrivateKeyDer, PrivatePkcs8KeyDer,
};
use std::io::{Read, Write};
use std::sync::Arc;

/// A TLS 1.2 or 1.3 application data record too short to hold an authentication tag, which
/// fails the connection of whichever side receives it.
pub const CORRUPT_APPLICATION_DATA_RECORD: [u8; 6] = [23, 3, 3, 0, 1, 0];

/// A freshly generated certificate authority that issues server certificates for tests.
pub struct TestCa {
    certificate: CertificateDer<'static>,
    issuer: Issuer<'static, KeyPair>,
}

/// The server side of a TLS connection, driven in memory by a test.
pub struct TestTlsServer {
    connection: rustls::ServerConnection,
}

/// What the server learned from the client's bytes.
#[derive(Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct TestTlsObserved {
    /// The plaintext the client sent before it ended the connection, if it did.
    pub plaintext: Vec<u8>,
    /// The state of the client's side of the connection after these bytes.
    pub client: TestTlsClientState,
}

/// The state of the client's side of the connection as the server sees it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum TestTlsClientState {
    /// The client has neither closed the connection nor sent a fatal alert.
    Open,
    /// The client sent `close_notify`.
    ClosedCleanly,
    /// The client sent a fatal alert with this description.
    Alerted(rustls::AlertDescription),
}

impl TestCa {
    /// Generates a new self-signed certificate authority.
    pub fn generate() -> Self {
        let key = KeyPair::generate().expect("generate CA key");
        let mut params = CertificateParams::new(Vec::new()).expect("CA parameters");
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let certificate = params
            .self_signed(&key)
            .expect("self-sign CA")
            .der()
            .clone();
        Self {
            certificate,
            issuer: Issuer::new(params, key),
        }
    }

    /// Returns a root store whose only anchor is this authority, for a verifier of rustls.
    pub fn roots(&self) -> Arc<rustls::RootCertStore> {
        let mut roots = rustls::RootCertStore::empty();
        roots
            .add(self.certificate.clone())
            .expect("add CA certificate");
        Arc::new(roots)
    }

    /// Returns a trust setting whose only anchor is this authority.
    pub fn trust(&self) -> TurnTlsTrust {
        TurnTlsTrust::Roots(vec![self.certificate.clone()])
    }

    /// Returns a certificate revocation list, signed by this authority, that revokes the
    /// certificates of servers built with [`server_with_serial`](Self::server_with_serial) and
    /// these serial numbers.
    pub fn crl_revoking(&self, serials: &[u64]) -> CertificateRevocationListDer<'static> {
        CertificateRevocationListParams {
            this_update: date_time_ymd(2024, 1, 1),
            next_update: date_time_ymd(2099, 1, 1),
            crl_number: SerialNumber::from(1),
            issuing_distribution_point: None,
            revoked_certs: serials
                .iter()
                .map(|&serial| RevokedCertParams {
                    serial_number: SerialNumber::from(serial),
                    revocation_time: date_time_ymd(2024, 1, 1),
                    reason_code: Some(RevocationReason::KeyCompromise),
                    invalidity_date: None,
                })
                .collect(),
            key_identifier_method: KeyIdMethod::Sha256,
        }
        .signed_by(&self.issuer)
        .expect("sign CRL")
        .der()
        .clone()
    }

    /// Returns a client configuration that trusts only this authority.
    pub fn config(&self) -> TurnTlsConfig {
        TurnTlsConfig::new(self.trust()).expect("build TLS config")
    }

    /// Returns a server offering TLS 1.3 and 1.2, presenting a certificate from this authority for
    /// the given DNS names and IP literals.
    pub fn server(&self, subject_alt_names: &[&str]) -> TestTlsServer {
        self.server_with_versions(
            subject_alt_names,
            &[&rustls::version::TLS13, &rustls::version::TLS12],
        )
    }

    /// Returns a server offering only TLS 1.2, presenting a certificate from this authority for
    /// the given DNS names and IP literals.
    pub fn tls12_server(&self, subject_alt_names: &[&str]) -> TestTlsServer {
        self.server_with_versions(subject_alt_names, &[&rustls::version::TLS12])
    }

    /// Returns a TLS 1.3 server, presenting a certificate from this authority for the given DNS
    /// names and IP literals, that issues one session ticket of `ticket_len` bytes once the
    /// client's handshake finishes.
    pub fn ticket_issuing_server(
        &self,
        subject_alt_names: &[&str],
        ticket_len: usize,
    ) -> TestTlsServer {
        let mut config = self.server_config(subject_alt_names, &[&rustls::version::TLS13]);
        config.ticketer = Arc::new(FixedLengthTicketer(ticket_len));
        config.send_tls13_tickets = 1;
        TestTlsServer::new(config)
    }

    /// Returns a server offering TLS 1.3 and 1.2 whose certificate from this authority has this
    /// serial number, for testing revocation with [`crl_revoking`](Self::crl_revoking).
    pub fn server_with_serial(&self, subject_alt_names: &[&str], serial: u64) -> TestTlsServer {
        TestTlsServer::new(self.server_config_with(
            subject_alt_names,
            &[&rustls::version::TLS13, &rustls::version::TLS12],
            Some(serial),
            built_in_provider(),
        ))
    }

    /// Returns a server offering TLS 1.3 and 1.2 that uses `provider` for its cryptography.
    pub fn server_with_crypto_provider(
        &self,
        subject_alt_names: &[&str],
        provider: Arc<rustls::crypto::CryptoProvider>,
    ) -> TestTlsServer {
        TestTlsServer::new(self.server_config_with(
            subject_alt_names,
            &[&rustls::version::TLS13, &rustls::version::TLS12],
            None,
            provider,
        ))
    }

    /// Returns a server offering TLS 1.3 and 1.2 that selects one of `protocols` with ALPN, and
    /// refuses a client whose ALPN offer holds none of them.
    pub fn alpn_server(&self, subject_alt_names: &[&str], protocols: &[&[u8]]) -> TestTlsServer {
        let mut config = self.server_config(
            subject_alt_names,
            &[&rustls::version::TLS13, &rustls::version::TLS12],
        );
        config.alpn_protocols = protocols.iter().map(|p| p.to_vec()).collect();
        TestTlsServer::new(config)
    }

    fn server_with_versions(
        &self,
        subject_alt_names: &[&str],
        versions: &[&'static rustls::SupportedProtocolVersion],
    ) -> TestTlsServer {
        TestTlsServer::new(self.server_config(subject_alt_names, versions))
    }

    fn server_config(
        &self,
        subject_alt_names: &[&str],
        versions: &[&'static rustls::SupportedProtocolVersion],
    ) -> rustls::ServerConfig {
        self.server_config_with(subject_alt_names, versions, None, built_in_provider())
    }

    fn server_config_with(
        &self,
        subject_alt_names: &[&str],
        versions: &[&'static rustls::SupportedProtocolVersion],
        serial: Option<u64>,
        provider: Arc<rustls::crypto::CryptoProvider>,
    ) -> rustls::ServerConfig {
        let names: Vec<String> = subject_alt_names.iter().map(|&n| n.to_owned()).collect();
        let key = KeyPair::generate().expect("generate server key");
        let mut params = CertificateParams::new(names).expect("server certificate parameters");
        params.serial_number = serial.map(SerialNumber::from);
        let certificate = params
            .signed_by(&key, &self.issuer)
            .expect("issue server certificate");
        let private_key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der()));
        let mut config = rustls::ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(versions)
            .expect("server protocol versions")
            .with_no_client_auth()
            .with_single_cert(vec![certificate.der().clone()], private_key)
            .expect("server certificate");
        config.send_half_rtt_data = true;
        config
    }
}

/// Issues session tickets of a fixed length that never decrypt.
#[derive(Debug)]
struct FixedLengthTicketer(usize);

impl rustls::server::ProducesTickets for FixedLengthTicketer {
    fn enabled(&self) -> bool {
        true
    }

    fn lifetime(&self) -> u32 {
        3600
    }

    fn encrypt(&self, _: &[u8]) -> Option<Vec<u8>> {
        Some(vec![0; self.0])
    }

    fn decrypt(&self, _: &[u8]) -> Option<Vec<u8>> {
        None
    }
}

impl TestTlsServer {
    fn new(config: rustls::ServerConfig) -> Self {
        Self {
            connection: rustls::ServerConnection::new(Arc::new(config)).expect("server connection"),
        }
    }

    /// Processes TLS bytes from the client and returns the plaintext they carried.
    ///
    /// Panics if the client's bytes are not valid TLS or the client sent a fatal alert.
    pub fn receive(&mut self, tls_bytes: &[u8]) -> Vec<u8> {
        let observed = self.observe(tls_bytes);
        if let TestTlsClientState::Alerted(description) = observed.client {
            panic!("the client sent a fatal alert: {description:?}");
        }
        observed.plaintext
    }

    /// Processes TLS bytes from the client and returns the plaintext they carried, or the error
    /// the server found in them, after which [`take_outgoing`](Self::take_outgoing) returns the
    /// alert the server sends.
    pub fn try_receive(&mut self, mut tls_bytes: &[u8]) -> Result<Vec<u8>, rustls::Error> {
        let mut plaintext = Vec::new();
        while !tls_bytes.is_empty() {
            self.connection
                .read_tls(&mut tls_bytes)
                .expect("server read_tls");
            self.connection.process_new_packets()?;
            let mut chunk = [0u8; 4096];
            while let Ok(read @ 1..) = self.connection.reader().read(&mut chunk) {
                plaintext.extend_from_slice(&chunk[..read]);
            }
        }
        Ok(plaintext)
    }

    /// Processes TLS bytes from the client until they are consumed or the client has closed the
    /// connection or sent a fatal alert, and returns the plaintext read before that point with the
    /// client's resulting state.
    ///
    /// Panics if the client's bytes are not valid TLS.
    pub fn observe(&mut self, mut tls_bytes: &[u8]) -> TestTlsObserved {
        let mut plaintext = Vec::new();
        loop {
            let processed = self.connection.process_new_packets();
            let mut chunk = [0u8; 4096];
            while let Ok(read @ 1..) = self.connection.reader().read(&mut chunk) {
                plaintext.extend_from_slice(&chunk[..read]);
            }
            let client = match processed {
                Ok(state) if state.peer_has_closed() => TestTlsClientState::ClosedCleanly,
                Ok(_) => TestTlsClientState::Open,
                Err(rustls::Error::AlertReceived(description)) => {
                    TestTlsClientState::Alerted(description)
                }
                Err(err) => panic!("the client sent invalid TLS: {err}"),
            };
            if client != TestTlsClientState::Open || tls_bytes.is_empty() {
                return TestTlsObserved { plaintext, client };
            }
            self.connection
                .read_tls(&mut tls_bytes)
                .expect("server read_tls");
        }
    }

    /// Queues plaintext for the client, sent once the handshake allows it.
    ///
    /// Under TLS 1.3 the server sends plaintext queued before its handshake flight together with
    /// that flight, without waiting for the client's `Finished`.
    pub fn send(&mut self, plaintext: &[u8]) {
        self.connection
            .writer()
            .write_all(plaintext)
            .expect("server write");
    }

    /// Returns the TLS bytes the server has produced since the last call.
    pub fn take_outgoing(&mut self) -> Vec<u8> {
        let mut outgoing = Vec::new();
        while self.connection.wants_write() {
            self.connection
                .write_tls(&mut outgoing)
                .expect("server write_tls");
        }
        outgoing
    }

    /// Queues a TLS 1.3 key update that asks the client to update its keys too.
    pub fn request_key_update(&mut self) {
        self.connection
            .refresh_traffic_keys()
            .expect("server key update");
    }

    /// Queues an encrypted fatal alert by making the server process a corrupt record.
    pub fn send_fatal_alert(&mut self) {
        let mut corrupt_record: &[u8] = &CORRUPT_APPLICATION_DATA_RECORD;
        self.connection
            .read_tls(&mut corrupt_record)
            .expect("server read_tls");
        assert!(self.connection.process_new_packets().is_err());
    }

    /// Queues a `close_notify` alert.
    pub fn close(&mut self) {
        self.connection.send_close_notify();
    }
}
