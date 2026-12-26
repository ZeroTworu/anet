//! DTLS 1.3 with OpenSSL as the peer, in both roles, and the choice between 1.2 and 1.3.
//!
//! OpenSSL has it since version 4.1, which is not everywhere yet, so these tests only run when asked:
//! `cargo test -p rtc-dtls --test openssl_dtls13 -- --ignored`. `OPENSSL` names another executable.
//! Its server always sends a cookie, so every test as its client has a retry.

use crypto::{SignatureScheme as KeyScheme, default_provider};
use rtc_dtls::{
    cipher_suite::CipherSuiteId,
    config::{ClientAuthType, ConfigBuilder, CookieExchange, DtlsVersion},
    crypto::{Certificate, CertificateParams},
    curve::named_curve::NamedCurve,
    endpoint::{Endpoint, EndpointEvent},
    extension::extension_use_srtp::SrtpProtectionProfile,
};
use shared::TransportProtocol;
use std::{
    io::{Read, Write},
    net::{SocketAddr, UdpSocket},
    process::{Child, Command, Stdio},
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

const LABEL: &str = "EXPORTER-rtc-dtls-test";
const LIMIT: Duration = Duration::from_secs(20);

fn rsa_certificate() -> Certificate {
    let provider = default_provider().unwrap();
    let pem = include_str!("data/rsa-2048.pkcs8.pem");
    let der = pem::parse(pem).unwrap().into_contents();
    let key = provider
        .crypto()
        .import_signing_key(KeyScheme::RsaPkcs1Sha256, &der)
        .unwrap();
    let params = CertificateParams::new(vec!["localhost".to_owned()]).unwrap();
    Certificate::self_signed(params, KeyScheme::RsaPkcs1Sha256, key).unwrap()
}

fn certificate() -> Certificate {
    let provider = default_provider().unwrap();
    Certificate::generate_self_signed(vec!["localhost".to_owned()], provider.crypto()).unwrap()
}

fn config() -> ConfigBuilder {
    ConfigBuilder::default()
        .with_crypto_provider(default_provider().unwrap())
        .with_version_range(DtlsVersion::V1_3, DtlsVersion::V1_3)
        .with_certificates(vec![certificate()])
        .with_insecure_skip_verify(true)
}

/// A running `openssl s_client` or `s_server`, and what it has printed.
struct OpenSsl {
    child: Child,
    output: Arc<Mutex<String>>,
}

impl OpenSsl {
    fn command() -> Command {
        Command::new(std::env::var_os("OPENSSL").unwrap_or_else(|| "openssl".into()))
    }

    fn start(args: &[&str]) -> Self {
        let mut child = Self::command()
            .args(args)
            .args(["-keymatexport", LABEL, "-keymatexportlen", "32"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("openssl should start");
        let output = Arc::new(Mutex::new(String::new()));
        let pipes: [Box<dyn Read + Send>; 2] = [
            Box::new(child.stdout.take().unwrap()),
            Box::new(child.stderr.take().unwrap()),
        ];
        for mut pipe in pipes {
            let output = output.clone();
            std::thread::spawn(move || {
                let mut buffer = [0; 4096];
                while let Ok(length @ 1..) = pipe.read(&mut buffer) {
                    let text = String::from_utf8_lossy(&buffer[..length]);
                    output.lock().unwrap().push_str(&text);
                }
            });
        }
        Self { child, output }
    }

    fn has_ended(&mut self) -> bool {
        !matches!(self.child.try_wait(), Ok(None))
    }

    fn output(&self) -> String {
        self.output.lock().unwrap().clone()
    }

    fn type_line(&mut self, line: &str) {
        let stdin = self.child.stdin.as_mut().unwrap();
        writeln!(stdin, "{line}").unwrap();
        stdin.flush().unwrap();
    }
}

impl Drop for OpenSsl {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// A self-signed certificate of OpenSSL with its key, in files that are deleted at the end.
struct PemFiles {
    key: String,
    certificate: String,
}

impl PemFiles {
    fn new(key_args: &[&str]) -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let name = format!(
            "rtc-dtls-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        );
        let path = |suffix: &str| {
            let path = std::env::temp_dir().join(format!("{name}{suffix}.pem"));
            path.to_str().unwrap().to_owned()
        };
        let files = Self {
            key: path("-key"),
            certificate: path(""),
        };
        let status = OpenSsl::command()
            .args(["req", "-x509", "-nodes", "-subj", "/CN=localhost"])
            .args(key_args)
            .args(["-keyout", &files.key, "-out", &files.certificate])
            .stderr(Stdio::null())
            .status()
            .unwrap();
        assert!(status.success());
        files
    }

    fn ecdsa() -> Self {
        Self::new(&["-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256"])
    }

    fn rsa() -> Self {
        Self::new(&["-newkey", "rsa:2048"])
    }
}

impl Drop for PemFiles {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.key);
        let _ = std::fs::remove_file(&self.certificate);
    }
}

/// Our side: an endpoint on a socket.
struct Peer {
    socket: UdpSocket,
    endpoint: Endpoint,
    remote: Option<SocketAddr>,
    is_complete: bool,
    received: Vec<u8>,
}

impl Peer {
    fn new(server_config: Option<ConfigBuilder>) -> Self {
        let socket = UdpSocket::bind(("127.0.0.1", 0)).unwrap();
        socket
            .set_read_timeout(Some(Duration::from_millis(10)))
            .unwrap();
        let config = server_config.map(|config| Arc::new(config.build(false, None).unwrap()));
        let local = socket.local_addr().unwrap();
        Self {
            socket,
            endpoint: Endpoint::new(local, TransportProtocol::UDP, config),
            remote: None,
            is_complete: false,
            received: vec![],
        }
    }

    fn connect(&mut self, config: ConfigBuilder, remote: SocketAddr) {
        let config = Arc::new(config.build(true, None).unwrap());
        self.endpoint
            .connect(Instant::now(), remote, config, None)
            .unwrap();
        self.remote = Some(remote);
    }

    fn port(&self) -> u16 {
        self.socket.local_addr().unwrap().port()
    }

    /// Sends and receives until `done`.
    fn run_until(&mut self, openssl: &mut OpenSsl, what: &str, done: impl Fn(&Self, &str) -> bool) {
        let end = Instant::now() + LIMIT;
        while !done(self, &openssl.output()) {
            assert!(
                Instant::now() < end && !openssl.has_ended(),
                "{what}: no result\n{}",
                openssl.output()
            );
            while let Some(packet) = self.endpoint.poll_transmit() {
                self.socket
                    .send_to(&packet.message, packet.transport.peer_addr)
                    .unwrap();
            }
            let mut buffer = [0; 2048];
            if let Ok((length, remote)) = self.socket.recv_from(&mut buffer) {
                self.remote = Some(remote);
                let events = self
                    .endpoint
                    .read(Instant::now(), remote, None, buffer[..length].into())
                    .unwrap_or_else(|error| panic!("{what}: {error}\n{}", openssl.output()));
                for event in events {
                    match event {
                        EndpointEvent::HandshakeComplete => self.is_complete = true,
                        EndpointEvent::ApplicationData(data) => self.received.extend(&data[..]),
                        _ => {}
                    }
                }
            }
            if let Some(remote) = self.remote {
                self.endpoint
                    .handle_timeout(remote, Instant::now())
                    .unwrap();
            }
        }
    }

    /// Data both ways, and the same exported key on both sides.
    fn check(&mut self, openssl: &mut OpenSsl, what: &str, version: DtlsVersion) {
        self.run_until(openssl, what, |peer, _| peer.is_complete);
        self.exchange(openssl, what, "one");

        let state = self
            .endpoint
            .get_connection_state(self.remote.unwrap())
            .unwrap();
        assert_eq!(state.version(), Some(version), "{what}");
        let key = state.export_keying_material(LABEL, &[], 32).unwrap();
        let hex: String = key.as_ref().iter().map(|b| format!("{b:02X}")).collect();
        self.run_until(openssl, what, |_, output| output.contains(&hex));
    }

    fn exchange(&mut self, openssl: &mut OpenSsl, what: &str, text: &str) {
        let (from_us, from_openssl) = (format!("us-{text}"), format!("openssl-{text}"));
        let remote = self.remote.unwrap();
        self.endpoint
            .write(Instant::now(), remote, format!("{from_us}\n").as_bytes())
            .unwrap();
        openssl.type_line(&from_openssl);
        self.run_until(openssl, what, |peer, output| {
            output.contains(&from_us)
                && String::from_utf8_lossy(&peer.received).contains(&from_openssl)
        });
    }

    /// Key updates that each side asks for.
    fn update_keys(&mut self, openssl: &mut OpenSsl, what: &str) {
        for round in ["two", "three"] {
            self.endpoint
                .update_keys(Instant::now(), self.remote.unwrap())
                .unwrap();
            self.exchange(openssl, what, round);
        }
        for (command, round) in [("k", "four"), ("K", "five"), ("K", "six")] {
            openssl.type_line(command);
            // It reads commands only at the start of what it gets.
            self.pause(openssl, what);
            self.exchange(openssl, what, round);
        }
    }

    fn pause(&mut self, openssl: &mut OpenSsl, what: &str) {
        let end = Instant::now() + Duration::from_millis(300);
        self.run_until(openssl, what, |_, _| Instant::now() >= end);
    }
}

/// We connect to `openssl s_server`.
fn as_client(what: &str, config: ConfigBuilder, files: &PemFiles, args: &[&str]) {
    let args = [&["-dtls1_3"], args].concat();
    connect(what, config, files, &args, DtlsVersion::V1_3);
}

fn connect(
    what: &str,
    config: ConfigBuilder,
    files: &PemFiles,
    args: &[&str],
    version: DtlsVersion,
) {
    // Another program could take the port in between, but hardly does.
    let port = UdpSocket::bind(("127.0.0.1", 0))
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let accept = format!("127.0.0.1:{port}");
    let mut all = vec!["s_server", "-accept", &accept];
    all.extend(["-key", &files.key, "-cert", &files.certificate]);
    all.extend(args);
    let mut openssl = OpenSsl::start(&all);
    let mut peer = Peer::new(None);
    peer.run_until(&mut openssl, what, |_, output| output.contains("ACCEPT"));
    peer.connect(config, accept.parse().unwrap());
    peer.check(&mut openssl, what, version);
    if version == DtlsVersion::V1_3 {
        peer.update_keys(&mut openssl, what);
    }
}

/// `openssl s_client` connects to us.
fn as_server(what: &str, config: ConfigBuilder, args: &[&str]) {
    let args = [&["-dtls1_3"], args].concat();
    accept(what, config, &args, DtlsVersion::V1_3);
}

fn accept(what: &str, config: ConfigBuilder, args: &[&str], version: DtlsVersion) {
    let mut peer = Peer::new(Some(config));
    let connect = format!("127.0.0.1:{}", peer.port());
    let mut all = vec!["s_client", "-connect", &connect];
    all.extend(args);
    let mut openssl = OpenSsl::start(&all);
    peer.check(&mut openssl, what, version);
    if version == DtlsVersion::V1_3 {
        peer.update_keys(&mut openssl, what);
    }
}

#[test]
#[ignore = "needs OpenSSL 4.1 or later"]
fn as_client_of_openssl() {
    let ecdsa = PemFiles::ecdsa();
    let rsa = PemFiles::rsa();
    as_client("normal", config(), &ecdsa, &[]);
    as_client("group", config(), &ecdsa, &["-groups", "P-384"]);
    as_client("RSA", config(), &rsa, &[]);
    as_client("client certificate", config(), &ecdsa, &["-Verify", "1"]);
    let rsa_client = config().with_certificates(vec![rsa_certificate()]);
    as_client("RSA client", rsa_client, &ecdsa, &["-Verify", "1"]);
    let none = config().with_certificates(vec![]);
    as_client("no client certificate", none, &ecdsa, &["-verify", "1"]);
    as_client(
        "small datagrams",
        config().with_mtu(300),
        &ecdsa,
        &["-mtu", "300"],
    );
    let srtp = config()
        .with_srtp_protection_profiles(vec![SrtpProtectionProfile::Srtp_Aes128_Cm_Hmac_Sha1_80]);
    as_client(
        "SRTP",
        srtp,
        &ecdsa,
        &["-use_srtp", "SRTP_AES128_CM_SHA1_80"],
    );
}

#[test]
#[ignore = "needs OpenSSL 4.1 or later"]
fn as_server_of_openssl() {
    let never = || config().with_cookie_exchange(CookieExchange::Never);
    as_server("cookie", config(), &[]);
    as_server("no cookie", never(), &[]);
    as_server("group", never(), &["-groups", "X25519:P-384"]);
    let p384 = || never().with_named_curves(vec![NamedCurve::P384]);
    as_server("retry for a group", p384(), &["-groups", "X25519:P-384"]);
    let rsa = config().with_certificates(vec![rsa_certificate()]);
    as_server("RSA", rsa, &[]);
    let request = || config().with_client_auth(ClientAuthType::RequireAnyClientCert);
    for (what, files) in [
        ("client", PemFiles::ecdsa()),
        ("RSA client", PemFiles::rsa()),
    ] {
        let args = ["-cert", &files.certificate, "-key", &files.key];
        as_server(what, request(), &args);
    }
    let optional = config().with_client_auth(ClientAuthType::RequestClientCert);
    as_server("no client certificate", optional, &[]);
    as_server("small datagrams", config().with_mtu(300), &["-mtu", "300"]);
    let srtp = config()
        .with_srtp_protection_profiles(vec![SrtpProtectionProfile::Srtp_Aes128_Cm_Hmac_Sha1_80]);
    as_server("SRTP", srtp, &["-use_srtp", "SRTP_AES128_CM_SHA1_80"]);
}

/// OpenSSL allows only the group, so it is used, except where it says otherwise.
#[test]
#[ignore = "needs OpenSSL 4.1 or later"]
fn hybrid_group_with_openssl() {
    const ONLY: [&str; 2] = ["-groups", "X25519MLKEM768"];
    let ecdsa = PemFiles::ecdsa();
    let first = || vec![NamedCurve::X25519MlKem768, NamedCurve::X25519];
    let hybrid = || config().with_named_curves(first());
    as_client("hybrid", hybrid(), &ecdsa, &ONLY);
    as_client("retry for the hybrid", config(), &ecdsa, &ONLY);
    as_client("no hybrid", hybrid(), &ecdsa, &["-groups", "X25519"]);
    for cookie_exchange in [CookieExchange::Always, CookieExchange::Never] {
        let config = || config().with_cookie_exchange(cookie_exchange);
        let what = |name| format!("{name}, {cookie_exchange:?}");
        as_server(&what("hybrid"), config(), &ONLY);
        let both = ["-groups", "X25519:X25519MLKEM768"];
        let hybrid = config().with_named_curves(first());
        as_server(&what("retry for the hybrid"), hybrid, &both);
    }
    let dtls12 = config().with_version_range(DtlsVersion::V1_2, DtlsVersion::V1_3);
    let dtls12 = dtls12.with_named_curves(first());
    accept("DTLS 1.2", dtls12, &["-dtls1_2"], DtlsVersion::V1_2);
}

#[test]
#[ignore = "needs OpenSSL 4.1 or later"]
fn every_suite_with_openssl() {
    let files = PemFiles::ecdsa();
    for (id, name) in [
        (
            CipherSuiteId::Tls_Aes_128_Gcm_Sha256,
            "TLS_AES_128_GCM_SHA256",
        ),
        (
            CipherSuiteId::Tls_Aes_256_Gcm_Sha384,
            "TLS_AES_256_GCM_SHA384",
        ),
        (
            CipherSuiteId::Tls_ChaCha20_Poly1305_Sha256,
            "TLS_CHACHA20_POLY1305_SHA256",
        ),
    ] {
        let ours = || config().with_cipher_suites(vec![id]);
        as_client(name, ours(), &files, &["-ciphersuites", name]);
        as_server(name, ours(), &["-ciphersuites", name]);
    }
}

#[test]
#[ignore = "needs OpenSSL 4.1 or later"]
fn the_version_is_the_highest_in_common_with_openssl() {
    use DtlsVersion::{V1_2, V1_3};

    let files = PemFiles::ecdsa();
    for (min, max, args, version) in [
        (V1_2, V1_3, &["-dtls1_2"][..], V1_2),
        (V1_2, V1_3, &["-dtls1_3"], V1_3),
        (V1_2, V1_3, &["-dtls"], V1_3),
        (V1_2, V1_2, &["-dtls"], V1_2),
        (V1_3, V1_3, &["-dtls"], V1_3),
    ] {
        let ours = || config().with_version_range(min, max);
        let what = format!("{min:?} to {max:?}, {args:?}");
        connect(&what, ours(), &files, args, version);
        accept(&what, ours(), args, version);
    }
    // With a HelloVerifyRequest.
    let both = config().with_version_range(V1_2, V1_3);
    connect("cookie", both, &files, &["-dtls1_2", "-listen"], V1_2);
}
