use super::{TurnTlsConfig, TurnTlsServerName};
use std::fmt;
use std::io::{self, Read, Write};

/// A TLS client handshake with a TURN server that has not finished yet.
///
/// The caller moves bytes between this value and the socket: it sends what
/// [`take_outgoing`](Self::take_outgoing) returns and passes what it reads to
/// [`advance`](Self::advance).
#[derive(Debug)]
pub struct TurnTlsHandshake {
    connection: rustls::ClientConnection,
}

/// An established TLS connection to a TURN server.
///
/// The caller passes bytes read from the socket to [`decrypt`](Self::decrypt) and sends what
/// [`take_outgoing`](Self::take_outgoing) returns, including after `decrypt`, which can produce
/// bytes of its own such as an alert.
pub struct TurnTlsStream {
    pub(super) connection: rustls::ClientConnection,
    received: Vec<u8>,
    ending: Option<TurnTlsClosed>,
}

/// What a handshake became after processing bytes from the server.
#[derive(Debug)]
#[non_exhaustive]
pub enum HandshakeProgress {
    /// The handshake needs more bytes from the server.
    Pending(TurnTlsHandshake),
    /// The handshake finished and the server was authenticated.
    Established(TurnTlsStream),
}

/// A TLS handshake with a TURN server that failed, with the alert to send the server.
///
/// RFC 8446 §6.2: an implementation that encounters a fatal error "SHOULD send an appropriate
/// fatal alert". The caller sends [`take_alert`](Self::take_alert) and then drops the socket.
#[derive(Debug)]
pub struct TurnTlsHandshakeFailed {
    reason: TurnTlsClosed,
    alert: Vec<u8>,
}

impl TurnTlsHandshakeFailed {
    /// Why the handshake failed.
    pub fn reason(&self) -> &TurnTlsClosed {
        &self.reason
    }

    /// Why the handshake failed, discarding the alert.
    pub fn into_reason(self) -> TurnTlsClosed {
        self.reason
    }

    /// Returns, once, the TLS bytes the handshake still had for the server, ending with its fatal
    /// alert; empty if there is nothing to send, as when the server itself sent a fatal alert and
    /// everything before it was taken with [`TurnTlsHandshake::take_outgoing`].
    pub fn take_alert(&mut self) -> Vec<u8> {
        std::mem::take(&mut self.alert)
    }
}

impl From<TurnTlsHandshakeFailed> for TurnTlsClosed {
    fn from(failed: TurnTlsHandshakeFailed) -> Self {
        failed.reason
    }
}

/// rustls refused to start a handshake with this configuration and server name.
#[derive(Debug)]
pub struct TurnTlsStartError(rustls::Error);

/// Why a TLS connection to a TURN server ended.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub enum TurnTlsClosed {
    /// The server sent `close_notify` on the established connection.
    PeerClosed,
    /// The server presented no certificate, or its certificate failed verification.
    CertificateRejected(rustls::Error),
    /// The server's bytes broke the TLS protocol, or the server sent a fatal alert.
    Protocol(rustls::Error),
}

impl TurnTlsHandshake {
    /// Starts a handshake that authenticates the server as `server_name` under `config`.
    pub fn start(
        config: &TurnTlsConfig,
        server_name: &TurnTlsServerName,
    ) -> Result<Self, TurnTlsStartError> {
        let mut connection =
            rustls::ClientConnection::new(config.client_config.clone(), server_name.0.clone())
                .map_err(TurnTlsStartError)?;
        connection.set_buffer_limit(None);
        Ok(Self { connection })
    }

    /// Returns the TLS bytes produced since the last call, to be sent to the server.
    pub fn take_outgoing(&mut self) -> Vec<u8> {
        take_outgoing(&mut self.connection)
    }

    /// Processes bytes read from the server; an empty slice changes nothing.
    ///
    /// A `close_notify` before the handshake finishes is unauthenticated, so rustls ignores it and
    /// this never reports [`TurnTlsClosed::PeerClosed`]; a fatal alert is a protocol failure.
    ///
    /// On failure the handshake is consumed; the error holds the alert rustls queued for the
    /// server, which the caller sends before it drops the socket.
    ///
    /// Application data that arrives with the server's last handshake bytes is kept and returned
    /// by the first [`TurnTlsStream::decrypt`], which may be passed an empty slice to collect it.
    /// A close or failure in the same bytes after the handshake finished is reported by `decrypt`
    /// after that data, as for any other bytes on the stream.
    pub fn advance(mut self, received: &[u8]) -> Result<HandshakeProgress, TurnTlsHandshakeFailed> {
        let mut plaintext = Vec::new();
        let ending = ending(receive(&mut self.connection, received, &mut plaintext));
        if matches!(ending, Some(TurnTlsClosed::PeerClosed)) {
            // Closed in the same bytes as the end of the handshake: answered as `decrypt` would.
            self.connection.send_close_notify();
        }
        if self.connection.is_handshaking() {
            return match ending {
                Some(reason) => Err(TurnTlsHandshakeFailed {
                    reason,
                    alert: take_outgoing(&mut self.connection),
                }),
                None => Ok(HandshakeProgress::Pending(self)),
            };
        }
        Ok(HandshakeProgress::Established(TurnTlsStream {
            connection: self.connection,
            received: plaintext,
            ending,
        }))
    }
}

impl TurnTlsStream {
    /// Processes bytes read from the server, which may be none, and returns all plaintext available
    /// so far, possibly none.
    ///
    /// Once the stream has ended, by the server's `close_notify` or by any failure, plaintext
    /// received before that point is returned first, and every later call, even with an empty
    /// slice, returns the same [`TurnTlsClosed`] and processes no more bytes. After a failure,
    /// [`take_outgoing`](Self::take_outgoing) returns the alert rustls queued for the server.
    ///
    /// The server's `close_notify` is answered with one of this side's own, which
    /// [`take_outgoing`](Self::take_outgoing) then returns: TLS 1.2 requires the answer (RFC 5246
    /// §7.2.1), and TLS 1.3 requires a `close_notify` before this side stops writing (RFC 8446
    /// §6.1), which it does, as [`encrypt`](Self::encrypt) sends nothing more.
    pub fn decrypt(&mut self, received: &[u8]) -> Result<Vec<u8>, TurnTlsClosed> {
        if self.ending.is_none() {
            self.ending = ending(receive(&mut self.connection, received, &mut self.received));
            if matches!(self.ending, Some(TurnTlsClosed::PeerClosed)) {
                self.connection.send_close_notify();
            }
        }
        match &self.ending {
            Some(closed) if self.received.is_empty() => Err(closed.clone()),
            _ => Ok(std::mem::take(&mut self.received)),
        }
    }

    /// Encrypts `plaintext` for the server; the result is returned by
    /// [`take_outgoing`](Self::take_outgoing).
    ///
    /// Once the stream has ended this encrypts nothing and returns why it ended; a failure here
    /// ends the stream.
    pub fn encrypt(&mut self, plaintext: &[u8]) -> Result<(), TurnTlsClosed> {
        if self.ending.is_none() {
            self.ending = self
                .connection
                .writer()
                .write_all(plaintext)
                .map_err(io_failure)
                .err();
        }
        self.ending.clone().map_or(Ok(()), Err)
    }

    /// Returns the TLS bytes produced since the last call, to be sent to the server.
    pub fn take_outgoing(&mut self) -> Vec<u8> {
        take_outgoing(&mut self.connection)
    }

    /// Queues a `close_notify` alert; the caller sends [`take_outgoing`](Self::take_outgoing) and
    /// then drops the socket.
    pub fn close(&mut self) {
        self.connection.send_close_notify();
    }

    /// Returns the negotiated TLS version.
    pub fn protocol_version(&self) -> Option<rustls::ProtocolVersion> {
        self.connection.protocol_version()
    }

    /// Returns the protocol the server selected with ALPN, or `None` if it selected none.
    pub fn alpn_protocol(&self) -> Option<&[u8]> {
        self.connection.alpn_protocol()
    }

    /// Returns the negotiated cipher suite.
    pub fn cipher_suite(&self) -> Option<rustls::CipherSuite> {
        self.connection
            .negotiated_cipher_suite()
            .map(|suite| suite.suite())
    }
}

/// Feeds `received` to the connection until it is consumed, the server has sent `close_notify`,
/// or the connection fails, appending all plaintext decrypted before that point, and returns the
/// connection's resulting state.
fn receive(
    connection: &mut rustls::ClientConnection,
    mut received: &[u8],
    plaintext: &mut Vec<u8>,
) -> Result<rustls::IoState, TurnTlsClosed> {
    loop {
        let processed = connection.process_new_packets();
        drain_plaintext(connection, plaintext);
        let state = processed.map_err(rustls_failure)?;
        if received.is_empty() || state.peer_has_closed() {
            return Ok(state);
        }
        connection.read_tls(&mut received).map_err(io_failure)?;
    }
}

/// Returns how the connection ended, if the outcome of [`receive`] ended it.
fn ending(outcome: Result<rustls::IoState, TurnTlsClosed>) -> Option<TurnTlsClosed> {
    match outcome {
        Ok(state) if state.peer_has_closed() => Some(TurnTlsClosed::PeerClosed),
        Ok(_) => None,
        Err(closed) => Some(closed),
    }
}

/// Appends all plaintext rustls has decrypted and not yet handed out.
fn drain_plaintext(connection: &mut rustls::ClientConnection, plaintext: &mut Vec<u8>) {
    let mut chunk = [0u8; 4096];
    while let Ok(read @ 1..) = connection.reader().read(&mut chunk) {
        plaintext.extend_from_slice(&chunk[..read]);
    }
}

/// Drains the TLS bytes the connection has queued for the server.
fn take_outgoing(connection: &mut rustls::ClientConnection) -> Vec<u8> {
    let mut outgoing = Vec::new();
    while connection.wants_write() && connection.write_tls(&mut outgoing).is_ok() {}
    outgoing
}

/// Classifies a rustls error as a certificate rejection or a protocol failure.
fn rustls_failure(err: rustls::Error) -> TurnTlsClosed {
    match err {
        rustls::Error::InvalidCertificate(_) | rustls::Error::NoCertificatesPresented => {
            TurnTlsClosed::CertificateRejected(err)
        }
        _ => TurnTlsClosed::Protocol(err),
    }
}

/// Reports an I/O error from rustls's buffered reader or writer as a protocol failure.
fn io_failure(err: io::Error) -> TurnTlsClosed {
    TurnTlsClosed::Protocol(rustls::Error::General(err.to_string()))
}

impl fmt::Debug for TurnTlsStream {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TurnTlsStream")
            .field("connection", &self.connection)
            .field("buffered_plaintext", &self.received.len())
            .field("ending", &self.ending)
            .finish()
    }
}

impl fmt::Display for TurnTlsHandshakeFailed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("the TLS handshake with the TURN server failed")
    }
}

impl std::error::Error for TurnTlsHandshakeFailed {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.reason)
    }
}

impl fmt::Display for TurnTlsStartError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("rustls could not start the TLS handshake")
    }
}

impl std::error::Error for TurnTlsStartError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.0)
    }
}

impl fmt::Display for TurnTlsClosed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PeerClosed => f.write_str("the TURN server closed the TLS connection"),
            Self::CertificateRejected(_) => {
                f.write_str("the TURN server's certificate was rejected")
            }
            Self::Protocol(_) => f.write_str("the TLS connection to the TURN server failed"),
        }
    }
}

impl std::error::Error for TurnTlsClosed {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::PeerClosed => None,
            Self::CertificateRejected(err) | Self::Protocol(err) => Some(err),
        }
    }
}
