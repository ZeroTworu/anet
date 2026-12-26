//! What the client and the server handshake have in common.

use super::codec::{Prefix, put_vector};
use super::key_schedule::{HandshakeSecret, Kdf, TrafficSecrets};
use super::message::{Certificate, CertificateVerify, Message, certificate_verify_content};
use super::transcript::Transcript;
use crate::alert::{AlertDescription, ProtocolError};
use crate::config::{ClientAuthType, HandshakeConfig};
use crate::crypto::{
    CryptoPrivateKey, generate_certificate_verify, verify_certificate_verify13, verify_client_cert,
    verify_server_cert,
};
use crate::handshake::HandshakeType;
use crate::record13::cipher_suite::CipherSuite13;
use crate::record13::keys::EPOCH_HANDSHAKE;
use crate::signature_hash_algorithm::{SignatureSchemeId, select_signature_scheme};
use crate::state::State;
use crypto::SecretVec;
use shared::error::{Error, Result};
use std::sync::Arc;

/// Why a connection ends, and the alert to tell the peer.
#[derive(Debug)]
pub(crate) struct Failure {
    /// `None` if the peer has ended it.
    pub(crate) alert: Option<AlertDescription>,
    pub(crate) error: Error,
}

pub(crate) type StepResult<T> = std::result::Result<T, Failure>;

impl Failure {
    pub(crate) fn new(alert: AlertDescription, error: Error) -> Self {
        Self {
            alert: Some(alert),
            error,
        }
    }

    pub(crate) fn protocol(alert: AlertDescription, reason: &'static str) -> Self {
        ProtocolError::new(alert, reason).into()
    }
}

impl From<ProtocolError> for Failure {
    fn from(error: ProtocolError) -> Self {
        Self::new(error.description, error.into())
    }
}

/// Something went wrong on our side.
impl From<Error> for Failure {
    fn from(error: Error) -> Self {
        Self::new(AlertDescription::InternalError, error)
    }
}

pub(crate) fn illegal(reason: &'static str) -> Failure {
    Failure::protocol(AlertDescription::IllegalParameter, reason)
}

pub(crate) fn unexpected() -> Failure {
    Failure::protocol(
        AlertDescription::UnexpectedMessage,
        "unexpected handshake message",
    )
}

pub(crate) fn missing(reason: &'static str) -> Failure {
    Failure::protocol(AlertDescription::MissingExtension, reason)
}

/// What the connection has to do after a step of the handshake, in this order.
pub(crate) enum Action {
    /// Send a message. Those of one step are a flight.
    Send {
        epoch: u64,
        handshake_type: HandshakeType,
        body: Vec<u8>,
    },
    /// Go on with DTLS 1.2, which the server has selected.
    UseDtls12,
    /// Send a HelloRetryRequest. It is sent again only if the client asks again.
    SendRetry { body: Vec<u8> },
    /// Write with new keys.
    Write {
        epoch: u64,
        suite: CipherSuite13,
        secret: SecretVec,
    },
    /// Read with new keys.
    Read {
        epoch: u64,
        suite: CipherSuite13,
        secret: SecretVec,
    },
    /// The peer is authenticated, and application data may be sent and received.
    Complete {
        suite: CipherSuite13,
        exporter_secret: SecretVec,
    },
}

/// The secrets of a handshake after the ServerHello.
pub(crate) struct HandshakeKeys {
    pub(crate) suite: CipherSuite13,
    pub(crate) schedule: HandshakeSecret,
    pub(crate) secrets: TrafficSecrets,
}

/// The configuration, and the messages so far.
pub(crate) struct Common {
    pub(crate) config: Arc<HandshakeConfig>,
    pub(crate) transcript: Transcript,
}

impl Common {
    pub(crate) fn new(config: Arc<HandshakeConfig>) -> Self {
        Self {
            config,
            transcript: Transcript::default(),
        }
    }

    pub(crate) fn crypto(&self) -> &dyn crypto::RTCCrypto {
        self.config.provider().crypto()
    }

    pub(crate) fn random<const N: usize>(&self) -> Result<[u8; N]> {
        let mut random = [0; N];
        self.config
            .provider()
            .random()
            .fill(&mut random)
            .map_err(|error| Error::Crypto(error.to_string()))?;
        Ok(random)
    }

    /// The hash of all messages so far.
    pub(crate) fn hash(&self, kdf: Kdf) -> Result<Vec<u8>> {
        self.transcript.hash(self.crypto(), kdf)
    }

    /// Derives the keys for epoch 2. The ServerHello has to be in the transcript.
    pub(crate) fn handshake_keys(
        &self,
        suite: CipherSuite13,
        shared_secret: &SecretVec,
    ) -> Result<HandshakeKeys> {
        let schedule = HandshakeSecret::new(self.crypto(), suite.kdf, shared_secret)?;
        let secrets = schedule.traffic_secrets(self.crypto(), &self.hash(suite.kdf)?)?;
        Ok(HandshakeKeys {
            suite,
            schedule,
            secrets,
        })
    }

    /// Sends a message with the handshake keys.
    pub(crate) fn send(&mut self, message: &Message, actions: &mut Vec<Action>) -> Result<()> {
        let handshake_type = message.handshake_type();
        let body = message.encode()?;
        self.transcript.add(handshake_type, &body)?;
        actions.push(Action::Send {
            epoch: EPOCH_HANDSHAKE,
            handshake_type,
            body,
        });
        Ok(())
    }

    /// Sends a certificate chain and the proof that we have its key.
    pub(crate) fn send_certificate(
        &mut self,
        by_server: bool,
        kdf: Kdf,
        certificate: &crate::crypto::Certificate,
        scheme: SignatureSchemeId,
        actions: &mut Vec<Action>,
    ) -> Result<()> {
        let chain = certificate
            .certificate
            .iter()
            .map(|der| der.as_ref().to_vec())
            .collect();
        self.send(
            &Message::Certificate(Certificate {
                context: vec![],
                chain,
            }),
            actions,
        )?;
        let content = certificate_verify_content(by_server, &self.hash(kdf)?);
        let signature = generate_certificate_verify(&content, scheme, &certificate.private_key)?;
        self.send(
            &Message::CertificateVerify(CertificateVerify { scheme, signature }),
            actions,
        )
    }

    /// Sends a Finished, from the traffic secret of our side.
    pub(crate) fn send_finished(
        &mut self,
        kdf: Kdf,
        traffic_secret: &SecretVec,
        actions: &mut Vec<Action>,
    ) -> Result<()> {
        let hash = self.hash(kdf)?;
        let verify_data = kdf.finished(self.crypto(), traffic_secret, &hash)?;
        self.send(&Message::Finished(verify_data), actions)
    }

    /// The scheme to sign with, if there is one that the peer accepts.
    pub(crate) fn signature_scheme(
        &self,
        accepted: &[SignatureSchemeId],
        private_key: &CryptoPrivateKey,
    ) -> Option<SignatureSchemeId> {
        let schemes: Vec<SignatureSchemeId> = self
            .config
            .local_signature_schemes
            .iter()
            .copied()
            .filter(|scheme| scheme.is_for_dtls13() && accepted.contains(scheme))
            .collect();
        select_signature_scheme(&schemes, private_key).ok()
    }

    /// Takes the certificate chain of the peer. It is not checked yet.
    pub(crate) fn read_certificate(
        &mut self,
        state: &mut State,
        certificate: Certificate,
        body: &[u8],
    ) -> StepResult<()> {
        // It answers no request, or one that had none (RFC 9846 section 4.4.2).
        if !certificate.context.is_empty() {
            return Err(illegal("certificate with a context"));
        }
        self.transcript.add(HandshakeType::Certificate, body)?;
        state.peer_certificates = certificate.chain;
        Ok(())
    }

    /// Checks that the peer has the key of its certificate, and that the certificate is that of
    /// the right peer.
    pub(crate) fn read_certificate_verify(
        &mut self,
        state: &State,
        kdf: Kdf,
        verify: &CertificateVerify,
        body: &[u8],
    ) -> StepResult<()> {
        // It has to be one that we have offered, without those for certificates only (RFC 9846
        // section 4.5.2).
        if !verify.scheme.is_for_dtls13()
            || !self.config.local_signature_schemes.contains(&verify.scheme)
        {
            return Err(illegal("signature scheme that was not offered"));
        }
        let config = &self.config;
        let by_server = state.is_client;
        let content = certificate_verify_content(by_server, &self.hash(kdf)?);
        verify_certificate_verify13(
            self.crypto(),
            &content,
            verify.scheme,
            &verify.signature,
            &state.peer_certificates,
            config.insecure_verification,
        )
        .map_err(|error| Failure::new(AlertDescription::DecryptError, error))?;

        let bad_certificate = |error| Failure::new(AlertDescription::BadCertificate, error);
        let mut chain = vec![];
        if by_server && !config.insecure_skip_verify {
            chain = verify_server_cert(
                &state.peer_certificates,
                &config.roots_cas,
                &config.server_name,
                self.crypto(),
            )
            .map_err(bad_certificate)?;
        } else if !by_server
            && config.client_auth as u8 >= ClientAuthType::VerifyClientCertIfGiven as u8
        {
            chain = verify_client_cert(&state.peer_certificates, &config.client_cas, self.crypto())
                .map_err(bad_certificate)?;
        }
        if let Some(verify_peer_certificate) = &config.verify_peer_certificate {
            verify_peer_certificate(&state.peer_certificates, &chain).map_err(bad_certificate)?;
        }

        self.transcript
            .add(HandshakeType::CertificateVerify, body)?;
        Ok(())
    }

    /// Checks the Finished of the peer, from the traffic secret of its side.
    pub(crate) fn read_finished(
        &mut self,
        kdf: Kdf,
        traffic_secret: &SecretVec,
        verify_data: &[u8],
    ) -> StepResult<()> {
        let hash = self.hash(kdf)?;
        if !kdf.is_finished_valid(self.crypto(), traffic_secret, &hash, verify_data)? {
            return Err(Failure::new(
                AlertDescription::DecryptError,
                Error::ErrVerifyDataMismatch,
            ));
        }
        self.transcript.add(HandshakeType::Finished, verify_data)?;
        Ok(())
    }

    /// The code points of our groups, the favourite first.
    pub(crate) fn groups(&self) -> Vec<u16> {
        self.config
            .local_named_curves13
            .iter()
            .map(|curve| *curve as u16)
            .collect()
    }
}

/// `server_name` with a host name (RFC 6066 section 3).
pub(crate) fn server_name_extension(name: &str) -> Result<crate::extension::RawExtension> {
    const HOST_NAME: u8 = 0;

    let mut entry = vec![HOST_NAME];
    put_vector(&mut entry, Prefix::U16, name.as_bytes())?;
    let mut data = vec![];
    put_vector(&mut data, Prefix::U16, &entry)?;
    Ok(crate::extension::RawExtension {
        extension_type: super::extension::SERVER_NAME,
        data,
    })
}
