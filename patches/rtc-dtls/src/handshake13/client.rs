//! The handshake of a client (RFC 9846 section 4, RFC 9147 section 5).

use super::common::{
    Action, Common, Failure, HandshakeKeys, StepResult, illegal, missing, server_name_extension,
    unexpected,
};
use super::extension::{self, Context, Extensions, KEY_SHARE, KeyShareEntry, SUPPORTED_VERSIONS};
use super::message::{Certificate, ClientHello, Message, ServerHello};
use super::{VERSION_DTLS12, VERSION_DTLS13};
use crate::alert::AlertDescription;
use crate::config::{DtlsVersion, ExtendedMasterSecretType, HandshakeConfig};
use crate::curve::named_curve::{NamedCurve, NamedCurveKeypair};
use crate::extension::extension_use_srtp::SrtpProtectionProfile;
use crate::handshake::HandshakeType;
use crate::record_layer::record_layer_header::PROTOCOL_VERSION1_2;
use crate::record13::cipher_suite::CipherSuite13;
use crate::record13::keys::{EPOCH_APPLICATION, EPOCH_HANDSHAKE, EPOCH_PLAINTEXT};
use crate::signature_hash_algorithm::SignatureSchemeId;
use crate::state::State;
use crypto::CryptoError;
use shared::error::{Error, Result};
use std::net::IpAddr;
use std::sync::Arc;

pub(crate) const LEGACY_VERSION: u16 =
    u16::from_be_bytes([PROTOCOL_VERSION1_2.major, PROTOCOL_VERSION1_2.minor]);

/// What the client waits for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Step {
    ServerHello,
    EncryptedExtensions,
    CertificateOrRequest,
    Certificate,
    CertificateVerify,
    Finished,
}

pub(crate) struct ClientHandshake {
    common: Common,
    step: Step,
    /// The last ClientHello.
    hello: ClientHello,
    /// The key pairs of its key shares.
    key_pairs: Vec<NamedCurveKeypair>,
    /// The suite of a HelloRetryRequest, if there was one.
    retry_suite: Option<CipherSuite13>,
    keys: Option<HandshakeKeys>,
    /// The signature schemes of a CertificateRequest, if there was one.
    requested: Option<Vec<SignatureSchemeId>>,
}

impl ClientHandshake {
    /// Starts with a ClientHello.
    ///
    /// # Errors
    ///
    /// Fails if the provider does.
    pub(crate) fn start(config: Arc<HandshakeConfig>) -> Result<(Self, Vec<Action>)> {
        let mut common = Common::new(config);
        let config = &common.config;
        // The server can ask for another one (RFC 9846 section 4.3.8).
        let groups = &config.local_named_curves13;
        let group = *groups.first().ok_or(Error::ErrNoSupportedEllipticCurves)?;
        let mut key_pairs = vec![group.generate_keypair_with_crypto(common.crypto())?];
        // Many do not know the hybrid. Next to its key, one for X25519 is small and saves a round
        // trip.
        if group == NamedCurve::X25519MlKem768 && groups.contains(&NamedCurve::X25519) {
            key_pairs.push(NamedCurve::X25519.generate_keypair_with_crypto(common.crypto())?);
        }

        let allows_dtls12 = config.min_version == DtlsVersion::V1_2;
        let versions: &[u16] = if allows_dtls12 {
            &[VERSION_DTLS13, VERSION_DTLS12]
        } else {
            &[VERSION_DTLS13]
        };
        let mut extensions = vec![
            extension::supported_versions(versions)?,
            extension::supported_groups(&common.groups())?,
            extension::signature_algorithms(&config.local_signature_schemes)?,
            key_shares(&key_pairs)?,
        ];
        if !config.local_srtp_protection_profiles.is_empty() {
            extensions.push(extension::use_srtp(&config.local_srtp_protection_profiles)?);
        }
        // An address is not a host name (RFC 6066 section 3).
        if !config.server_name.is_empty() && config.server_name.parse::<IpAddr>().is_err() {
            extensions.push(server_name_extension(&config.server_name)?);
        }
        if allows_dtls12 {
            let extended_master_secret =
                config.extended_master_secret != ExtendedMasterSecretType::Disable;
            extensions.extend(extension::only_for_dtls12(extended_master_secret));
        }
        let suites13 = config.local_cipher_suites13.iter().map(|suite| suite.id);
        // They are empty if DTLS 1.2 is not allowed.
        let suites12 = config.local_cipher_suites.iter().copied();
        let hello = ClientHello {
            legacy_version: LEGACY_VERSION,
            random: common.random()?,
            legacy_session_id: vec![],
            legacy_cookie: vec![],
            cipher_suites: suites13.chain(suites12).map(|id| id as u16).collect(),
            legacy_compression_methods: vec![0],
            extensions,
        };
        let action = send_hello(&mut common, &hello)?;
        let client = Self {
            common,
            step: Step::ServerHello,
            hello,
            key_pairs,
            retry_suite: None,
            keys: None,
            requested: None,
        };
        Ok((client, vec![action]))
    }

    /// Handles the next message of the server.
    ///
    /// # Errors
    ///
    /// Fails with the alert to send if the handshake cannot go on.
    pub(crate) fn handle(
        &mut self,
        state: &mut State,
        handshake_type: HandshakeType,
        body: &[u8],
    ) -> StepResult<Vec<Action>> {
        if self.step == Step::ServerHello {
            let may_fall_back =
                self.common.config.min_version == DtlsVersion::V1_2 && self.retry_suite.is_none();
            // Only DTLS 1.2 has this message.
            if handshake_type == HandshakeType::HelloVerifyRequest && may_fall_back {
                return Ok(vec![Action::UseDtls12]);
            }
            if handshake_type != HandshakeType::ServerHello {
                return Err(unexpected());
            }
            let hello = ServerHello::decode(body)?;
            if may_fall_back && hello.legacy_version == LEGACY_VERSION && !has_version(&hello) {
                return Ok(vec![Action::UseDtls12]);
            }
            return if hello.is_hello_retry_request() {
                self.read_retry(&hello, body)
            } else {
                self.read_server_hello(&hello, body)
            };
        }

        match (self.step, Message::decode(handshake_type, body)?) {
            (Step::EncryptedExtensions, Message::EncryptedExtensions(extensions)) => {
                let offered = self.offered();
                let context = Context::EncryptedExtensions { offered: &offered };
                let extensions = Extensions::parse(&extensions, context)?;
                self.select_srtp_profile(state, &extensions)?;
                self.common.transcript.add(handshake_type, body)?;
                self.step = Step::CertificateOrRequest;
            }
            (Step::CertificateOrRequest, Message::CertificateRequest(request)) => {
                // Only a request after the handshake has a context (RFC 9846 section 4.4.2).
                if !request.context.is_empty() {
                    return Err(illegal("certificate request with a context"));
                }
                let extensions =
                    Extensions::parse(&request.extensions, Context::CertificateRequest)?;
                let schemes = extensions
                    .signature_schemes
                    .ok_or_else(|| missing("certificate request without signature_algorithms"))?;
                self.requested = Some(schemes);
                self.common.transcript.add(handshake_type, body)?;
                self.step = Step::Certificate;
            }
            (Step::CertificateOrRequest | Step::Certificate, Message::Certificate(certificate)) => {
                if certificate.chain.is_empty() {
                    return Err(Failure::protocol(
                        AlertDescription::DecodeError,
                        "no certificate of the server",
                    ));
                }
                self.common.read_certificate(state, certificate, body)?;
                self.step = Step::CertificateVerify;
            }
            (Step::CertificateVerify, Message::CertificateVerify(verify)) => {
                let kdf = self.keys()?.suite.kdf;
                self.common
                    .read_certificate_verify(state, kdf, &verify, body)?;
                self.step = Step::Finished;
            }
            (Step::Finished, Message::Finished(verify_data)) => {
                return self.read_finished(&verify_data);
            }
            _ => return Err(unexpected()),
        }
        Ok(vec![])
    }

    /// The ClientHello that was sent last.
    pub(crate) fn hello(&self) -> &ClientHello {
        &self.hello
    }

    fn keys(&self) -> Result<&HandshakeKeys> {
        self.keys.as_ref().ok_or_else(no_keys)
    }

    /// The types of the extensions that the server may answer.
    fn offered(&self) -> Vec<u16> {
        self.hello
            .extensions
            .iter()
            .map(|extension| extension.extension_type)
            .collect()
    }

    /// Checks what a ServerHello and a HelloRetryRequest have in common, and gives the suite and
    /// the extensions (RFC 9846 sections 4.2.3 and 4.2.4).
    fn check_hello(&self, hello: &ServerHello) -> StepResult<(CipherSuite13, Extensions)> {
        // Without it, the server has selected DTLS 1.2.
        if hello.legacy_version != LEGACY_VERSION || !has_version(hello) {
            return Err(Failure::new(
                AlertDescription::ProtocolVersion,
                Error::ErrUnsupportedProtocolVersion,
            ));
        }
        let offered = self.offered();
        let context = if hello.is_hello_retry_request() {
            Context::HelloRetryRequest { offered: &offered }
        } else {
            Context::ServerHello { offered: &offered }
        };
        let extensions = Extensions::parse(&hello.extensions, context)?;
        if extensions.supported_versions.as_deref() != Some(&[VERSION_DTLS13]) {
            return Err(illegal("version that was not offered"));
        }
        if hello.legacy_session_id_echo != self.hello.legacy_session_id {
            return Err(illegal("wrong session ID"));
        }
        if hello.legacy_compression_method != 0 {
            return Err(illegal("compression"));
        }
        let suite = self
            .common
            .config
            .local_cipher_suites13
            .iter()
            .find(|suite| suite.id as u16 == hello.cipher_suite)
            .ok_or_else(|| illegal("cipher suite that was not offered"))?;
        Ok((*suite, extensions))
    }

    fn read_retry(&mut self, retry: &ServerHello, body: &[u8]) -> StepResult<Vec<Action>> {
        if self.retry_suite.is_some() {
            return Err(Failure::protocol(
                AlertDescription::UnexpectedMessage,
                "second HelloRetryRequest",
            ));
        }
        let (suite, extensions) = self.check_hello(retry)?;
        if extensions.selected_group.is_none() && extensions.cookie.is_none() {
            return Err(illegal("HelloRetryRequest that changes nothing"));
        }
        if let Some(group) = extensions.selected_group {
            let has_key = |curve| {
                self.key_pairs
                    .iter()
                    .any(|key_pair| key_pair.curve == curve)
            };
            let group = self
                .common
                .config
                .local_named_curves13
                .iter()
                .copied()
                .find(|curve| *curve as u16 == group && !has_key(*curve))
                .ok_or_else(|| illegal("group that cannot be asked for"))?;
            self.key_pairs = vec![group.generate_keypair_with_crypto(self.common.crypto())?];
            let key_shares = key_shares(&self.key_pairs)?;
            for extension in &mut self.hello.extensions {
                if extension.extension_type == KEY_SHARE {
                    extension.data.clone_from(&key_shares.data);
                }
            }
        }
        if let Some(cookie) = extensions.cookie {
            self.hello.extensions.push(extension::cookie(&cookie)?);
        }

        let provider = self.common.config.provider().clone();
        let transcript = &mut self.common.transcript;
        transcript.hash_first_client_hello(provider.crypto(), suite.kdf)?;
        transcript.add(HandshakeType::ServerHello, body)?;
        self.retry_suite = Some(suite);
        Ok(vec![send_hello(&mut self.common, &self.hello)?])
    }

    fn read_server_hello(&mut self, hello: &ServerHello, body: &[u8]) -> StepResult<Vec<Action>> {
        let (suite, extensions) = self.check_hello(hello)?;
        if self.retry_suite.is_some_and(|retry| retry != suite) {
            return Err(illegal("cipher suite changed after the retry"));
        }
        let key_shares = extensions
            .key_shares
            .ok_or_else(|| missing("ServerHello without a key share"))?;
        // There is one (RFC 9846 section 4.3.8). The other keys are not needed any more.
        let (mut key_pair, key_share) = std::mem::take(&mut self.key_pairs)
            .into_iter()
            .find_map(|key_pair| {
                let is_for_it =
                    |key_share: &&KeyShareEntry| key_share.group == key_pair.curve as u16;
                let key_share = key_shares.iter().find(is_for_it)?;
                Some((key_pair, key_share))
            })
            .ok_or_else(|| illegal("key share for another group"))?;
        let shared_secret = key_pair
            .shared_secret(&key_share.key_exchange)
            .map_err(exchange_failure)?;

        self.common
            .transcript
            .add(HandshakeType::ServerHello, body)?;
        let keys = self.common.handshake_keys(suite, &shared_secret)?;
        let actions = vec![
            Action::Read {
                epoch: EPOCH_HANDSHAKE,
                suite,
                secret: keys.secrets.server.clone(),
            },
            Action::Write {
                epoch: EPOCH_HANDSHAKE,
                suite,
                secret: keys.secrets.client.clone(),
            },
        ];
        self.keys = Some(keys);
        self.step = Step::EncryptedExtensions;
        Ok(actions)
    }

    /// Takes the SRTP profile of the server. As for DTLS 1.2, there has to be one if we offered
    /// any.
    fn select_srtp_profile(&self, state: &mut State, extensions: &Extensions) -> StepResult<()> {
        let offered = &self.common.config.local_srtp_protection_profiles;
        let Some(answer) = &extensions.use_srtp else {
            if offered.is_empty() {
                return Ok(());
            }
            return Err(Failure::new(
                AlertDescription::InsufficientSecurity,
                Error::ErrRequestedButNoSrtpExtension,
            ));
        };
        match answer.profiles.as_slice() {
            // We offer no MKI, so there is none to repeat (RFC 5764 section 4.1.3).
            [profile]
                if *profile != SrtpProtectionProfile::Unsupported
                    && offered.contains(profile)
                    && answer.mki.is_empty() =>
            {
                state.srtp_protection_profile = *profile;
                Ok(())
            }
            _ => Err(Failure::new(
                AlertDescription::IllegalParameter,
                Error::ErrClientNoMatchingSrtpProfile,
            )),
        }
    }

    /// Checks the Finished of the server, and sends our last flight.
    fn read_finished(&mut self, verify_data: &[u8]) -> StepResult<Vec<Action>> {
        let HandshakeKeys {
            suite,
            schedule,
            secrets,
        } = self.keys.take().ok_or_else(no_keys)?;
        self.common
            .read_finished(suite.kdf, &secrets.server, verify_data)?;
        // These depend on the messages up to here.
        let hash = self.common.hash(suite.kdf)?;
        let (application, exporter_secret) =
            schedule.application_secrets(self.common.crypto(), &hash)?;

        let mut actions = vec![];
        if let Some(accepted) = self.requested.take() {
            self.send_certificate(suite, &accepted, &mut actions)?;
        }
        self.common
            .send_finished(suite.kdf, &secrets.client, &mut actions)?;
        actions.extend([
            Action::Write {
                epoch: EPOCH_APPLICATION,
                suite,
                secret: application.client,
            },
            Action::Read {
                epoch: EPOCH_APPLICATION,
                suite,
                secret: application.server,
            },
            Action::Complete {
                suite,
                exporter_secret,
            },
        ]);
        Ok(actions)
    }

    /// Answers a CertificateRequest. If there is no certificate that the server accepts, that is
    /// an empty Certificate (RFC 9846 section 4.5.1).
    fn send_certificate(
        &mut self,
        suite: CipherSuite13,
        accepted: &[SignatureSchemeId],
        actions: &mut Vec<Action>,
    ) -> Result<()> {
        let config = &self.common.config;
        if !config.local_certificates.is_empty() {
            let certificate = config.get_certificate(&config.server_name)?;
            if let Some(scheme) = self
                .common
                .signature_scheme(accepted, &certificate.private_key)
            {
                return self.common.send_certificate(
                    false,
                    suite.kdf,
                    &certificate,
                    scheme,
                    actions,
                );
            }
        }
        let none = Message::Certificate(Certificate {
            context: vec![],
            chain: vec![],
        });
        self.common.send(&none, actions)
    }
}

/// Whether the server says which version it has selected, as DTLS 1.3 does.
fn has_version(hello: &ServerHello) -> bool {
    let mut extensions = hello.extensions.iter();
    extensions.any(|extension| extension.extension_type == SUPPORTED_VERSIONS)
}

fn no_keys() -> Error {
    Error::Other("the handshake has no keys".to_owned())
}

fn key_shares(key_pairs: &[NamedCurveKeypair]) -> Result<crate::extension::RawExtension> {
    let key_shares = key_pairs.iter().map(|key_pair| KeyShareEntry {
        group: key_pair.curve as u16,
        key_exchange: key_pair.public_key.clone(),
    });
    extension::client_key_shares(&key_shares.collect::<Vec<_>>())
}

fn send_hello(common: &mut Common, hello: &ClientHello) -> Result<Action> {
    let body = hello.encode()?;
    common.transcript.add(HandshakeType::ClientHello, &body)?;
    Ok(Action::Send {
        epoch: EPOCH_PLAINTEXT,
        handshake_type: HandshakeType::ClientHello,
        body,
    })
}

/// Why there is no shared secret with the key share of the peer. The alert is another one if that
/// share is not a valid public value (RFC 9846 sections 4.3.8.2 and 7.4.2, RFC 10024 section 4.2).
pub(crate) fn exchange_failure(error: CryptoError) -> Failure {
    let alert = match error {
        CryptoError::InvalidPublicKey => AlertDescription::IllegalParameter,
        _ => AlertDescription::InternalError,
    };
    Failure::new(alert, Error::Crypto(error.to_string()))
}
