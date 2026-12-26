//! The handshake of a server (RFC 9846 section 4, RFC 9147 section 5).

use super::VERSION_DTLS13;
use super::client::{LEGACY_VERSION, exchange_failure};
use super::common::{
    Action, Common, Failure, HandshakeKeys, StepResult, illegal, missing, unexpected,
};
use super::extension::{
    self, COOKIE, Context, EARLY_DATA, Extensions, KEY_SHARE, KeyShareEntry, PADDING,
    PRE_SHARED_KEY, SUPPORTED_VERSIONS,
};
use super::message::{
    CertificateRequest, ClientHello, HELLO_RETRY_REQUEST_RANDOM, Message, ServerHello,
};
use crate::alert::{AlertDescription, ProtocolResult};
use crate::config::{ClientAuthType, CookieExchange, HandshakeConfig};
use crate::conn::COOKIE_LENGTH;
use crate::curve::named_curve::NamedCurve;
use crate::extension::RawExtension;
use crate::extension::extension_use_srtp::SrtpProtectionProfile;
use crate::handshake::HandshakeType;
use crate::record13::cipher_suite::CipherSuite13;
use crate::record13::keys::{EPOCH_APPLICATION, EPOCH_HANDSHAKE, EPOCH_PLAINTEXT};
use crate::select_srtp_profile;
use crate::state::State;
use crypto::SecretVec;
use shared::error::Error;
use std::sync::Arc;

/// What the server asked for with a HelloRetryRequest.
struct Retry {
    first_hello: ClientHello,
    suite: CipherSuite13,
    cookie: Option<[u8; COOKIE_LENGTH]>,
    group: Option<NamedCurve>,
}

/// The keys after our Finished.
struct Keys {
    suite: CipherSuite13,
    client_handshake: SecretVec,
    client_application: SecretVec,
    exporter: SecretVec,
}

/// What the server waits for.
enum Step {
    ClientHello(Option<Box<Retry>>),
    Certificate(Keys),
    CertificateVerify(Keys),
    Finished(Keys),
    /// The handshake is complete, or it has failed.
    Done,
}

pub(crate) struct ServerHandshake {
    common: Common,
    step: Step,
}

/// What a ClientHello and our configuration have in common.
struct Selection {
    suite: CipherSuite13,
    /// The best group with a key share of the client, and that share.
    key_share: Option<(NamedCurve, Vec<u8>)>,
    /// The best group that the client supports.
    group: NamedCurve,
}

impl ServerHandshake {
    pub(crate) fn new(config: Arc<HandshakeConfig>) -> Self {
        Self {
            common: Common::new(config),
            step: Step::ClientHello(None),
        }
    }

    /// Handles the next message of the client.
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
        let step = std::mem::replace(&mut self.step, Step::Done);
        if let Step::ClientHello(retry) = step {
            if handshake_type != HandshakeType::ClientHello {
                return Err(unexpected());
            }
            return self.read_client_hello(state, retry, body);
        }

        match (step, Message::decode(handshake_type, body)?) {
            (Step::Certificate(keys), Message::Certificate(certificate)) => {
                let is_empty = certificate.chain.is_empty();
                if is_empty
                    && matches!(
                        self.common.config.client_auth,
                        ClientAuthType::RequireAnyClientCert
                            | ClientAuthType::RequireAndVerifyClientCert
                    )
                {
                    return Err(Failure::new(
                        AlertDescription::CertificateRequired,
                        Error::ErrClientCertificateRequired,
                    ));
                }
                self.common.read_certificate(state, certificate, body)?;
                self.step = if is_empty {
                    Step::Finished(keys)
                } else {
                    Step::CertificateVerify(keys)
                };
                Ok(vec![])
            }
            (Step::CertificateVerify(keys), Message::CertificateVerify(verify)) => {
                self.common
                    .read_certificate_verify(state, keys.suite.kdf, &verify, body)?;
                self.step = Step::Finished(keys);
                Ok(vec![])
            }
            (Step::Finished(keys), Message::Finished(verify_data)) => {
                let suite = keys.suite;
                self.common
                    .read_finished(suite.kdf, &keys.client_handshake, &verify_data)?;
                Ok(vec![
                    Action::Read {
                        epoch: EPOCH_APPLICATION,
                        suite,
                        secret: keys.client_application,
                    },
                    Action::Complete {
                        suite,
                        exporter_secret: keys.exporter,
                    },
                ])
            }
            _ => Err(unexpected()),
        }
    }

    fn read_client_hello(
        &mut self,
        state: &mut State,
        retry: Option<Box<Retry>>,
        body: &[u8],
    ) -> StepResult<Vec<Action>> {
        let hello = ClientHello::decode(body)?;
        check_version(&hello)?;
        // RFC 9147 section 5.3, RFC 9846 section 4.2.2.
        if !hello.legacy_cookie.is_empty() {
            return Err(illegal("cookie of DTLS 1.2"));
        }
        if hello.legacy_compression_methods != [0] {
            return Err(illegal("compression"));
        }
        let extensions = Extensions::parse(&hello.extensions, Context::ClientHello)?;
        let selection = self.select(&hello, &extensions)?;

        let (key_share, suite) = match retry {
            None => {
                // We did not send that cookie (RFC 9147 section 5.1).
                if extensions.cookie.is_some() {
                    return Err(illegal("unknown cookie"));
                }
                let needs_cookie = self.common.config.cookie_exchange == CookieExchange::Always;
                match selection.key_share {
                    Some(key_share) if !needs_cookie => (key_share, selection.suite),
                    key_share => {
                        let group = key_share.is_none().then_some(selection.group);
                        return self.send_retry(hello, body, selection.suite, group, needs_cookie);
                    }
                }
            }
            Some(retry) => {
                check_second_hello(&retry, &hello, &extensions)?;
                let key_share = selection
                    .key_share
                    .ok_or_else(|| illegal("no key share after the retry"))?;
                (key_share, retry.suite)
            }
        };
        self.common
            .transcript
            .add(HandshakeType::ClientHello, body)?;
        self.send_flight(state, suite, key_share, &extensions)
    }

    /// Selects the suite and the group.
    fn select(&self, hello: &ClientHello, extensions: &Extensions) -> StepResult<Selection> {
        let config = &self.common.config;
        // Without a PSK, all of these have to be there (RFC 9846 section 9.2).
        let (Some(groups), Some(key_shares), Some(_)) = (
            &extensions.supported_groups,
            &extensions.key_shares,
            &extensions.signature_schemes,
        ) else {
            return Err(missing("ClientHello without a required extension"));
        };
        let suite = config
            .local_cipher_suites13
            .iter()
            .find(|suite| hello.cipher_suites.contains(&(suite.id as u16)))
            .ok_or_else(|| {
                Failure::new(
                    AlertDescription::HandshakeFailure,
                    Error::ErrCipherSuiteNoIntersection,
                )
            })?;
        let group = config
            .local_named_curves13
            .iter()
            .find(|curve| groups.contains(&(**curve as u16)))
            .ok_or_else(|| {
                Failure::new(
                    AlertDescription::HandshakeFailure,
                    Error::ErrNoSupportedEllipticCurves,
                )
            })?;
        let key_share_for = |curve: NamedCurve| {
            key_shares
                .iter()
                .find(|key_share| key_share.group == curve as u16)
                .map(|key_share| (curve, key_share.key_exchange.clone()))
        };
        // The hybrid is better than the others, but its keys are big. So it is used if the client has
        // sent one already, and is only asked for if it is our favourite.
        let hybrid = NamedCurve::X25519MlKem768;
        let curves = &config.local_named_curves13;
        let key_share = match key_share_for(hybrid) {
            Some(key_share) if curves.contains(&hybrid) => Some(key_share),
            None if *group == hybrid && curves.first() == Some(&hybrid) => None,
            _ => curves.iter().copied().find_map(key_share_for),
        };
        Ok(Selection {
            suite: *suite,
            key_share,
            group: *group,
        })
    }

    /// Asks for another ClientHello (RFC 9846 section 4.2.4, RFC 9147 section 5.1).
    fn send_retry(
        &mut self,
        first_hello: ClientHello,
        body: &[u8],
        suite: CipherSuite13,
        group: Option<NamedCurve>,
        needs_cookie: bool,
    ) -> StepResult<Vec<Action>> {
        let mut extensions = vec![extension::selected_version(VERSION_DTLS13)?];
        if let Some(group) = group {
            extensions.push(extension::selected_group(group as u16)?);
        }
        let cookie = if needs_cookie {
            Some(self.common.random()?)
        } else {
            None
        };
        if let Some(cookie) = &cookie {
            extensions.push(extension::cookie(cookie)?);
        }
        let hello = server_hello(HELLO_RETRY_REQUEST_RANDOM, suite, extensions);

        let provider = self.common.config.provider().clone();
        let transcript = &mut self.common.transcript;
        transcript.add(HandshakeType::ClientHello, body)?;
        transcript.hash_first_client_hello(provider.crypto(), suite.kdf)?;
        let body = hello.encode()?;
        transcript.add(HandshakeType::ServerHello, &body)?;
        self.step = Step::ClientHello(Some(Box::new(Retry {
            first_hello,
            suite,
            cookie,
            group,
        })));
        Ok(vec![Action::SendRetry { body }])
    }

    /// Sends everything from the ServerHello to our Finished.
    fn send_flight(
        &mut self,
        state: &mut State,
        suite: CipherSuite13,
        (group, key_exchange): (NamedCurve, Vec<u8>),
        extensions: &Extensions,
    ) -> StepResult<Vec<Action>> {
        let config = self.common.config.clone();
        state.server_name = extensions.server_name.clone().unwrap_or_default();
        let certificate = config.get_certificate(&state.server_name)?;
        let accepted = extensions.signature_schemes.as_deref().unwrap_or_default();
        let scheme = self
            .common
            .signature_scheme(accepted, &certificate.private_key)
            .ok_or_else(|| {
                Failure::new(
                    AlertDescription::HandshakeFailure,
                    Error::ErrNoAvailableSignatureSchemes,
                )
            })?;
        let encrypted_extensions = self.encrypted_extensions(state, group, extensions)?;

        let (key_exchange, shared_secret) = self
            .common
            .crypto()
            .respond_key_exchange(group.crypto_algorithm()?, &key_exchange)
            .map_err(exchange_failure)?;
        let key_share = KeyShareEntry {
            group: group as u16,
            key_exchange,
        };
        let hello = server_hello(
            self.common.random()?,
            suite,
            vec![
                extension::selected_version(VERSION_DTLS13)?,
                extension::server_key_share(&key_share)?,
            ],
        );
        let body = hello.encode()?;
        self.common
            .transcript
            .add(HandshakeType::ServerHello, &body)?;
        let HandshakeKeys {
            schedule, secrets, ..
        } = self.common.handshake_keys(suite, &shared_secret)?;
        let mut actions = vec![
            Action::Send {
                epoch: EPOCH_PLAINTEXT,
                handshake_type: HandshakeType::ServerHello,
                body,
            },
            Action::Write {
                epoch: EPOCH_HANDSHAKE,
                suite,
                secret: secrets.server.clone(),
            },
            Action::Read {
                epoch: EPOCH_HANDSHAKE,
                suite,
                secret: secrets.client.clone(),
            },
        ];

        self.common.send(
            &Message::EncryptedExtensions(encrypted_extensions),
            &mut actions,
        )?;
        let requests_certificate = config.client_auth != ClientAuthType::NoClientCert;
        if requests_certificate {
            let schemes = extension::signature_algorithms(&config.local_signature_schemes)?;
            self.common.send(
                &Message::CertificateRequest(CertificateRequest {
                    context: vec![],
                    extensions: vec![schemes],
                }),
                &mut actions,
            )?;
        }
        self.common
            .send_certificate(true, suite.kdf, &certificate, scheme, &mut actions)?;
        self.common
            .send_finished(suite.kdf, &secrets.server, &mut actions)?;

        let hash = self.common.hash(suite.kdf)?;
        let (application, exporter) = schedule.application_secrets(self.common.crypto(), &hash)?;
        actions.push(Action::Write {
            epoch: EPOCH_APPLICATION,
            suite,
            secret: application.server,
        });
        // The client is not authenticated yet, so its application data has to wait.
        let keys = Keys {
            suite,
            client_handshake: secrets.client,
            client_application: application.client,
            exporter,
        };
        self.step = if requests_certificate {
            Step::Certificate(keys)
        } else {
            Step::Finished(keys)
        };
        Ok(actions)
    }

    fn encrypted_extensions(
        &self,
        state: &mut State,
        group: NamedCurve,
        extensions: &Extensions,
    ) -> StepResult<Vec<RawExtension>> {
        let config = &self.common.config;
        let mut answer = vec![];
        if let Some(offer) = &extensions.use_srtp {
            let profile = select_srtp_profile(
                config.srtp_profile_selection,
                &offer.profiles,
                &config.local_srtp_protection_profiles,
            )
            .ok()
            .filter(|profile| *profile != SrtpProtectionProfile::Unsupported)
            .ok_or_else(|| {
                Failure::new(
                    AlertDescription::InsufficientSecurity,
                    Error::ErrServerNoMatchingSrtpProfile,
                )
            })?;
            state.srtp_protection_profile = profile;
            answer.push(extension::use_srtp(&[profile])?);
        }
        // The client may start with a better group the next time (RFC 9846 section 4.3.7).
        // There is none better than the hybrid.
        let is_best = group == NamedCurve::X25519MlKem768
            || config.local_named_curves13.first() == Some(&group);
        if !is_best {
            answer.push(extension::supported_groups(&self.common.groups())?);
        }
        Ok(answer)
    }
}

/// The versions in `supported_versions`, if it is there. Then only these count (RFC 9846 section
/// 4.3.1).
pub(crate) fn offered_versions(hello: &ClientHello) -> ProtocolResult<Option<Vec<u16>>> {
    let versions: Vec<RawExtension> = hello
        .extensions
        .iter()
        .filter(|extension| extension.extension_type == SUPPORTED_VERSIONS)
        .cloned()
        .collect();
    Ok(Extensions::parse(&versions, Context::ClientHello)?.supported_versions)
}

/// Whether the client offers DTLS 1.3. This has to be the first check, as the other rules are
/// those of that version.
fn check_version(hello: &ClientHello) -> StepResult<()> {
    let unsupported = || {
        Failure::new(
            AlertDescription::ProtocolVersion,
            Error::ErrUnsupportedProtocolVersion,
        )
    };
    if hello.legacy_version != LEGACY_VERSION {
        return Err(unsupported());
    }
    if offered_versions(hello)?.is_some_and(|versions| versions.contains(&VERSION_DTLS13)) {
        Ok(())
    } else {
        Err(unsupported())
    }
}

/// Checks that the ClientHello after a HelloRetryRequest is the first one with the changes that
/// were asked for (RFC 9846 section 4.2.2).
fn check_second_hello(
    retry: &Retry,
    hello: &ClientHello,
    extensions: &Extensions,
) -> StepResult<()> {
    let is_cookie_right = match (&retry.cookie, &extensions.cookie) {
        (Some(sent), Some(received)) => crypto::constant_time_eq(sent, received),
        (None, None) => true,
        _ => false,
    };
    if !is_cookie_right {
        return Err(illegal("wrong cookie"));
    }
    if let Some(group) = retry.group {
        let is_right = extensions.key_shares.as_deref().is_some_and(
            |key_shares| matches!(key_shares, [key_share] if key_share.group == group as u16),
        );
        if !is_right {
            return Err(illegal("not the key share that was asked for"));
        }
    }
    if comparable(hello) != comparable(&retry.first_hello) {
        return Err(illegal("second ClientHello is another one"));
    }
    Ok(())
}

/// The parts of a ClientHello that may not change. The order of the extensions may: some clients
/// add those for the retry in between.
fn comparable(hello: &ClientHello) -> ClientHello {
    let mut hello = hello.clone();
    hello.extensions.retain(|extension| {
        ![KEY_SHARE, COOKIE, EARLY_DATA, PRE_SHARED_KEY, PADDING]
            .contains(&extension.extension_type)
    });
    hello
        .extensions
        .sort_by_key(|extension| extension.extension_type);
    hello
}

/// A ServerHello or HelloRetryRequest. It never repeats the session ID (RFC 9147 section 5).
fn server_hello(
    random: [u8; 32],
    suite: CipherSuite13,
    extensions: Vec<RawExtension>,
) -> ServerHello {
    ServerHello {
        legacy_version: LEGACY_VERSION,
        random,
        legacy_session_id_echo: vec![],
        cipher_suite: suite.id as u16,
        legacy_compression_method: 0,
        extensions,
    }
}
