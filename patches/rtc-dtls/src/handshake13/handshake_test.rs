//! What each side does with messages that break a rule. Every test changes one message of a
//! handshake that works otherwise, and checks the alert.

use super::client::ClientHandshake;
use super::common::{Action, Failure};
use super::extension::{self, *};
use super::message::*;
use super::server::ServerHandshake;
use crate::alert::AlertDescription::{self, *};
use crate::config::{ClientAuthType, ConfigBuilder, CookieExchange, DtlsVersion};
use crate::crypto::Certificate as OwnCertificate;
use crate::curve::named_curve::NamedCurve::{self, *};
use crate::extension::RawExtension;
use crate::extension::extension_use_srtp::SrtpProtectionProfile;
use crate::handshake::HandshakeType;
use crate::signature_hash_algorithm::SignatureSchemeId;
use crate::state::State;
use shared::error::Error;
use std::collections::VecDeque;
use std::sync::{Arc, OnceLock};

fn config() -> ConfigBuilder {
    static CERTIFICATE: OnceLock<OwnCertificate> = OnceLock::new();
    let provider = crypto::default_provider().unwrap();
    let certificate = CERTIFICATE.get_or_init(|| {
        OwnCertificate::generate_self_signed(vec!["localhost".to_owned()], provider.crypto())
            .unwrap()
    });
    ConfigBuilder::default()
        .with_crypto_provider(provider.clone())
        .with_version_range(DtlsVersion::V1_3, DtlsVersion::V1_3)
        .with_cookie_exchange(CookieExchange::Never)
        .with_certificates(vec![certificate.clone()])
        .with_insecure_skip_verify(true)
}

/// A server that requests a certificate, so that there is every message.
fn asking() -> ConfigBuilder {
    config().with_client_auth(ClientAuthType::RequireAnyClientCert)
}

fn with_cookie() -> ConfigBuilder {
    config().with_cookie_exchange(CookieExchange::Always)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Side {
    Client,
    Server,
}
use Side::{Client, Server};

type Queue = VecDeque<(HandshakeType, Vec<u8>)>;

/// The messages to send. Also notes whether the handshake is complete.
fn sent(actions: Vec<Action>, is_complete: &mut bool) -> Queue {
    actions
        .into_iter()
        .filter_map(|action| match action {
            Action::Send {
                handshake_type,
                body,
                ..
            } => Some((handshake_type, body)),
            Action::SendRetry { body } => Some((HandshakeType::ServerHello, body)),
            Action::Complete { .. } => {
                *is_complete = true;
                None
            }
            Action::UseDtls12 => panic!("these handshakes stay with DTLS 1.3"),
            Action::Read { .. } | Action::Write { .. } => None,
        })
        .collect()
}

/// Runs a handshake, in which `change` may change what the receiving side gets as its nth message.
/// Gives the side that fails and why.
fn run(
    client: ConfigBuilder,
    server: ConfigBuilder,
    mut change: impl FnMut(Side, usize, &mut HandshakeType, &mut Vec<u8>),
) -> Result<(), (Side, Failure)> {
    let provider = crypto::default_provider().unwrap();
    let client_config = Arc::new(client.build(true, None).unwrap());
    let server_config = Arc::new(server.build(false, None).unwrap());
    let mut states = [true, false].map(|is_client| State::new(provider.clone(), is_client));
    let mut completed = [false; 2];
    let (mut client, actions) = ClientHandshake::start(client_config).unwrap();
    let mut server = ServerHandshake::new(server_config);
    let mut to_server = sent(actions, &mut completed[0]);
    let mut to_client = Queue::new();
    let mut counts = [0; 2];
    loop {
        if let Some((mut handshake_type, mut body)) = to_server.pop_front() {
            change(Server, counts[1], &mut handshake_type, &mut body);
            counts[1] += 1;
            let actions = server
                .handle(&mut states[1], handshake_type, &body)
                .map_err(|failure| (Server, failure))?;
            to_client.extend(sent(actions, &mut completed[1]));
        } else if let Some((mut handshake_type, mut body)) = to_client.pop_front() {
            change(Client, counts[0], &mut handshake_type, &mut body);
            counts[0] += 1;
            let actions = client
                .handle(&mut states[0], handshake_type, &body)
                .map_err(|failure| (Client, failure))?;
            to_server.extend(sent(actions, &mut completed[0]));
        } else {
            assert_eq!(completed, [true; 2]);
            return Ok(());
        }
    }
}

/// Checks that `side` ends the handshake with this alert when its nth message is changed.
#[track_caller]
fn rejects_from(
    (client, server): (ConfigBuilder, ConfigBuilder),
    side: Side,
    nth: usize,
    alert: AlertDescription,
    change: impl FnOnce(&mut HandshakeType, &mut Vec<u8>),
) {
    let mut change = Some(change);
    let result = run(client, server, |to, count, handshake_type, body| {
        if (to, count) == (side, nth)
            && let Some(change) = change.take()
        {
            change(handshake_type, body);
        }
    });
    assert!(change.is_none(), "there is no such message");
    let (by, failure) = result.expect_err("it should be rejected");
    assert_eq!((by, failure.alert), (side, Some(alert)), "{failure:?}");
}

fn edit_client_hello(body: &mut Vec<u8>, edit: impl FnOnce(&mut ClientHello)) {
    let mut hello = ClientHello::decode(body).unwrap();
    edit(&mut hello);
    *body = hello.encode().unwrap();
}

fn edit_server_hello(body: &mut Vec<u8>, edit: impl FnOnce(&mut ServerHello)) {
    let mut hello = ServerHello::decode(body).unwrap();
    edit(&mut hello);
    *body = hello.encode().unwrap();
}

fn remove(extensions: &mut Vec<RawExtension>, extension_type: u16) {
    let before = extensions.len();
    extensions.retain(|extension| extension.extension_type != extension_type);
    assert_eq!(extensions.len() + 1, before);
}

fn replace(extensions: &mut [RawExtension], new: RawExtension) {
    let old = extensions
        .iter_mut()
        .find(|extension| extension.extension_type == new.extension_type);
    *old.unwrap() = new;
}

fn share(curve: NamedCurve, key_exchange: Vec<u8>) -> KeyShareEntry {
    KeyShareEntry {
        group: curve as u16,
        key_exchange,
    }
}

/// The server rejects the first ClientHello.
#[track_caller]
fn rejects_client_hello(alert: AlertDescription, edit: impl FnOnce(&mut ClientHello)) {
    rejects_from((config(), config()), Server, 0, alert, |_, body| {
        edit_client_hello(body, edit);
    });
}

/// The server rejects the ClientHello after its HelloRetryRequest with a cookie.
#[track_caller]
fn rejects_second_hello(edit: impl FnOnce(&mut ClientHello)) {
    let configs = (config(), with_cookie());
    rejects_from(configs, Server, 1, IllegalParameter, |_, body| {
        edit_client_hello(body, edit);
    });
}

#[track_caller]
fn rejects_server_hello(alert: AlertDescription, edit: impl FnOnce(&mut ServerHello)) {
    rejects_from((config(), config()), Client, 0, alert, |_, body| {
        edit_server_hello(body, edit);
    });
}

#[track_caller]
fn rejects_retry(alert: AlertDescription, edit: impl FnOnce(&mut ServerHello)) {
    rejects_from((config(), with_cookie()), Client, 0, alert, |_, body| {
        edit_server_hello(body, edit);
    });
}

#[test]
fn nothing_is_rejected_without_a_change() {
    for server in [config(), asking(), with_cookie()] {
        run(config(), server, |_, _, _, _| {}).unwrap();
    }
}

#[test]
fn a_client_hello_has_to_offer_this_version() {
    rejects_client_hello(ProtocolVersion, |hello| {
        remove(&mut hello.extensions, SUPPORTED_VERSIONS);
    });
    rejects_client_hello(ProtocolVersion, |hello| {
        let dtls12 = extension::supported_versions(&[0xfefd]).unwrap();
        replace(&mut hello.extensions, dtls12);
        // It is that of DTLS 1.2, so our other rules do not apply.
        hello.legacy_cookie = vec![1];
    });
    rejects_client_hello(ProtocolVersion, |hello| hello.legacy_version = 0xfeff);
}

#[test]
fn a_client_hello_has_fixed_legacy_fields() {
    rejects_client_hello(IllegalParameter, |hello| hello.legacy_cookie = vec![1]);
    rejects_client_hello(IllegalParameter, |hello| {
        hello.legacy_compression_methods = vec![1, 0];
    });
    rejects_client_hello(IllegalParameter, |hello| {
        hello.extensions.push(extension::cookie(&[1; 20]).unwrap());
    });
}

#[test]
fn a_session_id_is_not_repeated() {
    let mut echo = None;
    let _ = run(config(), config(), |to, count, _, body| match to {
        Server if count == 0 => {
            edit_client_hello(body, |hello| hello.legacy_session_id = vec![7; 32]);
        }
        Client if count == 0 => {
            echo = Some(ServerHello::decode(body).unwrap().legacy_session_id_echo);
        }
        _ => {}
    });
    assert_eq!(echo, Some(vec![]));
}

#[test]
fn a_client_hello_needs_its_extensions() {
    for extension_type in [SUPPORTED_GROUPS, KEY_SHARE, SIGNATURE_ALGORITHMS] {
        rejects_client_hello(MissingExtension, |hello| {
            remove(&mut hello.extensions, extension_type);
        });
    }
}

#[test]
fn a_client_hello_needs_something_in_common() {
    rejects_client_hello(HandshakeFailure, |hello| {
        hello.cipher_suites = vec![0xc02b, 0x1304];
    });
    rejects_client_hello(HandshakeFailure, |hello| {
        let groups = extension::supported_groups(&[0x0100]).unwrap();
        replace(&mut hello.extensions, groups);
        let shares = extension::client_key_shares(&[]).unwrap();
        replace(&mut hello.extensions, shares);
    });
    // Schemes for certificates only.
    rejects_client_hello(HandshakeFailure, |hello| {
        let schemes = extension::signature_algorithms(&[SignatureSchemeId::Pkcs1WithSha256]);
        replace(&mut hello.extensions, schemes.unwrap());
    });
}

#[test]
fn a_key_share_has_to_be_a_valid_key() {
    // All zeros gives a shared secret of zeros (RFC 9846 section 7.4.2).
    for key in [vec![0; 32], vec![9; 31]] {
        rejects_client_hello(IllegalParameter, |hello| {
            let shares = [share(NamedCurve::X25519, key.clone())];
            replace(
                &mut hello.extensions,
                extension::client_key_shares(&shares).unwrap(),
            );
        });
        rejects_server_hello(IllegalParameter, |hello| {
            let share = share(NamedCurve::X25519, key.clone());
            replace(
                &mut hello.extensions,
                extension::server_key_share(&share).unwrap(),
            );
        });
    }
    // A point that is not on the curve.
    let p256 = || config().with_named_curves(vec![NamedCurve::P256]);
    rejects_from((p256(), p256()), Server, 0, IllegalParameter, |_, body| {
        edit_client_hello(body, |hello| {
            let mut point = vec![5; 65];
            point[0] = 4;
            let shares = [share(NamedCurve::P256, point)];
            replace(
                &mut hello.extensions,
                extension::client_key_shares(&shares).unwrap(),
            );
        });
    });
}

/// A public value for the hybrid from random keys, of the client or of the server.
fn hybrid_value(of_client: bool) -> Vec<u8> {
    let provider = crypto::default_provider().unwrap();
    let hybrid = crypto::KeyExchangeAlgorithm::X25519MlKem768;
    let exchange = provider.crypto().start_key_exchange(hybrid).unwrap();
    if of_client {
        return exchange.public_key().to_vec();
    }
    let answer = provider
        .crypto()
        .respond_key_exchange(hybrid, exchange.public_key());
    answer.unwrap().0
}

/// The checks of RFC 10024 sections 4.2 and 4.3.
#[test]
fn a_hybrid_key_share_has_to_be_valid() {
    const ENCAPSULATION_KEY: usize = 1184;
    const CIPHERTEXT: usize = 1088;
    let configs = || {
        let hybrid = || config().with_named_curves(vec![X25519MlKem768]);
        (hybrid(), hybrid())
    };
    let client_value = hybrid_value(true);
    let mut big_number = client_value.clone();
    big_number[..3].fill(0xff);
    let mut small_order = client_value.clone();
    small_order[ENCAPSULATION_KEY..].fill(0);
    let short = client_value[..ENCAPSULATION_KEY].to_vec();
    let long = [client_value.as_slice(), &[0]].concat();
    for value in [big_number, small_order, short, long, vec![9; 32]] {
        rejects_from(configs(), Server, 0, IllegalParameter, |_, body| {
            edit_client_hello(body, |hello| {
                let shares = [share(X25519MlKem768, value)];
                let shares = extension::client_key_shares(&shares).unwrap();
                replace(&mut hello.extensions, shares);
            });
        });
    }

    let server_value = hybrid_value(false);
    let mut small_order = server_value.clone();
    small_order[CIPHERTEXT..].fill(0);
    let short = server_value[1..].to_vec();
    let long = [server_value.as_slice(), &[0]].concat();
    let answer = |value| {
        move |_: &mut HandshakeType, body: &mut Vec<u8>| {
            edit_server_hello(body, |hello| {
                let share = share(X25519MlKem768, value);
                let share = extension::server_key_share(&share).unwrap();
                replace(&mut hello.extensions, share);
            });
        }
    };
    for value in [small_order, short, long, vec![9; 32]] {
        rejects_from(configs(), Client, 0, IllegalParameter, answer(value));
    }
}

#[test]
fn only_a_wrong_public_value_is_the_fault_of_the_peer() {
    use super::client::exchange_failure;
    use crypto::CryptoError;
    for (error, alert) in [
        (CryptoError::InvalidPublicKey, IllegalParameter),
        (CryptoError::Provider("broken".into()), InternalError),
        (CryptoError::RandomnessFailed, InternalError),
    ] {
        assert_eq!(exchange_failure(error).alert, Some(alert));
    }
}

/// The groups of the key shares in each ClientHello, the group of the ServerHello, and whether the
/// server says that it likes others better.
fn groups_used(client: &[NamedCurve], server: &[NamedCurve]) -> (Vec<Vec<u16>>, u16, bool) {
    let mut offered = vec![];
    let mut selected = 0;
    let mut is_told = false;
    let client = config().with_named_curves(client.to_vec());
    let server = config().with_named_curves(server.to_vec());
    run(client, server, |_, _, handshake_type, body| {
        // That of a retry is replaced by that of the ServerHello.
        if *handshake_type == HandshakeType::ServerHello {
            let hello = ServerHello::decode(body).unwrap();
            let mut extensions = hello.extensions.iter();
            if let Some(share) = extensions.find(|it| it.extension_type == KEY_SHARE) {
                selected = u16::from_be_bytes(share.data[..2].try_into().unwrap());
            }
        } else if *handshake_type == HandshakeType::ClientHello {
            let hello = ClientHello::decode(body).unwrap();
            let extensions = Extensions::parse(&hello.extensions, Context::ClientHello);
            let shares = extensions.unwrap().key_shares.unwrap();
            offered.push(shares.iter().map(|share| share.group).collect());
        } else if let Ok(Message::EncryptedExtensions(extensions)) =
            Message::decode(*handshake_type, body)
        {
            let mut extensions = extensions.iter();
            is_told = extensions.any(|it| it.extension_type == SUPPORTED_GROUPS);
        }
    })
    .unwrap();
    (offered, selected, is_told)
}

#[test]
fn the_hybrid_is_used_if_that_costs_no_round_trip() {
    let [x25519, hybrid, p256] = [X25519, X25519MlKem768, P256].map(|curve| curve as u16);
    let default: &[NamedCurve] = &[];
    let first: &[NamedCurve] = &[X25519MlKem768, X25519];
    let both = vec![hybrid, x25519];
    for (client, server, offered, selected, is_told) in [
        (default, default, vec![vec![x25519]], x25519, false),
        // The client puts it first, so it sends keys for both.
        (first, default, vec![both.clone()], hybrid, false),
        (first, first, vec![both.clone()], hybrid, false),
        (
            first,
            &[X25519, X25519MlKem768],
            vec![both.clone()],
            hybrid,
            false,
        ),
        (first, &[X25519], vec![both.clone()], x25519, false),
        (first, &[P256, X25519], vec![both.clone()], x25519, true),
        (
            &[X25519MlKem768, P256],
            default,
            vec![vec![hybrid]],
            hybrid,
            false,
        ),
        // The server puts it first, so it asks for it, if the client has it.
        (
            default,
            first,
            vec![vec![x25519], vec![hybrid]],
            hybrid,
            false,
        ),
        (&[X25519], first, vec![vec![x25519]], x25519, true),
        // The server likes it better than the key it gets, but not best.
        (
            &[P256, X25519MlKem768],
            &[X25519, X25519MlKem768, P256],
            vec![vec![p256]],
            p256,
            true,
        ),
        // There is a retry anyway.
        (
            &[X25519MlKem768, X25519, P256],
            &[P256],
            vec![both.clone(), vec![p256]],
            p256,
            false,
        ),
        (
            &[P256, X25519MlKem768],
            &[X25519, X25519MlKem768],
            vec![vec![p256], vec![hybrid]],
            hybrid,
            false,
        ),
    ] {
        assert_eq!(
            groups_used(client, server),
            (offered, selected, is_told),
            "{client:?} {server:?}"
        );
    }
}

/// A retry may not ask for a group that has one of the two key shares.
#[test]
fn a_retry_does_not_ask_for_a_key_that_is_there() {
    for group in [X25519MlKem768, X25519] {
        let client = config().with_named_curves(vec![X25519MlKem768, X25519, P256]);
        let configs = (client, with_cookie());
        rejects_from(configs, Client, 0, IllegalParameter, |_, body| {
            edit_server_hello(body, |retry| {
                let group = extension::selected_group(group as u16).unwrap();
                retry.extensions.push(group);
            });
        });
    }
}

#[test]
fn the_second_client_hello_has_to_be_the_first_one() {
    rejects_second_hello(|hello| hello.random[0] ^= 1);
    rejects_second_hello(|hello| {
        hello.cipher_suites.pop();
    });
    rejects_second_hello(|hello| hello.legacy_session_id = vec![1]);
    rejects_second_hello(|hello| remove(&mut hello.extensions, COOKIE));
    rejects_second_hello(|hello| {
        replace(&mut hello.extensions, extension::cookie(&[1; 20]).unwrap());
    });
    rejects_second_hello(|hello| {
        hello.extensions.push(RawExtension {
            extension_type: 0x1234,
            data: vec![],
        });
    });

    // The order and the padding may differ. The client does not know, so its Finished is wrong.
    let result = run(config(), with_cookie(), |to, count, _, body| {
        if (to, count) == (Server, 1) {
            edit_client_hello(body, |hello| {
                hello.extensions.reverse();
                hello.extensions.push(RawExtension {
                    extension_type: PADDING,
                    data: vec![0; 9],
                });
            });
        }
    });
    let (by, failure) = result.unwrap_err();
    assert_eq!((by, failure.alert), (Client, Some(DecryptError)));
}

#[test]
fn the_second_client_hello_has_the_group_that_was_asked_for() {
    let configs = || {
        let client = config().with_named_curves(vec![NamedCurve::X25519, NamedCurve::P256]);
        (client, config().with_named_curves(vec![NamedCurve::P256]))
    };
    for shares in [
        vec![],
        vec![share(NamedCurve::X25519, vec![9; 32])],
        vec![
            share(NamedCurve::X25519, vec![9; 32]),
            share(NamedCurve::P256, vec![4; 65]),
        ],
    ] {
        rejects_from(configs(), Server, 1, IllegalParameter, |_, body| {
            edit_client_hello(body, |hello| {
                let shares = extension::client_key_shares(&shares).unwrap();
                replace(&mut hello.extensions, shares);
            });
        });
    }
}

#[test]
fn a_server_hello_has_to_select_what_was_offered() {
    rejects_server_hello(ProtocolVersion, |hello| {
        remove(&mut hello.extensions, SUPPORTED_VERSIONS);
    });
    rejects_server_hello(ProtocolVersion, |hello| hello.legacy_version = 0xfeff);
    for version in [0xfefd, 0xfefb] {
        rejects_server_hello(IllegalParameter, |hello| {
            let version = extension::selected_version(version).unwrap();
            replace(&mut hello.extensions, version);
        });
    }
    rejects_server_hello(IllegalParameter, |hello| {
        hello.legacy_session_id_echo = vec![1];
    });
    rejects_server_hello(IllegalParameter, |hello| {
        hello.legacy_compression_method = 1;
    });
    rejects_server_hello(IllegalParameter, |hello| hello.cipher_suite = 0x1304);
    rejects_server_hello(MissingExtension, |hello| {
        remove(&mut hello.extensions, KEY_SHARE);
    });
    // It was offered, but without a key share.
    rejects_server_hello(IllegalParameter, |hello| {
        let share = share(NamedCurve::P256, vec![4; 65]);
        replace(
            &mut hello.extensions,
            extension::server_key_share(&share).unwrap(),
        );
    });
}

#[test]
fn a_retry_has_to_change_something_possible() {
    rejects_retry(IllegalParameter, |retry| {
        remove(&mut retry.extensions, COOKIE);
    });
    // The first has a key share already, the second was not offered.
    for group in [NamedCurve::X25519 as u16, 0x0100] {
        rejects_retry(IllegalParameter, |retry| {
            let group = extension::selected_group(group).unwrap();
            retry.extensions.push(group);
        });
    }
    rejects_retry(IllegalParameter, |retry| retry.cipher_suite = 0x1304);
}

#[test]
fn there_is_only_one_retry_and_it_binds_the_suite() {
    let configs = || (config(), with_cookie());
    rejects_from(configs(), Client, 1, UnexpectedMessage, |_, body| {
        edit_server_hello(body, |hello| {
            hello.random = HELLO_RETRY_REQUEST_RANDOM;
            remove(&mut hello.extensions, KEY_SHARE);
            hello.extensions.push(extension::cookie(&[1]).unwrap());
        });
    });
    rejects_from(configs(), Client, 1, IllegalParameter, |_, body| {
        edit_server_hello(body, |hello| hello.cipher_suite = 0x1302);
    });
}

#[test]
fn messages_have_an_order() {
    let configs = || (config(), asking());
    for (side, nth) in (0..6)
        .map(|n| (Client, n))
        .chain((0..4).map(|n| (Server, n)))
    {
        for wrong in [
            HandshakeType::HelloVerifyRequest,
            HandshakeType::KeyUpdate,
            HandshakeType::NewSessionTicket,
        ] {
            rejects_from(
                configs(),
                side,
                nth,
                UnexpectedMessage,
                |handshake_type, body| {
                    *handshake_type = wrong;
                    *body = match wrong {
                        HandshakeType::KeyUpdate => vec![0],
                        HandshakeType::NewSessionTicket => {
                            vec![0, 0, 0, 60, 1, 2, 3, 4, 1, 0, 0, 1, 7, 0, 0]
                        }
                        _ => vec![0xfe, 0xfd, 0],
                    };
                },
            );
        }
    }
    // A Finished in place of the CertificateVerify, so that the key is never proven.
    for (side, nth) in [(Client, 4), (Server, 2)] {
        rejects_from(configs(), side, nth, UnexpectedMessage, |kind, body| {
            assert_eq!(*kind, HandshakeType::CertificateVerify);
            *kind = HandshakeType::Finished;
            *body = vec![0; 32];
        });
    }
}

#[test]
fn truncated_messages_cannot_be_decoded() {
    let configs = || (config(), asking());
    // All but the Finished, whose length depends on the suite.
    for (side, nth) in (0..5)
        .map(|n| (Client, n))
        .chain((0..3).map(|n| (Server, n)))
    {
        rejects_from(configs(), side, nth, DecodeError, |_, body| {
            body.pop();
        });
    }
}

#[test]
fn encrypted_extensions_have_only_answers() {
    let edit = |new: RawExtension| {
        move |_: &mut HandshakeType, body: &mut Vec<u8>| {
            *body = Message::EncryptedExtensions(vec![new]).encode().unwrap();
        }
    };
    let configs = || (config(), config());
    let profile = SrtpProtectionProfile::Srtp_Aes128_Cm_Hmac_Sha1_80;
    let srtp = extension::use_srtp(&[profile]).unwrap();
    rejects_from(configs(), Client, 1, UnsupportedExtension, edit(srtp));
    let version = extension::selected_version(0xfefc).unwrap();
    rejects_from(configs(), Client, 1, IllegalParameter, edit(version));
}

#[test]
fn the_srtp_profile_has_to_be_an_offered_one() {
    let offered = SrtpProtectionProfile::Srtp_Aes128_Cm_Hmac_Sha1_80;
    let other = SrtpProtectionProfile::Srtp_Aead_Aes_128_Gcm;
    let configs = || {
        let config = || config().with_srtp_protection_profiles(vec![offered]);
        (config(), config())
    };
    run(configs().0, configs().1, |_, _, _, _| {}).unwrap();
    for profiles in [vec![other], vec![offered, other]] {
        rejects_from(configs(), Client, 1, IllegalParameter, |_, body| {
            let answer = extension::use_srtp(&profiles).unwrap();
            *body = Message::EncryptedExtensions(vec![answer]).encode().unwrap();
        });
    }
    rejects_from(configs(), Client, 1, InsufficientSecurity, |_, body| {
        *body = Message::EncryptedExtensions(vec![]).encode().unwrap();
    });
}

#[test]
fn a_certificate_request_has_no_context_but_signature_algorithms() {
    let schemes = extension::signature_algorithms(&[SignatureSchemeId::Ed25519]).unwrap();
    for (alert, context, extensions) in [
        (IllegalParameter, vec![1], vec![schemes]),
        (MissingExtension, vec![], vec![]),
    ] {
        rejects_from((config(), asking()), Client, 2, alert, |_, body| {
            let request = CertificateRequest {
                context,
                extensions,
            };
            *body = Message::CertificateRequest(request).encode().unwrap();
        });
    }
}

#[test]
fn a_certificate_has_no_context_and_is_not_empty() {
    let certificate = |context: Vec<u8>, chain: Vec<Vec<u8>>| {
        move |handshake_type: &mut HandshakeType, body: &mut Vec<u8>| {
            assert_eq!(*handshake_type, HandshakeType::Certificate);
            let certificate = Certificate { context, chain };
            *body = Message::Certificate(certificate).encode().unwrap();
        }
    };
    let configs = || (config(), asking());
    let chain = vec![vec![1, 2, 3]];
    for (side, nth, alert) in [(Client, 3, DecodeError), (Server, 1, CertificateRequired)] {
        let with_context = certificate(vec![1], chain.clone());
        rejects_from(configs(), side, nth, IllegalParameter, with_context);
        rejects_from(configs(), side, nth, alert, certificate(vec![], vec![]));
    }
}

#[test]
fn a_certificate_verify_has_an_offered_scheme_and_the_right_signature() {
    for (side, nth) in [(Client, 4), (Server, 2)] {
        let rejects = |alert, edit: &dyn Fn(&mut CertificateVerify)| {
            rejects_from((config(), asking()), side, nth, alert, |kind, body| {
                let Ok(Message::CertificateVerify(mut verify)) = Message::decode(*kind, body)
                else {
                    panic!("{kind}");
                };
                edit(&mut verify);
                *body = Message::CertificateVerify(verify).encode().unwrap();
            });
        };
        rejects(DecryptError, &|verify| {
            *verify.signature.last_mut().unwrap() ^= 1;
        });
        // Allowed in certificates and with DTLS 1.2 only.
        rejects(IllegalParameter, &|verify| {
            verify.scheme = SignatureSchemeId::Pkcs1WithSha256;
        });
        // The key is on another curve, or not one of RSA.
        rejects(DecryptError, &|verify| {
            verify.scheme = SignatureSchemeId::EcdsaWithP384AndSha384;
        });
        rejects(DecryptError, &|verify| {
            verify.scheme = SignatureSchemeId::PssWithSha256;
        });
    }
}

#[test]
fn a_finished_has_to_be_right() {
    for (side, nth) in [(Client, 5), (Server, 3)] {
        rejects_from(
            (config(), asking()),
            side,
            nth,
            DecryptError,
            |handshake_type, body| {
                assert_eq!(*handshake_type, HandshakeType::Finished);
                body[0] ^= 1;
            },
        );
    }
}

#[test]
fn a_certificate_can_be_refused() {
    // Nobody has signed it.
    let strict = config().with_insecure_skip_verify(false);
    let (by, failure) = run(strict, config(), |_, _, _, _| {}).unwrap_err();
    assert_eq!((by, failure.alert), (Client, Some(BadCertificate)));

    let refuse = || {
        let refuse = Arc::new(|_: &[Vec<u8>], _: &[_]| Err(Error::ErrInvalidCertificate));
        config().with_verify_peer_certificate(Some(refuse))
    };
    let (by, failure) = run(refuse(), config(), |_, _, _, _| {}).unwrap_err();
    assert_eq!((by, failure.alert), (Client, Some(BadCertificate)));
    let server = refuse().with_client_auth(ClientAuthType::RequireAnyClientCert);
    let (by, failure) = run(config(), server, |_, _, _, _| {}).unwrap_err();
    assert_eq!((by, failure.alert), (Server, Some(BadCertificate)));
}

#[test]
fn a_host_name_is_sent_but_not_an_address() {
    for (name, is_sent) in [("example.org", true), ("192.0.2.1", false), ("::1", false)] {
        let mut names = vec![];
        run(
            config().with_server_name(name.to_owned()),
            config(),
            |to, count, _, body| {
                if (to, count) == (Server, 0) {
                    let hello = ClientHello::decode(body).unwrap();
                    let extensions =
                        Extensions::parse(&hello.extensions, Context::ClientHello).unwrap();
                    names.push(extensions.server_name);
                }
            },
        )
        .unwrap();
        assert_eq!(names, [is_sent.then(|| name.to_owned())]);
    }
}

#[test]
fn the_server_tells_which_groups_it_likes_better() {
    let client = || config().with_named_curves(vec![NamedCurve::X25519, NamedCurve::P256]);
    for (groups, is_told) in [
        (vec![NamedCurve::X25519, NamedCurve::P256], false),
        (vec![NamedCurve::P256, NamedCurve::X25519], true),
    ] {
        let mut told = None;
        let server = config().with_named_curves(groups);
        run(client(), server, |_, _, handshake_type, body| {
            if let Ok(Message::EncryptedExtensions(extensions)) =
                Message::decode(*handshake_type, body)
            {
                let offered = &[SUPPORTED_GROUPS];
                let context = Context::EncryptedExtensions { offered };
                told = Extensions::parse(&extensions, context)
                    .unwrap()
                    .supported_groups;
            }
        })
        .unwrap();
        let expected = vec![NamedCurve::P256 as u16, NamedCurve::X25519 as u16];
        assert_eq!(told, is_told.then_some(expected));
    }
}

#[test]
fn a_retry_settles_the_version() {
    let both = || config().with_version_range(DtlsVersion::V1_2, DtlsVersion::V1_3);
    // Without a retry, these would mean DTLS 1.2.
    let configs = || (both(), with_cookie());
    rejects_from(configs(), Client, 1, ProtocolVersion, |_, body| {
        edit_server_hello(body, |hello| {
            remove(&mut hello.extensions, SUPPORTED_VERSIONS);
        });
    });
    rejects_from(configs(), Client, 1, UnexpectedMessage, |kind, body| {
        *kind = HandshakeType::HelloVerifyRequest;
        *body = vec![0xfe, 0xfd, 1, 1];
    });
}

#[test]
fn damaged_messages_never_panic() {
    let mut random = 1u32;
    let mut below = move |limit: usize| {
        random ^= random << 13;
        random ^= random >> 17;
        random ^= random << 5;
        (random >> 8) as usize % limit
    };
    let mut failed = 0;
    for round in 0..3000 {
        let server = [asking, with_cookie][round % 2]();
        // Some have nothing left to change, or a change that does not matter.
        let (side, nth) = [(Client, below(7)), (Server, below(4))][below(2)];
        let result = run(config(), server, |to, count, _, body| {
            if (to, count) != (side, nth) || body.is_empty() {
                return;
            }
            for _ in 0..=below(3) {
                let position = below(body.len());
                match below(4) {
                    0 => body[position] = below(256) as u8,
                    1 => body[position] = [0, 1, 0x7f, 0xff][below(4)],
                    2 => body.truncate(position + 1),
                    _ => body.insert(position, below(256) as u8),
                }
            }
        });
        failed += usize::from(result.is_err());
    }
    assert!(failed > 2000, "{failed}");
}
