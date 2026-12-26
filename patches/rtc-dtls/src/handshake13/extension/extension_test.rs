use super::*;
use crate::handshake13::VERSION_DTLS13;
use AlertDescription::{DecodeError, IllegalParameter, UnsupportedExtension};

const X25519: u16 = 0x001d;
const P256: u16 = 0x0017;
/// An extension that this crate does not know: `status_request`.
const UNKNOWN: u16 = 5;

/// What our ClientHello offers.
const OFFERED: &[u16] = &[
    SUPPORTED_VERSIONS,
    KEY_SHARE,
    SUPPORTED_GROUPS,
    SIGNATURE_ALGORITHMS,
    USE_SRTP,
    SERVER_NAME,
];
const SERVER_HELLO: Context<'_> = Context::ServerHello { offered: OFFERED };
const RETRY: Context<'_> = Context::HelloRetryRequest { offered: OFFERED };
const ENCRYPTED: Context<'_> = Context::EncryptedExtensions { offered: OFFERED };

fn raw(extension_type: u16, data: &[u8]) -> RawExtension {
    RawExtension {
        extension_type,
        data: data.to_vec(),
    }
}

fn key_share(group: u16) -> KeyShareEntry {
    KeyShareEntry {
        group,
        key_exchange: vec![group as u8; 32],
    }
}

#[track_caller]
fn assert_alert(raw: &[RawExtension], context: Context<'_>, alert: AlertDescription) {
    let error = Extensions::parse(raw, context).unwrap_err();
    assert_eq!(error.description, alert, "{}", error.reason);
}

#[test]
fn extensions_of_a_client_hello_are_read_back() -> Result<()> {
    let schemes = [
        SignatureSchemeId::EcdsaWithP256AndSha256,
        SignatureSchemeId::Unknown(0x0a0a),
    ];
    let profiles = [
        SrtpProtectionProfile::Srtp_Aead_Aes_128_Gcm,
        SrtpProtectionProfile::Srtp_Aes128_Cm_Hmac_Sha1_80,
    ];
    let key_shares = [key_share(X25519), key_share(P256)];
    let raw = [
        supported_versions(&[VERSION_DTLS13, 0xfefd])?,
        cookie(&[1, 2, 3])?,
        client_key_shares(&key_shares)?,
        supported_groups(&[X25519, P256, 0x1a1a])?,
        signature_algorithms(&schemes)?,
        use_srtp(&profiles)?,
        raw(SERVER_NAME, b"\0\x06\0\0\x03abc"),
        // Of DTLS 1.2, and unknown ones.
        raw(EXTENDED_MASTER_SECRET, &[]),
        raw(UNKNOWN, &[9]),
        raw(0x1a1a, &[]),
    ];
    assert_eq!(raw[0].data, [4, 0xfe, 0xfc, 0xfe, 0xfd]);
    assert_eq!(
        Extensions::parse(&raw, Context::ClientHello)?,
        Extensions {
            supported_versions: Some(vec![VERSION_DTLS13, 0xfefd]),
            cookie: Some(vec![1, 2, 3]),
            key_shares: Some(key_shares.to_vec()),
            selected_group: None,
            supported_groups: Some(vec![X25519, P256, 0x1a1a]),
            signature_schemes: Some(schemes.to_vec()),
            use_srtp: Some(UseSrtp {
                profiles: profiles.to_vec(),
                mki: vec![],
            }),
            server_name: Some("abc".to_owned()),
        }
    );
    Ok(())
}

#[test]
fn extensions_of_the_answers_are_read_back() -> Result<()> {
    let hello = Extensions::parse(
        &[
            selected_version(VERSION_DTLS13)?,
            server_key_share(&key_share(X25519))?,
        ],
        SERVER_HELLO,
    )?;
    assert_eq!(hello.supported_versions, Some(vec![VERSION_DTLS13]));
    assert_eq!(hello.key_shares, Some(vec![key_share(X25519)]));

    let retry = Extensions::parse(
        &[
            selected_version(VERSION_DTLS13)?,
            selected_group(P256)?,
            cookie(&[7; 20])?,
        ],
        RETRY,
    )?;
    assert_eq!(retry.selected_group, Some(P256));
    assert_eq!(retry.key_shares, None);
    assert_eq!(retry.cookie, Some(vec![7; 20]));

    let encrypted = Extensions::parse(
        &[
            use_srtp(&[SrtpProtectionProfile::Srtp_Aead_Aes_256_Gcm])?,
            supported_groups(&[P256])?,
            raw(SERVER_NAME, &[]),
        ],
        ENCRYPTED,
    )?;
    assert_eq!(
        encrypted.use_srtp.map(|srtp| srtp.profiles),
        Some(vec![SrtpProtectionProfile::Srtp_Aead_Aes_256_Gcm])
    );
    assert_eq!(encrypted.supported_groups, Some(vec![P256]));
    assert_eq!(encrypted.server_name, None);
    Ok(())
}

#[test]
fn a_repeated_extension_is_illegal() -> Result<()> {
    let version = supported_versions(&[VERSION_DTLS13])?;
    assert_alert(
        &[version.clone(), version],
        Context::ClientHello,
        IllegalParameter,
    );
    // Also if it is unknown.
    let unknown = raw(UNKNOWN, &[]);
    assert_alert(
        &[unknown.clone(), unknown],
        Context::ClientHello,
        IllegalParameter,
    );
    Ok(())
}

#[test]
fn an_extension_in_the_wrong_message_is_illegal() -> Result<()> {
    let share = server_key_share(&key_share(X25519))?;
    let srtp = use_srtp(&[SrtpProtectionProfile::Srtp_Aead_Aes_128_Gcm])?;
    let certificate = Context::Certificate { offered: &[] };
    for (extension, context) in [
        (share.clone(), ENCRYPTED),
        (share, Context::CertificateRequest),
        (srtp.clone(), SERVER_HELLO),
        (srtp.clone(), RETRY),
        (srtp, certificate),
        (cookie(&[1])?, SERVER_HELLO),
        (cookie(&[1])?, ENCRYPTED),
        (raw(SIGNATURE_ALGORITHMS, &[0, 2, 4, 3]), ENCRYPTED),
        (raw(EXTENDED_MASTER_SECRET, &[]), SERVER_HELLO),
        (raw(RENEGOTIATION_INFO, &[0]), ENCRYPTED),
        (
            supported_versions(&[VERSION_DTLS13])?,
            Context::NewSessionTicket,
        ),
    ] {
        assert_alert(&[extension], context, IllegalParameter);
    }
    Ok(())
}

#[test]
fn an_answer_to_nothing_is_unsupported() -> Result<()> {
    let unknown = raw(UNKNOWN, &[]);
    for context in [
        SERVER_HELLO,
        RETRY,
        ENCRYPTED,
        Context::Certificate { offered: &[] },
    ] {
        assert_alert(&[unknown.clone()], context, UnsupportedExtension);
    }
    assert_alert(
        &[use_srtp(&[SrtpProtectionProfile::Srtp_Aead_Aes_128_Gcm])?],
        Context::EncryptedExtensions {
            offered: &[SUPPORTED_VERSIONS],
        },
        UnsupportedExtension,
    );
    // The messages that are not an answer may have anything.
    for context in [
        Context::ClientHello,
        Context::CertificateRequest,
        Context::NewSessionTicket,
    ] {
        assert_eq!(
            Extensions::parse(&[unknown.clone()], context)?,
            Extensions::default()
        );
    }
    Ok(())
}

#[test]
fn malformed_content_is_a_decode_error() -> Result<()> {
    let client = Context::ClientHello;
    for (extension_type, data, context) in [
        (SUPPORTED_VERSIONS, &[][..], client),
        (SUPPORTED_VERSIONS, &[0], client),
        (SUPPORTED_VERSIONS, &[3, 0xfe, 0xfc, 0xfe], client),
        (SUPPORTED_VERSIONS, &[0xfe], SERVER_HELLO),
        (COOKIE, &[0, 0], client),
        (KEY_SHARE, &[0, 4, 0, 0x1d, 0, 0], client),
        (KEY_SHARE, &[0, 0x1d, 0, 2, 1], SERVER_HELLO),
        (KEY_SHARE, &[0], RETRY),
        (SUPPORTED_GROUPS, &[0, 0], client),
        (SIGNATURE_ALGORITHMS, &[0, 0], Context::CertificateRequest),
        (USE_SRTP, &[0, 2, 0, 7], client),
        (USE_SRTP, &[0, 0, 0], client),
        (SERVER_NAME, &[0, 0], client),
        (SERVER_NAME, &[0, 3, 0, 0, 0], client),
        (SERVER_NAME, &[0], ENCRYPTED),
    ] {
        assert_alert(&[raw(extension_type, data)], context, DecodeError);
    }

    // One byte too many, or too few.
    for (extension, context) in [
        (supported_versions(&[VERSION_DTLS13])?, client),
        (selected_version(VERSION_DTLS13)?, SERVER_HELLO),
        (cookie(&[1, 2])?, RETRY),
        (client_key_shares(&[key_share(X25519)])?, client),
        (server_key_share(&key_share(X25519))?, SERVER_HELLO),
        (selected_group(P256)?, RETRY),
        (supported_groups(&[X25519])?, ENCRYPTED),
        (
            signature_algorithms(&[SignatureSchemeId::Ed25519])?,
            Context::CertificateRequest,
        ),
        (
            use_srtp(&[SrtpProtectionProfile::Srtp_Aead_Aes_128_Gcm])?,
            ENCRYPTED,
        ),
    ] {
        assert!(Extensions::parse(&[extension.clone()], context).is_ok());
        let mut long = extension.clone();
        long.data.push(0);
        assert_alert(&[long], context, DecodeError);
        let mut short = extension;
        short.data.pop();
        assert_alert(&[short], context, DecodeError);
    }
    Ok(())
}

#[test]
fn a_client_may_send_no_key_share() -> Result<()> {
    let extensions = Extensions::parse(&[client_key_shares(&[])?], Context::ClientHello)?;
    assert_eq!(extensions.key_shares, Some(vec![]));
    Ok(())
}

#[test]
fn key_shares_have_to_fit_the_groups() -> Result<()> {
    let groups = supported_groups(&[X25519, P256])?;
    let shares = |list: &[u16]| {
        let list: Vec<_> = list.iter().copied().map(key_share).collect();
        client_key_shares(&list)
    };
    assert!(Extensions::parse(&[shares(&[P256])?, groups.clone()], Context::ClientHello).is_ok());
    for list in [&[X25519, X25519][..], &[0x0018]] {
        for raw in [
            [shares(list)?, groups.clone()],
            [groups.clone(), shares(list)?],
        ] {
            assert_alert(&raw, Context::ClientHello, IllegalParameter);
        }
    }
    Ok(())
}

#[test]
fn server_names_of_an_unknown_type_are_ignored() -> Result<()> {
    let server_name = |data: &[u8]| {
        Extensions::parse(&[raw(SERVER_NAME, data)], Context::ClientHello)
            .map(|extensions| extensions.server_name)
    };
    assert_eq!(server_name(b"\0\x05\x07\0\x02ab")?, None);
    assert_eq!(
        server_name(b"\0\x09\x07\0\x02ab\0\0\x01c")?,
        Some("c".to_owned())
    );
    assert_alert(
        &[raw(SERVER_NAME, b"\0\x08\0\0\x01a\0\0\x01b")],
        Context::ClientHello,
        IllegalParameter,
    );
    assert_alert(
        &[raw(SERVER_NAME, b"\0\x04\0\0\x01\xff")],
        Context::ClientHello,
        IllegalParameter,
    );
    Ok(())
}
