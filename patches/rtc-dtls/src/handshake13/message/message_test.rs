use super::super::extension;
use super::super::rfc8448::{bytes, client_authentication, retry, simple};
use super::*;
use AlertDescription::{DecodeError, IllegalParameter, UnexpectedMessage, UnsupportedExtension};

/// The type and the body of a message with a TLS header.
fn parts(message: &str) -> (HandshakeType, Vec<u8>) {
    let message = bytes(message);
    let (header, body) = message.split_at(4);
    assert_eq!(
        u32::from_be_bytes([0, header[1], header[2], header[3]]) as usize,
        body.len()
    );
    (header[0].into(), body.to_vec())
}

/// Reads a message of RFC 8448 and checks that writing it gives the same bytes.
fn read_back(message: &str) -> Result<Message> {
    let (handshake_type, body) = parts(message);
    let message = Message::decode(handshake_type, &body)?;
    assert_eq!(message.handshake_type(), handshake_type);
    assert_eq!(message.encode()?, body);
    Ok(message)
}

#[track_caller]
fn assert_alert(handshake_type: HandshakeType, body: &[u8], alert: AlertDescription) {
    let error = Message::decode(handshake_type, body).unwrap_err();
    assert_eq!(error.description, alert, "{}", error.reason);
}

/// The ClientHellos of RFC 8448 are of TLS, which has no cookie field.
fn dtls_client_hello(message: &str) -> Vec<u8> {
    let (handshake_type, mut body) = parts(message);
    assert_eq!(handshake_type, HandshakeType::ClientHello);
    assert_eq!(body[34], 0, "session ID");
    body.insert(35, 0);
    body
}

#[test]
fn client_hello_of_rfc_8448() -> Result<()> {
    let body = dtls_client_hello(simple::CLIENT_HELLO);
    let hello = ClientHello::decode(&body)?;
    assert_eq!(hello.encode()?, body);
    assert_eq!(hello.legacy_version, 0x0303);
    assert_eq!(hello.cipher_suites, [0x1301, 0x1303, 0x1302]);
    assert_eq!(hello.legacy_compression_methods, [0]);
    assert!(hello.legacy_session_id.is_empty() && hello.legacy_cookie.is_empty());

    let extensions = Extensions::parse(&hello.extensions, Context::ClientHello)?;
    assert_eq!(extensions.supported_versions, Some(vec![0x0304]));
    assert_eq!(extensions.server_name.as_deref(), Some("server"));
    let key_shares = extensions.key_shares.unwrap();
    assert_eq!(key_shares.len(), 1);
    assert_eq!(key_shares[0].group, 0x001d);
    assert_eq!(key_shares[0].key_exchange.len(), 32);
    assert_eq!(extensions.supported_groups.unwrap()[..2], [0x001d, 0x0017]);
    assert_eq!(
        extensions.signature_schemes.unwrap()[0],
        SignatureSchemeId::EcdsaWithP256AndSha256
    );
    Ok(())
}

#[test]
fn server_hello_of_rfc_8448() -> Result<()> {
    let (_, body) = parts(simple::SERVER_HELLO);
    let hello = ServerHello::decode(&body)?;
    assert_eq!(hello.encode()?, body);
    assert!(!hello.is_hello_retry_request());
    assert_eq!(hello.cipher_suite, 0x1301);

    let offered = [extension::SUPPORTED_VERSIONS, extension::KEY_SHARE];
    let extensions = Extensions::parse(
        &hello.extensions,
        Context::ServerHello { offered: &offered },
    )?;
    assert_eq!(extensions.supported_versions, Some(vec![0x0304]));
    assert_eq!(extensions.key_shares.unwrap()[0].group, 0x001d);
    Ok(())
}

#[test]
fn hello_retry_request_of_rfc_8448() -> Result<()> {
    let (_, body) = parts(retry::HELLO_RETRY_REQUEST);
    let hello = ServerHello::decode(&body)?;
    assert_eq!(hello.encode()?, body);
    assert!(hello.is_hello_retry_request());

    let offered = [extension::SUPPORTED_VERSIONS, extension::KEY_SHARE];
    let extensions = Extensions::parse(
        &hello.extensions,
        Context::HelloRetryRequest { offered: &offered },
    )?;
    assert_eq!(extensions.selected_group, Some(0x0017));

    // The second ClientHello returns the cookie, with a key share for the group.
    let second = ClientHello::decode(&dtls_client_hello(retry::SECOND_CLIENT_HELLO))?;
    let second = Extensions::parse(&second.extensions, Context::ClientHello)?;
    assert!(extensions.cookie.is_some());
    assert_eq!(second.cookie, extensions.cookie);
    assert_eq!(second.key_shares.unwrap()[0].group, 0x0017);
    Ok(())
}

#[test]
fn the_other_messages_of_rfc_8448() -> Result<()> {
    let Message::EncryptedExtensions(encrypted) = read_back(simple::ENCRYPTED_EXTENSIONS)? else {
        panic!("not EncryptedExtensions");
    };
    // 28 is record_size_limit.
    let types: Vec<u16> = encrypted.iter().map(|one| one.extension_type).collect();
    assert_eq!(
        types,
        [extension::SUPPORTED_GROUPS, 28, extension::SERVER_NAME]
    );

    for (message, len) in [
        (simple::CERTIFICATE, 432),
        (client_authentication::CERTIFICATE, 438),
    ] {
        let Message::Certificate(certificate) = read_back(message)? else {
            panic!("not a Certificate");
        };
        assert!(certificate.context.is_empty());
        let lens: Vec<usize> = certificate.chain.iter().map(Vec::len).collect();
        assert_eq!(lens, [len]);
    }

    for message in [
        simple::CERTIFICATE_VERIFY,
        client_authentication::CERTIFICATE_VERIFY,
    ] {
        let Message::CertificateVerify(verify) = read_back(message)? else {
            panic!("not a CertificateVerify");
        };
        assert_eq!(verify.scheme, SignatureSchemeId::PssWithSha256);
        assert_eq!(verify.signature.len(), 128);
    }

    let Message::Finished(verify_data) = read_back(simple::SERVER_FINISHED)? else {
        panic!("not a Finished");
    };
    assert_eq!(verify_data.len(), 32);

    let Message::NewSessionTicket(ticket) = read_back(simple::NEW_SESSION_TICKET)? else {
        panic!("not a NewSessionTicket");
    };
    assert_eq!((ticket.lifetime, ticket.age_add), (30, 0xfad6_aac5));
    assert_eq!((ticket.nonce.len(), ticket.ticket.len()), (2, 178));

    let Message::CertificateRequest(request) =
        read_back(client_authentication::CERTIFICATE_REQUEST)?
    else {
        panic!("not a CertificateRequest");
    };
    let extensions = Extensions::parse(&request.extensions, Context::CertificateRequest)?;
    assert_eq!(extensions.signature_schemes.unwrap().len(), 15);
    Ok(())
}

#[test]
fn a_client_may_have_no_certificate() -> Result<()> {
    let empty = Message::Certificate(Certificate {
        context: vec![1, 2],
        chain: vec![],
    });
    let body = empty.encode()?;
    assert_eq!(body, [2, 1, 2, 0, 0, 0]);
    assert_eq!(Message::decode(HandshakeType::Certificate, &body)?, empty);
    Ok(())
}

#[test]
fn a_key_update_has_two_values() -> Result<()> {
    for update_requested in [false, true] {
        let message = Message::KeyUpdate { update_requested };
        assert_eq!(message.encode()?, [u8::from(update_requested)]);
        assert_eq!(
            Message::decode(HandshakeType::KeyUpdate, &message.encode()?)?,
            message
        );
    }
    assert_alert(HandshakeType::KeyUpdate, &[2], IllegalParameter);
    assert_alert(HandshakeType::KeyUpdate, &[], DecodeError);
    assert_alert(HandshakeType::KeyUpdate, &[0, 0], DecodeError);
    Ok(())
}

#[test]
fn a_message_that_is_cut_or_too_long_is_a_decode_error() {
    for message in [
        simple::ENCRYPTED_EXTENSIONS,
        simple::CERTIFICATE,
        simple::CERTIFICATE_VERIFY,
        simple::NEW_SESSION_TICKET,
        client_authentication::CERTIFICATE_REQUEST,
    ] {
        let (handshake_type, mut body) = parts(message);
        for len in 0..body.len() {
            assert_alert(handshake_type, &body[..len], DecodeError);
        }
        body.push(0);
        assert_alert(handshake_type, &body, DecodeError);
    }
}

#[test]
fn a_hello_that_is_cut_or_too_long_is_a_decode_error() {
    let mut client = dtls_client_hello(simple::CLIENT_HELLO);
    let (_, mut server) = parts(simple::SERVER_HELLO);
    // Without any extensions, as in DTLS 1.2, a hello is complete.
    let (client_end, server_end) = (client.len() - 2 - 0x91, server.len() - 2 - 0x2e);
    let is_decode_error =
        |error: Option<ProtocolError>| error.is_some_and(|error| error.description == DecodeError);
    for len in 0..client.len() {
        let cut = ClientHello::decode(&client[..len]);
        assert_eq!(is_decode_error(cut.err()), len != client_end, "{len}");
    }
    for len in 0..server.len() {
        let cut = ServerHello::decode(&server[..len]);
        assert_eq!(is_decode_error(cut.err()), len != server_end, "{len}");
    }
    client.push(0);
    server.push(0);
    assert!(is_decode_error(ClientHello::decode(&client).err()));
    assert!(is_decode_error(ServerHello::decode(&server).err()));
}

#[test]
fn a_server_hello_keeps_the_session_id() -> Result<()> {
    let (_, body) = parts(simple::SERVER_HELLO);
    let mut hello = ServerHello::decode(&body)?;
    hello.legacy_session_id_echo = vec![7; 32];
    assert_eq!(ServerHello::decode(&hello.encode()?)?, hello);

    hello.legacy_session_id_echo = vec![7; 33];
    let error = ServerHello::decode(&hello.encode()?).unwrap_err();
    assert_eq!(error.description, DecodeError);
    Ok(())
}

#[test]
fn a_certificate_has_no_extensions_that_we_did_not_offer() {
    // status_request, then use_srtp.
    for (extension_type, alert) in [(5, UnsupportedExtension), (14, IllegalParameter)] {
        let body = [0, 0, 0, 10, 0, 0, 1, 0x30, 0, 4, 0, extension_type, 0, 0];
        assert_alert(HandshakeType::Certificate, &body, alert);
    }
}

#[test]
fn an_empty_certificate_entry_is_a_decode_error() {
    let body = [0, 0, 0, 5, 0, 0, 0, 0, 0];
    assert_alert(HandshakeType::Certificate, &body, DecodeError);
}

#[test]
fn messages_of_dtls_12_are_unexpected() {
    for handshake_type in [
        HandshakeType::HelloRequest,
        HandshakeType::ClientHello,
        HandshakeType::ServerHello,
        HandshakeType::HelloVerifyRequest,
        HandshakeType::ServerKeyExchange,
        HandshakeType::ServerHelloDone,
        HandshakeType::ClientKeyExchange,
        HandshakeType::MessageHash,
        HandshakeType::Invalid,
    ] {
        assert_alert(handshake_type, &[], UnexpectedMessage);
    }
}

#[test]
fn the_signed_content_is_that_of_rfc_9846() {
    // The example in section 4.5.2.
    let mut expected = vec![0x20; 64];
    expected.extend(bytes(
        "544c5320312e332c207365727665722043657274696669636174655665726966 79 00",
    ));
    expected.extend([1; 32]);
    assert_eq!(certificate_verify_content(true, &[1; 32]), expected);

    let client = certificate_verify_content(false, &[1; 32]);
    assert_eq!(client.len(), expected.len());
    assert_eq!(&client[64..98], b"TLS 1.3, client CertificateVerify\0");
}
