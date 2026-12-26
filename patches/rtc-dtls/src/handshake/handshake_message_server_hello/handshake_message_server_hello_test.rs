use super::*;

use std::io::{BufReader, BufWriter};
use std::time::{Duration, SystemTime};

#[test]
fn test_handshake_message_server_hello() -> Result<()> {
    let raw_server_hello = vec![
        0xfe, 0xfd, 0x21, 0x63, 0x32, 0x21, 0x81, 0x0e, 0x98, 0x6c, 0x85, 0x3d, 0xa4, 0x39, 0xaf,
        0x5f, 0xd6, 0x5c, 0xcc, 0x20, 0x7f, 0x7c, 0x78, 0xf1, 0x5f, 0x7e, 0x1c, 0xb7, 0xa1, 0x1e,
        0xcf, 0x63, 0x84, 0x28, 0x00, 0xc0, 0x2b, 0x00, 0x00, 0x00,
    ];

    let gmt_unix_time = if let Some(unix_time) =
        SystemTime::UNIX_EPOCH.checked_add(Duration::new(560149025u64, 0))
    {
        unix_time
    } else {
        SystemTime::UNIX_EPOCH
    };
    let parsed_server_hello = HandshakeMessageServerHello {
        version: ProtocolVersion {
            major: 0xFE,
            minor: 0xFD,
        },
        random: HandshakeRandom {
            gmt_unix_time,
            random_bytes: [
                0x81, 0x0e, 0x98, 0x6c, 0x85, 0x3d, 0xa4, 0x39, 0xaf, 0x5f, 0xd6, 0x5c, 0xcc, 0x20,
                0x7f, 0x7c, 0x78, 0xf1, 0x5f, 0x7e, 0x1c, 0xb7, 0xa1, 0x1e, 0xcf, 0x63, 0x84, 0x28,
            ],
        },
        cipher_suite: CipherSuiteId::Tls_Ecdhe_Ecdsa_With_Aes_128_Gcm_Sha256,
        compression_method: CompressionMethodId::Null,
        extensions: vec![],
        raw_extensions: vec![],
    };

    let mut reader = BufReader::new(raw_server_hello.as_slice());
    let c = HandshakeMessageServerHello::unmarshal(&mut reader)?;
    assert_eq!(
        c, parsed_server_hello,
        "handshakeMessageServerHello unmarshal: got {c:?}, want {parsed_server_hello:?}"
    );

    let mut raw = vec![];
    {
        let mut writer = BufWriter::<&mut Vec<u8>>::new(raw.as_mut());
        c.marshal(&mut writer)?;
    }
    assert_eq!(
        raw, raw_server_hello,
        "handshakeMessageServerHello marshal: got {raw:?}, want {raw_server_hello:?}"
    );

    Ok(())
}

/// A ServerHello that ends with these bytes after the compression method.
fn server_hello(rest: &[u8]) -> Vec<u8> {
    let mut raw = vec![0xfe, 0xfd];
    raw.extend_from_slice(&[0x11; 32]);
    raw.push(0); // no session ID
    raw.extend_from_slice(&[0xc0, 0x2b, 0]);
    raw.extend_from_slice(rest);
    raw
}

#[test]
fn hello_without_extensions_is_accepted() -> Result<()> {
    let hello = HandshakeMessageServerHello::unmarshal(&mut server_hello(&[]).as_slice())?;
    assert!(hello.extensions.is_empty());
    Ok(())
}

/// RFC 6066 Section 3: a server that used the name answers with an empty extension.
#[test]
fn empty_server_name_is_accepted() -> Result<()> {
    let raw = server_hello(&[0, 8, 0, 0, 0, 0, 0, 23, 0, 0]);
    let hello = HandshakeMessageServerHello::unmarshal(&mut raw.as_slice())?;
    assert_eq!(hello.extensions.len(), 1);
    Ok(())
}
