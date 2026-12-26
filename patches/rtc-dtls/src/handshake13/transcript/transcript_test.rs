use super::*;
use crate::crypto::crypto_error;

#[test]
fn messages_have_a_tls_header() -> Result<()> {
    let mut transcript = Transcript::default();
    transcript.add(HandshakeType::ServerHello, &[7; 0x0102])?;
    transcript.add(HandshakeType::Finished, &[8])?;
    assert_eq!(transcript.messages[..5], [2, 0, 1, 2, 7]);
    assert_eq!(transcript.messages[4 + 0x0102..], [20, 0, 0, 1, 8]);
    Ok(())
}

#[test]
fn the_size_is_limited() -> Result<()> {
    let mut transcript = Transcript::default();
    transcript.add(HandshakeType::Certificate, &vec![0; MAX_LENGTH - 4])?;
    assert!(transcript.add(HandshakeType::Finished, &[]).is_err());
    assert_eq!(transcript.messages.len(), MAX_LENGTH);
    Ok(())
}

#[test]
fn a_retry_replaces_the_client_hello_by_its_hash() -> Result<()> {
    let provider = crypto::default_provider().map_err(crypto_error)?;
    let crypto = provider.crypto();
    let mut transcript = Transcript::default();
    transcript.add(HandshakeType::ClientHello, &[1, 2, 3])?;
    transcript.hash_first_client_hello(crypto, Kdf::SHA384)?;

    let mut expected = vec![254, 0, 0, 48];
    expected.extend(Kdf::SHA384.hash(crypto, &[1, 0, 0, 3, 1, 2, 3])?);
    assert_eq!(transcript.messages, expected);
    Ok(())
}
