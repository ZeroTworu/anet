use super::*;
use crate::handshake13::rfc8448::{bytes, retry, simple};
use crate::handshake13::transcript::Transcript;

const KDF: Kdf = Kdf::TLS13_SHA256;

fn secret(hex: &str) -> SecretVec {
    SecretVec::new(bytes(hex))
}

#[track_caller]
fn assert_secret(actual: &SecretVec, hex: &str) {
    assert_eq!(actual.as_ref(), bytes(hex));
}

fn add(transcript: &mut Transcript, message: &str) -> Result<()> {
    let message = bytes(message);
    transcript.add(message[0].into(), &message[4..])
}

/// The secrets and Finished messages of the handshake in RFC 8448 section 3.
#[test]
fn key_schedule_of_rfc_8448() -> Result<()> {
    let provider = crypto::default_provider().map_err(crypto_error)?;
    let crypto = provider.crypto();
    let mut transcript = Transcript::default();
    add(&mut transcript, simple::CLIENT_HELLO)?;
    add(&mut transcript, simple::SERVER_HELLO)?;

    let schedule = HandshakeSecret::new(crypto, KDF, &secret(simple::SHARED_SECRET))?;
    assert_secret(&schedule.secret, simple::HANDSHAKE_SECRET);
    let handshake = schedule.traffic_secrets(crypto, &transcript.hash(crypto, KDF)?)?;
    assert_secret(&handshake.client, simple::CLIENT_HANDSHAKE_TRAFFIC_SECRET);
    assert_secret(&handshake.server, simple::SERVER_HANDSHAKE_TRAFFIC_SECRET);

    for message in [
        simple::ENCRYPTED_EXTENSIONS,
        simple::CERTIFICATE,
        simple::CERTIFICATE_VERIFY,
    ] {
        add(&mut transcript, message)?;
    }
    let hash = transcript.hash(crypto, KDF)?;
    assert_eq!(
        KDF.finished(crypto, &handshake.server, &hash)?,
        bytes(simple::SERVER_FINISHED)[4..]
    );

    add(&mut transcript, simple::SERVER_FINISHED)?;
    let hash = transcript.hash(crypto, KDF)?;
    assert_eq!(
        KDF.finished(crypto, &handshake.client, &hash)?,
        bytes(simple::CLIENT_FINISHED)[4..]
    );
    let (application, exporter) = schedule.application_secrets(crypto, &hash)?;
    assert_secret(
        &application.client,
        simple::CLIENT_APPLICATION_TRAFFIC_SECRET,
    );
    assert_secret(
        &application.server,
        simple::SERVER_APPLICATION_TRAFFIC_SECRET,
    );
    assert_secret(&exporter, simple::EXPORTER_SECRET);
    Ok(())
}

/// The secrets after a HelloRetryRequest, which depend on the hash of the first ClientHello
/// (RFC 8448 section 5).
#[test]
fn key_schedule_after_a_retry_of_rfc_8448() -> Result<()> {
    let provider = crypto::default_provider().map_err(crypto_error)?;
    let crypto = provider.crypto();
    let mut transcript = Transcript::default();
    add(&mut transcript, retry::FIRST_CLIENT_HELLO)?;
    transcript.hash_first_client_hello(crypto, KDF)?;
    add(&mut transcript, retry::HELLO_RETRY_REQUEST)?;
    add(&mut transcript, retry::SECOND_CLIENT_HELLO)?;
    add(&mut transcript, retry::SERVER_HELLO)?;

    let secrets = HandshakeSecret::new(crypto, KDF, &secret(retry::SHARED_SECRET))?
        .traffic_secrets(crypto, &transcript.hash(crypto, KDF)?)?;
    assert_secret(&secrets.client, retry::CLIENT_HANDSHAKE_TRAFFIC_SECRET);
    assert_secret(&secrets.server, retry::SERVER_HANDSHAKE_TRAFFIC_SECRET);
    Ok(())
}

#[test]
fn a_wrong_finished_is_refused() -> Result<()> {
    let provider = crypto::default_provider().map_err(crypto_error)?;
    let crypto = provider.crypto();
    for kdf in [Kdf::SHA256, Kdf::SHA384] {
        let base = SecretVec::new(vec![3; kdf.hash_len]);
        let hash = vec![4; kdf.hash_len];
        let verify_data = kdf.finished(crypto, &base, &hash)?;
        assert_eq!(verify_data.len(), kdf.hash_len);
        let is_valid = |hash: &[u8], verify_data: &[u8]| {
            kdf.is_finished_valid(crypto, &base, hash, verify_data)
        };
        assert!(is_valid(&hash, &verify_data)?);
        assert!(!is_valid(&hash[1..], &verify_data)?);
        assert!(!is_valid(&hash, &verify_data[1..])?);
        assert!(!is_valid(&hash, &[])?);
        for index in 0..verify_data.len() {
            let mut wrong = verify_data.clone();
            wrong[index] ^= 1;
            assert!(!is_valid(&hash, &wrong)?);
        }
    }
    Ok(())
}

#[test]
fn the_labels_are_those_of_dtls() -> Result<()> {
    let provider = crypto::default_provider().map_err(crypto_error)?;
    let crypto = provider.crypto();
    let base = SecretVec::new(vec![5; 32]);
    // The HkdfLabel of RFC 9846 section 7.1, with the prefix of RFC 9147 section 5.9.
    let expand = |label: &[u8], context: &[u8], len: u8| {
        let mut info = vec![0, len, label.len() as u8];
        info.extend(label);
        info.push(context.len() as u8);
        info.extend(context);
        crypto
            .hkdf_expand(HmacAlgorithm::Sha256, base.as_ref(), &info, len.into())
            .map_err(crypto_error)
    };
    assert_eq!(
        Kdf::SHA256.next_traffic_secret(crypto, &base)?.as_ref(),
        expand(b"dtls13traffic upd", b"", 32)?.as_ref()
    );
    assert_eq!(
        Kdf::SHA256
            .expand_label(crypto, &base, b"sn", b"", 16)?
            .as_ref(),
        expand(b"dtls13sn", b"", 16)?.as_ref()
    );

    // An exporter takes two steps.
    let empty_hash = Kdf::SHA256.hash(crypto, b"")?;
    let derived = expand(b"dtls13EXTRACTOR-dtls_srtp", &empty_hash, 32)?;
    let context_hash = Kdf::SHA256.hash(crypto, b"context")?;
    let mut info = vec![0, 60, 14];
    info.extend(b"dtls13exporter");
    info.push(32);
    info.extend(&context_hash);
    let expected = crypto
        .hkdf_expand(HmacAlgorithm::Sha256, derived.as_ref(), &info, 60)
        .map_err(crypto_error)?;
    let exported = Kdf::SHA256.export(crypto, &base, b"EXTRACTOR-dtls_srtp", b"context", 60)?;
    assert_eq!(exported.as_ref(), expected.as_ref());
    Ok(())
}
