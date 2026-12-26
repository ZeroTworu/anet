//! Cryptographic primitives for DTLS.
//!
//! The record ciphers ([`crypto_gcm`](crate::crypto::crypto_gcm), [`crypto_ccm`](crate::crypto::crypto_ccm), [`crypto_chacha20`](crate::crypto::crypto_chacha20), [`crypto_cbc`](crate::crypto::crypto_cbc)), plus
//! the certificate and signature handling the handshake needs. Which cipher is used is decided by
//! the negotiated cipher suite, so a caller normally reaches these only through
//! [`CipherSuite`](crate::cipher_suite::CipherSuite).
//!
//! Certificates here are usually self-signed: WebRTC authenticates a peer by comparing the
//! certificate fingerprint against the one signalled in SDP, not by validating a CA chain.
#[cfg(test)]
mod crypto_test;

mod certificate_params;
mod chain;
/// AES-CBC with a separate HMAC, for the older CBC suites.
pub mod crypto_cbc;
/// AES-CCM authenticated encryption.
pub mod crypto_ccm;
/// ChaCha20-Poly1305 authenticated encryption.
pub mod crypto_chacha20;
/// AES-GCM authenticated encryption.
pub mod crypto_gcm;
mod self_signed;

use std::sync::Arc;

use der_parser::oid;
use der_parser::oid::Oid;
use x509_parser::x509::SubjectPublicKeyInfo;

use crypto::{
    PublicKey, PublicKeyEncoding, RTCCrypto, SignatureScheme as CryptoSignatureScheme, SigningKey,
};

pub use self::certificate_params::CertificateParams;
pub(crate) use self::chain::{verify_client_cert, verify_server_cert};
use self::self_signed::self_sign;
use crate::curve::named_curve::*;
use crate::record_layer::record_layer_header::*;
use crate::signature_hash_algorithm::SignatureSchemeId;
use shared::error::*;

/// An X.509 certificate in DER, of the `rustls-pki-types` crate.
pub use rustls::pki_types::CertificateDer;

pub(crate) fn crypto_error(error: crypto::CryptoError) -> Error {
    Error::Crypto(error.to_string())
}

pub(crate) fn authentication_error(_: crypto::CryptoError) -> Error {
    Error::ErrInvalidMac
}

fn signature_verification_error(error: crypto::CryptoError) -> Error {
    match error {
        crypto::CryptoError::InvalidSignature => Error::ErrKeySignatureMismatch,
        crypto::CryptoError::UnsupportedAlgorithm(_) => Error::ErrKeySignatureVerifyUnimplemented,
        error => crypto_error(error),
    }
}

/// A X.509 certificate(s) used to authenticate a DTLS connection.
#[derive(Clone, PartialEq, Debug)]
#[non_exhaustive]
pub struct Certificate {
    /// DER-encoded certificates.
    pub certificate: Vec<CertificateDer<'static>>,
    /// Private key.
    pub private_key: CryptoPrivateKey,
}

impl Certificate {
    /// Generates a self-signed certificate with an ECDSA P-256 key of the provider.
    pub fn generate_self_signed(
        subject_alt_names: impl Into<Vec<String>>,
        crypto: &dyn RTCCrypto,
    ) -> Result<Self> {
        // P-256 is the curve WebRTC peers conventionally use.
        Self::generate_self_signed_with_alg(
            subject_alt_names,
            CryptoSignatureScheme::EcdsaP256Sha256,
            crypto,
        )
    }

    /// Generates a self-signed certificate with a key of the provider for `scheme`.
    pub fn generate_self_signed_with_alg(
        subject_alt_names: impl Into<Vec<String>>,
        scheme: CryptoSignatureScheme,
        crypto: &dyn RTCCrypto,
    ) -> Result<Self> {
        let params = CertificateParams::new(subject_alt_names)?;
        Self::generate_from_params(params, scheme, crypto)
    }

    /// Generates the self-signed certificate that `params` describes, with a key of the provider
    /// for `scheme`. Its serial number is made from the hash of the key.
    ///
    /// # Errors
    ///
    /// Fails if the provider cannot make a key for `scheme`, or if `params` cannot be encoded.
    pub fn generate_from_params(
        params: CertificateParams,
        scheme: CryptoSignatureScheme,
        crypto: &dyn RTCCrypto,
    ) -> Result<Self> {
        let signing_key = crypto.generate_signing_key(scheme).map_err(crypto_error)?;
        let certificate = self_sign(&params, scheme, signing_key.clone(), Some(crypto))?;
        Ok(Self::from_signing_key(vec![certificate], signing_key))
    }

    /// Builds the self-signed certificate that `params` describes around an existing key. Its serial
    /// number is a part of the public key.
    ///
    /// # Errors
    ///
    /// Fails if the key cannot sign with `scheme`, or if `params` cannot be encoded.
    pub fn self_signed(
        params: CertificateParams,
        scheme: CryptoSignatureScheme,
        signing_key: Arc<dyn SigningKey>,
    ) -> Result<Self> {
        let certificate = self_sign(&params, scheme, signing_key.clone(), None)?;
        Ok(Self::from_signing_key(vec![certificate], signing_key))
    }

    /// Parses a PEM certificate and imports its PKCS#8 key into `crypto`.
    pub fn from_pem(pem_str: &str, crypto: &dyn RTCCrypto) -> Result<Self> {
        let mut pems = pem::parse_many(pem_str).map_err(|e| Error::InvalidPEM(e.to_string()))?;
        if pems.len() < 2 {
            return Err(Error::InvalidPEM(format!(
                "expected at least two PEM blocks, got {}",
                pems.len()
            )));
        }
        if pems[0].tag() != "PRIVATE_KEY" {
            return Err(Error::InvalidPEM(format!(
                "invalid tag (expected: 'PRIVATE_KEY', got: '{}')",
                pems[0].tag()
            )));
        }

        let private_key_der = pems[0].contents().to_vec();

        let mut rustls_certs = Vec::new();
        for p in pems.drain(1..) {
            if p.tag() != "CERTIFICATE" {
                return Err(Error::InvalidPEM(format!(
                    "invalid tag (expected: 'CERTIFICATE', got: '{}')",
                    p.tag()
                )));
            }
            rustls_certs.push(CertificateDer::from(p.contents().to_vec()));
        }

        let schemes = [
            CryptoSignatureScheme::Ed25519,
            CryptoSignatureScheme::EcdsaP256Sha256,
            CryptoSignatureScheme::EcdsaP384Sha384,
            CryptoSignatureScheme::RsaPkcs1Sha256,
        ];
        let signing_key = schemes
            .into_iter()
            .filter(|scheme| crypto.supports(crypto::CryptoAlgorithm::SigningKeyImport(*scheme)))
            .find_map(|scheme| crypto.import_signing_key(scheme, &private_key_der).ok())
            .ok_or_else(|| Error::InvalidPEM("can't decode PKCS#8 signing key".into()))?;

        Ok(Certificate::from_signing_key(rustls_certs, signing_key))
    }

    /// Serializes the certificate (including the private key) in PKCS#8 format in PEM.
    pub fn serialize_pem(&self) -> Result<String> {
        let private_key = self
            .private_key
            .signing_key
            .to_pkcs8_der()
            .map_err(crypto_error)?
            .ok_or_else(|| Error::Other("the certificate signing key is not exportable".into()))?;
        let mut data = vec![pem::Pem::new(
            "PRIVATE_KEY".to_string(),
            private_key.as_ref(),
        )];
        for rustls_cert in &self.certificate {
            data.push(pem::Pem::new(
                "CERTIFICATE".to_string(),
                rustls_cert.as_ref(),
            ));
        }
        Ok(pem::encode_many(&data))
    }

    /// Builds a certificate chain around an application-owned signing key, including HSM/KMS keys.
    pub fn from_signing_key(
        certificate: Vec<CertificateDer<'static>>,
        signing_key: Arc<dyn SigningKey>,
    ) -> Self {
        Self {
            certificate,
            private_key: CryptoPrivateKey::from_signing_key(signing_key),
        }
    }
}

pub(crate) fn value_key_message(
    client_random: &[u8],
    server_random: &[u8],
    public_key: &[u8],
    named_curve: NamedCurve,
) -> Vec<u8> {
    let mut server_ecdh_params = vec![0u8; 4];
    server_ecdh_params[0] = 3; // named curve
    server_ecdh_params[1..3].copy_from_slice(&(named_curve as u16).to_be_bytes());
    server_ecdh_params[3] = public_key.len() as u8;

    let mut plaintext = vec![];
    plaintext.extend_from_slice(client_random);
    plaintext.extend_from_slice(server_random);
    plaintext.extend_from_slice(&server_ecdh_params);
    plaintext.extend_from_slice(public_key);

    plaintext
}

/// Provider-neutral DTLS signing key.
#[derive(Clone)]
#[non_exhaustive]
pub struct CryptoPrivateKey {
    /// Provider-owned signing key. It may be non-exportable.
    pub signing_key: Arc<dyn SigningKey>,
}

impl PartialEq for CryptoPrivateKey {
    fn eq(&self, other: &Self) -> bool {
        let left = self.signing_key.public_key();
        let right = other.signing_key.public_key();
        left.encoding == right.encoding && left.bytes == right.bytes
    }
}

impl std::fmt::Debug for CryptoPrivateKey {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let public_key = self.signing_key.public_key();
        formatter
            .debug_struct("CryptoPrivateKey")
            .field("public_key_encoding", &public_key.encoding)
            .field("public_key_len", &public_key.bytes.len())
            .finish()
    }
}

impl CryptoPrivateKey {
    /// Wraps a provider-neutral, potentially non-exportable signing key.
    pub fn from_signing_key(signing_key: Arc<dyn SigningKey>) -> Self {
        Self { signing_key }
    }
}

// If the client provided a "signature_algorithms" extension, then all
// certificates provided by the server MUST be signed by a
// hash/signature algorithm pair that appears in that extension
//
// https://tools.ietf.org/html/rfc5246#section-7.4.2
pub(crate) fn generate_key_signature(
    client_random: &[u8],
    server_random: &[u8],
    public_key: &[u8],
    named_curve: NamedCurve,
    scheme: SignatureSchemeId,
    private_key: &CryptoPrivateKey,
) -> Result<Vec<u8>> {
    let msg = value_key_message(client_random, server_random, public_key, named_curve);
    private_key
        .signing_key
        .sign(scheme.crypto_scheme()?, &msg)
        .map_err(crypto_error)
}

// add OID_ED25519 which is not defined in x509_parser
/// The X.509 algorithm OID for Ed25519.
const OID_ED25519: Oid<'static> = oid!(1.3.101.112);
/// The X.509 algorithm OID for ECDSA with a named curve.
const OID_ECDSA: Oid<'static> = oid!(1.2.840.10045.2.1);
/// The X.509 named-curve OID for NIST P-256.
const OID_EC_P256: Oid<'static> = oid!(1.2.840.10045.3.1.7);
/// The X.509 named-curve OID for NIST P-384.
const OID_EC_P384: Oid<'static> = oid!(1.3.132.0.34);

/// Picks the scheme of the provider that verifies an ECDSA signature by the key in `subject_pki`.
///
/// In TLS 1.2 `scheme` names only the hash (RFC 5246 section 7.4.1.4.1), so the
/// curve has to come from the peer certificate's key: a P-384 key may sign with SHA-256 and a
/// P-256 key with SHA-384. BoringSSL takes the curve from the key in the same way.
fn ecdsa_verification_scheme(
    subject_pki: &SubjectPublicKeyInfo<'_>,
    scheme: SignatureSchemeId,
) -> Result<CryptoSignatureScheme> {
    if subject_pki.algorithm.algorithm != OID_ECDSA {
        return Err(Error::ErrKeySignatureMismatch);
    }
    let curve = subject_pki
        .algorithm
        .parameters
        .as_ref()
        .and_then(|parameters| parameters.as_oid().ok())
        .ok_or(Error::ErrKeySignatureVerifyUnimplemented)?;
    use SignatureSchemeId::{EcdsaWithP256AndSha256 as Sha256, EcdsaWithP384AndSha384 as Sha384};
    match scheme {
        Sha256 if curve == OID_EC_P256 => Ok(CryptoSignatureScheme::EcdsaP256Sha256),
        Sha384 if curve == OID_EC_P256 => Ok(CryptoSignatureScheme::EcdsaP256Sha384),
        Sha256 if curve == OID_EC_P384 => Ok(CryptoSignatureScheme::EcdsaP384Sha256),
        Sha384 if curve == OID_EC_P384 => Ok(CryptoSignatureScheme::EcdsaP384Sha384),
        _ => Err(Error::ErrKeySignatureVerifyUnimplemented),
    }
}

fn verify_signature(
    crypto: &dyn crypto::RTCCrypto,
    message: &[u8],
    scheme: SignatureSchemeId,
    remote_key_signature: &[u8],
    raw_certificates: &[Vec<u8>],
    insecure_verification: bool,
) -> Result<()> {
    if raw_certificates.is_empty() {
        return Err(Error::ErrLengthMismatch);
    }

    let (_, certificate) = x509_parser::parse_x509_certificate(&raw_certificates[0])
        .map_err(|e| Error::Other(e.to_string()))?;

    if scheme.is_rsa() && remote_key_signature.len() < 256 && !insecure_verification {
        return Err(Error::ErrKeySignatureMismatch);
    }
    let subject_pki = &certificate.tbs_certificate.subject_pki;
    let (scheme, encoding) = if scheme.is_ecdsa() {
        (
            ecdsa_verification_scheme(subject_pki, scheme)?,
            PublicKeyEncoding::EcUncompressedPoint,
        )
    } else if scheme.is_rsa() {
        (scheme.crypto_scheme()?, PublicKeyEncoding::RsaPkcs1Der)
    } else {
        (scheme.crypto_scheme()?, PublicKeyEncoding::Ed25519Raw)
    };

    crypto
        .verify_signature(
            scheme,
            PublicKey::new(encoding, &subject_pki.subject_public_key.data),
            message,
            remote_key_signature,
        )
        .map_err(signature_verification_error)
}

pub(crate) fn verify_key_signature(
    crypto: &dyn crypto::RTCCrypto,
    message: &[u8],
    scheme: SignatureSchemeId,
    remote_key_signature: &[u8],
    raw_certificates: &[Vec<u8>],
    insecure_verification: bool,
) -> Result<()> {
    verify_signature(
        crypto,
        message,
        scheme,
        remote_key_signature,
        raw_certificates,
        insecure_verification,
    )
}

// If the server has sent a CertificateRequest message, the client MUST send the Certificate
// message.  The ClientKeyExchange message is now sent, and the content
// of that message will depend on the public key algorithm selected
// between the ClientHello and the ServerHello.  If the client has sent
// a certificate with signing ability, a digitally-signed
// CertificateVerify message is sent to explicitly verify possession of
// the private key in the certificate.
// https://tools.ietf.org/html/rfc5246#section-7.3
pub(crate) fn generate_certificate_verify(
    handshake_bodies: &[u8],
    scheme: SignatureSchemeId,
    private_key: &CryptoPrivateKey,
) -> Result<Vec<u8>> {
    private_key
        .signing_key
        .sign(scheme.crypto_scheme()?, handshake_bodies)
        .map_err(crypto_error)
}

pub(crate) fn verify_certificate_verify(
    crypto: &dyn crypto::RTCCrypto,
    handshake_bodies: &[u8],
    scheme: SignatureSchemeId,
    remote_key_signature: &[u8],
    raw_certificates: &[Vec<u8>],
    insecure_verification: bool,
) -> Result<()> {
    verify_signature(
        crypto,
        handshake_bodies,
        scheme,
        remote_key_signature,
        raw_certificates,
        insecure_verification,
    )
}

/// Verifies a CertificateVerify of DTLS 1.3, where an ECDSA scheme names the curve of the key as well
/// (RFC 9846 section 4.3.3).
pub(crate) fn verify_certificate_verify13(
    crypto: &dyn crypto::RTCCrypto,
    content: &[u8],
    scheme: SignatureSchemeId,
    signature: &[u8],
    raw_certificates: &[Vec<u8>],
    insecure_verification: bool,
) -> Result<()> {
    if scheme.is_ecdsa() {
        let certificate = raw_certificates.first().ok_or(Error::ErrLengthMismatch)?;
        let (_, certificate) = x509_parser::parse_x509_certificate(certificate)
            .map_err(|error| Error::Other(error.to_string()))?;
        let subject_pki = &certificate.tbs_certificate.subject_pki;
        if ecdsa_verification_scheme(subject_pki, scheme)? != scheme.crypto_scheme()? {
            return Err(Error::ErrKeySignatureMismatch);
        }
    }
    verify_signature(
        crypto,
        content,
        scheme,
        signature,
        raw_certificates,
        insecure_verification,
    )
}

pub(crate) fn load_certs(raw_certificates: &[Vec<u8>]) -> Result<Vec<CertificateDer<'static>>> {
    if raw_certificates.is_empty() {
        return Err(Error::ErrLengthMismatch);
    }

    let mut certs = vec![];
    for raw_cert in raw_certificates {
        let cert = CertificateDer::from(raw_cert.to_vec());
        certs.push(cert);
    }

    Ok(certs)
}

/// The 64-bit record number, which in DTLS is the epoch followed by the 48-bit sequence number.
pub(crate) fn record_number(h: &RecordLayerHeader) -> u64 {
    (u64::from(h.epoch) << 48) | (h.sequence_number & 0x0000_ffff_ffff_ffff)
}

/// The explicit nonce of an AES-GCM or AES-CCM record: its record number (RFC 6655 section 3).
///
/// RFC 5288 and RFC 6655 section 3 require it to be distinct for every record under one key, and
/// RFC 9325 section 7.2.1 recommends the sequence number. A record's epoch and sequence number never
/// repeat under one key, so neither does this; a random value would repeat by chance.
pub(crate) fn aead_explicit_nonce(h: &RecordLayerHeader) -> [u8; 8] {
    record_number(h).to_be_bytes()
}

/// What the MAC of a record and the additional data of an AEAD record cover before the length of
/// the content (RFC 5246 sections 6.2.3.1 and 6.2.3.3).
pub(crate) fn record_header_prefix(h: &RecordLayerHeader) -> [u8; 11] {
    let mut prefix = [0u8; 11];
    prefix[..8].copy_from_slice(&record_number(h).to_be_bytes());
    prefix[8] = h.content_type as u8;
    prefix[9] = h.protocol_version.major;
    prefix[10] = h.protocol_version.minor;
    prefix
}

pub(crate) fn generate_aead_additional_data(h: &RecordLayerHeader, payload_len: usize) -> [u8; 13] {
    let mut additional_data = [0u8; 13];
    additional_data[..11].copy_from_slice(&record_header_prefix(h));
    additional_data[11..].copy_from_slice(&(payload_len as u16).to_be_bytes());

    additional_data
}

#[cfg(test)]
mod test {
    use super::*;

    #[test]
    fn test_certificate_serialize_pem_and_from_pem() -> Result<()> {
        let provider = crypto::default_provider().map_err(crypto_error)?;
        let cert =
            Certificate::generate_self_signed(vec!["webrtc.rs".to_owned()], provider.crypto())?;

        let pem = cert.serialize_pem()?;
        let loaded_cert = Certificate::from_pem(&pem, provider.crypto())?;

        assert_eq!(loaded_cert, cert);

        Ok(())
    }

    #[test]
    fn test_p384_certificate_serialize_pem_and_from_pem() -> Result<()> {
        let provider = crypto::default_provider().map_err(crypto_error)?;
        let cert = Certificate::generate_self_signed_with_alg(
            vec!["webrtc.rs".to_owned()],
            CryptoSignatureScheme::EcdsaP384Sha384,
            provider.crypto(),
        )?;

        let pem = cert.serialize_pem()?;
        let loaded_cert = Certificate::from_pem(&pem, provider.crypto())?;

        assert_eq!(loaded_cert, cert);
        assert!(
            loaded_cert
                .private_key
                .signing_key
                .supports(CryptoSignatureScheme::EcdsaP384Sha384)
        );

        Ok(())
    }
}
