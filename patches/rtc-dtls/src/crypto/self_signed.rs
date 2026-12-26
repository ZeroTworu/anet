//! Self-signed certificates: rcgen writes them, a key of the crypto provider signs them.

use std::sync::Arc;

use crypto::{HashAlgorithm, PublicKeyEncoding, RTCCrypto, SignatureScheme, SigningKey};
use rcgen::PublicKeyData;
use rustls::pki_types::CertificateDer;
use shared::error::*;

use crate::crypto::{CertificateParams, crypto_error};

/// The length of a serial number. RFC 5280 section 4.1.2.2 allows no more.
const SERIAL_NUMBER_LEN: usize = 20;

/// Writes the certificate that `params` describes and signs it with `signing_key`.
///
/// The serial number comes from the hash of the key, which is what rcgen makes it from by default. Without
/// a `crypto` that can hash, it is a part of the public key itself.
pub(crate) fn self_sign(
    params: &CertificateParams,
    scheme: SignatureScheme,
    signing_key: Arc<dyn SigningKey>,
    crypto: Option<&dyn RTCCrypto>,
) -> Result<CertificateDer<'static>> {
    let key = RcgenKey::new(scheme, signing_key)?;
    let mut serial_number = match crypto {
        Some(crypto) => crypto
            .hash(HashAlgorithm::Sha256, key.der_bytes())
            .map_err(crypto_error)?,
        None => middle(key.der_bytes()).to_vec(),
    };
    serial_number.truncate(SERIAL_NUMBER_LEN);
    // A serial number is positive (RFC 5280 section 4.1.2.2).
    if let Some(first) = serial_number.first_mut() {
        *first &= 0x7f;
    }

    let mut params = params.to_rcgen()?;
    params.serial_number = Some(serial_number.into());
    let certificate = params
        .self_signed(&key)
        .map_err(|error| Error::Other(error.to_string()))?;
    Ok(certificate.der().to_owned())
}

/// The bytes of a public key that differ from key to key. The start and the end can be the same for
/// all keys: the format byte of a point, and the header and the exponent of an RSA key.
fn middle(public_key: &[u8]) -> &[u8] {
    let start = public_key.len().saturating_sub(SERIAL_NUMBER_LEN) / 2;
    &public_key[start..]
}

/// A key of the crypto provider, as rcgen takes it.
struct RcgenKey {
    scheme: SignatureScheme,
    algorithm: &'static rcgen::SignatureAlgorithm,
    signing_key: Arc<dyn SigningKey>,
    public_key: Vec<u8>,
}

impl RcgenKey {
    fn new(scheme: SignatureScheme, signing_key: Arc<dyn SigningKey>) -> Result<Self> {
        let algorithm = match scheme {
            SignatureScheme::Ed25519 => &rcgen::PKCS_ED25519,
            SignatureScheme::EcdsaP256Sha256 => &rcgen::PKCS_ECDSA_P256_SHA256,
            SignatureScheme::EcdsaP384Sha384 => &rcgen::PKCS_ECDSA_P384_SHA384,
            SignatureScheme::RsaPkcs1Sha256 => &rcgen::PKCS_RSA_SHA256,
            SignatureScheme::RsaPkcs1Sha384 => &rcgen::PKCS_RSA_SHA384,
            SignatureScheme::RsaPkcs1Sha512 => &rcgen::PKCS_RSA_SHA512,
            _ => {
                return Err(Error::Crypto(format!(
                    "certificate generation does not support {scheme:?}"
                )));
            }
        };
        if !signing_key.supports(scheme) {
            return Err(Error::Crypto(format!(
                "signing key does not support {scheme:?}"
            )));
        }
        let public_key = signing_key.public_key();
        let public_key = match public_key.encoding {
            PublicKeyEncoding::SubjectPublicKeyInfoDer => {
                use x509_parser::prelude::FromDer;
                let (remaining, subject_public_key_info) =
                    x509_parser::x509::SubjectPublicKeyInfo::from_der(public_key.bytes)
                        .map_err(|error| Error::Other(error.to_string()))?;
                if !remaining.is_empty() {
                    return Err(Error::Other(
                        "trailing bytes in SubjectPublicKeyInfo".to_owned(),
                    ));
                }
                subject_public_key_info.subject_public_key.data.to_vec()
            }
            PublicKeyEncoding::EcUncompressedPoint
            | PublicKeyEncoding::Ed25519Raw
            | PublicKeyEncoding::RsaPkcs1Der => public_key.bytes.to_vec(),
            _ => {
                return Err(Error::Crypto(format!(
                    "certificate generation does not support public-key encoding {:?}",
                    public_key.encoding
                )));
            }
        };
        Ok(Self {
            scheme,
            algorithm,
            signing_key,
            public_key,
        })
    }
}

impl PublicKeyData for RcgenKey {
    fn der_bytes(&self) -> &[u8] {
        &self.public_key
    }

    fn algorithm(&self) -> &'static rcgen::SignatureAlgorithm {
        self.algorithm
    }
}

impl rcgen::SigningKey for RcgenKey {
    fn sign(&self, message: &[u8]) -> std::result::Result<Vec<u8>, rcgen::Error> {
        self.signing_key
            .sign(self.scheme, message)
            .map_err(|_| rcgen::Error::RemoteKeyError)
    }
}

#[cfg(all(test, any(feature = "crypto-ring", feature = "crypto-aws-lc-rs")))]
mod tests {
    use super::*;
    use x509_parser::num_bigint::BigUint;

    fn serial_number(key: &Arc<dyn SigningKey>, crypto: Option<&dyn RTCCrypto>) -> BigUint {
        let scheme = SignatureScheme::EcdsaP256Sha256;
        let certificate =
            self_sign(&CertificateParams::default(), scheme, key.clone(), crypto).unwrap();
        let (_, parsed) = x509_parser::parse_x509_certificate(&certificate).unwrap();
        assert!(parsed.raw_serial().len() <= SERIAL_NUMBER_LEN);
        parsed.serial.clone()
    }

    fn positive(bytes: &[u8]) -> BigUint {
        let mut bytes = bytes[..SERIAL_NUMBER_LEN].to_vec();
        bytes[0] &= 0x7f;
        BigUint::from_bytes_be(&bytes)
    }

    #[test]
    fn serial_numbers_come_from_the_key() {
        let provider = crypto::default_provider().unwrap();
        let crypto = provider.crypto();
        let key = crypto
            .generate_signing_key(SignatureScheme::EcdsaP256Sha256)
            .unwrap();
        // An uncompressed point: a format byte, and two coordinates of 32 bytes.
        let point = key.public_key().bytes.to_vec();
        assert_eq!(point.len(), 65);

        let hash = crypto.hash(HashAlgorithm::Sha256, &point).unwrap();
        assert_eq!(serial_number(&key, Some(crypto)), positive(&hash));
        assert_eq!(serial_number(&key, None), positive(&point[22..]));
    }
}
