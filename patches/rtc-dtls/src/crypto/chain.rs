//! Certificate chains up to a configured authority: webpki decides, the crypto provider checks the
//! signatures.

use std::fmt;

use crypto::{CryptoAlgorithm, PublicKey, PublicKeyEncoding, RTCCrypto, SignatureScheme};
use rustls::RootCertStore;
use rustls::pki_types::{
    AlgorithmIdentifier, CertificateDer, InvalidSignature, ServerName,
    SignatureVerificationAlgorithm, UnixTime, alg_id,
};
use shared::error::*;
use webpki::{EndEntityCert, KeyUsage};

use super::load_certs;

/// Checks the chain a client sent, and returns it.
pub(crate) fn verify_client_cert(
    raw_certificates: &[Vec<u8>],
    client_cas: &RootCertStore,
    crypto: &dyn RTCCrypto,
) -> Result<Vec<CertificateDer<'static>>> {
    let chain = load_certs(raw_certificates)?;
    verify_chain(&chain, client_cas, KeyUsage::client_auth(), crypto)?;
    Ok(chain)
}

/// Checks the chain a server sent, and that it is for `server_name`, and returns it.
pub(crate) fn verify_server_cert(
    raw_certificates: &[Vec<u8>],
    roots_cas: &RootCertStore,
    server_name: &str,
    crypto: &dyn RTCCrypto,
) -> Result<Vec<CertificateDer<'static>>> {
    let chain = load_certs(raw_certificates)?;
    let server_name =
        ServerName::try_from(server_name).map_err(|error| Error::Other(error.to_string()))?;
    verify_chain(&chain, roots_cas, KeyUsage::server_auth(), crypto)?
        .verify_is_valid_for_subject_name(&server_name)
        .map_err(certificate_error)?;
    Ok(chain)
}

fn verify_chain<'a>(
    chain: &'a [CertificateDer<'static>],
    roots: &RootCertStore,
    usage: KeyUsage,
    crypto: &dyn RTCCrypto,
) -> Result<EndEntityCert<'a>> {
    let (end_entity, intermediates) = chain.split_first().ok_or(Error::ErrLengthMismatch)?;
    let end_entity = EndEntityCert::try_from(end_entity).map_err(certificate_error)?;

    let algorithms: Vec<ProviderAlgorithm<'_>> = ALGORITHMS
        .iter()
        .filter(|algorithm| crypto.supports(CryptoAlgorithm::Signature(algorithm.scheme)))
        .map(|algorithm| ProviderAlgorithm { algorithm, crypto })
        .collect();
    let algorithms: Vec<&dyn SignatureVerificationAlgorithm> = algorithms
        .iter()
        .map(|algorithm| algorithm as &dyn SignatureVerificationAlgorithm)
        .collect();
    // RFC 5280 section 6.1.3 (a)(2): the validity period is compared with the current time, which
    // is a date and so not the caller's monotonic `now`.
    end_entity
        .verify_for_usage(
            &algorithms,
            &roots.roots,
            intermediates,
            UnixTime::now(),
            usage,
            None,
            None,
        )
        .map_err(certificate_error)?;
    Ok(end_entity)
}

fn certificate_error(error: webpki::Error) -> Error {
    Error::Other(format!("invalid peer certificate: {error}"))
}

/// How certificates name a signature scheme of the provider.
struct Algorithm {
    scheme: SignatureScheme,
    public_key: AlgorithmIdentifier,
    public_key_encoding: PublicKeyEncoding,
    signature: AlgorithmIdentifier,
}

const fn algorithm(
    scheme: SignatureScheme,
    public_key: AlgorithmIdentifier,
    public_key_encoding: PublicKeyEncoding,
    signature: AlgorithmIdentifier,
) -> Algorithm {
    Algorithm {
        scheme,
        public_key,
        public_key_encoding,
        signature,
    }
}

const fn ecdsa(
    scheme: SignatureScheme,
    curve: AlgorithmIdentifier,
    signature: AlgorithmIdentifier,
) -> Algorithm {
    algorithm(
        scheme,
        curve,
        PublicKeyEncoding::EcUncompressedPoint,
        signature,
    )
}

const fn rsa(scheme: SignatureScheme, signature: AlgorithmIdentifier) -> Algorithm {
    algorithm(
        scheme,
        alg_id::RSA_ENCRYPTION,
        PublicKeyEncoding::RsaPkcs1Der,
        signature,
    )
}

/// The object identifier of PKCS #1 v1.5 with SHA-256, SHA-384 or SHA-512 (1.2.840.113549.1.1.11
/// to 13) without the NULL parameters. RFC 4055 section 5 wants them there, and has them accepted
/// when they are absent.
const RSA_PKCS1_SHA256_ABSENT_PARAMS: &[u8] = &[
    0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b,
];
const RSA_PKCS1_SHA384_ABSENT_PARAMS: &[u8] = &[
    0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0c,
];
const RSA_PKCS1_SHA512_ABSENT_PARAMS: &[u8] = &[
    0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0d,
];

/// What a certificate in a chain may be signed with. SHA-1 is not among them.
static ALGORITHMS: [Algorithm; 14] = [
    ecdsa(
        SignatureScheme::EcdsaP256Sha256,
        alg_id::ECDSA_P256,
        alg_id::ECDSA_SHA256,
    ),
    ecdsa(
        SignatureScheme::EcdsaP256Sha384,
        alg_id::ECDSA_P256,
        alg_id::ECDSA_SHA384,
    ),
    ecdsa(
        SignatureScheme::EcdsaP384Sha256,
        alg_id::ECDSA_P384,
        alg_id::ECDSA_SHA256,
    ),
    ecdsa(
        SignatureScheme::EcdsaP384Sha384,
        alg_id::ECDSA_P384,
        alg_id::ECDSA_SHA384,
    ),
    algorithm(
        SignatureScheme::Ed25519,
        alg_id::ED25519,
        PublicKeyEncoding::Ed25519Raw,
        alg_id::ED25519,
    ),
    rsa(SignatureScheme::RsaPssRsaeSha256, alg_id::RSA_PSS_SHA256),
    rsa(SignatureScheme::RsaPssRsaeSha384, alg_id::RSA_PSS_SHA384),
    rsa(SignatureScheme::RsaPssRsaeSha512, alg_id::RSA_PSS_SHA512),
    rsa(SignatureScheme::RsaPkcs1Sha256, alg_id::RSA_PKCS1_SHA256),
    rsa(SignatureScheme::RsaPkcs1Sha384, alg_id::RSA_PKCS1_SHA384),
    rsa(SignatureScheme::RsaPkcs1Sha512, alg_id::RSA_PKCS1_SHA512),
    rsa(
        SignatureScheme::RsaPkcs1Sha256,
        AlgorithmIdentifier::from_slice(RSA_PKCS1_SHA256_ABSENT_PARAMS),
    ),
    rsa(
        SignatureScheme::RsaPkcs1Sha384,
        AlgorithmIdentifier::from_slice(RSA_PKCS1_SHA384_ABSENT_PARAMS),
    ),
    rsa(
        SignatureScheme::RsaPkcs1Sha512,
        AlgorithmIdentifier::from_slice(RSA_PKCS1_SHA512_ABSENT_PARAMS),
    ),
];

/// A signature scheme of the crypto provider, as webpki takes it.
struct ProviderAlgorithm<'a> {
    algorithm: &'static Algorithm,
    crypto: &'a dyn RTCCrypto,
}

impl fmt::Debug for ProviderAlgorithm<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.algorithm.scheme.fmt(f)
    }
}

impl SignatureVerificationAlgorithm for ProviderAlgorithm<'_> {
    fn verify_signature(
        &self,
        public_key: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> std::result::Result<(), InvalidSignature> {
        let public_key = PublicKey::new(self.algorithm.public_key_encoding, public_key);
        self.crypto
            .verify_signature(self.algorithm.scheme, public_key, message, signature)
            .map_err(|_| InvalidSignature)
    }

    fn public_key_alg_id(&self) -> AlgorithmIdentifier {
        self.algorithm.public_key
    }

    fn signature_alg_id(&self) -> AlgorithmIdentifier {
        self.algorithm.signature
    }
}

#[cfg(all(test, any(feature = "crypto-ring", feature = "crypto-aws-lc-rs")))]
mod tests {
    use super::*;

    /// The end-entity certificate and the root in a file of `tests/data/chains`.
    fn load(pem: &str) -> (Vec<u8>, RootCertStore) {
        let certificates = pem::parse_many(pem).unwrap();
        let [end_entity, root] = &certificates[..] else {
            panic!("two certificates");
        };
        let mut roots = RootCertStore::empty();
        roots
            .add(CertificateDer::from(root.contents().to_vec()))
            .unwrap();
        (end_entity.contents().to_vec(), roots)
    }

    fn verify(certificate: Vec<u8>, roots: &RootCertStore) -> Result<Vec<CertificateDer<'static>>> {
        let provider = crypto::default_provider().unwrap();
        verify_server_cert(&[certificate], roots, "dtls.example", provider.crypto())
    }

    #[test]
    fn chains_of_openssl_verify() {
        for (name, pem) in [
            (
                "rsa-pss-sha256",
                include_str!("../../tests/data/chains/rsa-pss-sha256.pem"),
            ),
            (
                "rsa-pss-sha384",
                include_str!("../../tests/data/chains/rsa-pss-sha384.pem"),
            ),
            (
                "rsa-pss-sha512",
                include_str!("../../tests/data/chains/rsa-pss-sha512.pem"),
            ),
            (
                "rsa-pkcs1-sha384",
                include_str!("../../tests/data/chains/rsa-pkcs1-sha384.pem"),
            ),
            (
                "rsa-pkcs1-sha512",
                include_str!("../../tests/data/chains/rsa-pkcs1-sha512.pem"),
            ),
            (
                "ecdsa-p256-sha384",
                include_str!("../../tests/data/chains/ecdsa-p256-sha384.pem"),
            ),
            (
                "ecdsa-p384-sha256",
                include_str!("../../tests/data/chains/ecdsa-p384-sha256.pem"),
            ),
        ] {
            let (certificate, roots) = load(pem);
            let result = verify(certificate.clone(), &roots);
            assert!(result.is_ok(), "{name}: {result:?}");

            // The signature is the end of the certificate.
            let mut forged = certificate;
            *forged.last_mut().unwrap() ^= 1;
            let error = verify(forged, &roots).unwrap_err().to_string();
            assert!(error.contains("InvalidSignature"), "{name}: {error}");
        }
    }

    #[test]
    fn sha1_in_a_chain_is_refused() {
        let (certificate, roots) = load(include_str!("../../tests/data/chains/rsa-pkcs1-sha1.pem"));
        let error = verify(certificate, &roots).unwrap_err().to_string();
        assert!(error.contains("UnsupportedSignatureAlgorithm"), "{error}");
    }
}
