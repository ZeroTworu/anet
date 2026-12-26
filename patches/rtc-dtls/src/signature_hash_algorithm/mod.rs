//! Signature schemes: which algorithm, and which hash, a signature in the handshake is made with.

#[cfg(test)]
mod signature_hash_algorithm_test;

use crate::crypto::*;
use shared::error::*;

/// A signature scheme, a 16-bit code point in the handshake (RFC 9846 section 4.3.3).
///
/// DTLS 1.2 has a hash and a signature algorithm of 8 bits each in its place (RFC 5246 section
/// 7.4.1.4.1). The code points are chosen so that both read the same on the wire. In DTLS 1.2 an
/// ECDSA scheme only names the hash: the curve is that of the key.
///
/// <https://www.iana.org/assignments/tls-parameters/tls-parameters.xhtml#tls-signaturescheme>
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum SignatureSchemeId {
    // RSASSA-PKCS1-v1_5 algorithms.
    /// `rsa_pkcs1_sha256` (`0x0401`).
    Pkcs1WithSha256,
    /// `rsa_pkcs1_sha384` (`0x0501`).
    Pkcs1WithSha384,
    /// `rsa_pkcs1_sha512` (`0x0601`).
    Pkcs1WithSha512,

    // RSASSA-PSS algorithms with public key OID rsaEncryption.
    /// `rsa_pss_rsae_sha256` (`0x0804`).
    PssWithSha256,
    /// `rsa_pss_rsae_sha384` (`0x0805`).
    PssWithSha384,
    /// `rsa_pss_rsae_sha512` (`0x0806`).
    PssWithSha512,

    // ECDSA algorithms. Only constrained to a specific curve in TLS 1.3.
    /// `ecdsa_secp256r1_sha256` (`0x0403`).
    EcdsaWithP256AndSha256,
    /// `ecdsa_secp384r1_sha384` (`0x0503`).
    EcdsaWithP384AndSha384,
    /// `ecdsa_secp521r1_sha512` (`0x0603`).
    EcdsaWithP521AndSha512,

    // EdDSA algorithms.
    /// `ed25519` (`0x0807`).
    Ed25519,

    // Legacy signature and hash algorithms for TLS 1.2.
    /// `rsa_pkcs1_sha1` (`0x0201`).
    Pkcs1WithSha1,
    /// `ecdsa_sha1` (`0x0203`).
    EcdsaWithSha1,

    /// A code point this crate does not know. A peer may offer any, and they are ignored.
    Unknown(u16),
}

impl From<u16> for SignatureSchemeId {
    fn from(code_point: u16) -> Self {
        match code_point {
            0x0401 => Self::Pkcs1WithSha256,
            0x0501 => Self::Pkcs1WithSha384,
            0x0601 => Self::Pkcs1WithSha512,
            0x0804 => Self::PssWithSha256,
            0x0805 => Self::PssWithSha384,
            0x0806 => Self::PssWithSha512,
            0x0403 => Self::EcdsaWithP256AndSha256,
            0x0503 => Self::EcdsaWithP384AndSha384,
            0x0603 => Self::EcdsaWithP521AndSha512,
            0x0807 => Self::Ed25519,
            0x0201 => Self::Pkcs1WithSha1,
            0x0203 => Self::EcdsaWithSha1,
            unknown => Self::Unknown(unknown),
        }
    }
}

impl From<SignatureSchemeId> for u16 {
    fn from(scheme: SignatureSchemeId) -> Self {
        match scheme {
            SignatureSchemeId::Pkcs1WithSha256 => 0x0401,
            SignatureSchemeId::Pkcs1WithSha384 => 0x0501,
            SignatureSchemeId::Pkcs1WithSha512 => 0x0601,
            SignatureSchemeId::PssWithSha256 => 0x0804,
            SignatureSchemeId::PssWithSha384 => 0x0805,
            SignatureSchemeId::PssWithSha512 => 0x0806,
            SignatureSchemeId::EcdsaWithP256AndSha256 => 0x0403,
            SignatureSchemeId::EcdsaWithP384AndSha384 => 0x0503,
            SignatureSchemeId::EcdsaWithP521AndSha512 => 0x0603,
            SignatureSchemeId::Ed25519 => 0x0807,
            SignatureSchemeId::Pkcs1WithSha1 => 0x0201,
            SignatureSchemeId::EcdsaWithSha1 => 0x0203,
            SignatureSchemeId::Unknown(unknown) => unknown,
        }
    }
}

impl SignatureSchemeId {
    /// The scheme of the crypto provider. For ECDSA, that of a key on the curve in the name.
    pub(crate) fn crypto_scheme(self) -> Result<crypto::SignatureScheme> {
        match self {
            Self::Pkcs1WithSha1 => Ok(crypto::SignatureScheme::RsaPkcs1Sha1),
            Self::Pkcs1WithSha256 => Ok(crypto::SignatureScheme::RsaPkcs1Sha256),
            Self::Pkcs1WithSha384 => Ok(crypto::SignatureScheme::RsaPkcs1Sha384),
            Self::Pkcs1WithSha512 => Ok(crypto::SignatureScheme::RsaPkcs1Sha512),
            Self::PssWithSha256 => Ok(crypto::SignatureScheme::RsaPssRsaeSha256),
            Self::PssWithSha384 => Ok(crypto::SignatureScheme::RsaPssRsaeSha384),
            Self::PssWithSha512 => Ok(crypto::SignatureScheme::RsaPssRsaeSha512),
            Self::EcdsaWithP256AndSha256 => Ok(crypto::SignatureScheme::EcdsaP256Sha256),
            Self::EcdsaWithP384AndSha384 => Ok(crypto::SignatureScheme::EcdsaP384Sha384),
            Self::Ed25519 => Ok(crypto::SignatureScheme::Ed25519),
            Self::EcdsaWithP521AndSha512 | Self::EcdsaWithSha1 | Self::Unknown(_) => {
                Err(Error::ErrKeySignatureVerifyUnimplemented)
            }
        }
    }

    /// Whether an RSA key makes the signature, by PKCS #1 v1.5 or by PSS.
    pub(crate) fn is_rsa(self) -> bool {
        matches!(
            self,
            Self::Pkcs1WithSha1
                | Self::Pkcs1WithSha256
                | Self::Pkcs1WithSha384
                | Self::Pkcs1WithSha512
                | Self::PssWithSha256
                | Self::PssWithSha384
                | Self::PssWithSha512
        )
    }

    pub(crate) fn is_ecdsa(self) -> bool {
        matches!(
            self,
            Self::EcdsaWithP256AndSha256
                | Self::EcdsaWithP384AndSha384
                | Self::EcdsaWithP521AndSha512
                | Self::EcdsaWithSha1
        )
    }

    /// Whether a CertificateVerify of DTLS 1.3 may be made with it. The others are only for
    /// certificates there (RFC 9846 section 4.3.3).
    pub(crate) fn is_for_dtls13(self) -> bool {
        matches!(
            self,
            Self::PssWithSha256
                | Self::PssWithSha384
                | Self::PssWithSha512
                | Self::EcdsaWithP256AndSha256
                | Self::EcdsaWithP384AndSha384
                | Self::EcdsaWithP521AndSha512
                | Self::Ed25519
        )
    }

    fn has_insecure_hash(self) -> bool {
        matches!(self, Self::Pkcs1WithSha1 | Self::EcdsaWithSha1)
    }

    // is_compatible checks that given private key is compatible with the signature scheme.
    pub(crate) fn is_compatible(self, private_key: &CryptoPrivateKey) -> bool {
        self.crypto_scheme()
            .is_ok_and(|scheme| private_key.signing_key.supports(scheme))
    }
}

/// What is offered in addition when DTLS 1.3 is allowed. An RSA key can sign with nothing else there.
pub(crate) const RSA_PSS_SCHEMES: [SignatureSchemeId; 3] = [
    SignatureSchemeId::PssWithSha256,
    SignatureSchemeId::PssWithSha384,
    SignatureSchemeId::PssWithSha512,
];

/// What is offered without [`ConfigBuilder::with_signature_schemes`](crate::config::ConfigBuilder::with_signature_schemes).
/// RSA-PSS is not among them: only DTLS 1.3 needs it.
pub(crate) fn default_signature_schemes() -> Vec<SignatureSchemeId> {
    vec![
        SignatureSchemeId::EcdsaWithP256AndSha256,
        SignatureSchemeId::EcdsaWithP384AndSha384,
        SignatureSchemeId::EcdsaWithP521AndSha512,
        SignatureSchemeId::Pkcs1WithSha256,
        SignatureSchemeId::Pkcs1WithSha384,
        SignatureSchemeId::Pkcs1WithSha512,
        SignatureSchemeId::Ed25519,
    ]
}

// select Signature Scheme returns most preferred and compatible scheme.
pub(crate) fn select_signature_scheme(
    schemes: &[SignatureSchemeId],
    private_key: &CryptoPrivateKey,
) -> Result<SignatureSchemeId> {
    schemes
        .iter()
        .copied()
        .find(|scheme| scheme.is_compatible(private_key))
        .ok_or(Error::ErrNoAvailableSignatureSchemes)
}

/// The schemes to use for a configuration with `schemes`: the default ones if there are none, and
/// without those of an insecure hash unless `insecure_hashes`.
pub(crate) fn parse_signature_schemes(
    schemes: &[SignatureSchemeId],
    insecure_hashes: bool,
) -> Result<Vec<SignatureSchemeId>> {
    if schemes.is_empty() {
        return Ok(default_signature_schemes());
    }
    if schemes
        .iter()
        .any(|scheme| matches!(scheme, SignatureSchemeId::Unknown(_)))
    {
        return Err(Error::ErrInvalidSignatureAlgorithm);
    }
    let schemes: Vec<SignatureSchemeId> = schemes
        .iter()
        .copied()
        .filter(|scheme| insecure_hashes || !scheme.has_insecure_hash())
        .collect();
    if schemes.is_empty() {
        Err(Error::ErrNoAvailableSignatureSchemes)
    } else {
        Ok(schemes)
    }
}
