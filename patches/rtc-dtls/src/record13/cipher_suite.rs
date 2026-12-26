//! The cipher suites of DTLS 1.3: what each needs from the crypto provider, and its limits.

#[cfg(all(test, any(feature = "crypto-ring", feature = "crypto-aws-lc-rs")))]
mod cipher_suite_test;

use crate::cipher_suite::CipherSuiteId;
use crate::handshake13::key_schedule::Kdf;
use crypto::{AeadAlgorithm, CryptoAlgorithm, RTCCrypto, RecordNumberMaskAlgorithm};

/// Those with a 16-byte tag. CCM is left out: its limits are much lower (RFC 9147 section 4.5.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct CipherSuite13 {
    pub(crate) id: CipherSuiteId,
    pub(crate) kdf: Kdf,
    pub(crate) aead: AeadAlgorithm,
    pub(crate) mask: RecordNumberMaskAlgorithm,
    /// Length of the keys for the AEAD and for the mask.
    pub(crate) key_len: usize,
    /// How many records a key may encrypt (RFC 9846 section 5.5).
    pub(crate) max_sealed: u64,
}

/// 2^24.5, for AES-GCM.
const AES_GCM_MAX_SEALED: u64 = 23_726_566;

impl CipherSuite13 {
    pub(crate) const AES_128_GCM_SHA256: Self = Self {
        id: CipherSuiteId::Tls_Aes_128_Gcm_Sha256,
        kdf: Kdf::SHA256,
        aead: AeadAlgorithm::Aes128Gcm,
        mask: RecordNumberMaskAlgorithm::Aes128,
        key_len: 16,
        max_sealed: AES_GCM_MAX_SEALED,
    };
    pub(crate) const AES_256_GCM_SHA384: Self = Self {
        id: CipherSuiteId::Tls_Aes_256_Gcm_Sha384,
        kdf: Kdf::SHA384,
        aead: AeadAlgorithm::Aes256Gcm,
        mask: RecordNumberMaskAlgorithm::Aes256,
        key_len: 32,
        max_sealed: AES_GCM_MAX_SEALED,
    };
    /// The sequence number would wrap before this suite reaches a limit.
    pub(crate) const CHACHA20_POLY1305_SHA256: Self = Self {
        id: CipherSuiteId::Tls_ChaCha20_Poly1305_Sha256,
        kdf: Kdf::SHA256,
        aead: AeadAlgorithm::ChaCha20Poly1305,
        mask: RecordNumberMaskAlgorithm::ChaCha20,
        key_len: 32,
        max_sealed: u64::MAX,
    };

    /// All of them. The favourite is the one that RFC 9846 section 9.1 requires.
    pub(crate) const DEFAULT: [Self; 3] = [
        Self::AES_128_GCM_SHA256,
        Self::AES_256_GCM_SHA384,
        Self::CHACHA20_POLY1305_SHA256,
    ];

    /// The suite with this ID, or `None` if it is not one of DTLS 1.3.
    pub(crate) fn from_id(id: CipherSuiteId) -> Option<Self> {
        Self::DEFAULT.into_iter().find(|suite| suite.id == id)
    }

    pub(crate) fn supported_by(self, crypto: &dyn RTCCrypto) -> bool {
        let (hash, hmac) = self.kdf.algorithms();
        [
            CryptoAlgorithm::Hash(hash),
            CryptoAlgorithm::Hmac(hmac),
            CryptoAlgorithm::Aead(self.aead),
            CryptoAlgorithm::RecordNumberMask(self.mask),
        ]
        .into_iter()
        .all(|algorithm| crypto.supports(algorithm))
    }
}
