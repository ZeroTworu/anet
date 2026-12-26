//! Which secret comes from which (RFC 9846 section 7). The derivations themselves are done by the
//! crypto provider.

#[cfg(all(test, any(feature = "crypto-ring", feature = "crypto-aws-lc-rs")))]
mod key_schedule_test;

use crate::crypto::crypto_error;
use crypto::{HashAlgorithm, HmacAlgorithm, RTCCrypto, SecretVec};
use shared::error::Result;

/// The hash of a cipher suite, and the prefix of all labels.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Kdf {
    hash: HashAlgorithm,
    hmac: HmacAlgorithm,
    hash_len: usize,
    prefix: &'static [u8],
}

impl Kdf {
    /// The label prefix of DTLS 1.3 (RFC 9147 section 5.9).
    const PREFIX: &'static [u8] = b"dtls13";

    pub(crate) const SHA256: Self = Self {
        hash: HashAlgorithm::Sha256,
        hmac: HmacAlgorithm::Sha256,
        hash_len: 32,
        prefix: Self::PREFIX,
    };
    pub(crate) const SHA384: Self = Self {
        hash: HashAlgorithm::Sha384,
        hmac: HmacAlgorithm::Sha384,
        hash_len: 48,
        prefix: Self::PREFIX,
    };

    /// The same with the labels of TLS 1.3, for which there are published values.
    #[cfg(test)]
    pub(crate) const TLS13_SHA256: Self = Self {
        prefix: b"tls13 ",
        ..Self::SHA256
    };

    pub(crate) fn hash(self, crypto: &dyn RTCCrypto, data: &[u8]) -> Result<Vec<u8>> {
        crypto.hash(self.hash, data).map_err(crypto_error)
    }

    /// The hash and HMAC that a provider has to support.
    pub(crate) fn algorithms(self) -> (HashAlgorithm, HmacAlgorithm) {
        (self.hash, self.hmac)
    }

    /// HKDF-Expand-Label.
    pub(crate) fn expand_label(
        self,
        crypto: &dyn RTCCrypto,
        secret: &SecretVec,
        label: &[u8],
        context: &[u8],
        len: usize,
    ) -> Result<SecretVec> {
        crypto
            .hkdf_expand_label(self.hmac, secret.as_ref(), self.prefix, label, context, len)
            .map_err(crypto_error)
    }

    /// Derive-Secret, with the hash of the messages.
    fn derive_secret(
        self,
        crypto: &dyn RTCCrypto,
        secret: &SecretVec,
        label: &[u8],
        transcript_hash: &[u8],
    ) -> Result<SecretVec> {
        self.expand_label(crypto, secret, label, transcript_hash, self.hash_len)
    }

    fn finished_mac(
        self,
        crypto: &dyn RTCCrypto,
        handshake_traffic_secret: &SecretVec,
    ) -> Result<Box<dyn crypto::Mac>> {
        let key = self.derive_secret(crypto, handshake_traffic_secret, b"finished", &[])?;
        crypto
            .new_hmac(self.hmac, key.as_ref())
            .map_err(crypto_error)
    }

    /// The verify data of a Finished message, from the traffic secret of its sender (RFC 9846
    /// section 4.5.3).
    pub(crate) fn finished(
        self,
        crypto: &dyn RTCCrypto,
        handshake_traffic_secret: &SecretVec,
        transcript_hash: &[u8],
    ) -> Result<Vec<u8>> {
        let mut verify_data = vec![0; self.hash_len];
        self.finished_mac(crypto, handshake_traffic_secret)?
            .sign(&[transcript_hash], &mut verify_data)
            .map_err(crypto_error)?;
        Ok(verify_data)
    }

    /// Whether the verify data of the peer is right.
    pub(crate) fn is_finished_valid(
        self,
        crypto: &dyn RTCCrypto,
        handshake_traffic_secret: &SecretVec,
        transcript_hash: &[u8],
        verify_data: &[u8],
    ) -> Result<bool> {
        Ok(self
            .finished_mac(crypto, handshake_traffic_secret)?
            .verify(&[transcript_hash], verify_data)
            .is_ok())
    }

    /// The traffic secret of the next epoch, after a KeyUpdate (RFC 9846 section 7.2).
    pub(crate) fn next_traffic_secret(
        self,
        crypto: &dyn RTCCrypto,
        traffic_secret: &SecretVec,
    ) -> Result<SecretVec> {
        self.derive_secret(crypto, traffic_secret, b"traffic upd", &[])
    }

    /// Keying material for an application (RFC 9846 section 7.5). No context is the same as an
    /// empty one.
    pub(crate) fn export(
        self,
        crypto: &dyn RTCCrypto,
        exporter_secret: &SecretVec,
        label: &[u8],
        context: &[u8],
        len: usize,
    ) -> Result<SecretVec> {
        let secret =
            self.derive_secret(crypto, exporter_secret, label, &self.hash(crypto, &[])?)?;
        self.expand_label(
            crypto,
            &secret,
            b"exporter",
            &self.hash(crypto, context)?,
            len,
        )
    }
}

/// The traffic secrets of both sides.
pub(crate) struct TrafficSecrets {
    pub(crate) client: SecretVec,
    pub(crate) server: SecretVec,
}

/// The handshake secret, from which the secrets for the rest of the connection come. The steps
/// can only be done in order.
pub(crate) struct HandshakeSecret {
    kdf: Kdf,
    secret: SecretVec,
}

/// Mixes the next input into the schedule: HKDF-Extract, with a salt from the current secret.
fn next_secret(
    crypto: &dyn RTCCrypto,
    kdf: Kdf,
    secret: &SecretVec,
    input: &[u8],
) -> Result<SecretVec> {
    let salt = kdf.derive_secret(crypto, secret, b"derived", &kdf.hash(crypto, &[])?)?;
    crypto
        .hkdf_extract(kdf.hmac, salt.as_ref(), input)
        .map_err(crypto_error)
}

impl HandshakeSecret {
    /// Starts with the result of the key exchange. There is no PSK, so zeros take its place.
    pub(crate) fn new(crypto: &dyn RTCCrypto, kdf: Kdf, shared_secret: &SecretVec) -> Result<Self> {
        let zeros = vec![0; kdf.hash_len];
        let early_secret = crypto
            .hkdf_extract(kdf.hmac, &zeros, &zeros)
            .map_err(crypto_error)?;
        Ok(Self {
            kdf,
            secret: next_secret(crypto, kdf, &early_secret, shared_secret.as_ref())?,
        })
    }

    /// The secrets for epoch 2. `transcript_hash` is up to the ServerHello.
    pub(crate) fn traffic_secrets(
        &self,
        crypto: &dyn RTCCrypto,
        transcript_hash: &[u8],
    ) -> Result<TrafficSecrets> {
        let derive = |label| {
            self.kdf
                .derive_secret(crypto, &self.secret, label, transcript_hash)
        };
        Ok(TrafficSecrets {
            client: derive(b"c hs traffic")?,
            server: derive(b"s hs traffic")?,
        })
    }

    /// The secrets for epoch 3 and the one for exporters. `transcript_hash` is up to the Finished
    /// of the server.
    pub(crate) fn application_secrets(
        self,
        crypto: &dyn RTCCrypto,
        transcript_hash: &[u8],
    ) -> Result<(TrafficSecrets, SecretVec)> {
        let zeros = vec![0; self.kdf.hash_len];
        let master_secret = next_secret(crypto, self.kdf, &self.secret, &zeros)?;
        let derive = |label| {
            self.kdf
                .derive_secret(crypto, &master_secret, label, transcript_hash)
        };
        Ok((
            TrafficSecrets {
                client: derive(b"c ap traffic")?,
                server: derive(b"s ap traffic")?,
            },
            derive(b"exp master")?,
        ))
    }
}
