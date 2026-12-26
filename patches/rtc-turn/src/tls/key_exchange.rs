//! X25519MLKEM768 (RFC 10024) for the ring backend of rustls, which lacks it.
//!
//! The cryptography is that of `rtc-crypto`. This only connects its interface to that of rustls.

use crypto::providers::RingProvider;
use crypto::{CryptoError, KeyExchangeAlgorithm, RTCCryptoProvider};
use rustls::crypto::{ActiveKeyExchange, CompletedKeyExchange, SharedSecret, SupportedKxGroup};
use rustls::ffdhe_groups::FfdheGroup;
use rustls::{Error, NamedGroup, PeerMisbehaved, ProtocolVersion};
use std::sync::{Mutex, PoisonError};

/// The group, for the list of a [`CryptoProvider`](rustls::crypto::CryptoProvider).
#[derive(Debug)]
pub(super) struct X25519MlKem768;

impl SupportedKxGroup for X25519MlKem768 {
    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, Error> {
        let exchange = RingProvider::new()
            .crypto()
            .start_key_exchange(KeyExchangeAlgorithm::X25519MlKem768)
            .map_err(to_rustls)?;
        Ok(Box::new(ClientKeyExchange {
            public_key: exchange.public_key().to_vec(),
            exchange: Mutex::new(exchange),
        }))
    }

    /// The side of the server. Its answer depends on the key of the client, so it can't start first.
    fn start_and_complete(&self, peer_pub_key: &[u8]) -> Result<CompletedKeyExchange, Error> {
        let (pub_key, secret) = RingProvider::new()
            .crypto()
            .respond_key_exchange(KeyExchangeAlgorithm::X25519MlKem768, peer_pub_key)
            .map_err(to_rustls)?;
        Ok(CompletedKeyExchange {
            group: self.name(),
            pub_key,
            secret: SharedSecret::from(secret.as_ref()),
        })
    }

    fn ffdhe_group(&self) -> Option<FfdheGroup<'static>> {
        None
    }

    fn name(&self) -> NamedGroup {
        NamedGroup::X25519MLKEM768
    }

    /// RFC 10024 defines the group for TLS 1.3 only.
    fn usable_for_version(&self, version: ProtocolVersion) -> bool {
        version == ProtocolVersion::TLSv1_3
    }
}

struct ClientKeyExchange {
    public_key: Vec<u8>,
    /// rustls asks for `Sync`, which the exchange isn't. Nothing locks this: it is only taken out.
    exchange: Mutex<Box<dyn crypto::ActiveKeyExchange>>,
}

impl ActiveKeyExchange for ClientKeyExchange {
    fn complete(self: Box<Self>, peer_pub_key: &[u8]) -> Result<SharedSecret, Error> {
        let exchange = self
            .exchange
            .into_inner()
            .unwrap_or_else(PoisonError::into_inner);
        let secret = exchange.complete(peer_pub_key).map_err(to_rustls)?;
        Ok(SharedSecret::from(secret.as_ref()))
    }

    fn pub_key(&self) -> &[u8] {
        &self.public_key
    }

    fn ffdhe_group(&self) -> Option<FfdheGroup<'static>> {
        None
    }

    fn group(&self) -> NamedGroup {
        NamedGroup::X25519MLKEM768
    }
}

fn to_rustls(error: CryptoError) -> Error {
    match error {
        CryptoError::InvalidPublicKey => PeerMisbehaved::InvalidKeyShare.into(),
        error => Error::General(error.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The peer is to blame for a key share of the wrong length, on either side.
    #[test]
    fn a_malformed_key_share_is_refused() {
        let refused = Error::PeerMisbehaved(PeerMisbehaved::InvalidKeyShare);
        let exchange = X25519MlKem768.start().unwrap();
        assert_eq!(exchange.complete(&[0; 32]).err(), Some(refused.clone()));
        assert_eq!(
            X25519MlKem768.start_and_complete(&[0; 32]).err(),
            Some(refused)
        );
    }
}
