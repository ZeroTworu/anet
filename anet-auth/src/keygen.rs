use base64::prelude::*;
use ed25519_dalek::{SigningKey, VerifyingKey};
use rand::rand_core::UnwrapErr;
use rand::rngs::SysRng;
use sha2::{Digest, Sha256};

pub struct GeneratedIdentity {
    pub private_key: String,
    pub public_key: String,
    pub fingerprint: String,
}

pub fn generate_identity() -> GeneratedIdentity {
    let mut csprng = UnwrapErr(SysRng);
    let signing_key = SigningKey::generate(&mut csprng);
    let verifying_key = signing_key.verifying_key();

    let private_key = BASE64_STANDARD.encode(signing_key.to_bytes());
    let public_key = BASE64_STANDARD.encode(verifying_key.to_bytes());
    let fingerprint = generate_fingerprint(&verifying_key);

    GeneratedIdentity {
        private_key,
        public_key,
        fingerprint,
    }
}

fn generate_fingerprint(public_key: &VerifyingKey) -> String {
    let key_bytes = public_key.to_bytes();
    let mut hasher = Sha256::new();
    hasher.update(&key_bytes);
    let hash = hasher.finalize();
    BASE64_STANDARD.encode(&hash[..16])
}

#[cfg(test)]
mod tests {
    use super::*;
    use anet_common::crypto_utils::generate_key_fingerprint;

    #[test]
    fn generate_identity_matches_common_fingerprint_and_keypair() {
        let id1 = generate_identity();
        let id2 = generate_identity();
        assert_ne!(id1.private_key, id2.private_key);
        assert_ne!(id1.fingerprint, id2.fingerprint);

        let sk_bytes: [u8; 32] = BASE64_STANDARD
            .decode(&id1.private_key)
            .unwrap()
            .try_into()
            .expect("private key must be 32 bytes");
        let pk_bytes: [u8; 32] = BASE64_STANDARD
            .decode(&id1.public_key)
            .unwrap()
            .try_into()
            .expect("public key must be 32 bytes");

        let sk = SigningKey::from_bytes(&sk_bytes);
        let vk = VerifyingKey::from_bytes(&pk_bytes).unwrap();
        assert_eq!(sk.verifying_key(), vk);
        assert_eq!(id1.fingerprint, generate_key_fingerprint(&vk));
    }
}
