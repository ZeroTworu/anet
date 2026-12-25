use crate::encryption::Cipher;
use base64::prelude::*;
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use sha2::{Digest, Sha256};
use x25519_dalek::SharedSecret;

/// Создает Cipher для шифрования/дешифрования ПЕРВОГО пакета (Handshake).
/// В качестве ключа используется SHA256 от публичного ключа сервера (Ed25519).
/// Обеспечивает обфускацию: пакет выглядит как шум для любого, кто не знает PubKey сервера.
pub fn create_handshake_cipher(server_pub_key_bytes: &[u8]) -> Cipher {
    let mut hasher = Sha256::new();
    hasher.update(server_pub_key_bytes);
    let key: [u8; 32] = hasher.finalize().into();
    Cipher::new(&key)
}

/// Выведение симметричного ключа из DH Shared Secret
pub fn derive_shared_key(shared_secret: &SharedSecret) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(shared_secret.as_bytes());
    let output: [u8; 32] = hasher.finalize().into();
    output
}

/// Подписывает данные личным ключом клиента
pub fn sign_data(signing_key: &SigningKey, data: &[u8]) -> Vec<u8> {
    let signature: Signature = signing_key.sign(data);
    signature.to_bytes().to_vec()
}

/// Проверяет подпись с помощью публичного ключа
pub fn verify_signature(
    verifying_key: &VerifyingKey,
    data: &[u8],
    signature: &[u8],
) -> Result<(), anyhow::Error> {
    let signature = Signature::from_bytes(signature.try_into()?);
    verifying_key.verify(data, &signature)?;
    Ok(())
}

/// Генерирует fingerprint публичного ключа для идентификации клиента
pub fn generate_key_fingerprint(public_key: &VerifyingKey) -> String {
    let key_bytes = public_key.to_bytes();
    let mut hasher = Sha256::new();
    hasher.update(&key_bytes);
    let hash = hasher.finalize();
    BASE64_STANDARD.encode(&hash[..16])
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::Bytes;
    use x25519_dalek::{PublicKey, StaticSecret};

    #[test]
    fn handshake_cipher_matches_same_server_pub_key_and_rejects_other() {
        let server_pub = [0x33u8; 32];
        let other_pub = [0x44u8; 32];
        let c_tx = create_handshake_cipher(&server_pub);
        let c_rx = create_handshake_cipher(&server_pub);
        let c_wrong = create_handshake_cipher(&other_pub);

        let nonce = [0x09u8; 12];
        let ct = c_tx
            .encrypt(&nonce, Bytes::from_static(b"phase-1-dh"))
            .expect("handshake encrypt");
        let pt = c_rx
            .decrypt(&nonce, ct.clone())
            .expect("handshake decrypt");
        assert_eq!(pt.as_ref(), b"phase-1-dh");
        assert!(c_wrong.decrypt(&nonce, ct).is_err());
    }

    #[test]
    fn derive_shared_key_agrees_between_x25519_peers() {
        let alice_sk = StaticSecret::from([0x11u8; 32]);
        let bob_sk = StaticSecret::from([0x22u8; 32]);
        let alice_pk = PublicKey::from(&alice_sk);
        let bob_pk = PublicKey::from(&bob_sk);

        let alice_ss = alice_sk.diffie_hellman(&bob_pk);
        let bob_ss = bob_sk.diffie_hellman(&alice_pk);

        let k_alice = derive_shared_key(&alice_ss);
        let k_bob = derive_shared_key(&bob_ss);
        assert_eq!(k_alice, k_bob);
        assert_ne!(k_alice, [0u8; 32]);

        let charlie_sk = StaticSecret::from([0x33u8; 32]);
        let charlie_pk = PublicKey::from(&charlie_sk);
        let k_other = derive_shared_key(&alice_sk.diffie_hellman(&charlie_pk));
        assert_ne!(k_alice, k_other);
    }

    #[test]
    fn sign_and_verify_signature_detects_tampering() {
        let sk = SigningKey::from_bytes(&[0x55u8; 32]);
        let vk = sk.verifying_key();
        let other_vk = SigningKey::from_bytes(&[0x66u8; 32]).verifying_key();

        let msg = b"client-dh-pubkey||session-id";
        let sig = sign_data(&sk, msg);
        assert_eq!(sig.len(), 64);

        verify_signature(&vk, msg, &sig).expect("valid signature must verify");
        assert!(verify_signature(&vk, b"tampered-msg", &sig).is_err());
        assert!(verify_signature(&other_vk, msg, &sig).is_err());

        let mut bad_sig = sig.clone();
        bad_sig[0] ^= 0xFF;
        assert!(verify_signature(&vk, msg, &bad_sig).is_err());
        assert!(verify_signature(&vk, msg, &sig[..63]).is_err());
    }

    #[test]
    fn key_fingerprint_is_deterministic_16_bytes_base64() {
        let vk1 = SigningKey::from_bytes(&[0x77u8; 32]).verifying_key();
        let vk2 = SigningKey::from_bytes(&[0x88u8; 32]).verifying_key();

        let fp1 = generate_key_fingerprint(&vk1);
        assert_eq!(fp1, generate_key_fingerprint(&vk1));
        assert_ne!(fp1, generate_key_fingerprint(&vk2));

        let decoded = BASE64_STANDARD
            .decode(&fp1)
            .expect("fingerprint must be valid base64");
        assert_eq!(decoded.len(), 16);

        let digest = Sha256::digest(vk1.to_bytes());
        assert_eq!(decoded.as_slice(), &digest[..16]);
    }
}
