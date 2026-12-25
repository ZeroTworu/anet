use crate::encryption::Cipher;
use anyhow::anyhow;
use base64::prelude::*;
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use hkdf::Hkdf;
use ml_kem::kem::{Decapsulate, Encapsulate, Kem, KeyExport};
use ml_kem::{DecapsulationKey768, EncapsulationKey768, Key as KemKey, MlKem768};
use rand::rand_core::UnwrapErr;
use rand::rngs::SysRng;
use sha2::{Digest, Sha256};
use x25519_dalek::SharedSecret;

/// Legacy-хендшейк: X25519 + SHA-256(shared_secret) без версии в protobuf.
pub const HANDSHAKE_VERSION_LEGACY: u32 = 0;
/// Гибридный хендшейк v1: X25519 + ML-KEM-768 + HKDF-SHA256.
pub const HANDSHAKE_VERSION_HYBRID: u32 = 1;

/// Размер сериализованного ML-KEM-768 encapsulation key (FIPS 203).
pub const ML_KEM_768_ENCAPSULATION_KEY_LEN: usize = 1184;
/// Размер сериализованного ML-KEM-768 ciphertext (FIPS 203).
pub const ML_KEM_768_CIPHERTEXT_LEN: usize = 1088;

const CLIENT_HYBRID_LABEL: &[u8] = b"anet-hybrid-handshake-v1-client";
const SERVER_HYBRID_LABEL: &[u8] = b"anet-hybrid-handshake-v1-server";
const HYBRID_KDF_INFO: &[u8] = b"anet-hybrid-handshake-v1 session-key";

/// Эфемерная пара ML-KEM-768 для клиентской стороны гибридного хендшейка.
pub struct MlKemKeypair {
    decapsulation_key: DecapsulationKey768,
    encapsulation_key: Vec<u8>,
}

impl MlKemKeypair {
    pub fn encapsulation_key(&self) -> &[u8] {
        &self.encapsulation_key
    }

    /// Decapsulate ML-KEM-768 ciphertext from server; returns 32-byte shared secret.
    pub fn decapsulate(&self, ciphertext: &[u8]) -> anyhow::Result<[u8; 32]> {
        if ciphertext.len() != ML_KEM_768_CIPHERTEXT_LEN {
            return Err(anyhow!(
                "Invalid ML-KEM-768 ciphertext length: expected {}, got {}",
                ML_KEM_768_CIPHERTEXT_LEN,
                ciphertext.len()
            ));
        }
        let shared = self
            .decapsulation_key
            .decapsulate_slice(ciphertext)
            .map_err(|e| anyhow!("ML-KEM-768 decapsulation failed: {e}"))?;
        shared
            .as_slice()
            .try_into()
            .map_err(|_| anyhow!("ML-KEM-768 shared secret has invalid length"))
    }
}

/// Генерирует эфемерную пару ML-KEM-768 через системный CSPRNG.
pub fn generate_ml_kem_keypair() -> MlKemKeypair {
    let mut rng = UnwrapErr(SysRng);
    let (decapsulation_key, encapsulation_key) = MlKem768::generate_keypair_from_rng(&mut rng);
    MlKemKeypair {
        decapsulation_key,
        encapsulation_key: encapsulation_key.to_bytes().to_vec(),
    }
}

/// Инкапсулирует общий секрет ML-KEM-768 в публичный ключ клиента.
/// Возвращает `(ciphertext, shared_secret)`.
pub fn encapsulate_ml_kem(encapsulation_key: &[u8]) -> anyhow::Result<(Vec<u8>, [u8; 32])> {
    let key: KemKey<EncapsulationKey768> = encapsulation_key
        .try_into()
        .map_err(|_| anyhow!("Invalid ML-KEM-768 encapsulation key length"))?;
    let ek = EncapsulationKey768::new(&key)
        .map_err(|_| anyhow!("Invalid ML-KEM-768 encapsulation key encoding"))?;
    let mut rng = UnwrapErr(SysRng);
    let (ciphertext, shared) = ek.encapsulate_with_rng(&mut rng);
    let shared_secret: [u8; 32] = shared
        .as_slice()
        .try_into()
        .map_err(|_| anyhow!("ML-KEM-768 shared secret has invalid length"))?;
    Ok((ciphertext.to_vec(), shared_secret))
}

fn append_length_prefixed(buf: &mut Vec<u8>, data: &[u8]) {
    buf.extend_from_slice(&(data.len() as u32).to_be_bytes());
    buf.extend_from_slice(data);
}

/// Транскрипт, подписываемый клиентом в гибридном хендшейке v1.
pub fn encode_client_hybrid_transcript(
    version: u32,
    client_x25519_pub: &[u8],
    client_kem_pub: &[u8],
    resume_session_id: &str,
) -> Vec<u8> {
    let mut buf = Vec::with_capacity(
        CLIENT_HYBRID_LABEL.len() + 4 + 4 + client_x25519_pub.len() + 4 + client_kem_pub.len() + 4 + resume_session_id.len(),
    );
    append_length_prefixed(&mut buf, CLIENT_HYBRID_LABEL);
    buf.extend_from_slice(&version.to_be_bytes());
    append_length_prefixed(&mut buf, client_x25519_pub);
    append_length_prefixed(&mut buf, client_kem_pub);
    append_length_prefixed(&mut buf, resume_session_id.as_bytes());
    buf
}

/// Полный серверный транскрипт гибридного хендшейка v1.
/// Используется и для подписи сервера, и как соль HKDF (salt = SHA-256(transcript)).
pub fn encode_server_hybrid_transcript(
    version: u32,
    client_x25519_pub: &[u8],
    client_kem_pub: &[u8],
    server_x25519_pub: &[u8],
    kem_ciphertext: &[u8],
    resume_session_id: &str,
) -> Vec<u8> {
    let mut buf = Vec::with_capacity(
        SERVER_HYBRID_LABEL.len()
            + 4
            + 4
            + client_x25519_pub.len()
            + 4
            + client_kem_pub.len()
            + 4
            + server_x25519_pub.len()
            + 4
            + kem_ciphertext.len()
            + 4
            + resume_session_id.len(),
    );
    append_length_prefixed(&mut buf, SERVER_HYBRID_LABEL);
    buf.extend_from_slice(&version.to_be_bytes());
    append_length_prefixed(&mut buf, client_x25519_pub);
    append_length_prefixed(&mut buf, client_kem_pub);
    append_length_prefixed(&mut buf, server_x25519_pub);
    append_length_prefixed(&mut buf, kem_ciphertext);
    append_length_prefixed(&mut buf, resume_session_id.as_bytes());
    buf
}

/// Выводит 32-байтный сессионный ключ гибридного хендшейка:
/// HKDF-SHA256(IKM = X25519 || ML-KEM-768 || optional PSK, salt = SHA-256(transcript)).
pub fn derive_hybrid_shared_key(
    x25519_shared_secret: &SharedSecret,
    mlkem_shared_secret: &[u8; 32],
    transcript: &[u8],
    psk: Option<&[u8]>,
) -> anyhow::Result<[u8; 32]> {
    let transcript_hash = Sha256::digest(transcript);
    let mut ikm = Vec::with_capacity(64 + psk.map_or(0, |p| p.len()));
    ikm.extend_from_slice(x25519_shared_secret.as_bytes());
    ikm.extend_from_slice(mlkem_shared_secret);
    if let Some(psk) = psk {
        if !psk.is_empty() {
            append_length_prefixed(&mut ikm, psk);
        }
    }

    let hkdf = Hkdf::<Sha256>::new(Some(transcript_hash.as_slice()), &ikm);
    let mut okm = [0u8; 32];
    hkdf.expand(HYBRID_KDF_INFO, &mut okm)
        .map_err(|_| anyhow!("HKDF-SHA256 expand failed"))?;
    Ok(okm)
}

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
    fn mlkem768_encapsulate_decapsulate_roundtrip_and_lengths() {
        let kp = generate_ml_kem_keypair();
        assert_eq!(kp.encapsulation_key().len(), ML_KEM_768_ENCAPSULATION_KEY_LEN);
        let (ct, shared_send) = encapsulate_ml_kem(kp.encapsulation_key()).unwrap();
        assert_eq!(ct.len(), ML_KEM_768_CIPHERTEXT_LEN);
        let shared_recv = kp.decapsulate(&ct).unwrap();
        assert_eq!(shared_send, shared_recv);
        assert_ne!(shared_send, [0u8; 32]);
        assert!(kp.decapsulate(&ct[..ct.len() - 1]).is_err());
    }

    #[test]
    fn hybrid_shared_key_agrees_and_binds_transcript_and_psk() {
        let client_x = StaticSecret::from([0x12u8; 32]);
        let server_x = StaticSecret::from([0x34u8; 32]);
        let client_x_pub = PublicKey::from(&client_x);
        let server_x_pub = PublicKey::from(&server_x);

        let kp = generate_ml_kem_keypair();
        let (ct, mlkem_send) = encapsulate_ml_kem(kp.encapsulation_key()).unwrap();
        let mlkem_recv = kp.decapsulate(&ct).unwrap();
        assert_eq!(mlkem_send, mlkem_recv);

        let transcript = encode_server_hybrid_transcript(
            HANDSHAKE_VERSION_HYBRID,
            client_x_pub.as_bytes(),
            kp.encapsulation_key(),
            server_x_pub.as_bytes(),
            &ct,
            "resume-1",
        );
        let k_client = derive_hybrid_shared_key(
            &client_x.diffie_hellman(&server_x_pub),
            &mlkem_recv,
            &transcript,
            None,
        )
        .unwrap();
        let k_server = derive_hybrid_shared_key(
            &server_x.diffie_hellman(&client_x_pub),
            &mlkem_send,
            &transcript,
            None,
        )
        .unwrap();
        assert_eq!(k_client, k_server);

        let k_psk = derive_hybrid_shared_key(
            &server_x.diffie_hellman(&client_x_pub),
            &mlkem_send,
            &transcript,
            Some(b"shared-psk"),
        )
        .unwrap();
        assert_ne!(k_client, k_psk);

        let other_transcript = encode_server_hybrid_transcript(
            HANDSHAKE_VERSION_HYBRID,
            client_x_pub.as_bytes(),
            kp.encapsulation_key(),
            server_x_pub.as_bytes(),
            &ct,
            "resume-2",
        );
        let k_other = derive_hybrid_shared_key(
            &server_x.diffie_hellman(&client_x_pub),
            &mlkem_send,
            &other_transcript,
            None,
        )
        .unwrap();
        assert_ne!(k_client, k_other);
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
