use aead::{Aead, AeadInOut, KeyInit, Nonce, Tag};
use aes_gcm::Key;
// use aes_gcm::Aes256Gcm;
use bytes::Bytes;
use chacha20poly1305::ChaCha20Poly1305;
use sha2::{Digest, Sha256};
use std::sync::Arc;

// Заменить на `ChaCha20Poly1305` / `Aes256Gcm` при необходимости.
type CryptoAlgorithm = ChaCha20Poly1305;

#[derive(Clone)]
pub struct Cipher {
    cipher: Arc<CryptoAlgorithm>,
    hp_cipher: Arc<CryptoAlgorithm>,
    hp_key: [u8; 32],
}

impl Cipher {
    pub fn new(key: &[u8]) -> Self {
        if key.len() != 32 {
            panic!("Invalid key length for ChaCha20-Poly1305. Must be 32 bytes.");
        }

        let key_generic: &Key<CryptoAlgorithm> = key.try_into().expect("Key must be 32 bytes");

        // Детерминированный ключ защиты заголовков (Header Protection) и эпох Port Hopping.
        let mut hasher = Sha256::new();
        hasher.update(key);
        hasher.update([0x01u8]);
        let hp_key: [u8; 32] = hasher.finalize().into();
        let hp_key_generic: &Key<CryptoAlgorithm> =
            (&hp_key[..]).try_into().expect("HP key must be 32 bytes");

        Self {
            cipher: Arc::new(CryptoAlgorithm::new(key_generic)),
            hp_cipher: Arc::new(CryptoAlgorithm::new(hp_key_generic)),
            hp_key,
        }
    }

    #[inline]
    pub fn encrypt(&self, nonce_bytes: &[u8], data: Bytes) -> Result<Bytes, EncryptionError> {
        let nonce: &Nonce<CryptoAlgorithm> = nonce_bytes
            .try_into()
            .map_err(|_| EncryptionError::EncryptionFailed)?;

        let ciphertext = self
            .cipher
            .encrypt(nonce, data.as_ref())
            .map_err(|_| EncryptionError::EncryptionFailed)?;

        Ok(Bytes::from(ciphertext))
    }

    #[inline]
    pub fn decrypt(&self, nonce_bytes: &[u8], data: Bytes) -> Result<Bytes, EncryptionError> {
        let nonce: &Nonce<CryptoAlgorithm> = nonce_bytes
            .try_into()
            .map_err(|_| EncryptionError::DecryptionFailed)?;

        let plaintext = self
            .cipher
            .decrypt(nonce, data.as_ref())
            .map_err(|_| EncryptionError::DecryptionFailed)?;

        Ok(Bytes::from(plaintext))
    }

    /// Расшифровывает данные прямо в переданном буфере с опциональными связанными данными (AAD).
    /// Буфер должен содержать [Ciphertext + Tag].
    /// После успеха буфер будет содержать [Plaintext], а "хвост" (где был тег) станет мусором.
    #[inline]
    pub fn decrypt_in_place_aad(
        &self,
        nonce_bytes: &[u8],
        aad: &[u8],
        buffer: &mut [u8],
    ) -> Result<(), EncryptionError> {
        let nonce: &Nonce<CryptoAlgorithm> = nonce_bytes
            .try_into()
            .map_err(|_| EncryptionError::DecryptionFailed)?;
        let len = buffer.len();

        // 16 байт - размер тега Poly1305 для ChaCha20Poly1305
        if len < 16 {
            return Err(EncryptionError::DecryptionFailed);
        }

        // Разделяем буфер на сообщение и тег
        let (msg, tag_bytes) = buffer.split_at_mut(len - 16);
        let tag: &Tag<CryptoAlgorithm> = (&*tag_bytes)
            .try_into()
            .map_err(|_| EncryptionError::DecryptionFailed)?;

        // Используем detached версию, которая работает с сырыми слайсами
        self.cipher
            .decrypt_inout_detached(nonce, aad, msg.into(), tag)
            .map_err(|_| EncryptionError::DecryptionFailed)?;

        Ok(())
    }

    /// Расшифровывает данные прямо в переданном буфере (без AAD).
    #[inline]
    pub fn decrypt_in_place(
        &self,
        nonce_bytes: &[u8],
        buffer: &mut [u8],
    ) -> Result<(), EncryptionError> {
        self.decrypt_in_place_aad(nonce_bytes, &[], buffer)
    }

    /// Encrypts a mutable buffer with associated data without allocating and returns its detached tag.
    #[inline]
    pub fn encrypt_in_place_detached_aad(
        &self,
        nonce_bytes: &[u8],
        aad: &[u8],
        buffer: &mut [u8],
    ) -> Result<[u8; 16], EncryptionError> {
        let nonce: &Nonce<CryptoAlgorithm> = nonce_bytes
            .try_into()
            .map_err(|_| EncryptionError::EncryptionFailed)?;
        let tag = self
            .cipher
            .encrypt_inout_detached(nonce, aad, buffer.into())
            .map_err(|_| EncryptionError::EncryptionFailed)?;
        Ok(tag.into())
    }

    /// Encrypts a mutable buffer without allocating and returns its detached tag.
    #[inline]
    pub fn encrypt_in_place_detached(
        &self,
        nonce_bytes: &[u8],
        buffer: &mut [u8],
    ) -> Result<[u8; 16], EncryptionError> {
        self.encrypt_in_place_detached_aad(nonce_bytes, &[], buffer)
    }

    /// Вычисляет криптографическую 16-байтную маску защиты заголовка (QUIC RFC 9001 style)
    /// по 16-байтному тегу Poly1305 из хвоста пакета с использованием сессионного `hp_key`.
    /// Без знания `hp_key` маска неотличима от равномерного случайного шума.
    #[inline]
    pub fn header_protection_mask(&self, sample_tag: &[u8; 16]) -> [u8; 16] {
        let nonce: &Nonce<CryptoAlgorithm> = (&sample_tag[4..16])
            .try_into()
            .expect("12-byte nonce");
        let mut empty: [u8; 0] = [];
        let tag = self
            .hp_cipher
            .encrypt_inout_detached(nonce, &sample_tag[0..4], (&mut empty[..]).into())
            .expect("ChaCha20-Poly1305 header protection mask cannot fail on empty buffer");
        tag.into()
    }

    /// Детерминированно выводит уникальный 4-байтный RTP `SSRC` для заданной эпохи Port Hopping.
    /// Позволяет клиенту и серверу менять `SSRC` на каждом прыжке порта без доп. хендшейка.
    #[inline]
    pub fn derive_hop_ssrc(&self, hop_epoch: u32) -> [u8; 4] {
        let mut hasher = Sha256::new();
        hasher.update(self.hp_key);
        hasher.update([0x02u8]);
        hasher.update(hop_epoch.to_be_bytes());
        let digest = hasher.finalize();
        [digest[0], digest[1], digest[2], digest[3]]
    }

    /// Детерминированно выводит независимый 4-байтный RTP `SSRC` сервера (Downlink)
    /// для той же эпохи Port Hopping, исключая RFC 3550 SSRC collision между клиентом и сервером.
    #[inline]
    pub fn derive_hop_ssrc_downlink(&self, hop_epoch: u32) -> [u8; 4] {
        let mut hasher = Sha256::new();
        hasher.update(self.hp_key);
        hasher.update([0x03u8]);
        hasher.update(hop_epoch.to_be_bytes());
        let digest = hasher.finalize();
        [digest[0], digest[1], digest[2], digest[3]]
    }

    pub fn generate_nonce(sequence: u64) -> [u8; 12] {
        let mut nonce = [0u8; 12];
        nonce[4..].copy_from_slice(&sequence.to_be_bytes());
        nonce
    }
}

#[derive(Debug)]
pub enum EncryptionError {
    EncryptionFailed,
    DecryptionFailed,
}

impl std::fmt::Display for EncryptionError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            EncryptionError::EncryptionFailed => write!(f, "Encryption failed"),
            EncryptionError::DecryptionFailed => write!(f, "Decryption failed"),
        }
    }
}

impl std::error::Error for EncryptionError {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cipher_encrypt_decrypt_roundtrip_and_tamper_detection() {
        let key = [0x42u8; 32];
        let other_key = [0x43u8; 32];
        let cipher = Cipher::new(&key);
        let other_cipher = Cipher::new(&other_key);
        let nonce = [0x11u8; 12];
        let wrong_nonce = [0x12u8; 12];

        for payload in [b"".as_slice(), b"hello anet".as_slice(), &[0xABu8; 2048]] {
            let ct = cipher
                .encrypt(&nonce, Bytes::copy_from_slice(payload))
                .expect("encrypt should succeed");
            assert_eq!(ct.len(), payload.len() + 16);

            let pt = cipher.decrypt(&nonce, ct.clone()).expect("decrypt should succeed");
            assert_eq!(pt.as_ref(), payload);

            assert!(matches!(
                cipher.decrypt(&wrong_nonce, ct.clone()),
                Err(EncryptionError::DecryptionFailed)
            ));
            assert!(matches!(
                other_cipher.decrypt(&nonce, ct.clone()),
                Err(EncryptionError::DecryptionFailed)
            ));

            let mut tampered = ct.to_vec();
            tampered[0] ^= 0x01;
            assert!(matches!(
                cipher.decrypt(&nonce, Bytes::from(tampered)),
                Err(EncryptionError::DecryptionFailed)
            ));
        }
    }

    #[test]
    fn cipher_in_place_aad_and_detached_tag_roundtrip() {
        let cipher = Cipher::new(&[0x7Au8; 32]);
        let nonce = Cipher::generate_nonce(42);
        let aad = b"astp-header-v1";
        let plaintext = b"secret-vpn-payload-123456";

        let mut buf = plaintext.to_vec();
        let tag = cipher
            .encrypt_in_place_detached_aad(&nonce, aad, &mut buf)
            .expect("detached encrypt should succeed");
        assert_ne!(buf.as_slice(), plaintext);

        let mut combined = Vec::with_capacity(buf.len() + tag.len());
        combined.extend_from_slice(&buf);
        combined.extend_from_slice(&tag);

        let mut wrong_aad_buf = combined.clone();
        assert!(matches!(
            cipher.decrypt_in_place_aad(&nonce, b"wrong-aad", &mut wrong_aad_buf),
            Err(EncryptionError::DecryptionFailed)
        ));

        let mut wrong_tag_buf = combined.clone();
        let last = wrong_tag_buf.len() - 1;
        wrong_tag_buf[last] ^= 0x80;
        assert!(matches!(
            cipher.decrypt_in_place_aad(&nonce, aad, &mut wrong_tag_buf),
            Err(EncryptionError::DecryptionFailed)
        ));

        let mut short_buf = [0u8; 15];
        assert!(matches!(
            cipher.decrypt_in_place_aad(&nonce, aad, &mut short_buf),
            Err(EncryptionError::DecryptionFailed)
        ));

        cipher
            .decrypt_in_place_aad(&nonce, aad, &mut combined)
            .expect("in-place decrypt should succeed");
        assert_eq!(&combined[..plaintext.len()], plaintext);
    }

    #[test]
    fn header_protection_mask_and_hop_ssrc_are_deterministic_and_distinct() {
        let c1 = Cipher::new(&[0x10u8; 32]);
        let c2 = Cipher::new(&[0x20u8; 32]);
        let sample = [0x5Au8; 16];
        let mut sample2 = sample;
        sample2[15] ^= 0x01;

        let mask1 = c1.header_protection_mask(&sample);
        assert_eq!(mask1, c1.header_protection_mask(&sample));
        assert_ne!(mask1, c1.header_protection_mask(&sample2));
        assert_ne!(mask1, c2.header_protection_mask(&sample));

        let up0 = c1.derive_hop_ssrc(0);
        let dn0 = c1.derive_hop_ssrc_downlink(0);
        let up1 = c1.derive_hop_ssrc(1);
        assert_eq!(up0, c1.derive_hop_ssrc(0));
        assert_ne!(up0, dn0);
        assert_ne!(up0, up1);
        assert_ne!(up0, c2.derive_hop_ssrc(0));
    }

    #[test]
    fn generate_nonce_formats_zero_prefix_and_big_endian_seq() {
        let nonce = Cipher::generate_nonce(0x0102_0304_0506_0708);
        assert_eq!(
            nonce,
            [0, 0, 0, 0, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08]
        );
    }
}
