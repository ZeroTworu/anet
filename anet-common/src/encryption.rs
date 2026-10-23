use aead::{Aead, AeadInPlace, KeyInit, Nonce, Tag};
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
    raw_key: [u8; 32],
}

impl Cipher {
    pub fn new(key: &[u8]) -> Self {
        if key.len() != 32 {
            panic!("Invalid key length for ChaCha20-Poly1305. Must be 32 bytes.");
        }

        let mut raw_key = [0u8; 32];
        raw_key.copy_from_slice(key);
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
            raw_key,
        }
    }

    pub fn raw_key(&self) -> &[u8; 32] {
        &self.raw_key
    }

    #[inline]
    pub fn encrypt(&self, nonce_bytes: &[u8], data: Bytes) -> Result<Bytes, EncryptionError> {
        let nonce = Nonce::<CryptoAlgorithm>::from_slice(nonce_bytes);

        let ciphertext = self
            .cipher
            .encrypt(nonce, data.as_ref())
            .map_err(|_| EncryptionError::EncryptionFailed)?;

        Ok(Bytes::from(ciphertext))
    }

    #[inline]
    pub fn decrypt(&self, nonce_bytes: &[u8], data: Bytes) -> Result<Bytes, EncryptionError> {
        let nonce = Nonce::<CryptoAlgorithm>::from_slice(nonce_bytes);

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
        let nonce = Nonce::<CryptoAlgorithm>::from_slice(nonce_bytes);
        let len = buffer.len();

        // 16 байт - размер тега Poly1305 для ChaCha20Poly1305
        if len < 16 {
            return Err(EncryptionError::DecryptionFailed);
        }

        // Разделяем буфер на сообщение и тег
        let (msg, tag_bytes) = buffer.split_at_mut(len - 16);
        let tag = Tag::<CryptoAlgorithm>::from_slice(tag_bytes);

        // Используем detached версию, которая работает с сырыми слайсами
        self.cipher
            .decrypt_in_place_detached(nonce, aad, msg, tag)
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
        let nonce = Nonce::<CryptoAlgorithm>::from_slice(nonce_bytes);
        let tag = self
            .cipher
            .encrypt_in_place_detached(nonce, aad, buffer)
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
        let nonce = Nonce::<CryptoAlgorithm>::from_slice(&sample_tag[4..16]);
        let mut empty: [u8; 0] = [];
        let tag = self
            .hp_cipher
            .encrypt_in_place_detached(nonce, &sample_tag[0..4], &mut empty)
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
