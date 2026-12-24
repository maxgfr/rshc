use pqbox::aead::{self, Algorithm};
use zeroize::Zeroize;

/// Encrypt data with AES-256-GCM.
/// Returns (ciphertext_with_tag, nonce).
pub fn aes_encrypt(data: &[u8], key: &[u8; 32]) -> Result<(Vec<u8>, [u8; 12]), String> {
    let mut nonce_bytes = [0u8; 12];
    rand::TryRng::try_fill_bytes(&mut rand::rngs::SysRng, &mut nonce_bytes)
        .map_err(|e| format!("cannot generate AES nonce: {e}"))?;
    // Preserve the existing ciphertext/tag and separate nonce representation.
    let ciphertext = aead::encrypt_raw(Algorithm::Aes256Gcm, key, &nonce_bytes, b"", data)
        .map_err(|e| format!("AES-256-GCM encryption failed: {}", e))?;

    Ok((ciphertext, nonce_bytes))
}

/// Decrypt data with AES-256-GCM.
pub fn aes_decrypt(
    ciphertext: &[u8],
    key: &[u8; 32],
    nonce_bytes: &[u8; 12],
) -> Result<Vec<u8>, String> {
    aead::decrypt_raw(Algorithm::Aes256Gcm, key, nonce_bytes, b"", ciphertext)
        .map(|mut plaintext| std::mem::take(&mut *plaintext))
        .map_err(|e| format!("AES-256-GCM decryption failed: {}", e))
}

/// Zero out a key securely.
pub fn zero_key(key: &mut [u8; 32]) {
    key.zeroize();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_aes_known_answer() {
        // AES-256-GCM with all-zero key, IV and one plaintext block.
        // The legacy wire representation is ciphertext followed by the tag.
        let ciphertext = [
            0xce, 0xa7, 0x40, 0x3d, 0x4d, 0x60, 0x6b, 0x6e, 0x07, 0x4e, 0xc5, 0xd3, 0xba, 0xf3,
            0x9d, 0x18, 0xd0, 0xd1, 0xc8, 0xa7, 0x99, 0x99, 0x6b, 0xf0, 0x26, 0x5b, 0x98, 0xb5,
            0xd4, 0x8a, 0xb9, 0x19,
        ];
        assert_eq!(
            aes_decrypt(&ciphertext, &[0; 32], &[0; 12]).unwrap(),
            [0; 16]
        );
    }

    #[test]
    fn test_aes_interoperates_with_pqbox_raw_format() {
        let key = [0x42; 32];
        for len in [0, 1, 15, 16, 17, 8193] {
            let data = vec![0x35; len];
            let (encrypted, nonce) = aes_encrypt(&data, &key).unwrap();
            let raw = aead::encrypt_raw(Algorithm::Aes256Gcm, &key, &nonce, b"", &data).unwrap();
            assert_eq!(encrypted, raw);
            assert_eq!(aes_decrypt(&raw, &key, &nonce).unwrap(), data);
        }
    }

    #[test]
    fn test_aes_encrypt_decrypt_roundtrip() {
        let key = [0x42u8; 32];
        let plaintext = b"Hello, World! This is a secret script.";

        let (ciphertext, nonce) = aes_encrypt(plaintext, &key).unwrap();
        assert_ne!(&ciphertext[..], &plaintext[..]);

        let decrypted = aes_decrypt(&ciphertext, &key, &nonce).unwrap();
        assert_eq!(&decrypted[..], &plaintext[..]);
    }

    #[test]
    fn test_aes_wrong_key_fails() {
        let key = [0x42u8; 32];
        let wrong_key = [0x43u8; 32];
        let plaintext = b"secret data";

        let (ciphertext, nonce) = aes_encrypt(plaintext, &key).unwrap();
        let result = aes_decrypt(&ciphertext, &wrong_key, &nonce);
        assert!(result.is_err());
    }

    #[test]
    fn test_aes_wrong_nonce_fails() {
        let key = [0x42u8; 32];
        let plaintext = b"secret data";

        let (ciphertext, _nonce) = aes_encrypt(plaintext, &key).unwrap();
        let wrong_nonce = [0xFF; 12];
        let result = aes_decrypt(&ciphertext, &key, &wrong_nonce);
        assert!(result.is_err());
    }

    #[test]
    fn test_aes_tampered_ciphertext_fails() {
        let key = [0x42u8; 32];
        let plaintext = b"secret data";

        let (mut ciphertext, nonce) = aes_encrypt(plaintext, &key).unwrap();
        ciphertext[0] ^= 0xFF; // tamper
        let result = aes_decrypt(&ciphertext, &key, &nonce);
        assert!(result.is_err());
    }

    #[test]
    fn test_aes_empty_data() {
        let key = [0x42u8; 32];
        let plaintext = b"";

        let (ciphertext, nonce) = aes_encrypt(plaintext, &key).unwrap();
        let decrypted = aes_decrypt(&ciphertext, &key, &nonce).unwrap();
        assert_eq!(&decrypted[..], &plaintext[..]);
    }

    #[test]
    fn test_aes_large_data() {
        let key = [0x42u8; 32];
        let plaintext = vec![0xAB; 65536];

        let (ciphertext, nonce) = aes_encrypt(&plaintext, &key).unwrap();
        let decrypted = aes_decrypt(&ciphertext, &key, &nonce).unwrap();
        assert_eq!(decrypted, plaintext);
    }

    #[test]
    fn test_zero_key() {
        let mut key = [0x42u8; 32];
        zero_key(&mut key);
        assert_eq!(key, [0u8; 32]);
    }
}
