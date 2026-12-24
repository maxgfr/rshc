use chacha20poly1305::aead::{Aead, KeyInit};
use chacha20poly1305::ChaCha20Poly1305;

/// Encrypt data with ChaCha20-Poly1305 (AEAD).
/// Returns (ciphertext_with_tag, nonce).
pub fn chacha_encrypt(data: &[u8], key: &[u8; 32]) -> Result<(Vec<u8>, [u8; 12]), String> {
    let cipher = ChaCha20Poly1305::new(key.into());

    let mut nonce_bytes = [0u8; 12];
    rand::TryRng::try_fill_bytes(&mut rand::rngs::SysRng, &mut nonce_bytes)
        .map_err(|e| format!("cannot generate ChaCha20 nonce: {e}"))?;

    let ciphertext = cipher
        .encrypt(&nonce_bytes.into(), data)
        .map_err(|e| format!("ChaCha20-Poly1305 encryption failed: {}", e))?;

    Ok((ciphertext, nonce_bytes))
}

/// Decrypt data with ChaCha20-Poly1305 (AEAD).
pub fn chacha_decrypt(
    ciphertext: &[u8],
    key: &[u8; 32],
    nonce_bytes: &[u8; 12],
) -> Result<Vec<u8>, String> {
    let cipher = ChaCha20Poly1305::new(key.into());

    cipher
        .decrypt(nonce_bytes.into(), ciphertext)
        .map_err(|e| format!("ChaCha20-Poly1305 decryption failed: {}", e))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_chacha_known_answer() {
        // Independently generated with OpenSSL via Node crypto, using a zero
        // key, a 12-byte zero nonce, no AAD and 16 zero bytes of plaintext.
        let ciphertext = [
            0x9f, 0x07, 0xe7, 0xbe, 0x55, 0x51, 0x38, 0x7a, 0x98, 0xba, 0x97, 0x7c, 0x73, 0x2d,
            0x08, 0x0d, 0xc3, 0x4a, 0x88, 0x04, 0x73, 0x20, 0xf5, 0x2a, 0xa2, 0xc6, 0x68, 0x3e,
            0xf8, 0x08, 0x4d, 0x2f,
        ];
        assert_eq!(
            chacha_decrypt(&ciphertext, &[0; 32], &[0; 12]).unwrap(),
            [0; 16]
        );
    }

    #[test]
    fn test_chacha_encrypt_decrypt_roundtrip() {
        let key = [0x42u8; 32];
        let plaintext = b"Hello, World! This is a secret script.";

        let (ciphertext, nonce) = chacha_encrypt(plaintext, &key).unwrap();
        assert_ne!(&ciphertext[..], &plaintext[..]);

        let decrypted = chacha_decrypt(&ciphertext, &key, &nonce).unwrap();
        assert_eq!(&decrypted[..], &plaintext[..]);
    }

    #[test]
    fn test_chacha_wrong_key_fails() {
        let key = [0x42u8; 32];
        let wrong_key = [0x43u8; 32];
        let plaintext = b"secret data";

        let (ciphertext, nonce) = chacha_encrypt(plaintext, &key).unwrap();
        assert!(chacha_decrypt(&ciphertext, &wrong_key, &nonce).is_err());
    }

    #[test]
    fn test_chacha_tampered_ciphertext_fails() {
        let key = [0x42u8; 32];
        let plaintext = b"secret data";

        let (mut ciphertext, nonce) = chacha_encrypt(plaintext, &key).unwrap();
        ciphertext[0] ^= 0xFF;
        assert!(chacha_decrypt(&ciphertext, &key, &nonce).is_err());
    }

    #[test]
    fn test_chacha_empty_data() {
        let key = [0x42u8; 32];
        let (ciphertext, nonce) = chacha_encrypt(b"", &key).unwrap();
        let decrypted = chacha_decrypt(&ciphertext, &key, &nonce).unwrap();
        assert!(decrypted.is_empty());
    }

    #[test]
    fn test_chacha_large_data() {
        let key = [0x42u8; 32];
        let plaintext = vec![0xAB; 65536];
        let (ciphertext, nonce) = chacha_encrypt(&plaintext, &key).unwrap();
        let decrypted = chacha_decrypt(&ciphertext, &key, &nonce).unwrap();
        assert_eq!(decrypted, plaintext);
    }
}
