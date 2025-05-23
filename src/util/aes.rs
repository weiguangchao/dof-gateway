use openssl::rand::rand_bytes;
use openssl::symm::{Cipher, decrypt as symm_decrypt, encrypt as symm_encrypt};
use std::error::Error;

pub struct AesUtils;

impl AesUtils {
    /// 生成随机AES密钥 (32 bytes)
    pub fn generate_key() -> [u8; 32] {
        let mut key = [0u8; 32];
        rand_bytes(&mut key).unwrap();
        key
    }

    /// 生成随机IV (16 bytes)
    pub fn generate_iv() -> [u8; 16] {
        let mut iv = [0u8; 16];
        rand_bytes(&mut iv).unwrap();
        iv
    }

    /// AES-256-CBC 加密
    pub fn encrypt(data: &[u8], key: &[u8; 32], iv: &[u8; 16]) -> Result<Vec<u8>, Box<dyn Error>> {
        let cipher = Cipher::aes_256_cbc();
        let encrypted = symm_encrypt(cipher, key, Some(iv), data)?;
        Ok(encrypted)
    }

    /// AES-256-CBC 解密
    pub fn decrypt(
        encrypted_data: &[u8],
        key: &[u8; 32],
        iv: &[u8; 16],
    ) -> Result<Vec<u8>, Box<dyn Error>> {
        let cipher = Cipher::aes_256_cbc();
        let decrypted = symm_decrypt(cipher, key, Some(iv), encrypted_data)?;
        Ok(decrypted)
    }

    pub fn test_aes_key_iv(key: &[u8; 32], iv: &[u8; 16]) {
        let original_data = b"Hello, World!";
        // 测试基本加密解密
        let encrypted = AesUtils::encrypt(original_data, key, iv).unwrap();
        let decrypted = AesUtils::decrypt(&encrypted, key, iv).unwrap();
        assert_eq!(
            original_data,
            decrypted.as_slice(),
            "Decrypted data should match original data"
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_aes_encryption_decryption() {
        let key = AesUtils::generate_key(); // 使用随机生成的密钥
        let original_data = b"Hello, World!";

        // 测试基本加密解密
        let iv = AesUtils::generate_iv();
        let encrypted = AesUtils::encrypt(original_data, &key, &iv).unwrap();
        let decrypted = AesUtils::decrypt(&encrypted, &key, &iv).unwrap();
        assert_eq!(original_data, decrypted.as_slice());
    }
}
