use aes::cipher::{BlockDecrypt, BlockEncrypt, KeyInit};
use aes::{Aes256, Block};
use getrandom::getrandom;
use hex;
use std::error::Error;

pub struct AesUtils;

impl AesUtils {
    /// 生成随机AES密钥 (32 bytes)
    pub fn generate_key() -> [u8; 32] {
        let mut key = [0u8; 32];
        getrandom(&mut key).unwrap();
        key
    }

    pub fn generate_key_hex() -> String {
        let key = Self::generate_key();
        hex::encode(key)
    }

    /// 生成随机IV (16 bytes)
    pub fn generate_iv() -> [u8; 16] {
        let mut iv = [0u8; 16];
        getrandom(&mut iv).unwrap();
        iv
    }

    pub fn generate_iv_hex() -> String {
        let iv = Self::generate_iv();
        hex::encode(iv)
    }

    /// PKCS7填充
    fn pkcs7_pad(data: &[u8]) -> Vec<u8> {
        let block_size = 16;
        let padding_len = block_size - (data.len() % block_size);
        let mut padded = data.to_vec();
        padded.extend(std::iter::repeat(padding_len as u8).take(padding_len));
        padded
    }

    /// PKCS7去填充
    fn pkcs7_unpad(data: &[u8]) -> Result<Vec<u8>, Box<dyn Error>> {
        if data.is_empty() {
            return Err("Empty data cannot be unpadded".into());
        }
        
        let padding_len = data[data.len() - 1] as usize;
        if padding_len == 0 || padding_len > 16 {
            return Err("Invalid padding".into());
        }
        
        if data.len() < padding_len {
            return Err("Data too short for padding".into());
        }
        
        // 验证所有填充字节都正确
        for i in (data.len() - padding_len)..data.len() {
            if data[i] != padding_len as u8 {
                return Err("Invalid padding bytes".into());
            }
        }
        
        Ok(data[..data.len() - padding_len].to_vec())
    }

    /// AES-256-CBC 加密
    pub fn encrypt(data: &[u8], key: &[u8; 32], iv: &[u8; 16]) -> Result<Vec<u8>, Box<dyn Error>> {
        // 使用PKCS7填充数据
        let padded_data = Self::pkcs7_pad(data);
        let mut encrypted = Vec::new();
        let mut current_iv = iv.to_vec();

        // 分块处理数据
        for chunk in padded_data.chunks(16) {
            let mut block = [0u8; 16];
            block.copy_from_slice(chunk);

            // XOR with IV
            for i in 0..16 {
                block[i] ^= current_iv[i];
            }

            // AES 加密
            let mut aes_block = Block::from(block);
            let cipher = Aes256::new_from_slice(key).map_err(|e| format!("Invalid key: {}", e))?;
            cipher.encrypt_block(&mut aes_block);

            encrypted.extend_from_slice(aes_block.as_slice());
            current_iv = aes_block.as_slice().to_vec();
        }

        Ok(encrypted)
    }

    /// AES-256-CBC 解密
    pub fn decrypt(
        encrypted_data: &[u8],
        key: &[u8; 32],
        iv: &[u8; 16],
    ) -> Result<Vec<u8>, Box<dyn Error>> {
        let mut decrypted = Vec::new();
        let mut current_iv = iv.to_vec();

        // 分块处理数据
        for chunk in encrypted_data.chunks(16) {
            if chunk.len() != 16 {
                return Err("Invalid encrypted data length".into());
            }

            let mut block = [0u8; 16];
            block.copy_from_slice(chunk);

            // AES 解密
            let mut aes_block = Block::from(block);
            let cipher = Aes256::new_from_slice(key).map_err(|e| format!("Invalid key: {}", e))?;
            cipher.decrypt_block(&mut aes_block);

            // XOR with IV
            for i in 0..16 {
                aes_block[i] ^= current_iv[i];
            }

            decrypted.extend_from_slice(aes_block.as_slice());
            current_iv = chunk.to_vec();
        }

        // 移除PKCS7填充
        Self::pkcs7_unpad(&decrypted)
    }

    /// AES-256-CBC 加密 (使用16进制字符串形式的key、iv和data)
    pub fn encrypt_hex(
        data_hex: &str,
        key_hex: &str,
        iv_hex: &str,
    ) -> Result<String, Box<dyn Error>> {
        let data = hex::decode(data_hex)?;
        let key = hex::decode(key_hex)?;
        let iv = hex::decode(iv_hex)?;

        let key_array: [u8; 32] = key.try_into().map_err(|_| "Invalid key length")?;
        let iv_array: [u8; 16] = iv.try_into().map_err(|_| "Invalid IV length")?;

        let encrypted = Self::encrypt(&data, &key_array, &iv_array)?;
        Ok(hex::encode(encrypted))
    }

    /// AES-256-CBC 解密 (使用16进制字符串形式的key、iv和data)
    pub fn decrypt_hex(
        encrypted_data_hex: &str,
        key_hex: &str,
        iv_hex: &str,
    ) -> Result<String, Box<dyn Error>> {
        let encrypted_data = hex::decode(encrypted_data_hex)?;
        let key = hex::decode(key_hex)?;
        let iv = hex::decode(iv_hex)?;

        let key_array: [u8; 32] = key.try_into().map_err(|_| "Invalid key length")?;
        let iv_array: [u8; 16] = iv.try_into().map_err(|_| "Invalid IV length")?;

        let decrypted = Self::decrypt(&encrypted_data, &key_array, &iv_array)?;
        Ok(hex::encode(decrypted))
    }

    /// 测试AES key和IV是否有效
    pub fn test_aes_key_iv(key_hex: &str, iv_hex: &str) -> Result<(), Box<dyn Error>> {
        let data_hex = "48656c6c6f2c20576f726c6421"; // "Hello, World!" in hex
        let encrypted = Self::encrypt_hex(data_hex, key_hex, iv_hex)?;
        let decrypted = Self::decrypt_hex(&encrypted, key_hex, iv_hex)?;
        assert_eq!(
            data_hex, decrypted,
            "Decrypted data should match original data"
        );
        Ok(())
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

    #[test]
    fn test_aes_encryption_decryption_hex() {
        let key_hex = "0e1a0dfd7c7d406cc3db4ca41017c46172cb94378962904a5039339c3fe5aade";
        let iv_hex = "d1cc3130c1c8111d9383cfd932b702d7";
        let data_hex = "48656c6c6f2c20576f726c6421"; // "Hello, World!" in hex

        // 测试16进制字符串形式的加密解密
        let encrypted = AesUtils::encrypt_hex(data_hex, key_hex, iv_hex).unwrap();
        let decrypted = AesUtils::decrypt_hex(&encrypted, key_hex, iv_hex).unwrap();
        assert_eq!(data_hex, decrypted);
    }

    #[test]
    fn test_aes_key_iv_validation() {
        let key_hex = "0e1a0dfd7c7d406cc3db4ca41017c46172cb94378962904a5039339c3fe5aade";
        let iv_hex = "d1cc3130c1c8111d9383cfd932b702d7";
        AesUtils::test_aes_key_iv(key_hex, iv_hex).unwrap();
    }
}
