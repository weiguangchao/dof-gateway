use crate::service::config::get_config_service;
use crate::util::error::IError;
use base64::{Engine as _, prelude::BASE64_STANDARD};
use log::warn;
use log::{debug, info};
use once_cell::sync::Lazy;
use once_cell::sync::OnceCell;
use openssl::pkey::Private;
use openssl::rsa::Padding;
use openssl::rsa::Rsa;

const ORIGINAL_DATA_TEMPLATE: &str = "0001FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF{UID}010101010101010101010101010101010101010101010101010101010101010155914510010403030101";

static RSA_PRIVATE: Lazy<Rsa<Private>> = Lazy::new(|| {
    get_config_service()
        .get_config()
        .rsa_private
        .as_ref()
        .unwrap()
        .clone()
});

pub struct DofService {}

impl DofService {
    pub fn new() -> Self {
        Self {}
    }

    pub fn generate_login_key(&self, uid: i32) -> Result<String, IError> {
        debug!("uid: {}", uid);

        let uid_hex = format!("{:010X}", uid);
        debug!("uid_hex: {}", uid_hex);

        let original_data_hex = ORIGINAL_DATA_TEMPLATE.replace("{UID}", &uid_hex);
        debug!("original_data_hex: {}", original_data_hex);

        let hex_bytes = self.hex_string_to_bytes(&original_data_hex);
        let mut buf = vec![0u8; RSA_PRIVATE.size() as usize];

        let len = RSA_PRIVATE
            .private_decrypt(&hex_bytes, &mut buf, Padding::NONE)
            .map_err(|e| {
                warn!("Decryption failed: {}", e);
                IError::new(format!("登录失败!"))
            })?;
        let args = BASE64_STANDARD.encode(&buf[..len]);
        info!("args: {}", args);

        Ok(args)
    }

    fn hex_string_to_bytes(&self, hex: &str) -> Vec<u8> {
        // 1. 使用迭代器链式处理，避免中间字符串分配
        let clean_hex: String = hex.chars().filter(|c| !c.is_whitespace()).collect();

        // 2. 使用 match 替代 if-else，更符合 Rust 风格
        let padded_hex = match clean_hex.len() % 2 {
            0 => clean_hex,
            _ => format!("{}0", clean_hex),
        };

        // 3. 直接返回解码结果
        padded_hex
            .as_bytes()
            .chunks(2)
            .map(|chunk| {
                let s = std::str::from_utf8(chunk).unwrap();
                u8::from_str_radix(s, 16).unwrap()
            })
            .collect()
    }
}

pub fn get_dof_service() -> &'static DofService {
    static INSTANCE: OnceCell<DofService> = OnceCell::new();
    INSTANCE.get_or_init(|| DofService::new())
}
