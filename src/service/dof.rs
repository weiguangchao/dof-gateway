use crate::service::services::CONFIG_SERVICE;
use crate::util::error::IError;
use base64::{Engine as _, prelude::BASE64_STANDARD};
use hex;
use log::warn;
use log::{debug, info};
use once_cell::sync::Lazy;
use rsa::{Pkcs1v15Encrypt, RsaPrivateKey};

const ORIGINAL_DATA_TEMPLATE: &str = "0001FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF{UID}010101010101010101010101010101010101010101010101010101010101010155914510010403030101";

static RSA_PRIVATE: Lazy<RsaPrivateKey> = Lazy::new(|| {
    CONFIG_SERVICE
        .get_config()
        .get_rsa_private()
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

        let hex_bytes = hex::decode(&original_data_hex).unwrap();

        // 使用纯 Rust RSA 实现
        let decrypted = RSA_PRIVATE
            .decrypt(Pkcs1v15Encrypt, &hex_bytes)
            .map_err(|e| {
                warn!("Decryption failed: {}", e);
                IError::new(format!("登录失败!"))
            })?;

        let arg = BASE64_STANDARD.encode(&decrypted);
        info!("arg: {}", arg);

        Ok(arg)
    }
}
