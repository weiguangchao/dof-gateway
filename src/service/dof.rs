use crate::service::traits::{ConfigServiceTrait, DofServiceTrait};
use crate::util::error::IError;
use base64::{Engine as _, prelude::BASE64_STANDARD};
use hex;
use log::warn;
use log::{debug, info};
use openssl::rsa::Padding;
use openssl::rsa::Rsa;
use std::sync::Arc;

const ORIGINAL_DATA_TEMPLATE: &str = "0001FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF{UID}010101010101010101010101010101010101010101010101010101010101010155914510010403030101";

pub struct DofService {
    rsa_private: Rsa<openssl::pkey::Private>,
}

impl DofService {
    pub fn new(config: Arc<dyn ConfigServiceTrait>) -> Self {
        let rsa_private = config
            .get_rsa_private()
            .expect("RSA private key not loaded")
            .clone();
        Self { rsa_private }
    }
}

impl DofServiceTrait for DofService {
    fn generate_login_key(&self, uid: i32) -> Result<String, IError> {
        debug!("uid: {}", uid);

        let uid_hex = format!("{:010X}", uid);
        debug!("uid_hex: {}", uid_hex);

        let original_data_hex = ORIGINAL_DATA_TEMPLATE.replace("{UID}", &uid_hex);
        debug!("original_data_hex: {}", original_data_hex);

        let hex_bytes = hex::decode(&original_data_hex).unwrap();
        let mut buf = vec![0u8; self.rsa_private.size() as usize];

        let len = self
            .rsa_private
            .private_decrypt(&hex_bytes, &mut buf, Padding::NONE)
            .map_err(|e| {
                warn!("Decryption failed: {}", e);
                IError::new(format!("登录失败!"))
            })?;
        let arg = BASE64_STANDARD.encode(&buf[..len]);
        info!("arg: {}", arg);

        Ok(arg)
    }
}
