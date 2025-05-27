use crate::service::services::CONFIG_SERVICE;
use hex;
use once_cell::sync::Lazy;

static AES_KEY: Lazy<[u8; 32]> = Lazy::new(|| {
    let aes_key = CONFIG_SERVICE.get_config().get_aes_key();
    let aes_key_bytes = hex::decode(aes_key).unwrap().try_into().unwrap();
    aes_key_bytes
});

pub struct AuthService {}

impl AuthService {
    pub fn new() -> Self {
        Self {}
    }

    pub fn check_auth(&self, data: &[u8], hash: &str) -> bool {
        let mut combined_data = data.to_vec();
        combined_data.extend_from_slice(&*AES_KEY);
        let compute_hash = md5::compute(&combined_data);

        let hash_bytes = hex::decode(hash).unwrap();
        compute_hash.to_vec() == hash_bytes
    }
}
