use crate::service::config::ConfigService;
use crate::service::config::get_config_service;
use base64::{Engine as _, engine::general_purpose::STANDARD};
use log::{debug, info};
use num_bigint::BigUint;
use once_cell::sync::Lazy;
use once_cell::sync::OnceCell;

const MODULUS_HEX: &'static str = "C001CEB8CE924A1E327AFD1C0AED13C76C0D082191D84E486E7345915AC9437647B4ADAC6DB2A19B77D5F3BEB9CF0C956EF5F5F027A19FEF599E0EDBEFCF397EE61D6B2C956DC86DDB34A08CFD44DF6FBCE376F1D26BA4DF26E714E0085EFF1658756472A40011FDABDD9BA83D8BFA87D373A55618F7313E1CD641E5857058353AB9BC46CFE6D2B019A356B68DE4ED6F07408AA279120E75CB33993B404FB09ADC03924F309EAB3B25066166DBB74A33AD2127FE8A55B8210E5B905CED1AF8F5F105726C7FFE8F50E36866969DD814ABC9590C032EE435EF21047B0101896F3197B7E27385628102D7A0855BE609065D14F40974762C9410318FB0D491A2085B";
const ENCRYPTED_DATA_HEX_TEMPLATE: &'static str = "0001FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF{UID}010101010101010101010101010101010101010101010101010101010101010155914510010403030101";

static CONFIG_SERVICE: Lazy<&ConfigService> = Lazy::new(|| get_config_service());

pub struct DofService {}

impl DofService {
    pub fn new() -> Self {
        Self {}
    }

    pub fn generate_login_key(&self, uid: i32) -> String {
        debug!("生成登录key: {}", uid);
        let uid_hex = format!("{:010X}", uid);
        debug!("uid_hex: {}", uid_hex);

        let encrypted_data_hex = ENCRYPTED_DATA_HEX_TEMPLATE.replace("{UID}", &uid_hex);
        let private_key_hex = CONFIG_SERVICE.get_config().private_key_hex.clone().unwrap();
        let decrypted_bytes =
            self.decrypt_with_modulus_exponent(&encrypted_data_hex, MODULUS_HEX, &private_key_hex);
        let args = STANDARD.encode(decrypted_bytes);
        info!("登录key: {}", args);

        args
    }

    fn decrypt_with_modulus_exponent(
        &self,
        encrypted_hex: &str,
        modulus_hex: &str,
        private_exponent_hex: &str,
    ) -> Vec<u8> {
        let n = BigUint::parse_bytes(modulus_hex.as_bytes(), 16).unwrap();
        let d = BigUint::parse_bytes(private_exponent_hex.as_bytes(), 16).unwrap();
        let encrypted_data = BigUint::parse_bytes(encrypted_hex.as_bytes(), 16).unwrap();
        let decrypted = encrypted_data.modpow(&d, &n);
        decrypted.to_bytes_le()
    }
}

pub fn get_dof_service() -> &'static DofService {
    static INSTANCE: OnceCell<DofService> = OnceCell::new();
    INSTANCE.get_or_init(|| DofService::new())
}
