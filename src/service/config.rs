use crate::service::traits::ConfigServiceTrait;
use crate::util::aes::AesUtils;
use log::{error, info};
use openssl::pkey::Private;
use openssl::rsa::Rsa;
use serde::Deserialize;
use std::fs;
use std::process;

#[derive(Deserialize)]
pub struct Config {
    port: u16,
    aes_key: String,
    mysql: MysqlConfig,

    #[serde(skip)]
    rsa_private: Option<Rsa<Private>>,
}

impl Config {
    pub fn get_port(&self) -> u16 {
        self.port
    }

    pub fn get_mysql(&self) -> &MysqlConfig {
        &self.mysql
    }

    pub fn get_aes_key(&self) -> &str {
        &self.aes_key
    }

    pub fn get_rsa_private(&self) -> Option<&Rsa<Private>> {
        self.rsa_private.as_ref()
    }
}

#[derive(Deserialize)]
pub struct MysqlConfig {
    host: String,
    port: u16,
    user: String,
    password: String,
}

impl MysqlConfig {
    pub fn get_host(&self) -> &str {
        &self.host
    }

    pub fn get_port(&self) -> u16 {
        self.port
    }

    pub fn get_user(&self) -> &str {
        &self.user
    }

    pub fn get_password(&self) -> &str {
        &self.password
    }
}

pub struct ConfigService {
    config: Option<Config>,
}

impl ConfigService {
    pub fn new() -> Self {
        // 1. 加载配置
        let mut config = Self::load_config();

        // 2. 加载 RSA 私钥
        let rsa_private = Self::load_rsa_private_key();

        // 3. 更新配置
        config.rsa_private = Some(rsa_private);

        Self {
            config: Some(config),
        }
    }

    // 4. 拆分配置加载逻辑
    fn load_config() -> Config {
        let content_result = fs::read_to_string("Config.json");
        if let Err(e) = content_result {
            error!("配置加载失败: {}", e);
            process::exit(1);
        }

        let config_result = serde_json::from_str::<Config>(&content_result.unwrap());
        if let Err(e) = config_result {
            error!("配置解析失败: {}", e);
            process::exit(1);
        }
        info!("配置加载成功");

        // 测试login的aes_key和aes_iv
        let aes_key = config_result.as_ref().unwrap().get_aes_key();
        let aes_iv = AesUtils::generate_iv();
        if let Err(e) = AesUtils::test_aes_key_iv(aes_key, &hex::encode(aes_iv)) {
            error!("login AES Key 校验失败: {}", e);
            process::exit(1);
        }

        info!("login AES Key 校验成功");

        config_result.unwrap()
    }

    // 5. 拆分 RSA 私钥加载逻辑
    fn load_rsa_private_key() -> Rsa<Private> {
        let pem_result = fs::read_to_string("privatekey.pem");
        if let Err(e) = pem_result {
            error!("RSA私钥加载失败: {}", e);
            process::exit(1);
        }

        let private_result = Rsa::private_key_from_pem(pem_result.unwrap().as_bytes());
        if let Err(e) = private_result {
            error!("RSA私钥解析失败: {}", e);
            process::exit(1);
        }

        info!("RSA私钥加载成功");

        private_result.unwrap()
    }

    pub fn get_config(&self) -> &Config {
        self.config.as_ref().unwrap()
    }
}

impl ConfigServiceTrait for ConfigService {
    fn get_port(&self) -> u16 {
        self.get_config().port
    }

    fn get_mysql_host(&self) -> &str {
        &self.get_config().mysql.host
    }

    fn get_mysql_port(&self) -> u16 {
        self.get_config().mysql.port
    }

    fn get_mysql_user(&self) -> &str {
        &self.get_config().mysql.user
    }

    fn get_mysql_password(&self) -> &str {
        &self.get_config().mysql.password
    }

    fn get_aes_key(&self) -> &str {
        &self.get_config().aes_key
    }

    fn get_rsa_private(&self) -> Option<&Rsa<Private>> {
        self.get_config().rsa_private.as_ref()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::env;

    #[test]
    fn test_config_service_initialization() {
        // 设置测试环境变量
        unsafe {
            env::set_var("RUST_LOG", "info");
        }
        let _ = env_logger::try_init();

        // 创建 ConfigService 实例
        let config_service = ConfigService::new();
        let config = config_service.get_config();

        // 打印配置信息
        println!("\n=== Config Service Test ===");
        println!("Port: {}", config.get_port());
        println!("\nMySQL Config:");
        println!("  Host: {}", config.get_mysql().get_host());
        println!("  Port: {}", config.get_mysql().get_port());
        println!("  User: {}", config.get_mysql().get_user());
        println!("  Password: {}", config.get_mysql().get_password());
        println!("\nLogin Config:");
        println!("  AES Key: {}", config.get_aes_key());
        println!(
            "\nRSA Private Key: {}",
            if config.get_rsa_private().is_some() {
                "Loaded"
            } else {
                "Not loaded"
            }
        );
        println!("========================\n");
    }
}
