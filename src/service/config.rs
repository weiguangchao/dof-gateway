use log::{error, info};
use once_cell::sync::OnceCell;
use openssl::pkey::Private;
use openssl::rsa::Rsa;
use serde::Deserialize;
use std::fs;
use std::process;

#[derive(Deserialize)]
pub struct Config {
    pub port: u16,
    pub mysql: MysqlConfig,
    pub secret_key: String,

    #[serde(skip)]
    pub rsa_private: Option<Rsa<Private>>,
}

#[derive(Deserialize)]
pub struct MysqlConfig {
    pub host: String,
    pub port: u16,
    pub user: String,
    pub password: String,
}

pub struct ConfigService {
    config: Option<Config>,
}

impl ConfigService {
    fn new() -> Self {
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
        let config_result = serde_json::from_str(&content_result.unwrap());
        if let Err(e) = config_result {
            error!("配置解析失败: {}", e);
            process::exit(1);
        }
        info!("配置加载成功");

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

pub fn get_config_service() -> &'static ConfigService {
    static INSTANCE: OnceCell<ConfigService> = OnceCell::new();
    INSTANCE.get_or_init(|| ConfigService::new())
}
