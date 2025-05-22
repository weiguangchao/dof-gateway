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
        // 1. 使用 ? 操作符和自定义错误类型处理错误
        let mut config = Self::load_config().unwrap_or_else(|e| {
            error!("配置加载失败: {}", e);
            process::exit(1);
        });

        // 2. 加载 RSA 私钥
        let rsa_private = Self::load_rsa_private_key().unwrap_or_else(|e| {
            error!("RSA私钥加载失败: {}", e);
            process::exit(1);
        });

        // 3. 更新配置
        config.rsa_private = Some(rsa_private);

        Self {
            config: Some(config),
        }
    }

    // 4. 拆分配置加载逻辑
    fn load_config() -> Result<Config, String> {
        let content = fs::read_to_string("Config.json")
            .map_err(|e| format!("读取配置文件Config.json失败: {}", e))?;

        let config = serde_json::from_str(&content)
            .map_err(|e| format!("解析配置文件Config.json失败: {}", e))?;
        info!("配置加载成功");

        Ok(config)
    }

    // 5. 拆分 RSA 私钥加载逻辑
    fn load_rsa_private_key() -> Result<Rsa<Private>, String> {
        let pem_data = fs::read_to_string("privatekey.pem")
            .map_err(|e| format!("读取RSA私钥privatekey.pem失败: {}", e))?;
        let rsa_private = Rsa::private_key_from_pem(pem_data.as_bytes())
            .map_err(|e| format!("解析RSA私钥privatekey.pem失败: {}", e))?;
        info!("RSA私钥加载成功");

        Ok(rsa_private)
    }

    pub fn get_config(&self) -> &Config {
        self.config.as_ref().unwrap()
    }
}

pub fn get_config_service() -> &'static ConfigService {
    static INSTANCE: OnceCell<ConfigService> = OnceCell::new();
    INSTANCE.get_or_init(|| ConfigService::new())
}
