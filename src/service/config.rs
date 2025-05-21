use hex;
use log::{error, info};
use once_cell::sync::OnceCell;
use serde::Deserialize;
use std::fs;
use std::process;

#[derive(Deserialize)]
pub struct Config {
    pub port: u16,
    pub mysql: MysqlConfig,
    pub secret_key: String,
    pub private_key_hex: Option<String>,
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
        // 读取当前路径下的 JSON 文件
        let read_result = fs::read_to_string("Config.json");
        if let Err(e) = read_result {
            error!("读取配置文件失败!!! 将Config.json放到网关同级目录下 {}", e);
            process::exit(0);
        }

        let content = read_result.unwrap();

        // 反序列化为结构体
        let from_result = serde_json::from_str(&content);
        if let Err(e) = from_result {
            error!(
                "加载配置文件失败!!! Config.json内容有问题请检查json格式  {}",
                e
            );
            process::exit(0);
        }

        let mut config: Config = from_result.unwrap();
        info!("配置文件读取成功: {:?}", config.secret_key);

        // 加载RSA私钥
        let private_key_result = fs::read_to_string("privatekey.pem");
        if let Err(e) = private_key_result {
            error!(
                "读取RSA私钥失败!!! 将privatekey.pem放到网关同级目录下 {}",
                e
            );
            process::exit(0);
        }

        let private_key_str = private_key_result.unwrap();
        // 将私钥转换为hex
        let private_key_hex = hex::encode(private_key_str.as_bytes());
        config.private_key_hex = Some(private_key_hex);
        info!("RSA私钥读取成功: {:?}", config.private_key_hex);

        Self {
            config: Some(config),
        }
    }

    pub fn get_config(&self) -> &Config {
        self.config.as_ref().unwrap()
    }
}

pub fn get_config_service() -> &'static ConfigService {
    static INSTANCE: OnceCell<ConfigService> = OnceCell::new();
    INSTANCE.get_or_init(|| ConfigService::new())
}
