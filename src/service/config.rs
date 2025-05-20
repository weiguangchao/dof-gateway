use lazy_static::lazy_static;
use log::{error, info};
use serde::Deserialize;
use std::fs;
use std::process;

pub struct ConfigService {}

#[derive(Deserialize)]
struct Config {
    mysql: MysqlConfig,
    secret_key: String,
}

#[derive(Deserialize)]
struct MysqlConfig {
    host: String,
    port: u16,
    user: String,
    password: String,
}

impl ConfigService {
    fn new() -> Self {
        Self {}
    }

    pub fn init_config(&self) {
        // 读取当前路径下的 JSON 文件
        let read_result = fs::read_to_string("config.json");
        if read_result.is_err() {
            error!("读取配置文件失败 config.json");
            process::exit(1);
        }
        let content = read_result.unwrap();

        // 反序列化为结构体
        let config: Config = serde_json::from_str(&content).unwrap();
        info!("配置文件读取成功: {:?}", config.secret_key);
    }
}

lazy_static! {
    static ref config_service: ConfigService = ConfigService::new();
}

pub fn get_config_service() -> &'static ConfigService {
    &config_service
}
