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
        let pem_data_result = fs::read_to_string("privatekey.pem");
        if let Err(e) = pem_data_result {
            error!(
                "读取RSA私钥失败!!! 将privatekey.pem放到网关同级目录下 {}",
                e
            );
            process::exit(0);
        }

        let rsa_private = Rsa::private_key_from_pem(pem_data_result.unwrap().as_bytes());
        if let Err(e) = rsa_private {
            error!("privatekey.pem 解析RSA私钥失败: {}", e);
            process::exit(0);
        }

        info!("privatekey.pem 解析成功!!");

        config.rsa_private = Some(rsa_private.unwrap());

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
