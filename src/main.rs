mod controller;
mod service;
mod util;

use controller::login::{login, register};
use env_logger;
use env_logger::Env;
use once_cell::sync::Lazy;
use rocket::Config;
use rocket::routes;
use service::config::ConfigService;
use service::config::get_config_service;

const LOG_LEVEL: &str = "debug";

const CONFIG_SERVICE: Lazy<&ConfigService> = Lazy::new(|| get_config_service());

#[rocket::main]
async fn main() -> Result<(), rocket::Error> {
    // 设置日志级别为 debug
    env_logger::Builder::from_env(Env::default().default_filter_or(LOG_LEVEL)).init();

    // 加载配置文件
    let config = Config {
        port: CONFIG_SERVICE.get_config().port,
        ..Config::default()
    };

    let _rocket = rocket::build()
        .configure(config)
        .mount("/", routes![register, login])
        .launch()
        .await?;
    Ok(())
}
