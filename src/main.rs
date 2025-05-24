mod controller;
mod service;
mod util;

use controller::login::{login, register};
use env_logger;
use env_logger::Env;
use rocket::Config;
use rocket::routes;
use service::services::CONFIG_SERVICE;

const LOG_LEVEL: &str = "debug";

#[rocket::main]
async fn main() -> Result<(), rocket::Error> {
    // 设置日志级别为 debug
    env_logger::Builder::from_env(Env::default().default_filter_or(LOG_LEVEL)).init();

    // 加载配置文件
    let config = Config {
        port: CONFIG_SERVICE.get_config().get_port(),
        address: "0.0.0.0".parse().unwrap(),
        ..Config::default()
    };

    let _rocket = rocket::build()
        .configure(config)
        .mount("/", routes![register, login])
        .launch()
        .await?;
    Ok(())
}
