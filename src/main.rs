mod controller;
mod service;
mod util;

use controller::login::{login, register};
use env_logger;
use rocket::Config;
use rocket::routes;
use service::config::get_config_service;

#[rocket::main]
async fn main() -> Result<(), rocket::Error> {
    // 初始化日志
    env_logger::init();

    // 加载配置文件
    let config_service = get_config_service();
    let config = Config {
        port: config_service.get_config().port,
        ..Config::default()
    };

    let _rocket = rocket::build()
        .configure(config)
        .mount("/", routes![register, login])
        .launch()
        .await?;
    Ok(())
}
