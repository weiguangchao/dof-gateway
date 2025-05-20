mod controller;
mod service;
mod util;

use controller::login;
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
    config_service.init_config();

    let config = Config {
        port: 8000,
        ..Config::default()
    };

    let _rocket = rocket::build()
        .configure(config)
        .mount("/", routes![login::register])
        .launch()
        .await?;
    Ok(())
}
