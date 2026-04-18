mod controller;
mod service;
mod util;

use controller::login::{login, register};
use controller::health::ping;
use env_logger;
use env_logger::Env;
use rocket::Config;
use rocket::routes;
use service::services::{
    ConfigService, ConfigServiceTrait, DofService, DofServiceTrait, LoginService, LoginServiceTrait,
    MysqlService, MysqlServiceTrait,
};
use std::sync::Arc;

const LOG_LEVEL: &str = "debug";

#[rocket::main]
async fn main() -> Result<(), rocket::Error> {
    // 设置日志级别为 debug
    env_logger::Builder::from_env(Env::default().default_filter_or(LOG_LEVEL)).init();

    // 初始化 ConfigService
    let config_service: Arc<dyn ConfigServiceTrait> = Arc::new(ConfigService::new());

    // 初始化 MysqlService (依赖 ConfigService)
    let mysql_service: Arc<dyn MysqlServiceTrait> = Arc::new(MysqlService::new(config_service.clone()));

    // 初始化 LoginService (依赖 MysqlService 和 ConfigService)
    let login_service: Arc<dyn LoginServiceTrait> =
        Arc::new(LoginService::new(mysql_service.clone(), config_service.clone()));

    // 初始化 DofService (依赖 ConfigService)
    let dof_service: Arc<dyn DofServiceTrait> = Arc::new(DofService::new(config_service.clone()));

    // 配置 Rocket
    let config = Config {
        port: config_service.get_port(),
        address: "0.0.0.0".parse().unwrap(),
        ..Config::default()
    };

    let _rocket = rocket::build()
        .configure(config)
        // 将所有 service 注册到 Rocket State
        .manage(config_service)
        .manage(mysql_service)
        .manage(login_service)
        .manage(dof_service)
        .mount("/", routes![register, login, ping])
        .launch()
        .await?;
    Ok(())
}
