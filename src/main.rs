mod controller;
mod service;
mod util;

use controller::login;
use env_logger;
use rocket::Config;
use rocket::routes;

#[rocket::main]
async fn main() -> Result<(), rocket::Error> {
    env_logger::init();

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
