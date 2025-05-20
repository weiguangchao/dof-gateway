mod controller;
mod service;
mod util;

use controller::login;
use rocket::Config;
use rocket::routes;

#[rocket::main]
async fn main() -> Result<(), rocket::Error> {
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
