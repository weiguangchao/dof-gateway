use rocket::get;
use rocket::serde::json::Json;

#[get("/")]
pub fn login() -> Json<&'static str> {
    Json("Hello, world!")
}
