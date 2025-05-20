use crate::service::login::get_login_service;
use crate::util::response::Response;
use rocket::post;
use rocket::serde::Deserialize;
use rocket::serde::Serialize;
use rocket::serde::json::Json;
use serde_json::Value;

#[derive(Deserialize)]
#[serde(crate = "rocket::serde")]
pub struct LoginRequest {
    username: String,
    password: String,
}

#[derive(Serialize)]
#[serde(crate = "rocket::serde")]
pub struct LoginResponse {
    success: bool,
    message: String,
}

#[post("/register", data = "<request>")]
pub fn register(request: Json<LoginRequest>) -> Json<Response> {
    let login_service = get_login_service();
    let result = login_service.register(&request.username, &request.password);
    match result {
        Ok(username) => Response::success(Value::String(username)),
        Err(message) => Response::error(message),
    }
}
