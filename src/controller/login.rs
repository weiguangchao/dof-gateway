use crate::service::login::get_login_service;
use crate::util::response::Response;
use rocket::post;
use rocket::serde::Deserialize;
use rocket::serde::json::Json;
use serde_json::json;

#[derive(Deserialize)]
#[serde(crate = "rocket::serde")]
pub struct LoginRequest {
    username: String,
    password: String,
}

#[post("/register", data = "<request>")]
pub fn register(request: Json<LoginRequest>) -> Json<Response> {
    let login_service = get_login_service();
    let result = login_service.register(&request.username, &request.password);
    match result {
        Ok(username) => Response::success(json!({ "username": username })),
        Err(message) => Response::error(message),
    }
}
