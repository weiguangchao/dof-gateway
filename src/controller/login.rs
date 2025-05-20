use crate::service::config::get_config_service;
use crate::service::login::get_login_service;
use crate::util::response::Response;
use log::info;
use rocket::post;
use rocket::serde::Deserialize;
use rocket::serde::json::Json;
use serde_json::json;
use validator::Validate;

#[derive(Deserialize, Validate)]
#[serde(crate = "rocket::serde")]
pub struct UserRegister {
    #[validate(length(min = 6, max = 10))]
    username: String,
    #[validate(length(min = 8, max = 16))]
    password: String,
}

#[derive(Deserialize, Validate)]
#[serde(crate = "rocket::serde")]
pub struct UserLogin {
    #[validate(length(min = 6, max = 10))]
    username: String,
    #[validate(length(min = 8, max = 16))]
    password: String,
}

#[post("/register", data = "<request>", format = "json")]
pub fn register(request: Json<UserRegister>) -> Json<Response> {
    let request_result = request.validate();
    if let Err(e) = request_result {
        return Response::error(e.to_string());
    }

    let login_service = get_login_service();
    let result = login_service.register(&request.username, &request.password);
    match result {
        Ok(username) => Response::success(json!({ "username": username })),
        Err(message) => Response::error(message),
    }
}

#[post("/login", data = "<request>", format = "json")]
pub fn login(request: Json<UserLogin>) -> Json<Response> {
    let request_result = request.validate();
    if let Err(e) = request_result {
        return Response::error(e.to_string());
    }

    let login_service = get_login_service();
    let result = login_service.login(&request.username, &request.password);
    match result {
        Ok(username) => {
            let config_service = get_config_service();
            let config = config_service.get_config();
            let secret_key = config.secret_key.clone();

            info!("用户登录成功: {}", username);
            Response::success(json!({ "secret_key": secret_key }))
        }
        Err(message) => Response::error(message),
    }
}
