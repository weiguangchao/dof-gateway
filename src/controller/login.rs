use crate::service::config::ConfigService;
use crate::service::config::get_config_service;
use crate::service::dof::DofService;
use crate::service::dof::get_dof_service;
use crate::service::login::LoginService;
use crate::service::login::get_login_service;
use crate::util::response::Response;
use log::info;
use once_cell::sync::Lazy;
use rocket::post;
use rocket::serde::Deserialize;
use rocket::serde::json::Json;
use serde_json::json;
use validator::Validate;

static LOGIN_SERVICE: Lazy<&LoginService> = Lazy::new(|| get_login_service());
static DOF_SERVICE: Lazy<&DofService> = Lazy::new(|| get_dof_service());
static CONFIG_SERVICE: Lazy<&ConfigService> = Lazy::new(|| get_config_service());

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

    let result = LOGIN_SERVICE.register(&request.username, &request.password);
    if let Err(e) = result {
        return Response::error(e.message);
    }

    let username = result.unwrap();
    Response::success(json!({ "username": username }))
}

#[post("/login", data = "<request>", format = "json")]
pub fn login(request: Json<UserLogin>) -> Json<Response> {
    let request_result = request.validate();
    if let Err(e) = request_result {
        return Response::error(e.to_string());
    }

    let result = LOGIN_SERVICE.login(&request.username, &request.password);
    if let Err(e) = result {
        return Response::error(e.message);
    }

    let login_result = result.unwrap();

    let secret_key = CONFIG_SERVICE.get_config().secret_key.clone();

    let login_key_result = DOF_SERVICE.generate_login_key(login_result.uid);
    if let Err(e) = login_key_result {
        return Response::error(e.message);
    }

    info!("用户登录成功: {}", login_result.username);
    Response::success(json!({ "secret_key": secret_key, "login_key": login_key_result.unwrap() }))
}
