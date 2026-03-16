use crate::service::services::{DofServiceTrait, LoginServiceTrait};
use crate::util::response::Response;
use log::info;
use rocket::post;
use rocket::serde::Deserialize;
use rocket::serde::json::Json;
use rocket::State;
use serde_json::json;
use std::collections::HashMap;
use std::sync::Arc;
use validator::Validate;

#[derive(Deserialize, Validate, Debug)]
#[serde(crate = "rocket::serde")]
pub struct UserLogin {
    #[validate(length(min = 6, max = 12))]
    username: String,

    #[validate(length(min = 8, max = 16))]
    password: String,

    ////////////////////////////////////////////////////
    #[validate(range(min = 0))]
    timestamp: i64,

    #[validate(length(equal = 6))]
    nonce: String,

    #[validate(length(equal = 32))]
    hash: String,
    ////////////////////////////////////////////////////
}

#[post("/register", data = "<request>", format = "json")]
pub fn register(
    request: Json<UserLogin>,
    login_service: &State<Arc<dyn LoginServiceTrait>>,
) -> Json<Response> {
    let request_result = request.validate();
    if let Err(e) = request_result {
        return Response::error(e.to_string());
    }

    let mut params = HashMap::new();
    params.insert("username", request.username.clone());
    params.insert("password", request.password.clone());
    params.insert("timestamp", request.timestamp.to_string());
    params.insert("nonce", request.nonce.clone());
    params.insert("hash", request.hash.clone());

    if let Err(e) = login_service.check_auth_params(&params) {
        return Response::error(e.message);
    }

    let result = login_service.register(&request.username, &request.password);
    if let Err(e) = result {
        return Response::error(e.message);
    }

    let username = result.unwrap();
    Response::success(json!({ "username": username }))
}

#[post("/login", data = "<request>", format = "json")]
pub fn login(
    request: Json<UserLogin>,
    login_service: &State<Arc<dyn LoginServiceTrait>>,
    dof_service: &State<Arc<dyn DofServiceTrait>>,
) -> Json<Response> {
    let request_result = request.validate();
    if let Err(e) = request_result {
        return Response::error(e.to_string());
    }

    let mut params = HashMap::new();
    params.insert("username", request.username.clone());
    params.insert("password", request.password.clone());
    params.insert("timestamp", request.timestamp.to_string());
    params.insert("nonce", request.nonce.clone());
    params.insert("hash", request.hash.clone());

    if let Err(e) = login_service.check_auth_params(&params) {
        return Response::error(e.message);
    }

    let result = login_service.login(&request.username, &request.password);
    if let Err(e) = result {
        return Response::error(e.message);
    }

    let login_result = result.unwrap();
    let login_key_result = dof_service.generate_login_key(login_result.uid);
    if let Err(e) = login_key_result {
        return Response::error(e.message);
    }

    // 调用服务层统一生成加密参数
    let (login_key, combined_key, iv) =
        match login_service.generate_login_params(&login_key_result.unwrap()) {
            Ok(res) => res,
            Err(e) => return Response::error(e.message),
        };

    info!("用户登录成功: {}", login_result.username);

    Response::success(json!({
       "login_key": login_key,
       "combined_key": combined_key,
       "iv": iv
    }))
}
