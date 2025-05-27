use crate::service::services::AUTH_SERVICE;
use crate::service::services::CONFIG_SERVICE;
use crate::service::services::DOF_SERVICE;
use crate::service::services::LOGIN_SERVICE;
use crate::util::aes::AesUtils;
use crate::util::response::Response;
use log::info;
use log::warn;
use once_cell::sync::Lazy;
use rocket::post;
use rocket::serde::Deserialize;
use rocket::serde::json::Json;
use serde_json::json;
use std::time::{SystemTime, UNIX_EPOCH};
use validator::Validate;

static AES_KEY: Lazy<[u8; 32]> = Lazy::new(|| {
    let aes_key = CONFIG_SERVICE.get_config().get_aes_key();
    let aes_key_bytes = hex::decode(aes_key).unwrap().try_into().unwrap();
    aes_key_bytes
});

#[derive(Deserialize, Validate, Debug)]
#[serde(crate = "rocket::serde")]
pub struct UserRegister {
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

#[derive(Deserialize, Validate)]
#[serde(crate = "rocket::serde")]
pub struct UserLogin {
    #[validate(length(min = 6, max = 12))]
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

    // 获取当前时间戳
    let current_timestamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    // 检查时间戳是否在5分钟内
    if (current_timestamp - request.timestamp).abs() > 300 {
        return Response::error("请求已过期!".to_string());
    }

    let username = request.username.as_bytes();
    let password = request.password.as_bytes();
    let timestamp_str = request.timestamp.to_string();
    let timestamp = timestamp_str.as_bytes();
    let nonce = request.nonce.as_bytes();
    let data = [username, password, timestamp, nonce].concat();

    let auth_result = AUTH_SERVICE.check_auth(&data, &request.hash);
    if !auth_result {
        warn!("认证失败: {:?}", request);
        return Response::error("认证失败".to_string());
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
    let login_key_result = DOF_SERVICE.generate_login_key(login_result.uid);
    if let Err(e) = login_key_result {
        return Response::error(e.message);
    }

    // 生成rand AES密钥
    let rand_key = AesUtils::generate_key();
    let rand_iv = AesUtils::generate_iv();
    // 用AES密钥和IV加密login_key_result
    let encrypt_content_result =
        AesUtils::encrypt(&login_key_result.unwrap().as_bytes(), &rand_key, &rand_iv);
    if let Err(e) = encrypt_content_result {
        warn!("加密login_key失败: {}", e);
        return Response::error("登录失败".to_string());
    }

    // 使用login AEC Key/Iv加密
    // 将rand_key和rand_iv拼接到一起
    let combined_key = [&rand_key[..], &rand_iv[..]].concat();
    let aes_iv = AesUtils::generate_iv();
    let encrypt_combined_key = AesUtils::encrypt(&combined_key, &AES_KEY, &aes_iv);
    if let Err(e) = encrypt_combined_key {
        warn!("加密rand_key rand_iv失败: {}", e);
        return Response::error("登录失败".to_string());
    }

    info!("用户登录成功: {}", login_result.username);

    Response::success(json!({
       "login_key": hex::encode(encrypt_content_result.unwrap()),
       "rand_key": hex::encode(encrypt_combined_key.unwrap()),
       "iv": hex::encode(aes_iv)
    }))
}
