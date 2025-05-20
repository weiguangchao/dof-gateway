use rocket::serde::{Serialize, json::Json};
use serde_json::Value;

#[derive(Serialize)]
#[serde(crate = "rocket::serde")]
pub struct Response {
    pub code: i32,
    pub msg: String,
    pub data: Option<Value>,
}

impl Response {
    pub fn new(code: i32, msg: String, data: Option<Value>) -> Self {
        Self { code, msg, data }
    }

    pub fn success(data: Value) -> Json<Self> {
        Json(Self::new(200, "success".to_string(), Some(data)))
    }

    pub fn error(msg: String) -> Json<Self> {
        Json(Self::new(500, msg, None))
    }
}
