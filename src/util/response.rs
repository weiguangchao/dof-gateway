use rocket::serde::{Serialize, json::Json};
use serde_json::Value;

#[derive(Serialize)]
#[serde(crate = "rocket::serde")]
pub struct Response {
    pub code: i32,
    pub message: String,
    pub data: Option<Value>,
}

impl Response {
    pub fn new(code: i32, message: String, data: Option<Value>) -> Self {
        Self {
            code,
            message,
            data,
        }
    }

    pub fn success(data: Value) -> Json<Self> {
        Json(Self::new(200, "success".to_string(), Some(data)))
    }

    pub fn error(message: String) -> Json<Self> {
        Json(Self::new(500, message, None))
    }
}
