use rocket::serde::{Serialize, json::Json};

#[derive(Serialize)]
#[serde(crate = "rocket::serde")]
pub struct Response<T> {
    pub code: i32,
    pub message: String,
    pub data: T,
}

impl<T> Response<T> {
    pub fn new(code: i32, message: String, data: T) -> Self {
        Self {
            code,
            message,
            data,
        }
    }

    pub fn success(data: T) -> Json<Self> {
        Json(Self::new(200, "success".to_string(), data))
    }
}

impl Response<()> {
    pub fn error(message: &str) -> Json<Self> {
        Json(Self::new(500, message.to_string(), ()))
    }
}
