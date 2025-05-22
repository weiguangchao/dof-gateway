#[derive(Debug)]
pub struct IError {
    pub message: String,
}

impl IError {
    pub fn new(message: String) -> Self {
        Self { message }
    }
}
