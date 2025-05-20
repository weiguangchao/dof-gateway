use crate::service::mysql::get_mysql_service;
use mysql::prelude::Queryable;
use rocket::get;
use rocket::serde::json::Json;

#[get("/")]
pub fn login() -> Json<&'static str> {
    let mysql_service = get_mysql_service();
    let mut conn = mysql_service.get_conn();
    let result: Option<i32> = conn.query_first("SELECT 1").unwrap();
    println!("{:?}", result);
    Json("Hello, world!")
}
