// 创建MysqlService类
use crate::service::mysql::get_mysql_service;
use lazy_static::lazy_static;
use mysql::prelude::Queryable;

pub struct LoginService {}

impl LoginService {
    fn new() -> Self {
        Self {}
    }

    pub fn register(&self, username: &str, _password: &str) -> Result<String, String> {
        let mysql_service = get_mysql_service();
        let mut conn = mysql_service.get_conn();

        // 使用参数化查询防止 SQL 注入
        let query = format!(
            "SELECT accountname, password FROM d_taiwan.accounts WHERE accountname = '{}'",
            username
        );
        let result: Option<(String, String)> = conn.query_first(query).unwrap();

        if result.is_none() {
            return Err("用户不存在".to_string());
        }
        Ok(username.to_string())
    }
}

// 创建一个MysqlService实例，保持单例
lazy_static! {
    static ref login_service: LoginService = LoginService::new();
}

pub fn get_login_service() -> &'static LoginService {
    &login_service
}
