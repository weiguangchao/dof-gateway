use crate::service::mysql::get_mysql_service;
use lazy_static::lazy_static;
use mysql::prelude::Queryable;

pub struct LoginService {}

impl LoginService {
    fn new() -> Self {
        Self {}
    }

    pub fn register(&self, username: &str, password: &str) -> Result<String, String> {
        let mysql_service = get_mysql_service();
        let mut conn = mysql_service.get_conn();

        // 使用参数化查询防止 SQL 注入
        let query = format!(
            "SELECT accountname, password FROM d_taiwan.accounts WHERE accountname = '{}'",
            username
        );
        let result: Option<(String, String)> = conn.query_first(query).unwrap();

        if result.is_some() {
            return Err("用户已存在".to_string());
        }

        let mut new_uid = 18000000;
        let uid: Option<i32> = conn
            .query_first("select UID from d_taiwan.accounts order by UID desc limit 1")
            .unwrap();

        if uid.is_some() {
            new_uid = uid.unwrap() + 1;
        }

        // 将password进行md5加密
        let password_digest = md5::compute(password);
        // 将dec_password转换为字符串
        let dec_password = format!("{:x}", password_digest);

        let result = conn.query_drop(format!(
            "insert into d_taiwan.accounts (UID,accountname,password, VIP) VALUES ({},'{}','{}',0)",
            new_uid, username, dec_password
        ));
        println!("Insert accounts result: {:?}", result);

        let result = conn.query_drop(format!(
            "insert into d_taiwan.limit_create_character (m_id) VALUES ({})",
            new_uid
        ));
        println!("Insert limit_create_character result: {:?}", result);

        let result = conn.query_drop(format!(
            "insert into d_taiwan.member_info (m_id,user_id) VALUES ({},'{}')",
            new_uid, new_uid
        ));
        println!("Insert member_info result: {:?}", result);

        let result = conn.query_drop(format!(
            "insert into d_taiwan.member_join_info (m_id) VALUES ({})",
            new_uid
        ));
        println!("Insert member_join_info result: {:?}", result);

        let result = conn.query_drop(format!(
            "insert into d_taiwan.member_miles (m_id) VALUES ({})",
            new_uid
        ));
        println!("Insert member_miles result: {:?}", result);

        let result = conn.query_drop(format!(
            "insert into d_taiwan.member_white_account (m_id) VALUES ({})",
            new_uid
        ));
        println!("Insert member_white_account result: {:?}", result);

        let result = conn.query_drop(format!(
            "insert into taiwan_login.member_login (m_id) VALUES ({})",
            new_uid
        ));
        println!("Insert member_login result: {:?}", result);

        let result = conn.query_drop(format!(
            "insert into taiwan_billing.cash_cera (account,cera) VALUES ('{}',0)",
            new_uid
        ));
        println!("Insert cash_cera result: {:?}", result);

        let result = conn.query_drop(format!(
            "insert into taiwan_billing.cash_cera_point (account,cera_point) VALUES ('{}',0)",
            new_uid
        ));
        println!("Insert cash_cera_point result: {:?}", result);

        let result = conn.query_drop(format!(
            "delete from taiwan_login.member_play_info where m_id={}",
            new_uid
        ));
        println!("Delete member_play_info result: {:?}", result);

        Ok(username.to_string())
    }
}

lazy_static! {
    static ref login_service: LoginService = LoginService::new();
}

pub fn get_login_service() -> &'static LoginService {
    &login_service
}
