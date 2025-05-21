use crate::service::mysql::MysqlService;
use crate::service::mysql::get_mysql_service;
use log::{debug, info, warn};
use mysql::prelude::Queryable;
use once_cell::sync::Lazy;
use once_cell::sync::OnceCell;

static MYSQL_SERVICE: Lazy<&MysqlService> = Lazy::new(|| get_mysql_service());

pub struct LoginService {}

pub struct LoginResult {
    pub uid: i32,
    pub username: String,
}

impl LoginService {
    fn new() -> Self {
        Self {}
    }

    pub fn register(&self, username: &str, password: &str) -> Result<String, String> {
        info!("开始注册用户: {} 密码: {}", username, password);

        let mut conn = MYSQL_SERVICE.get_conn();
        let query = format!(
            "SELECT accountname, password FROM d_taiwan.accounts WHERE accountname = '{}'",
            username
        );
        let result: Option<(String, String)> = conn.query_first(query).unwrap();
        if result.is_some() {
            warn!("用户已存在: {}", username);
            return Err("用户已存在".to_string());
        }

        let mut new_uid = 18000000;
        let uid: Option<i32> = conn
            .query_first("select UID from d_taiwan.accounts order by UID desc limit 1")
            .unwrap();
        if uid.is_some() {
            new_uid = uid.unwrap() + 1;
        }
        debug!("用户UID: {}", new_uid);

        // 将password进行md5加密
        let password_digest = md5::compute(password);
        // 将dec_password转换为字符串
        let dec_password = format!("{:x}", password_digest);

        let result = conn.query_drop(format!(
            "insert into d_taiwan.accounts (UID,accountname,password, VIP) VALUES ({},'{}','{}',0)",
            new_uid, username, dec_password
        ));
        debug!("Insert accounts result: {:?}", result);

        let result = conn.query_drop(format!(
            "insert into d_taiwan.limit_create_character (m_id) VALUES ({})",
            new_uid
        ));
        debug!("Insert limit_create_character result: {:?}", result);

        let result = conn.query_drop(format!(
            "insert into d_taiwan.member_info (m_id,user_id) VALUES ({},'{}')",
            new_uid, new_uid
        ));
        debug!("Insert member_info result: {:?}", result);

        let result = conn.query_drop(format!(
            "insert into d_taiwan.member_join_info (m_id) VALUES ({})",
            new_uid
        ));
        debug!("Insert member_join_info result: {:?}", result);

        let result = conn.query_drop(format!(
            "insert into d_taiwan.member_miles (m_id) VALUES ({})",
            new_uid
        ));
        debug!("Insert member_miles result: {:?}", result);

        let result = conn.query_drop(format!(
            "insert into d_taiwan.member_white_account (m_id) VALUES ({})",
            new_uid
        ));
        debug!("Insert member_white_account result: {:?}", result);

        let result = conn.query_drop(format!(
            "insert into taiwan_login.member_login (m_id) VALUES ({})",
            new_uid
        ));
        debug!("Insert member_login result: {:?}", result);

        let result = conn.query_drop(format!(
            "insert into taiwan_billing.cash_cera (account,cera) VALUES ('{}',0)",
            new_uid
        ));
        debug!("Insert cash_cera result: {:?}", result);

        let result = conn.query_drop(format!(
            "insert into taiwan_billing.cash_cera_point (account,cera_point) VALUES ('{}',0)",
            new_uid
        ));
        debug!("Insert cash_cera_point result: {:?}", result);

        let result = conn.query_drop(format!(
            "delete from taiwan_login.member_play_info where m_id={}",
            new_uid
        ));
        debug!("Delete member_play_info result: {:?}", result);

        info!("用户注册成功: {}", username);
        Ok(username.to_string())
    }

    pub fn login(&self, username: &str, password: &str) -> Result<LoginResult, String> {
        info!("登录用户: {} 密码: {}", username, password);

        // 将password进行md5加密
        let password_digest = md5::compute(password);
        // 将dec_password转换为字符串
        let dec_password = format!("{:x}", password_digest);

        let mut conn = MYSQL_SERVICE.get_conn();
        let query = format!(
            "SELECT UID FROM d_taiwan.accounts WHERE accountname = '{}' AND password = '{}'",
            username, dec_password
        );
        let result: Option<i32> = conn.query_first(query).unwrap();

        if result.is_none() {
            warn!("账户密码错误: {}", username);
            return Err(format!("账户密码错误 {}", username));
        }

        info!("用户登录成功: {}", username);
        Ok(LoginResult {
            uid: result.unwrap(),
            username: username.to_string(),
        })
    }
}

pub fn get_login_service() -> &'static LoginService {
    static INSTANCE: OnceCell<LoginService> = OnceCell::new();
    INSTANCE.get_or_init(|| LoginService::new())
}
