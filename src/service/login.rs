use crate::service::mysql::MysqlService;
use crate::service::mysql::get_mysql_service;
use crate::util::error::IError;
use log::{debug, info, warn};
use mysql::PooledConn;
use mysql::params;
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

    pub fn register(&self, username: &str, password: &str) -> Result<String, IError> {
        info!("开始注册用户: {} 密码: {}", username, password);

        let mut conn = MYSQL_SERVICE.get_conn();

        // 检查用户名是否存在
        if self.is_user_exists(&mut conn, username)? {
            warn!("用户已存在: {}", username);
            return Err(IError {
                message: "用户已存在!".to_string(),
            });
        }

        // 将password进行md5
        let password_hash = format!("{:x}", md5::compute(password));

        // 插入用户账号
        let uid = self.insert_user_account(&mut conn, username, &password_hash)?;

        // 初始化用户数据
        self.init_user_data(&mut conn, uid, username)?;

        info!("用户注册成功: {}", username);
        Ok(username.to_string())
    }

    pub fn login(&self, username: &str, password: &str) -> Result<LoginResult, IError> {
        info!("登录用户: {} 密码: {}", username, password);

        // 将password进行md5
        let password_digest = md5::compute(password);
        // 将password_digest转换为字符串
        let password_hash = format!("{:x}", password_digest);

        let mut conn = MYSQL_SERVICE.get_conn();
        let uid = self.check_username_password(&mut conn, username, &password_hash)?;

        info!("用户登录成功: {}", username);
        Ok(LoginResult {
            uid,
            username: username.to_string(),
        })
    }

    fn init_user_data(
        &self,
        conn: &mut PooledConn,
        uid: i32,
        username: &str,
    ) -> Result<(), IError> {
        // 1. 使用参数化查询
        let queries: Vec<(&str, mysql::Params)> = vec![
            (
                "INSERT INTO d_taiwan.limit_create_character (m_id) VALUES (:m_id)",
                params! {
                    "m_id" => uid
                },
            ),
            (
                "INSERT INTO d_taiwan.member_info (m_id, user_id) VALUES (:m_id, :user_id)",
                params! {
                    "m_id" => uid,
                    "user_id" => uid
                },
            ),
            (
                "INSERT INTO d_taiwan.member_join_info (m_id) VALUES (:m_id)",
                params! {
                    "m_id" => uid
                },
            ),
            (
                "INSERT INTO d_taiwan.member_miles (m_id) VALUES (:m_id)",
                params! {
                    "m_id" => uid
                },
            ),
            (
                "INSERT INTO d_taiwan.member_white_account (m_id) VALUES (:m_id)",
                params! {
                    "m_id" => uid
                },
            ),
            (
                "INSERT INTO taiwan_login.member_login (m_id) VALUES (:m_id)",
                params! {
                    "m_id" => uid
                },
            ),
            (
                "INSERT INTO taiwan_billing.cash_cera (account, cera) VALUES (:account, 0)",
                params! {
                    "account" => uid
                },
            ),
            (
                "INSERT INTO taiwan_billing.cash_cera_point (account, cera_point) VALUES (:account, 0)",
                params! {
                    "account" => uid
                },
            ),
            (
                "DELETE FROM taiwan_login.member_play_info WHERE m_id = :m_id",
                params! {
                    "m_id" => uid
                },
            ),
        ];

        // 2. 执行所有查询
        for (query, params) in queries {
            if let Err(e) = conn.exec_drop(query, params) {
                warn!("初始化用户数据失败: {} - SQL: {}", e, query);
                return Err(IError::new("用户创建失败!".to_string()));
            }
            debug!("执行SQL: {}", query);
        }

        info!("用户数据初始化成功: {}", username);

        Ok(())
    }

    pub fn is_user_exists(&self, conn: &mut PooledConn, username: &str) -> Result<bool, IError> {
        conn.exec_first::<i32, _, _>(
            "SELECT UID FROM d_taiwan.accounts WHERE accountname = ? LIMIT 1",
            (username,),
        )
        .map_err(|e| {
            warn!("查询用户 [{}] 信息失败: {}", username, e);
            IError::new(format!("查询用户信息失败!"))
        })
        .map(|result| result.is_some())
    }

    fn insert_user_account(
        &self,
        conn: &mut PooledConn,
        username: &str,
        password_hash: &str,
    ) -> Result<i32, IError> {
        // 插入账号
        conn.exec_drop(
            "INSERT INTO d_taiwan.accounts (accountname, password, VIP) VALUES (?, ?, 0)",
            (username, password_hash),
        )
        .map_err(|e| {
            warn!("插入账号表失败: {}", e);
            IError::new(format!("用户创建失败!"))
        })?;

        debug!("插入账号表成功: {}", username);

        // 获取新插入的UID
        conn.exec_first(
            "SELECT UID FROM d_taiwan.accounts WHERE accountname = ? LIMIT 1",
            (username,),
        )
        .map_err(|e| {
            warn!("获取UID失败: {}", e);
            IError::new(format!("用户创建失败!"))
        })
        .map(|result| result.unwrap())
    }

    fn check_username_password(
        &self,
        conn: &mut PooledConn,
        username: &str,
        password_hash: &str,
    ) -> Result<i32, IError> {
        conn.exec_first::<i32, _, _>(
            "SELECT UID FROM d_taiwan.accounts WHERE accountname = ? AND password = ?",
            (username, password_hash),
        )
        .map_err(|e| {
            warn!("查询用户 [{}] 信息失败: {}", username, e);
            IError::new(format!("查询用户信息失败!"))
        })
        .and_then(|result| {
            result.ok_or_else(|| {
                warn!("账户密码错误: {}", username);
                IError::new(format!("账户密码错误!"))
            })
        })
    }
}

pub fn get_login_service() -> &'static LoginService {
    static INSTANCE: OnceCell<LoginService> = OnceCell::new();
    INSTANCE.get_or_init(|| LoginService::new())
}
