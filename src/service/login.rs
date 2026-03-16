use crate::service::traits::{ConfigServiceTrait, LoginServiceTrait, MysqlServiceTrait};
use crate::util::aes::AesUtils;
use crate::util::error::IError;
use hex;
use log::{debug, info, warn};
use mysql::PooledConn;
use mysql::params;
use mysql::prelude::Queryable;
use std::collections::BTreeMap;
use std::collections::HashMap;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

const UID_START: i32 = 18000000;

pub struct LoginService {
    mysql: Arc<dyn MysqlServiceTrait>,
    aes_key: [u8; 32],
    aes_key_hex: String,
}

pub struct LoginResult {
    pub uid: i32,
    pub username: String,
}

impl LoginService {
    pub fn new(
        mysql: Arc<dyn MysqlServiceTrait>,
        config: Arc<dyn ConfigServiceTrait>,
    ) -> Self {
        let aes_key_hex = config.get_aes_key().to_string();
        let aes_key = hex::decode(&aes_key_hex).unwrap().try_into().unwrap();
        Self {
            mysql,
            aes_key,
            aes_key_hex,
        }
    }
}

impl LoginServiceTrait for LoginService {
    fn check_auth_params(&self, params: &HashMap<&str, String>) -> Result<(), IError> {
        // 获取当前时间戳
        let current_timestamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;

        // 从参数中获取必要字段
        let timestamp = params
            .get("timestamp")
            .and_then(|value| value.parse::<i64>().ok())
            .ok_or_else(|| IError::new("缺少timestamp参数".to_string()))?;

        let nonce = params
            .get("nonce")
            .ok_or_else(|| IError::new("缺少nonce参数".to_string()))?;

        let hash = params
            .get("hash")
            .ok_or_else(|| IError::new("缺少hash参数".to_string()))?;

        // 检查时间戳是否在5分钟内
        if (current_timestamp - timestamp).abs() > 300 {
            return Err(IError::new("请求已过期!".to_string()));
        }

        // 将除timestamp、nonce、hash外的参数按字典序排序
        let mut sorted_params = BTreeMap::new();
        for (key, value) in params {
            if key != &"timestamp" && key != &"nonce" && key != &"hash" {
                sorted_params.insert(*key, value);
            }
        }

        // 拼接参数值
        let mut data = String::new();
        for (_, value) in sorted_params {
            data.push_str(&value);
        }

        // 拼接timestamp、nonce和AES_KEY_HEX
        let timestamp_str = timestamp.to_string();
        data.push_str(&timestamp_str);
        data.push_str(nonce);
        data.push_str(&self.aes_key_hex);

        let compute_hash = md5::compute(data.as_bytes());
        let hash_bytes = hex::decode(hash).unwrap();
        if compute_hash.to_vec() != hash_bytes {
            return Err(IError::new("认证失败!".to_string()));
        }

        Ok(())
    }

    fn register(&self, username: &str, password: &str) -> Result<String, IError> {
        info!("开始注册用户: {} 密码: {}", username, password);

        let mut conn = self.mysql.get_conn();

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

    fn login(&self, username: &str, password: &str) -> Result<LoginResult, IError> {
        info!("登录用户: {} 密码: {}", username, password);

        // 将password进行md5
        let password_digest = md5::compute(password);
        // 将password_digest转换为字符串
        let password_hash = format!("{:x}", password_digest);

        let mut conn = self.mysql.get_conn();
        let uid = self.check_username_password(&mut conn, username, &password_hash)?;

        info!("用户登录成功: {}", username);
        Ok(LoginResult {
            uid,
            username: username.to_string(),
        })
    }

    fn generate_login_params(
        &self,
        login_key: &str,
    ) -> Result<(String, String, String), IError> {
        // 生成rand AES密钥
        let rand_key = AesUtils::generate_key();
        let rand_iv = AesUtils::generate_iv();
        // 用AES密钥和IV加密login_key
        let encrypt_content_result = AesUtils::encrypt(login_key.as_bytes(), &rand_key, &rand_iv);
        if let Err(e) = encrypt_content_result {
            log::warn!("加密login_key失败: {}", e);
            return Err(IError::new("登录失败".to_string()));
        }

        // 使用login AEC Key/Iv加密
        // 将rand_key和rand_iv拼接到一起
        let combined_key = [&rand_key[..], &rand_iv[..]].concat();
        let aes_iv = AesUtils::generate_iv();
        let encrypt_combined_key = AesUtils::encrypt(&combined_key, &self.aes_key, &aes_iv);
        if let Err(e) = encrypt_combined_key {
            log::warn!("加密rand_key rand_iv失败: {}", e);
            return Err(IError::new("登录失败".to_string()));
        }

        Ok((
            hex::encode(encrypt_content_result.unwrap()),
            hex::encode(encrypt_combined_key.unwrap()),
            hex::encode(aes_iv),
        ))
    }
}

impl LoginService {
    // --- private methods below ---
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

    fn is_user_exists(&self, conn: &mut PooledConn, username: &str) -> Result<bool, IError> {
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
        // 获取新UID
        let uid = conn
            .exec_first::<i32, _, _>(
                "select UID from d_taiwan.accounts order by UID desc limit 1",
                (),
            )
            .map_err(|e| {
                warn!("获取UID失败: {}", e);
                IError::new(format!("用户创建失败!"))
            })
            .map(|result| result.map(|last_uid| last_uid + 1).unwrap_or(UID_START))?;

        info!("新用户UID: {}", uid);

        // 插入账号
        conn.exec_drop(
            "INSERT INTO d_taiwan.accounts (UID, accountname, password, VIP) VALUES (?, ?, ?, 0)",
            (uid, username, password_hash),
        )
        .map_err(|e| {
            warn!("插入账号表失败: {}", e);
            IError::new(format!("用户创建失败!"))
        })?;

        debug!("插入账号表成功: {}", username);

        Ok(uid)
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
