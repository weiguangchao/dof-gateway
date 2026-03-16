use crate::service::login::LoginResult;
use crate::util::error::IError;
use openssl::pkey::Private;
use openssl::rsa::Rsa;
use std::collections::HashMap;

/// Config Service Trait
pub trait ConfigServiceTrait: Send + Sync {
    fn get_port(&self) -> u16;
    fn get_mysql_host(&self) -> &str;
    fn get_mysql_port(&self) -> u16;
    fn get_mysql_user(&self) -> &str;
    fn get_mysql_password(&self) -> &str;
    fn get_aes_key(&self) -> &str;
    fn get_rsa_private(&self) -> Option<&Rsa<Private>>;
}

/// MySQL Service Trait
pub trait MysqlServiceTrait: Send + Sync {
    fn get_conn(&self) -> mysql::PooledConn;
}

/// Login Service Trait
pub trait LoginServiceTrait: Send + Sync {
    fn check_auth_params(&self, params: &HashMap<&str, String>) -> Result<(), IError>;
    fn register(&self, username: &str, password: &str) -> Result<String, IError>;
    fn login(&self, username: &str, password: &str) -> Result<LoginResult, IError>;
    fn generate_login_params(
        &self,
        login_key: &str,
    ) -> Result<(String, String, String), IError>;
}

/// Dof Service Trait
pub trait DofServiceTrait: Send + Sync {
    fn generate_login_key(&self, uid: i32) -> Result<String, IError>;
}
