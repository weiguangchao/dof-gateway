use crate::service::auth::AuthService;
use crate::service::config::ConfigService;
use crate::service::dof::DofService;
use crate::service::login::LoginService;
use crate::service::mysql::MysqlService;
use once_cell::sync::Lazy;

pub static CONFIG_SERVICE: Lazy<ConfigService> = Lazy::new(|| ConfigService::new());
pub static MYSQL_SERVICE: Lazy<MysqlService> = Lazy::new(|| MysqlService::new());
pub static LOGIN_SERVICE: Lazy<LoginService> = Lazy::new(|| LoginService::new());
pub static DOF_SERVICE: Lazy<DofService> = Lazy::new(|| DofService::new());
pub static AUTH_SERVICE: Lazy<AuthService> = Lazy::new(|| AuthService::new());
