// 创建MysqlService类
use crate::service::config::ConfigService;
use crate::service::config::get_config_service;
use log::{debug, error};
use mysql::{OptsBuilder, Pool, PooledConn};
use once_cell::sync::Lazy;
use once_cell::sync::OnceCell;
use std::process;

static CONFIG_SERVICE: Lazy<&ConfigService> = Lazy::new(|| get_config_service());

pub struct MysqlService {
    pool: Pool,
}

impl MysqlService {
    fn new() -> Self {
        let config = CONFIG_SERVICE.get_config();

        // 初始化连接池
        let opts = OptsBuilder::new()
            .ip_or_hostname(Some(config.mysql.host.clone()))
            .user(Some(config.mysql.user.clone()))
            .pass(Some(config.mysql.password.clone()))
            .db_name(Some("d_taiwan")) // 默认数据库
            .tcp_port(config.mysql.port);

        let pool = Pool::new(opts).unwrap_or_else(|e| {
            error!("Failed to create MySQL connection pool: {}", e);
            process::exit(0);
        });
        Self { pool }
    }

    pub fn get_conn(&self) -> PooledConn {
        debug!("获取MySQL连接");
        self.pool.get_conn().unwrap_or_else(|e| {
            error!("Failed to get MySQL connection: {}", e);
            process::exit(0);
        })
    }
}

// 创建一个MysqlService实例，保持单例
pub fn get_mysql_service() -> &'static MysqlService {
    static INSTANCE: OnceCell<MysqlService> = OnceCell::new();
    INSTANCE.get_or_init(|| MysqlService::new())
}
