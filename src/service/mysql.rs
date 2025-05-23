use crate::service::services::CONFIG_SERVICE;
use log::{debug, error};
use mysql::{OptsBuilder, Pool, PooledConn};
use std::process;

pub struct MysqlService {
    pool: Pool,
}

impl MysqlService {
    pub fn new() -> Self {
        let mysql_config = CONFIG_SERVICE.get_config().get_mysql();

        // 初始化连接池
        let opts = OptsBuilder::new()
            .ip_or_hostname(Some(mysql_config.get_host().to_string()))
            .user(Some(mysql_config.get_user().to_string()))
            .pass(Some(mysql_config.get_password().to_string()))
            .db_name(Some("d_taiwan")) // 默认数据库
            .tcp_port(mysql_config.get_port());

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
