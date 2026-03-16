use crate::service::traits::{ConfigServiceTrait, MysqlServiceTrait};
use log::{debug, error};
use mysql::{OptsBuilder, Pool, PooledConn};
use std::process;
use std::sync::Arc;

pub struct MysqlService {
    pool: Pool,
}

impl MysqlService {
    pub fn new(config: Arc<dyn ConfigServiceTrait>) -> Self {
        // 初始化连接池
        let opts = OptsBuilder::new()
            .ip_or_hostname(Some(config.get_mysql_host().to_string()))
            .user(Some(config.get_mysql_user().to_string()))
            .pass(Some(config.get_mysql_password().to_string()))
            .db_name(Some("d_taiwan")) // 默认数据库
            .tcp_port(config.get_mysql_port());

        let pool = Pool::new(opts).unwrap_or_else(|e| {
            error!("Failed to create MySQL connection pool: {}", e);
            process::exit(0);
        });
        Self { pool }
    }
}

impl MysqlServiceTrait for MysqlService {
    fn get_conn(&self) -> PooledConn {
        debug!("获取MySQL连接");
        self.pool.get_conn().unwrap_or_else(|e| {
            error!("Failed to get MySQL connection: {}", e);
            process::exit(0);
        })
    }
}
