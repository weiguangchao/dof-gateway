// 创建MysqlService类
use lazy_static::lazy_static;
use log::error;
use mysql::{OptsBuilder, Pool, PooledConn};
use std::process;

pub struct MysqlService {
    pool: Pool,
}

impl MysqlService {
    fn new() -> Self {
        // 初始化连接池
        let opts = OptsBuilder::new()
            .ip_or_hostname(Some("127.0.0.1"))
            // .user(Some("game"))
            // .pass(Some("uu5!^%jg"))
            .user(Some("root"))
            .pass(Some(""))
            .db_name(Some("d_taiwan")) // 默认数据库
            .tcp_port(3306);

        let pool = Pool::new(opts).unwrap_or_else(|e| {
            error!("Failed to create MySQL connection pool: {}", e);
            process::exit(1);
        });
        Self { pool }
    }

    pub fn get_conn(&self) -> PooledConn {
        self.pool.get_conn().unwrap_or_else(|e| {
            error!("Failed to get MySQL connection: {}", e);
            process::exit(1);
        })
    }
}

// 创建一个MysqlService实例，保持单例
lazy_static! {
    static ref mysql_service: MysqlService = MysqlService::new();
}

pub fn get_mysql_service() -> &'static MysqlService {
    &mysql_service
}
