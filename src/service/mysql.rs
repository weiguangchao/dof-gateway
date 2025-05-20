// 创建MysqlService类
use mysql::{Opts, OptsBuilder, Pool, PooledConn};

pub struct MysqlService {
    pool: Pool,
}

impl MysqlService {
    fn new() -> Self {
        // 初始化连接池
        let opts = OptsBuilder::new()
            .ip_or_hostname(Some("127.0.0.1"))
            .user(Some("game"))
            .pass(Some("uu5!^%jg"))
            .db_name(Some("d_taiwan"))
            .port(Some(3306));

        let pool = Pool::new(opts);
        Self { pool }
    }

    pub fn get_conn(&self) -> PooledConn {
        self.pool.get_conn().unwrap()
    }
}

// 创建一个MysqlService实例，保持单例
lazy_static! {
    static ref mysql_service: MysqlService = MysqlService::new();
}

pub fn get_mysql_service() -> &'static MysqlService {
    &mysql_service
}
