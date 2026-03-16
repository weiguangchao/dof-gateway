-- DOF Gateway 数据库初始化脚本

USE d_taiwan;

-- accounts 表 - 用户账号表
CREATE TABLE IF NOT EXISTS accounts (
    UID INT NOT NULL AUTO_INCREMENT COMMENT '用户唯一ID',
    accountname VARCHAR(32) NOT NULL COMMENT '用户名',
    password VARCHAR(64) NOT NULL COMMENT '密码(MD5)',
    VIP INT DEFAULT 0 COMMENT 'VIP等级',
    PRIMARY KEY (UID),
    UNIQUE KEY uk_accountname (accountname),
    KEY idx_uid (UID)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='用户账号表';



