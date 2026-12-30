# DOF Gateway

DNF 1031 登录与账号注册 HTTP 网关（Go 实现）。

## 版本

Go 1.27+

```bash
go version
```

## 编译

1. 本地编译

```bash
make build
# 或直接编译到当前目录
go build -o Gateway .
```

2. 交叉编译静态 `linux/amd64` 二进制（无 glibc / OpenSSL 运行时依赖）

```bash
make build-linux
# 产物位于 dist/linux_amd64/Gateway
```

## 测试与检查

```bash
make test
make lint
```

## 运行

首次运行前从 `Config.example.json` 复制并编辑 `Config.json`，再生成 `privatekey.pem` / `publickey.pem`。在包含 `Config.json` 和 `privatekey.pem` 的目录下运行：

```bash
./Gateway
# 或使用脚本启停
./GateRestart
./GateStop
```

## 接口

- `GET /ping`：健康检查，返回 `pang`
- `POST /register`：注册账号
- `POST /login`：登录并生成加密后的登录 Token

## RSA 密钥生成

私钥生成：

```bash
openssl genrsa -out privatekey.pem 2048
```

公钥生成：

```bash
openssl rsa -pubout -in privatekey.pem -out publickey.pem
```
