# 安装 DOF Gateway

按本指南在 Linux `amd64` 宿主机上安装、配置、启动和验证 `dof-gateway` 网关。`Gateway`、`GateRestart` 和 `GateStop` 从最新的 GitHub Release 下载，`privatekey.pem` 和 `publickey.pem` 在宿主机本地生成。

## 前置条件

开始安装前，确认宿主机满足以下条件。

- 宿主机为 Linux `amd64` 架构。
- 宿主机已安装 `curl`、`tar`、`openssl` 和 `bash`。
- 宿主机可以访问 GitHub，或已通过其他机器下载最新 Release 归档包。
- 宿主机可以访问 MySQL 实例，且实例中已存在 `d_taiwan` 和 `taiwan_login` 数据库。
- MySQL 账号对 `d_taiwan` 和 `taiwan_login` 数据库具有读写权限。
- 宿主机默认监听端口 `8000` 未被其他进程占用。

## 从最新 Release 下载安装文件

`Gateway` 启动时只从当前工作目录读取 `Config.json` 和 `privatekey.pem`。下文以 `/opt/dof-gateway` 作为安装目录。归档包仅包含可执行文件、启停脚本与配置模板 `Config.example.json`，升级解压不会覆盖宿主机已有的 `Config.json` 和密钥文件。

1. 创建安装目录。

```bash
mkdir -p /opt/dof-gateway
```

2. 获取最新 Release 中 `dof-gateway-vX.Y.Z-linux-amd64.tar.gz` 与 `SHA256SUMS` 并校验完整性。如果宿主机无法直接访问 GitHub，从其他机器下载 [最新 Release](https://github.com/weiguangchao/dof-gateway/releases/latest) 中的归档包与 `SHA256SUMS`，上传到 `/tmp` 并完成校验后跳至第 3 步。

```bash
url="$(curl -fsSL https://api.github.com/repos/weiguangchao/dof-gateway/releases/latest \
	| grep -Eo 'https://[^"]+dof-gateway-v[0-9]+\.[0-9]+\.[0-9]+-linux-amd64\.tar\.gz' \
	| head -n 1)"
test -n "$url"
archive="$(basename "$url")"
curl -fsSL "$url" -o "/tmp/$archive"
curl -fsSL "https://github.com/weiguangchao/dof-gateway/releases/latest/download/SHA256SUMS" -o /tmp/SHA256SUMS
(cd /tmp && sha256sum -c SHA256SUMS)
```

3. 将归档包解压到 `/opt/dof-gateway` 并删除临时文件。

```bash
archive="$(awk '{print $2; exit}' /tmp/SHA256SUMS)"
test -n "$archive"
tar -xzf "/tmp/$archive" -C /opt/dof-gateway
rm -f "/tmp/$archive" /tmp/SHA256SUMS
```

4. 进入安装目录，确保 `Gateway`、`GateRestart` 和 `GateStop` 具有可执行权限。

```bash
cd /opt/dof-gateway
chmod +x Gateway GateRestart GateStop
```

## 在宿主机生成证书

RSA 密钥长度必须为 2048 位，其他长度会导致登录 Token 生成失败。升级已有环境时如无需轮换密钥，可跳过本节。

1. 在安装目录删除已有密钥文件，使用 `openssl` 生成新的 2048 位 RSA 私钥 `privatekey.pem` 和公钥 `publickey.pem`，并将私钥权限限制为 `600`。

```bash
cd /opt/dof-gateway
rm -f privatekey.pem publickey.pem
openssl genrsa -out privatekey.pem 2048
openssl rsa -pubout -in privatekey.pem -out publickey.pem
chmod 600 privatekey.pem
```

2. 校验 `privatekey.pem` 与 `publickey.pem` 是否匹配。

```bash
diff <(openssl rsa -in privatekey.pem -pubout 2>/dev/null) publickey.pem
```

两份密钥匹配时命令无输出，退出码为 `0`。

3. 将新生成的 `/opt/dof-gateway/publickey.pem` 复制到 DNF 服务端读取公钥的目录 (`/home/neople/game`)，确保服务端与网关使用同一套密钥对。

## 配置 `Config.json`

首次安装先从模板复制生成 `/opt/dof-gateway/Config.json`（升级时保留已有 `Config.json` 即可）：

```bash
cp -n /opt/dof-gateway/Config.example.json /opt/dof-gateway/Config.json
```

编辑 `/opt/dof-gateway/Config.json`，填入目标环境的监听端口、MySQL 连接信息和 AES 密钥。

```json
{
	"port": 8000,
	"mysql": {
		"host": "127.0.0.1",
		"port": 3306,
		"user": "game",
		"password": "uu5!^%jg"
	},
	"aes_key": "0e1a0dfd7c7d406cc3db4ca41017c46172cb94378962904a5039339c3fe5aade"
}
```

按以下规则填写每个字段。

- `port`：网关在 `0.0.0.0` 上监听的 TCP 端口，默认值为 `8000`。
- `mysql.host`：MySQL 主机地址。
- `mysql.port`：MySQL 端口，默认值为 `3306`。
- `mysql.user`：MySQL 用户名。
- `mysql.password`：MySQL 密码。
- `aes_key`：64 位十六进制字符串，对应 32 字节 AES-256 密钥。该值必须与登录器客户端保持一致，网关启动时会自动执行加解密自检。

## 控制网关

执行控制命令前，先切换到安装目录 `/opt/dof-gateway`。`./GateRestart` 和 `./GateStop` 通过 `pgrep -f "./Gateway"` 查找进程，同一台宿主机上不要同时运行多个以 `./Gateway` 启动的实例。

```bash
./Gateway
./GateRestart
./GateStop
```

每条命令的行为如下。

- `./Gateway`：在前台启动网关，并将日志输出到标准输出。发送 `SIGINT` 或 `SIGTERM` 信号可优雅停止进程。
- `./GateRestart`：先停止已运行的 `./Gateway` 进程，再以后台方式启动 `./Gateway`，并将输出重定向到当前目录的 `gateway.log`。
- `./GateStop`：停止正在运行的 `./Gateway` 进程。脚本先发送 `SIGTERM`，等待 2 秒后若进程仍存活则发送 `SIGKILL`。

## 验证安装

按顺序执行以下步骤，确认网关正常运行。

1. 在安装目录运行 `./GateRestart` 启动网关。

```bash
cd /opt/dof-gateway
./GateRestart
```

2. 查看 `gateway.log`，确认日志包含 `配置与RSA私钥加载成功` 和 `Gateway 已启动`。

```bash
cat gateway.log
```

3. 请求健康检查接口 `GET /ping`。如果修改了 `Config.json` 中的 `port`，将 `8000` 替换为实际端口。

```bash
curl -fsS http://127.0.0.1:8000/ping
```

网关正常时返回 HTTP 状态码 `200` 和响应体 `pang`。

## 故障排查

安装或启动失败时，按以下现象定位问题。

- 下载步骤中 `test -n "$url"` 返回非零退出码：检查宿主机能否访问 `https://api.github.com/repos/weiguangchao/dof-gateway/releases/latest`，并确认仓库已发布包含 `dof-gateway-vX.Y.Z-linux-amd64.tar.gz` 的正式 Release。
- `gateway.log` 出现 `配置加载失败` 且包含 `Config.json`：确认安装目录存在 `Config.json`，且文件内容为有效 JSON。
- `gateway.log` 出现 `配置加载失败` 且包含 `invalid aes_key`：确认 `Config.json` 中的 `aes_key` 为 64 位有效十六进制字符串。
- `gateway.log` 出现 `配置加载失败` 且包含 `privatekey.pem` 或 `invalid RSA private key PEM`：确认安装目录存在 `privatekey.pem`，且文件内容为宿主机生成的 2048 位 RSA 私钥。
- `gateway.log` 出现 `连接MySQL失败`：检查 `Config.json` 中的 `mysql` 配置，确认宿主机可访问 MySQL 且 `d_taiwan` 数据库已存在。
- `gateway.log` 输出 `配置与RSA私钥加载成功` 后进程直接退出，且未出现 `Gateway 已启动`：检查 `Config.json` 中的 `port` 是否已被其他进程占用，释放端口或修改 `port` 后重新运行 `./GateRestart`。
- 运行 `./Gateway`、`./GateRestart` 或 `./GateStop` 时提示 `Permission denied`：在安装目录运行 `chmod +x Gateway GateRestart GateStop`。
