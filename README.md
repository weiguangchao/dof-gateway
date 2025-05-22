# DOF Gateway

使用 cross 跨平台编译

安装老版本 cross

```bash
cargo install --version 0.1.16 cross
```

编译

```bash
cross build --target x86_64-unknown-linux-musl --release
```

私钥生成

```bash
openssl genrsa -out rsa_2048_priv.pem 2048
```

公钥生成

```bash
openssl rsa -pubout -in rsa_2048_priv.pem -out publickey.pem
```
