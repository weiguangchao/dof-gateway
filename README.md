# DOF Gateway

## 编译

1.安装 rust

```bash
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
```

2.添加 rust 交叉编译你工具链
```bash
 rustup target add x86_64-unknown-linux-musl
```

3.安装 cross

```bash
cargo install cross --git https://github.com/cross-rs/cross
```

4.编译

```bash
cross build --release --target=x86_64-unknown-linux-musl
```

私钥生成

```bash
openssl genrsa -out rsa_2048_priv.pem 2048
```

公钥生成

```bash
openssl rsa -pubout -in rsa_2048_priv.pem -out publickey.pem
```
