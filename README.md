# DOF Gateway

## 版本

rust

```bash
rustc --version
rustc 1.94.0 (4a4ef493e 2026-03-02)
```

## 编译

1.安装 rust

```bash
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
```

2.添加 rust 交叉编译工具链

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
