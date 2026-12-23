# Chromium MITM Proxy

基于 Chromium 网络栈的 MITM HTTP 代理。目标服务器看到的是 Chrome 浏览器的 TLS 指纹（JA3/JA4/Akamai HTTP/2），而非爬虫客户端自身的指纹。

兼容标准代理协议，直接配合 `curl -x`、Python `requests`/`aiohttp`、`scrapy` 等使用。

## 快速开始

### 1. 生成证书（一次性，在部署机器上执行）

```bash
openssl genrsa -out server.key 2048
openssl req -new -x509 -key server.key -out server.crt -days 3650 -subj "/CN=proxy_exit"
```

> 客户端使用 `verify=False` / `curl -k` 即可，无需 CA 信任链。

### 2. 启动

```bash
./proxy_exit --ca-cert=server.crt --ca-key=server.key --insecure
```

### 3. 使用

```bash
curl -k -x http://127.0.0.1:8080 https://example.com
```

## Python 使用

```python
import requests

proxies = {"http": "http://127.0.0.1:8080", "https": "http://127.0.0.1:8080"}
r = requests.get("https://example.com", proxies=proxies, verify=False)
print(r.text)
```

带认证：

```python
proxies = {"https": "http://user:pass@127.0.0.1:8080"}
r = requests.get("https://example.com", proxies=proxies, verify=False)
```

### 注意事项

- **不要设置 `Accept-Encoding`**：代理内部由 Chromium 自动处理压缩，返回给客户端的始终是解压后的明文。客户端显式设置 `Accept-Encoding: gzip/br` 会导致解码错误。
- **`NO_PROXY` 环境变量**：如系统设置了 `NO_PROXY`，需先 `unset NO_PROXY`。

## 代理认证

```bash
./proxy_exit --ca-cert=server.crt --ca-key=server.key --user=admin --pass=secret
```

```bash
curl -k -x http://admin:secret@127.0.0.1:8080 https://example.com
```

## 上游代理

### 全局

```bash
./proxy_exit --ca-cert=server.crt --ca-key=server.key \
  --upstream=http://user:pass@proxy-pool.com:8000
```

### 每请求独立指定（X-Upstream 头）

```python
proxies = {"https": "http://127.0.0.1:8080"}

# 通过代理A
r = requests.get("https://target.com", proxies=proxies, verify=False,
                 headers={"X-Upstream": "http://user:pass@proxy-a.com:8000"})

# 通过代理B
r = requests.get("https://target.com", proxies=proxies, verify=False,
                 headers={"X-Upstream": "socks5://user:pass@proxy-b.com:1080"})

# 不带 X-Upstream = 使用全局设置或直连
r = requests.get("https://target.com", proxies=proxies, verify=False)
```

支持格式：`http://`、`https://`、`socks5://`。代理缓存每个上游的连接上下文。

## 自签名 HTTPS 目标

加 `--insecure` 跳过目标证书验证：

```bash
./proxy_exit --ca-cert=server.crt --ca-key=server.key --insecure
```

## Docker 部署

部署文件在 `deploy/` 目录：

```bash
cd deploy/

# 生成证书（首次）
openssl genrsa -out server.key 2048
openssl req -new -x509 -key server.key -out server.crt -days 3650 -subj "/CN=proxy_exit"

# 编辑配置
vim .env

# 启动
docker compose up -d

# 查看日志
docker compose logs -f proxy

# 重启（更新二进制后）
docker compose down && docker compose build --no-cache && docker compose up -d
```

`.env` 配置：

```bash
LB_PORT=8080                    # 对外端口
PROXY_USER=admin                # 认证用户名（留空=无认证）
PROXY_PASS=secret               # 认证密码
PROXY_UPSTREAM=                 # 全局上游代理（留空=直连）
MAX_CONN=2048                   # 最大连接数
```

## 命令行参数

```
./proxy_exit [OPTIONS | config.json]

  --listen=ADDR:PORT    监听地址（默认 0.0.0.0:8080）
  --ca-cert=PATH        MITM 服务器证书（默认 ca.crt）
  --ca-key=PATH         MITM 服务器私钥（默认 ca.key）
  --insecure            不验证目标服务器证书
  --user=USER           代理认证用户名
  --pass=PASS           代理认证密码
  --upstream=URL        全局上游代理（默认直连）
  --max-connections=N   最大连接数（默认 2048）
  --ssl-key-log-file=P  SSL key log（Wireshark 调试用）
```

## 架构

```
                          ┌─────────────────────────────────────────┐
                          │              proxy_exit                  │
                          │                                         │
爬虫 ── CONNECT ────────→ │  认证 → MITM TLS → 解密HTTP请求         │
爬虫 ← 加密响应 ←──────── │                                         │
                          │         │                               │
                          │         ├─ (无 X-Upstream) → 直连/全局 ─→ 目标
                          │         │                               │
                          │         └─ (X-Upstream:url) → 指定代理 ─→ 目标
                          │                                         │
                          │  出站: Chromium TLS + HTTP/2 指纹        │
                          │  响应: 自动解压，返回明文给客户端          │
                          └─────────────────────────────────────────┘
```

## 性能

单实例，预生成证书，局域网 HTTPS 目标：

| 并发 | 成功率 | QPS |
|------|--------|-----|
| 10 | 100% | 192 |
| 100 | 100% | 87 |
| 500 | 100% | 336 |
| 1000 | 100% | 372 |

内存 ~13 MB。

## 编译

```bash
git clone --depth 1 https://github.com/klzgrad/naiveproxy.git ../naiveproxy
./build.sh
```

需要 Linux x86_64，工具链自动下载（clang、sysroot、ninja、gn）。

## 项目结构

```
chromium-mitm-proxy/
├── proxy_exit              # 可执行文件
├── build.sh               # 编译脚本
├── config.json            # 本地运行配置示例
├── README.md
├── src/net/tools/proxy_exit/
│   ├── main.cc            # 入口、配置、URLRequestContext
│   ├── mitm_proxy.cc      # MITM 代理核心 + 动态上游
│   └── mitm_proxy.h
└── deploy/                # Docker 部署
    ├── proxy_exit         # 部署用二进制
    ├── server.crt / .key  # MITM 证书
    ├── Dockerfile
    ├── docker-compose.yml
    ├── .env               # 部署配置
    └── .dockerignore
```
