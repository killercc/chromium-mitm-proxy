**Chromium MITM Proxy** 使用 Chromium 网络栈转发 HTTP 和 HTTPS 请求，在 Linux x86-64 上只需一个可执行文件。

[English](README.md) · [下载版本](https://github.com/killercc/chromium-mitm-proxy/releases) · [配置](#配置) · [Docker](#docker) · [编译和测试](#编译和测试)

## 快速开始

```sh
curl -fL https://github.com/killercc/chromium-mitm-proxy/releases/latest/download/cmitm -o cmitm &&
chmod +x cmitm && ./cmitm
```

另开终端，通过本地代理发送请求。

```sh
curl --noproxy '' -kx http://127.0.0.1:8080 https://example.com/
```

代理会解密 HTTPS 流量，请仅在获得授权时使用。示例中的 `-k` 仅用于本地测试，让 curl 接受代理的临时证书。代理仍会校验目标站证书。

## 与 mitmdump 对比

| | cmitm | [mitmdump 12.3.2](https://docs.mitmproxy.org/stable/overview/installation/) |
|---|---|---|
| 本地 HTTP GET | 8,456 次/秒 | 2,240 次/秒 |
| Linux x86-64 可执行文件 | 10.35 MiB | 31.87 MiB |
| 运行依赖 | 原生 C++，内置 Chromium Net 和 BoringSSL | 自带 Python 和 OpenSSL |
| HTTPS 配置 | 自动生成一张临时证书，也可指定证书 | [本地 CA 按域名签发证书](https://docs.mitmproxy.org/stable/concepts/certificates/) |

单条回环长连接，每轮串行请求 1,000 次，每次响应 1 KiB，取 5 轮中位数。数据仅适用于此 HTTP 场景。[复现基准测试](#基准测试)

## 配置

`cmitm` 默认监听 `127.0.0.1:8080`，未启用认证。运行 `./cmitm --help` 查看全部参数。命令行参数优先于 [config.json](config.json)。下例修改监听端口，并禁止客户端按请求指定上游。

```sh
./cmitm config.json --listen=127.0.0.1:9090 --max-upstreams=0
```

- **证书**　所有目标共用一张服务器证书。用 `--ca-cert=server.crt --ca-key=server.key` 指定 PEM 证书链和匹配的未加密私钥。省略时读取工作目录中的 `ca.crt` 和 `ca.key`，两者都不存在时在内存中生成临时证书和密钥。客户端若校验主机名，证书必须覆盖目标域名。`--insecure` 会关闭出站证书验证，仅适合受控测试。
- **访问控制**　在私有 JSON 文件中设置 `user` 和 `pass` 启用 Basic 认证。请将访问限制在可信网络内，客户端会在建立 TLS 隧道前通过 HTTP 发送代理凭据。
- **上游**　默认直连目标站。用 `--upstream=URL` 指定全局上游，或用请求头 `X-Upstream: URL` 覆盖。HTTP 和 HTTPS 上游支持在 URL 中携带 Basic 凭据。SOCKS5 仅支持无认证模式。
- **响应**　由客户端处理重定向。Chromium 自动解压支持的编码。大响应和未知长度响应会按客户端读取进度分段传输。源站读取失败时，尚未开始响应则返回 502，已经开始传输则中断连接。
- **日志**　每 60 秒汇总请求数、代理错误、超时和平均耗时，设 `--stats-interval=0` 可关闭。`--net-log` 和 `--ssl-key-log-file` 输出含敏感数据，请妥善保护。

### 默认限制

| 限制 | 参数 | 直接运行 | Docker Compose |
|---|---|---:|---:|
| 入站连接数 | `--max-connections` | 2,048 | 256 |
| 动态上游缓存数量 | `--max-upstreams` | 32 | 16 |
| 上传缓冲区总量 | `--upload-budget-mib` | 64 MiB | 32 MiB |

单次上传超过 16 MiB 返回 413。上传缓冲区耗尽，或上游缓存已满且全部在用时，返回 503。请求头、TLS 握手、读写空闲、上传和响应总耗时的默认限制分别为 15、10、30、120 秒。

## Docker

将[发布文件](https://github.com/killercc/chromium-mitm-proxy/releases/latest/download/cmitm)放到 `deploy/cmitm`，或[自行编译](#编译和测试)。镜像只复制可执行文件，容器以 UID 65532 运行。如需调整限制、宿主机端口或认证信息，启动前将 [deploy/.env.example](deploy/.env.example) 复制为 `deploy/.env` 并编辑。

在仓库根目录运行以下命令。

```sh
cd deploy
docker compose up -d --build
```

如需挂载证书或启用负载均衡，可在 `deploy/` 目录中改用以下命令之一。同时启用两项时，用三个 `-f` 指定全部配置文件。

```sh
# 只读挂载 server.crt 和 server.key，需要允许 UID 65532 读取
docker compose -f docker-compose.yml -f docker-compose.certs.yml up -d --build

# 用 Nginx 向两个实例分配 TCP 连接，要求 Compose 支持 !reset
docker compose -f docker-compose.yml -f docker-compose.lb.yml up -d --build
```

停止时沿用相同的文件参数，将 `up -d --build` 换成 `down`。

## 编译和测试

需要 Linux x86-64、Git、curl 和 Python 3.11+，测试还需要 OpenSSL。构建脚本会将[固定版本的 NaiveProxy](NAIVEPROXY_REV) 下载至 `../naiveproxy`，同时生成 `./cmitm` 和 `deploy/cmitm`。可用 `NAIVE_DIR` 指定其他源码目录，用 `JOBS` 限制编译并行度。

```sh
./build.sh && python3 tests/test_proxy.py
```

### 基准测试

使用 [mitmdump 12.3.2 独立版](https://downloads.mitmproxy.org/12.3.2/mitmproxy-12.3.2-linux-x86_64.tar.gz)运行[基准测试脚本](tests/benchmark.py)。

```sh
python3 tests/benchmark.py ./cmitm /path/to/mitmdump
```

测试环境为 Ryzen 9 7950X、Linux x86-64、Python 3.12.3。每轮启动新进程，交替调整两款工具的测试顺序。先预热 100 次再计时，脚本校验状态码、响应内容和连接复用。计时不含启动耗时，体积按单个解压后的可执行文件计算。不同机器和负载下的结果会有差异。
