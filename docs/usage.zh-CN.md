# 配置与部署

[English](usage.md) · [快速开始](../README.zh-CN.md)

## 本地运行

运行 `./proxy_exit --help` 查看全部参数。默认监听 `127.0.0.1:8080`。可以传入 [config.json](../config.json)，命令行参数优先。

```sh
./proxy_exit config.json --listen=127.0.0.1:9090 --max-upstreams=0
```

- **证书**　所有目标共用一张服务器证书。用 `--ca-cert=server.crt --ca-key=server.key` 指定 PEM 证书链和匹配的未加密私钥。省略时优先读取工作目录中的 `ca.crt` 和 `ca.key`，两者都不存在时自动在内存中生成临时证书和密钥。客户端若校验主机名，证书必须覆盖目标域名。`--insecure` 会关闭出站证书验证，仅适合受控测试。
- **访问控制**　默认只监听本机，未启用认证。可在私有 JSON 文件中配置 `user` 和 `pass` 启用 Basic 认证。请限制在可信网络中访问，客户端通过 HTTP 连接代理时会在建立 TLS 隧道前发送认证信息。
- **上游**　默认直连。用 `--upstream=URL` 指定全局上游，或在 HTTP 请求中用 `X-Upstream: URL` 覆盖。HTTP 和 HTTPS 上游支持在 URL 中携带 Basic 凭据。SOCKS5 仅支持无认证模式。设置 `--max-upstreams=0` 可禁止客户端覆盖上游。
- **限制**　默认最多 2,048 条入站连接、32 个动态上游缓存，上传缓冲区总计 64 MiB。单次上传超过 16 MiB 返回 413。上传缓冲区耗尽，或缓存已满且全部在用时，返回 503。请求头、TLS 握手、读写空闲、上传和响应总耗时的默认限制分别为 15、10、30、120 秒。
- **响应**　由客户端处理重定向。Chromium 自动解压支持的编码。大响应和未知长度响应会按客户端读取进度分段传输。源站读取失败时，尚未开始响应则返回 502，已经开始传输则中断连接。
- **日志**　每 60 秒汇总请求数、代理错误、超时和平均耗时，设 `--stats-interval=0` 可关闭。可选的 `--net-log` 和 `--ssl-key-log-file` 输出含敏感数据，请妥善保护。

## Docker

本地编译，或将[发布文件](https://github.com/killercc/chromium-mitm-proxy/releases/latest/download/proxy_exit)放到 `deploy/proxy_exit`，从项目根目录运行以下命令。

```sh
cd deploy
docker compose up -d --build
```

复制 `.env.example` 为 `.env` 可调整限制、本机端口和认证信息。容器以 UID 65532 运行，镜像只复制可执行文件。下列两种可选配置可以单独使用，也可以通过多个 `-f` 组合。

```sh
# 只读挂载 server.crt 和 server.key，需要允许 UID 65532 读取
docker compose -f docker-compose.yml -f docker-compose.certs.yml up -d --build

# 用 Nginx 向两个实例分配 TCP 连接，要求 Compose 支持 !reset
docker compose -f docker-compose.yml -f docker-compose.lb.yml up -d --build
```

停止时沿用相同的文件参数，将 `up -d --build` 换成 `down`。

## 编译与基准测试

需要 Linux x86-64、Git、curl 和 Python 3.11+，测试时还需要 OpenSSL。`./build.sh` 会将[固定版本的 NaiveProxy](../NAIVEPROXY_REV) 下载至 `../naiveproxy`，同时生成 `./proxy_exit` 和 `deploy/proxy_exit`。可设置 `NAIVE_DIR` 指向一个新目录，或用 `JOBS` 限制编译并行度。

使用 [mitmdump 12.3.2 独立版](https://downloads.mitmproxy.org/12.3.2/mitmproxy-12.3.2-linux-x86_64.tar.gz) 复现 [README 中的对比](../README.zh-CN.md)。

```sh
python3 tests/benchmark.py ./proxy_exit /path/to/mitmdump
```

测试环境为 Ryzen 9 7950X、Linux x86-64、Python 3.12.3。每轮启动新进程，交替调整两款工具的测试顺序。先预热 100 次，再对 1,000 次 GET 校验状态码、响应内容和连接复用。计时不含启动耗时，体积按单个解压后的可执行文件计算。不同机器和负载下的结果会有差异。
