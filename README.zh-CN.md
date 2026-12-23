**Chromium MITM Proxy** 是一个使用 Chromium 网络栈转发 HTTP 和 HTTPS 请求的代理，Linux x86-64 下单个可执行文件即可运行。

[English](README.md) · [下载版本](https://github.com/killercc/chromium-mitm-proxy/releases) · [配置与 Docker 部署](docs/usage.zh-CN.md)

## 快速开始

```sh
curl -fL https://github.com/killercc/chromium-mitm-proxy/releases/latest/download/proxy_exit -o proxy_exit &&
chmod +x proxy_exit && ./proxy_exit
```

另开终端，通过本地代理发送请求。

```sh
curl --noproxy '' -kx http://127.0.0.1:8080 https://example.com/
```

代理会解密 HTTPS 流量，请仅在获得授权时使用。示例中的 `-k` 仅用于本地测试，让 curl 接受代理的临时证书。代理仍会校验目标站证书。

## 与 mitmdump 对比

| | proxy_exit | [mitmdump 12.3.2](https://docs.mitmproxy.org/stable/overview/installation/) |
|---|---|---|
| 本地 HTTP GET | 8,456 次/秒 | 2,240 次/秒 |
| Linux x86-64 可执行文件 | 10.35 MiB | 31.87 MiB |
| 运行依赖 | 原生 C++，内置 Chromium Net 和 BoringSSL | 自带 Python 和 OpenSSL |
| HTTPS 配置 | 自动生成一张临时证书，也可指定证书 | [本地 CA 按域名签发证书](https://docs.mitmproxy.org/stable/concepts/certificates/) |

[复现基准测试](tests/benchmark.py) · 单条回环长连接，每轮串行请求 1,000 次，每次响应 1 KiB，取 5 轮中位数。数据仅适用于此 HTTP 场景。

## 编译和测试

```sh
./build.sh && python3 tests/test_proxy.py
```
