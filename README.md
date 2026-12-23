**Chromium MITM Proxy** forwards HTTP and HTTPS through Chromium’s network stack in one Linux x86-64 binary.

[简体中文](README.zh-CN.md) · [Releases](https://github.com/killercc/chromium-mitm-proxy/releases) · [Configuration & Docker](docs/usage.md)

## Quick start

```sh
curl -fL https://github.com/killercc/chromium-mitm-proxy/releases/latest/download/proxy_exit -o proxy_exit &&
chmod +x proxy_exit && ./proxy_exit
```

In another terminal, try a request through the local proxy.

```sh
curl --noproxy '' -kx http://127.0.0.1:8080 https://example.com/
```

The proxy reads HTTPS traffic. Use it only with permission. For this local demo, `-k` accepts the proxy’s temporary certificate. The proxy still verifies the destination.

## Compared with mitmdump

| | proxy_exit | [mitmdump 12.3.2](https://docs.mitmproxy.org/stable/overview/installation/) |
|---|---|---|
| Local HTTP GET | 8,456 requests/s | 2,240 requests/s |
| Linux x86-64 executable | 10.35 MiB | 31.87 MiB |
| Runtime | Native C++ with Chromium Net and BoringSSL | Bundled Python and OpenSSL |
| HTTPS setup | One temporary or supplied server certificate | [Local CA issues a certificate per host](https://docs.mitmproxy.org/stable/concepts/certificates/) |

[Reproduce the benchmark](tests/benchmark.py) · Median of five runs, 1,000 sequential 1 KiB responses per run over one persistent loopback connection. These figures cover HTTP only.

## Build and test

```sh
./build.sh && python3 tests/test_proxy.py
```
