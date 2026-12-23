# Configuration and deployment

[简体中文](usage.zh-CN.md) · [Quick start](../README.md)

## Running locally

Run `./proxy_exit --help` for all flags. The default listener is `127.0.0.1:8080`. You can pass [config.json](../config.json) and override its values with flags.

```sh
./proxy_exit config.json --listen=127.0.0.1:9090 --max-upstreams=0
```

- **TLS** uses a single server certificate for all destinations. Pass both `--ca-cert=server.crt --ca-key=server.key` for a PEM chain and matching unencrypted key. Otherwise the proxy uses `ca.crt` and `ca.key` in the working directory if present, or generates an in-memory pair at startup. A client that checks hostnames needs a certificate valid for its target. `--insecure` disables upstream verification and is intended only for controlled tests.
- **Access** defaults to no authentication on loopback. Set `user` and `pass` in a private JSON file for Basic authentication. Keep the listener on a trusted network. The client-to-proxy HTTP connection sends proxy authentication before the TLS tunnel exists.
- **Routing** uses a direct connection by default. Set `--upstream=URL` globally or send `X-Upstream: URL` on the HTTP request to override it. HTTP and HTTPS upstreams support Basic credentials in the URL. SOCKS5 supports unauthenticated connections only. Set `--max-upstreams=0` to disallow client overrides.
- **Limits** default to 2,048 inbound connections, 32 cached dynamic upstreams and 64 MiB for upload buffers. An upload over 16 MiB returns 413. Exhausted upload capacity or a full cache with no idle entry returns 503. Deadlines are 15 s for headers, 10 s for TLS, 30 s idle and 120 s for upload plus response.
- **Responses** pass redirects to the client. Chromium decodes supported compression formats. Large and unknown-length bodies stream with backpressure. A failed origin read returns 502 before the response starts or interrupts a stream already in progress.
- **Logs** report cumulative request counts, proxy errors, timeouts and mean elapsed time every 60 seconds. Set `--stats-interval=0` to disable. Protect optional `--net-log` and `--ssl-key-log-file` output as sensitive data.

## Docker

Build locally or place the [release binary](https://github.com/killercc/chromium-mitm-proxy/releases/latest/download/proxy_exit) in `deploy/proxy_exit`. Run these commands from the repository root.

```sh
cd deploy
docker compose up -d --build
```

Copy `.env.example` to `.env` to change limits, the loopback port or credentials. The image runs as UID 65532. Only the binary enters the image. Choose either optional overlay below, or combine both with repeated `-f` flags.

```sh
# Mount server.crt and server.key read-only. UID 65532 needs read access.
docker compose -f docker-compose.yml -f docker-compose.certs.yml up -d --build

# Balance TCP connections across two replicas. Requires Compose with !reset support.
docker compose -f docker-compose.yml -f docker-compose.lb.yml up -d --build
```

Use the same file flags with `down` to stop the selected configuration.

## Build and benchmark

Use Linux x86-64, Git, curl and Python 3.11+ with OpenSSL for the tests. `./build.sh` fetches the [pinned NaiveProxy revision](../NAIVEPROXY_REV) into `../naiveproxy` and writes both `./proxy_exit` and `deploy/proxy_exit`. Set `NAIVE_DIR` to an unused path for a separate checkout. Set `JOBS` to limit parallel compilation.

For the [README comparison](../README.md), run the following with the [standalone mitmdump 12.3.2 binary](https://downloads.mitmproxy.org/12.3.2/mitmproxy-12.3.2-linux-x86_64.tar.gz).

```sh
python3 tests/benchmark.py ./proxy_exit /path/to/mitmdump
```

Measured on a Ryzen 9 7950X, Linux x86-64, Python 3.12.3. Each round starts fresh processes in alternating order, warms up with 100 GETs, then checks the status, body and connection reuse for 1,000 more GETs. Startup is excluded. Sizes are individual uncompressed executables. Results vary by machine and workload.
