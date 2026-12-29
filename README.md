**Chromium MITM Proxy** forwards HTTP and HTTPS through Chromium’s network stack in one Linux x86-64 binary.

[简体中文](README.zh-CN.md) · [Releases](https://github.com/killercc/chromium-mitm-proxy/releases) · [Configuration](#configuration) · [Fingerprints](#outbound-fingerprints) · [Docker](#docker) · [Build and test](#build-and-test)

## Quick start

```sh
curl -fL https://github.com/killercc/chromium-mitm-proxy/releases/latest/download/cmitm -o cmitm &&
chmod +x cmitm && ./cmitm
```

In another terminal, try a request through the local proxy.

```sh
curl --noproxy '' -kx http://127.0.0.1:8080 https://example.com/
```

The proxy decrypts HTTPS traffic. Use it only with permission. For this local demo, `-k` lets curl accept the proxy’s temporary certificate. The proxy still verifies the destination.

## Compared with mitmdump

| | cmitm (Chromium 159 SDK) | [mitmdump 12.3.2](https://docs.mitmproxy.org/stable/overview/installation/) |
|---|---|---|
| Local HTTP GET | 2,161 requests/s | 844 requests/s |
| Linux x86-64 executable | 25.01 MiB | 31.87 MiB |
| Runtime | Native C++ with Chromium Net and BoringSSL | Bundled Python and OpenSSL |
| HTTPS setup | One temporary or supplied server certificate | [Local CA issues a certificate per host](https://docs.mitmproxy.org/stable/concepts/certificates/) |

Median of five runs, each with 1,000 sequential 1 KiB responses over one persistent loopback connection. These figures cover HTTP only. [Reproduce the benchmark](#benchmark)

## Configuration

By default, `cmitm` listens on `127.0.0.1:8080` without authentication. Run `./cmitm --help` for all flags. Flags override [config.json](config.json). This example changes the port and disables per-request upstream selection.

```sh
./cmitm config.json --listen=127.0.0.1:9090 --max-upstreams=0
```

- All destinations share one **TLS certificate**. Supply a PEM chain and matching unencrypted key with `--ca-cert=server.crt --ca-key=server.key`. Otherwise, `cmitm` loads `ca.crt` and `ca.key` from the working directory or generates a temporary pair in memory if both are absent. Clients that verify hostnames need a certificate valid for the target. Use `--insecure` only in controlled tests to disable upstream certificate verification.
- For **Basic authentication**, set `user` and `pass` in a private JSON file. Keep the listener on a trusted network. Clients send proxy credentials over HTTP before the TLS tunnel exists.
- **Routing** defaults to a direct connection. Set `--upstream=URL` globally or override it with the `X-Upstream: URL` request header. HTTP and HTTPS upstreams accept Basic credentials in the URL. SOCKS5 supports unauthenticated connections only.
- Clients handle **redirects**. Chromium decodes supported compression formats. Large and unknown-length responses stream at the client’s pace. An origin read failure returns 502 before the response starts or interrupts an active stream.
- Every 60 seconds, **logs** report cumulative requests, proxy errors, timeouts and mean elapsed time. Set `--stats-interval=0` to disable. Protect the sensitive output of `--net-log` and `--ssl-key-log-file`.

### Outbound fingerprints

Set `ja3` and `h2` as JSON objects in the config file or pass them directly. CLI fields override individual file fields. Use `--ja3=default` or `--h2=default` to reset a section. Compose accepts the same JSON in `PROXY_JA3` and `PROXY_H2`.

```sh
./cmitm --ja3='{"groups":[4588,29,24,23],"prefer-aes-256":true}' \
        --h2='{"initial-window-size":1048576,"connection-window":4194304,"grease":false}'
```

| Field | Default | Effect and range |
|---|---|---|
| `ja3.groups` | `[4588,29,23,24]` | Reorder the TLS supported groups. Include each ID once. |
| `ja3.prefer-aes-256` | `false` | Prefer AES-256 for TLS 1.3. |
| `ja3.tls13-only` | `false` | Require TLS 1.3. Older servers will fail to connect. |
| `h2.header-table-size` | 65536 | HPACK dynamic table size, 0–65536 |
| `h2.max-header-list-size` | 262144 | Response header list limit, 1–262144 |
| `h2.max-concurrent-streams` | 1000 | Nonnegative integer or `null` to omit this setting |
| `h2.initial-window-size` | 6291456 | Initial receive window per stream, positive integer |
| `h2.connection-window` | 15728640 | Total connection receive window. The minimum of 65535 suppresses the initial WINDOW_UPDATE. |
| `h2.grease` | `true` | Include a random reserved entry in SETTINGS. |
| `h2.end-stream-data` | `false` | End bodyless requests with an empty DATA frame. |
| `h2.request-priority` | 5 | 0–5, affects H2 HEADERS weight and Chromium scheduling across protocols |

Sizes are in bytes. Integers are limited to 2147483647. Handshake settings apply to new outbound connections, including those opened through `X-Upstream`. Reused connections keep their handshake.

`ja3` adjusts ClientHello fields and cannot pin a JA3 hash. Chromium shuffles TLS extensions and controls H2 SETTINGS and pseudo-header order. It may omit SETTINGS entries that match protocol defaults.

### Default limits

| Limit | Flag | Standalone | Docker Compose |
|---|---|---:|---:|
| Inbound connections | `--max-connections` | 2,048 | 256 |
| Cached dynamic upstreams | `--max-upstreams` | 32 | 16 |
| Total upload buffers | `--upload-budget-mib` | 64 MiB | 32 MiB |

Uploads over 16 MiB return 413. Exhausted upload capacity or a full upstream cache with no idle entry returns 503. Default timeouts are 15 s for headers, 10 s for the TLS handshake, 30 s for idle I/O and 120 s for upload and response combined.

## Docker

Place the [release binary](https://github.com/killercc/chromium-mitm-proxy/releases/latest/download/cmitm) at `deploy/cmitm` or [build it](#build-and-test). The image copies only the binary and runs as UID 65532. To change limits, host port or credentials, copy [deploy/.env.example](deploy/.env.example) to `deploy/.env` and edit it before starting.

Run these commands from the repository root.

```sh
cd deploy
docker compose up -d --build
```

For optional settings, run one of these commands in `deploy/` instead. Combine both overlays by passing all three files with `-f`.

```sh
# Mount server.crt and server.key read-only. UID 65532 needs read access.
docker compose -f docker-compose.yml -f docker-compose.certs.yml up -d --build

# Balance TCP connections across two replicas. Requires Compose with !reset support.
docker compose -f docker-compose.yml -f docker-compose.lb.yml up -d --build
```

To stop, replace `up -d --build` with `down` and keep the same file flags.

## Build and test

Use Linux x86-64 with Bash, curl, GNU tar, xz, flock, Python 3.11+ and OpenSSL. By default, the build verifies and caches the [pinned Chromium Net SDK and Clang](chromium/packages.json) in `.chromium/`. Only the proxy and its native test need to be compiled.

```sh
./build.sh && python3 -m unittest discover -s tests
```

The executables `./cmitm` and `deploy/cmitm` embed ICU data and the Chrome Root Store. Local NSS roots are ignored. Redistribute the binary with `NOTICE` and the generated `THIRD_PARTY_NOTICES.txt`.

| Build | First download for [159.0.8154.112-r1](https://github.com/killercc/chromium-net/releases/tag/159.0.8154.112-r1) | Dependencies |
|---|---:|---|
| `./build.sh` | 122.80 MiB | SDK and Clang |
| `./build.sh --source` | 307.55 MiB | Selected sources, Clang and build tools. Edit the printed source tree and rerun the same command. |
| `./build.sh --upstream` | 4.46 GiB | [Official Chromium archive](chromium/source.sha256) and `patch`. Setting `CHROMIUM_ARCHIVE` selects this mode with a local archive. |

Set `JOBS` to limit parallelism, `CHROMIUM_CACHE` to move the cache or `CHROMIUM_PACKAGES` to use a directory of local Net archives. Use `--offline` to forbid downloads and `--prepare-only` to check the build graph without compiling. Both options can be combined.

`python3 chromium/update.py` compares the pin, the latest Chromium Net release and Linux Stable using metadata only. Add `--write` to pin the latest published Net packages and the matching upstream archive, then rebuild and test.

### Benchmark

Run the [benchmark script](tests/benchmark.py) with the [standalone mitmdump 12.3.2 binary](https://downloads.mitmproxy.org/12.3.2/mitmproxy-12.3.2-linux-x86_64.tar.gz).

```sh
python3 tests/benchmark.py ./cmitm /path/to/mitmdump
```

[Measured on GitHub Actions](https://github.com/killercc/chromium-mitm-proxy/actions/runs/52438885743/job/162216957644) on an AMD EPYC 7763 running Linux x86-64, with a Python 3.12.3 test client. Each round starts fresh processes, alternates their order and warms up with 100 GETs before timing. The script checks status, body and connection reuse. Startup is excluded. Sizes are uncompressed executables. Results vary by machine and workload.
