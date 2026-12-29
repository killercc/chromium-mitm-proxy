"""End-to-end checks against a locally built proxy and loopback-only origins."""

import base64
import contextlib
import gzip
import hashlib
import http.client
import json
import select
import os
from pathlib import Path
import socket
import ssl
import subprocess
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

HOST = "127.0.0.1"
BINARY = Path(os.environ.get("CMITM", "./cmitm")).resolve()
BLOCK = bytes(range(256)) * 256


class Origin(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    def handle(self):
        self.connection.settimeout(5)
        with contextlib.suppress(ConnectionError, TimeoutError, ssl.SSLError):
            super().handle()

    def reply(self, body, code=200, **headers):
        self.send_response(code)
        for key, value in headers.items():
            self.send_header(key.replace("_", "-"), value)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", "0")))
        if self.path == "/hold-post":
            self.server.entered.set()
            self.server.resume.wait(4)
        self.reply(hashlib.sha256(body).hexdigest().encode())

    def do_GET(self):
        if self.path == "/redirect":
            self.reply(b"redirect body", 302, Location="/final", Set_Cookie="test=abc")
        elif self.path == "/final":
            self.server.entered.set()
            self.reply(b"followed")
        elif self.path == "/stall":
            self.server.resume.wait(4)
            self.reply(b"late")
        elif self.path == "/headers":
            self.reply(str(self.headers).encode())
        elif self.path == "/short":
            self.send_response(200)
            self.send_header("Content-Length", "100")
            self.end_headers()
            self.wfile.write(b"abc")
            self.close_connection = True
        elif self.path == "/long-short":
            self.send_response(200)
            self.send_header("Content-Length", str(2 * len(BLOCK)))
            self.end_headers()
            self.wfile.write(BLOCK)
            self.close_connection = True
        elif self.path == "/stream":
            self.send_response(200)
            self.send_header("Content-Length", str(16 * 1024 * 1024))
            self.end_headers()
            self.wfile.write(BLOCK)
            # The proxy must deliver the first bytes before we finish the body.
            if not self.server.resume.wait(4):
                self.close_connection = True
                return
            for _ in range(255):
                self.wfile.write(BLOCK)
        elif self.path == "/bad-chunks":
            self.send_response(200)
            self.send_header("Transfer-Encoding", "chunked")
            self.end_headers()
            self.wfile.write(b"3\r\nabc\r\n")
            self.close_connection = True
        elif self.path == "/gzip":
            self.reply(gzip.compress(BLOCK * 4), Content_Encoding="gzip")
        else:
            self.reply(self.path.encode())

    do_HEAD = do_GET


class Upstream(Origin):
    """A local stub that never opens an outbound connection."""

    def do_CONNECT(self):
        self.server.tunnels.append(self.headers.get("Proxy-Authorization"))
        self.send_response_only(200, "Connection Established")
        self.end_headers()
        self.close_connection = True
        # Terminate the tunnel locally to observe headers delivered to an origin.
        with self.server.target_tls.wrap_socket(self.connection, server_side=True) as tls:
            Origin(tls, self.client_address, self.server)

    def do_GET(self):
        self.server.authorization = self.headers.get("Proxy-Authorization")
        if self.path.endswith("/hold"):
            self.server.entered.set()
            self.server.resume.wait(4)
        self.server.forwarded = dict(self.headers)
        self.reply(str(self.server.server_port).encode())


@contextlib.contextmanager
def server(handler, cert=None, key=None):
    with ThreadingHTTPServer((HOST, 0), handler) as srv:
        srv.resume = threading.Event()
        srv.tunnels = []
        srv.entered = threading.Event()
        if cert:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.load_cert_chain(cert, key)
            srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
        thread = threading.Thread(target=srv.serve_forever, args=(0.05,), daemon=True)
        thread.start()
        try:
            yield srv
        finally:
            srv.resume.set()
            srv.shutdown()
            thread.join()


def unused_port():
    with socket.socket() as sock:
        sock.bind((HOST, 0))
        return sock.getsockname()[1]


class ProxyCase(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = cls.enterClassContext(tempfile.TemporaryDirectory())
        cls.cert = Path(cls.tmp) / "server.crt"
        cls.key = Path(cls.tmp) / "server.key"
        subprocess.run(
            ["openssl", "req", "-new", "-newkey", "rsa:2048", "-nodes",
             "-x509", "-days", "1", "-subj", "/CN=localhost",
             "-addext", "subjectAltName=IP:127.0.0.1",
             "-keyout", cls.key, "-out", cls.cert],
            check=True, stderr=subprocess.PIPE,
        )
        cls.http = cls.enterClassContext(server(Origin))
        cls.https = cls.enterClassContext(server(Origin, cls.cert, cls.key))

    def start(self, *options, automatic=False, insecure=True):
        self.port = unused_port()
        self.log = self.enterContext(tempfile.TemporaryFile())
        args = [BINARY, f"--listen={HOST}:{self.port}"]
        if not automatic:
            args.extend([f"--ca-cert={self.cert}", f"--ca-key={self.key}"])
        if insecure:
            args.append("--insecure")
        self.proc = subprocess.Popen(
            [*args, *options], cwd=self.tmp, stdout=self.log, stderr=subprocess.STDOUT,
        )
        self.addCleanup(self.stop)
        for _ in range(200):
            if self.proc.poll() is not None:
                self.fail(self.logs())
            try:
                with socket.create_connection((HOST, self.port), timeout=0.2):
                    return
            except OSError:
                time.sleep(0.02)
        self.fail("proxy never listened: " + self.logs())

    def logs(self):
        return os.pread(self.log.fileno(), 65536, 0).decode(errors="replace")

    def stop(self):
        rc = self.proc.poll()
        if rc is None:
            self.proc.terminate()
            try:
                self.proc.wait(5)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait()
                self.fail("proxy failed to stop")
        else:
            self.fail(f"proxy exited unexpectedly ({rc}): {self.logs()}")

    def connect(self, tls=False):
        if tls:
            context = ssl.create_default_context(cafile=str(self.cert))
            conn = http.client.HTTPSConnection(HOST, self.port, timeout=3, context=context)
            conn.set_tunnel(HOST, self.https.server_port)
        else:
            conn = http.client.HTTPConnection(HOST, self.port, timeout=3)
        self.addCleanup(conn.close)
        conn.connect()
        return conn

    def url(self, path):
        return f"http://{HOST}:{self.http.server_port}{path}"

    def get(self, path, **headers):
        conn = self.connect()
        conn.request("GET", self.url(path), headers=headers)
        return conn.getresponse()


class ProxyTest(ProxyCase):
    def test_cli_name(self):
        help_text = subprocess.check_output([BINARY, "--help"], text=True, timeout=3)
        self.assertEqual(help_text.splitlines()[0], "Usage: cmitm [config.json] [OPTIONS]")
        invalid = subprocess.run([BINARY, "--unknown-option"], capture_output=True,
                                 text=True, timeout=3)
        self.assertEqual(invalid.returncode, 1)
        self.assertIn("Run cmitm --help", invalid.stderr)

    def test_zero_config_certificate(self):
        self.start(automatic=True)
        # Only the local client accepts the ephemeral, single-name certificate.
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        conn = http.client.HTTPSConnection(HOST, self.port, timeout=3, context=ctx)
        self.addCleanup(conn.close)
        conn.set_tunnel(HOST, self.https.server_port)
        conn.request("GET", "/ok")
        self.assertEqual(conn.getresponse().read(), b"/ok")
        self.assertFalse((Path(self.tmp) / "ca.key").exists())
        self.assertIn("temporary in-memory", self.logs())

    def test_origin_verification_enabled_by_default(self):
        self.start(insecure=False)
        conn = self.connect(tls=True)
        conn.request("GET", "/")
        self.assertEqual(conn.getresponse().status, 502)

    def test_incomplete_certificate_configuration(self):
        for options in [[f"--ca-key={self.key}"], ["--ca-key=missing", "--ca-cert=missing"]]:
            result = subprocess.run([BINARY, f"--listen={HOST}:{unused_port()}", *options],
                                    cwd=self.tmp, capture_output=True, timeout=3)
            self.assertEqual(result.returncode, 1)

    def test_split_upload(self):
        self.start()
        for tls in (False, True):
            for size in (32, 131072):
                with self.subTest(tls=tls, size=size):
                    conn = self.connect(tls)
                    body = (BLOCK * 2)[:size]
                    conn.putrequest("POST", "/echo" if tls else self.url("/echo"))
                    conn.putheader("Content-Length", str(size))
                    conn.endheaders()
                    time.sleep(0.03)
                    for offset in range(0, size, 1021):
                        conn.send(body[offset:offset + 1021])
                    res = conn.getresponse()
                    self.assertEqual(res.status, 200)
                    self.assertEqual(res.read(), hashlib.sha256(body).hexdigest().encode())

    def test_chunked_upload(self):
        self.start()
        conn = self.connect()
        conn.request("POST", self.url("/echo"), [b"one", BLOCK, b"last"], encode_chunked=True)
        res = conn.getresponse()
        self.assertEqual(res.status, 200)
        self.assertEqual(res.read(), hashlib.sha256(b"one" + BLOCK + b"last").hexdigest().encode())

    def test_expect_continue(self):
        self.start()
        conn = self.connect()
        conn.putrequest("POST", self.url("/echo"))
        conn.putheader("Expect", "100-continue")
        conn.putheader("Content-Length", "3")
        conn.endheaders()
        self.assertEqual(conn.sock.recv(1024), b"HTTP/1.1 100 Continue\r\n\r\n")
        conn.send(b"abc")
        self.assertEqual(conn.getresponse().read(), hashlib.sha256(b"abc").hexdigest().encode())

    def test_bad_framing(self):
        self.start()
        for headers, code in [
            ("Content-Length: -1", 400),
            ("Content-Length: 1\r\nContent-Length: 2", 400),
            ("Transfer-Encoding: chunked\r\nContent-Length: 2", 400),
            ("Content-Length: 99999999999", 413),
            ("Expect: unknown", 417),
        ]:
            with self.subTest(headers=headers):
                conn = self.connect()
                conn.send(f"POST {self.url('/')} HTTP/1.1\r\nHost: local\r\n{headers}\r\n\r\n".encode())
                res = http.client.HTTPResponse(conn.sock)
                res.begin()
                self.assertEqual(res.status, code)
                self.assertTrue(res.read())

    def test_short_response(self):
        self.start()
        self.assertEqual(self.get("/short").status, 502)

    def test_interrupted_stream(self):
        self.start()
        res = self.get("/long-short")
        self.assertEqual(res.status, 200)
        with self.assertRaises(http.client.IncompleteRead):
            res.read()

    def test_stream_response(self):
        self.start()
        self.http.resume.clear()
        try:
            res = self.get("/stream")
            self.assertEqual(res.read(1024), BLOCK[:1024])
        finally:
            self.http.resume.set()
        digest = hashlib.sha256(BLOCK[:1024])
        while piece := res.read(65536):
            digest.update(piece)
        expected = hashlib.sha256()
        for _ in range(256):
            expected.update(BLOCK)
        self.assertEqual(digest.digest(), expected.digest())

    def test_interrupted_chunked(self):
        self.start()
        res = self.get("/bad-chunks")
        self.assertTrue(res.chunked)
        with self.assertRaises(http.client.IncompleteRead):
            res.read()

    def test_head(self):
        self.start()
        conn = self.connect()
        conn.request("HEAD", self.url("/hello"))
        res = conn.getresponse()
        self.assertEqual(res.getheader("Content-Length"), "6")
        self.assertEqual(res.read(), b"")

    def test_host_resolver_rules(self):
        self.start(f"--host-resolver-rules=MAP local.test {HOST}")
        conn = self.connect()
        conn.request("GET", f"http://local.test:{self.http.server_port}/mapped")
        self.assertEqual(conn.getresponse().read(), b"/mapped")

    def test_international_hostname(self):
        upstream = self.enterContext(server(Upstream))
        self.start(f"--upstream=http://{HOST}:{upstream.server_port}")
        conn = self.connect()
        conn.request("GET", "http://b%C3%BCcher.test/idn", headers={"Host": "unused.test"})
        response = conn.getresponse()
        self.assertEqual(response.status, 200, self.logs())
        self.assertEqual(response.read(), str(upstream.server_port).encode())
        self.assertEqual(upstream.forwarded["Host"], "xn--bcher-kva.test")

    def test_upstream_auth_and_override(self):
        first = self.enterContext(server(Upstream))
        second = self.enterContext(server(Upstream))
        self.start(f"--upstream=http://user:p%40ss@{HOST}:{first.server_port}")
        target = "http://origin.test/?hidden=secret-query"
        for upstream, expected, credentials in [
            (None, first, b"user:p@ss"),
            (f"http://test:other-pass@{HOST}:{second.server_port}", second, b"test:other-pass"),
            (None, first, b"user:p@ss"),
        ]:
            conn = self.connect()
            conn.request("GET", target, headers={"X-Upstream": upstream} if upstream else {})
            res = conn.getresponse()
            self.assertEqual(res.status, 200, self.logs())
            self.assertEqual(res.read(), str(expected.server_port).encode())
            self.assertEqual(expected.authorization, "Basic " + base64.b64encode(credentials).decode())
            self.assertNotIn("X-Upstream", expected.forwarded)
            self.assertEqual(expected.tunnels, [])
        for secret in ("p%40ss", "p@ss", "other-pass", "secret-query"):
            self.assertNotIn(secret, self.logs())

    def test_https_upstream_credentials_stay_on_connect(self):
        upstream = self.enterContext(server(Upstream))
        upstream.target_tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        upstream.target_tls.load_cert_chain(self.cert, self.key)
        self.start(f"--upstream=http://user:password@{HOST}:{upstream.server_port}")
        conn = self.connect()
        conn.request("GET", "https://origin.test/headers")
        res = conn.getresponse()
        self.assertEqual(res.status, 200, self.logs())
        self.assertEqual(upstream.tunnels, ["Basic dXNlcjpwYXNzd29yZA=="])
        self.assertNotIn(b"proxy-authorization", res.read().lower())

    def test_cache_never_evicts_live_requests(self):
        first = self.enterContext(server(Upstream))
        second = self.enterContext(server(Upstream))
        self.start("--max-upstreams=1")
        def route(srv):
            return {"X-Upstream": f"http://{HOST}:{srv.server_port}"}

        held = self.connect()
        held.request("GET", "http://origin.test/hold", headers=route(first))
        try:
            self.assertTrue(first.entered.wait(2))
            self.assertEqual(self.get("/", **route(second)).status, 503)
        finally:
            first.resume.set()
        self.assertEqual(held.getresponse().read(), str(first.server_port).encode())
        for endpoint in (second, first, second):
            conn = self.connect()
            conn.request("GET", "http://origin.test/", headers=route(endpoint))
            self.assertEqual(conn.getresponse().read(), str(endpoint.server_port).encode())

    def test_inbound_limit_above_chromium_proxy_pool_maximum(self):
        self.start("--max-connections=4096")
        self.assertEqual(self.get("/ok").read(), b"/ok")

    def test_inbound_limit_and_resume(self):
        config = Path(self.tmp) / "limited.json"
        config.write_text(json.dumps({"max-connections": 1}))
        self.start(config)
        first = self.connect()
        first.putrequest("POST", self.url("/"))
        first.putheader("Expect", "100-continue")
        first.putheader("Content-Length", "1")
        first.endheaders()
        self.assertIn(b"100 Continue", first.sock.recv(1024))
        second = self.connect()
        second.request("GET", self.url("/queued"))
        self.assertEqual(select.select([second.sock], [], [], 0.1)[0], [])
        first.close()
        self.assertEqual(second.getresponse().read(), b"/queued")

    def test_timeouts(self):
        self.start("--header-timeout=1", "--handshake-timeout=1",
                   "--idle-timeout=2", "--request-timeout=1")
        header, upload, handshake, origin = [self.connect() for _ in range(4)]
        header.send(b"GET / HTTP/1.1\r\n")
        upload.putrequest("POST", self.url("/"))
        upload.putheader("Content-Length", "123")
        upload.endheaders(b"x")
        handshake.send(b"CONNECT localhost:443 HTTP/1.1\r\nHost: localhost\r\n\r\n")
        self.assertIn(b"200 Connection Established", handshake.sock.recv(1024))
        self.http.resume.clear()
        try:
            origin.request("GET", self.url("/stall"))
            incomplete = http.client.HTTPResponse(header.sock)
            incomplete.begin()
            self.assertEqual(incomplete.status, 408)
            self.assertEqual(upload.getresponse().status, 408)
            self.assertEqual(handshake.sock.recv(1), b"")
            self.assertEqual(origin.getresponse().status, 504)
        finally:
            self.http.resume.set()
        self.assertEqual(self.get("/alive").read(), b"/alive")

    def test_keep_alive_http_and_https(self):
        self.start()
        for tls in (False, True):
            conn = self.connect(tls)
            original = conn.sock
            for path, expected in [("/gzip", BLOCK * 4), ("/second", b"/second")]:
                conn.request("GET", path if tls else self.url(path))
                res = conn.getresponse()
                self.assertEqual(res.read(), expected)
                self.assertIs(conn.sock, original)
            conn.request("GET", "/end" if tls else self.url("/end"),
                         headers={"Connection": "close"})
            res = conn.getresponse()
            self.assertEqual(res.read(), b"/end")
            self.assertTrue(res.will_close)

    def test_pipelining_keeps_message_boundaries(self):
        self.start()
        for headers, body in [
            ("Content-Length: 3", b"abc"),
            ("Transfer-Encoding: chunked", b"3\r\nabc\r\n0\r\n\r\n"),
        ]:
            with self.subTest(headers=headers):
                conn = self.connect()
                conn.send(f"POST {self.url('/')} HTTP/1.1\r\nHost: local\r\n{headers}\r\n\r\n".encode()
                          + body + f"GET {self.url('/next')} HTTP/1.1\r\nHost: local\r\nConnection: close\r\n\r\n".encode())
                with conn.sock.makefile("rb") as f:
                    for expected in (hashlib.sha256(b"abc").hexdigest().encode(), b"/next"):
                        self.assertIn(b"200 OK", f.readline())
                        h = http.client.parse_headers(f)
                        self.assertEqual(f.read(int(h["Content-Length"])), expected)
                    self.assertEqual(f.read(), b"")

    def test_proxy_auth_per_plain_request(self):
        self.start("--user=test", "--pass=secret")
        conn = self.connect()
        conn.request("GET", self.url("/headers"),
                     headers={"Proxy-Authorization": "Basic dGVzdDpzZWNyZXQ="})
        res = conn.getresponse()
        self.assertEqual(res.status, 200)
        self.assertNotIn(b"Proxy-Authorization", res.read())
        conn.request("GET", self.url("/"))
        res = conn.getresponse()
        self.assertEqual(res.status, 407)
        self.assertEqual(res.getheader("Proxy-Authenticate"), 'Basic realm="cmitm"')
        self.assertTrue(res.read())

    def test_aggregate_stats(self):
        self.start("--stats-interval=1")
        self.assertEqual(self.get("/?token=hidden").status, 200)
        self.assertEqual(self.get("/short").status, 502)
        until = time.monotonic() + 3
        while time.monotonic() < until:
            if "requests=2 proxy_errors=1" in self.logs():
                break
            time.sleep(0.05)
        summary = self.logs()
        self.assertIn("requests=2 proxy_errors=1", summary)
        self.assertIn("mean_ms=", summary)
        self.assertNotIn("token=hidden", summary)

    def test_idle_deadline(self):
        self.start("--idle-timeout=1")
        conn = self.connect()
        conn.putrequest("POST", self.url("/"))
        conn.putheader("Content-Length", "123")
        conn.endheaders(b"x")
        self.assertEqual(conn.getresponse().status, 408)

    def test_aggregate_upload_budget_and_release(self):
        self.start("--upload-budget-mib=1")
        self.http.entered.clear()
        self.http.resume.clear()
        first = self.connect()
        try:
            first.request("POST", self.url("/hold-post"), BLOCK * 16)
            self.assertTrue(self.http.entered.wait(2))
            other = self.connect()
            other.request("POST", self.url("/"), b"abc")
            self.assertEqual(other.getresponse().status, 503)
        finally:
            self.http.resume.set()
        self.assertEqual(first.getresponse().read(), hashlib.sha256(BLOCK * 16).hexdigest().encode())
        first.request("POST", self.url("/"), b"abc")
        self.assertEqual(first.getresponse().read(), hashlib.sha256(b"abc").hexdigest().encode())

    def test_invalid_limits(self):
        for opt in ("--max-connections=0", "--max-connections=bad",
                    "--max-upstreams=-1", "--listen=127.0.0.1:99999"):
            result = subprocess.run([BINARY, opt], capture_output=True, timeout=3)
            self.assertEqual(result.returncode, 1)
            self.assertIn(b"Invalid option", result.stderr)

    def test_disable_dynamic_upstreams(self):
        self.start("--max-upstreams=0")
        self.assertEqual(self.get("/", **{"X-Upstream": "http://localhost"}).status, 403)
        self.assertEqual(self.get("/").status, 200)

    def test_invalid_upstream(self):
        self.start()
        for value in ("ftp://localhost", "http://localhost:0", "socks5://user:pass@localhost:1080"):
            with self.subTest(value=value):
                self.assertEqual(self.get("/", **{"X-Upstream": value}).status, 400)

    def test_redirect_returned_to_client(self):
        self.start()
        self.http.entered.clear()
        res = self.get("/redirect")
        self.assertEqual(res.status, 302)
        self.assertEqual(res.getheader("Location"), "/final")
        self.assertEqual(res.getheader("Set-Cookie"), "test=abc")
        self.assertEqual(res.read(), b"redirect body")
        self.assertFalse(self.http.entered.is_set())
        self.assertNotIn(b"test=abc", self.get("/headers").read())

    def test_decoding(self):
        self.start()
        res = self.get("/gzip")
        self.assertIsNone(res.getheader("Content-Encoding"))
        self.assertEqual(res.read(), BLOCK * 4)


if __name__ == "__main__":
    unittest.main(verbosity=2)
