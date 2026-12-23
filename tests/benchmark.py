"""Compare two Linux release binaries using the same loopback HTTP workload.

Run with Python 3.11+ from the project root:
    python3 tests/benchmark.py ./proxy_exit /path/to/mitmdump
"""

import argparse
from contextlib import contextmanager
from http.client import HTTPConnection
from pathlib import Path
import platform
import socket
from statistics import median
import subprocess
import tempfile
import time

from test_proxy import HOST, Origin, server, unused_port

PAYLOAD = b"x" * 1024


class LocalOrigin(Origin):
    disable_nagle_algorithm = True

    def do_GET(self):
        self.reply(PAYLOAD)


@contextmanager
def launch(binary, kind):
    port = unused_port()
    with tempfile.TemporaryDirectory() as tmp:
        if kind == "proxy_exit":
            args = [f"--listen={HOST}:{port}", "--stats-interval=0"]
        else:
            args = ["-q", "--listen-host", HOST, "--listen-port", str(port),
                    "--set", f"confdir={tmp}"]
        proc = subprocess.Popen([binary, *args], cwd=tmp, stdout=subprocess.DEVNULL,
                                stderr=subprocess.DEVNULL)
        try:
            for _ in range(500):
                if proc.poll() is not None:
                    raise RuntimeError(f"{kind} exited with code {proc.returncode}")
                try:
                    with socket.create_connection((HOST, port), timeout=1):
                        break
                except OSError:
                    time.sleep(0.02)
            else:
                raise TimeoutError(f"{kind} failed to start")
            yield port
        finally:
            proc.terminate()
            try:
                proc.wait(5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()


def run(port, url, count):
    client = HTTPConnection(HOST, port, timeout=5)
    client.connect()
    sock = client.sock
    try:
        for i in range(count + 100):
            if i == 100:
                started = time.perf_counter()
            client.request("GET", url)
            res = client.getresponse()
            if res.status != 200 or res.read() != PAYLOAD or client.sock is not sock:
                raise RuntimeError("status, payload or connection reuse mismatch")
        return count / (time.perf_counter() - started)
    finally:
        client.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("proxy_exit", type=Path)
    parser.add_argument("mitmdump", type=Path)
    parser.add_argument("--requests", type=int, default=1000)
    parser.add_argument("--rounds", type=int, default=5)
    args = parser.parse_args()
    if args.requests < 1 or args.rounds < 1:
        parser.error("request count and rounds must be positive")

    print(platform.platform(), "Python", platform.python_version(), flush=True)
    results = {"proxy_exit": [], "mitmdump": []}
    with server(LocalOrigin) as origin:
        url = f"http://{HOST}:{origin.server_port}/data"
        for i in range(args.rounds):
            for kind in (reversed(results) if i % 2 else results):
                binary = getattr(args, kind).resolve(strict=True)
                with launch(binary, kind) as port:
                    rate = run(port, url, args.requests)
                results[kind].append(rate)
                print(f"{kind} round {i + 1}: {rate:.0f} req/s", flush=True)
    for kind, values in results.items():
        size = getattr(args, kind).stat().st_size / (1024 * 1024)
        print(f"{kind}: median {median(values):.0f} req/s, {size:.2f} MiB")


if __name__ == "__main__":
    main()
