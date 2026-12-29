"""Observe cmitm's outbound ClientHello and HTTP/2 preface on loopback."""

from dataclasses import dataclass
import io
import json
from pathlib import Path
import socket
import ssl
import struct
import subprocess
import unittest

from test_proxy import BINARY, HOST, ProxyCase


def read_vector(stream, width=2):
    return stream.read(int.from_bytes(stream.read(width), "big"))


def tls_ids(data):
    # JA3 omits GREASE code points.
    return [n for n, in struct.iter_unpack("!H", data)
            if n not in range(0x0a0a, 0xfb00, 0x1010)]


def client_hello(data):
    stream = io.BytesIO(data)
    stream.read(4 + 2 + 32)  # Handshake header, legacy version, random.
    read_vector(stream, 1)  # session ID
    ciphers = tls_ids(read_vector(stream))
    read_vector(stream, 1)  # compression
    extensions = io.BytesIO(read_vector(stream))
    fields = {}
    while kind := extensions.read(2):
        fields[int.from_bytes(kind, "big")] = read_vector(extensions)
    return ciphers, tls_ids(fields[10][2:]), tls_ids(fields[43][1:])


@dataclass
class Observed:
    ciphers: list[int]
    groups: list[int]
    versions: list[int]
    settings: dict[int, int]
    window: int
    frames: list[int]
    weight: int


class FingerprintTest(ProxyCase):
    def observe(self, via_proxy=False):
        hellos = []

        def record(sock, direction, version, content_type, msg_type, data):
            if direction == "read" and content_type == 22 and msg_type == 1:
                hellos.append(data)

        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(self.cert, self.key)
        context.set_alpn_protocols(["h2"])
        # CPython exposes the complete handshake message even across records.
        context._msg_callback = record
        with socket.create_server((HOST, 0)) as listener:
            listener.settimeout(4)
            endpoint = f"{HOST}:{listener.getsockname()[1]}"
            conn = self.connect()
            if via_proxy:
                conn.request("GET", "https://origin.test/",
                             headers={"X-Upstream": "http://" + endpoint})
            else:
                conn.request("GET", f"https://{endpoint}/")
            raw, _ = listener.accept()
            with raw:
                raw.settimeout(4)
                if via_proxy:
                    with raw.makefile("rb") as tunnel:
                        self.assertTrue(tunnel.readline().startswith(b"CONNECT origin.test:443 "))
                        while tunnel.readline() not in (b"\r\n", b""):
                            pass
                    raw.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                with context.wrap_socket(raw, server_side=True) as tls:
                    self.assertEqual(tls.selected_alpn_protocol(), "h2")
                    with tls.makefile("rb") as stream:
                        self.assertEqual(stream.read(24), b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")
                        frames, settings, window = [], {}, 65535
                        weight = None
                        for _ in range(12):
                            size, kind, flags, sid = struct.unpack("!3sBBI", stream.read(9))
                            payload = stream.read(int.from_bytes(size, "big"))
                            frames.append(kind)
                            if kind == 4 and not flags & 1:  # SETTINGS
                                settings.update(struct.iter_unpack("!HI", payload))
                            elif kind == 8 and sid == 0:  # WINDOW_UPDATE
                                window += int.from_bytes(payload, "big")
                            elif kind == 1:  # HEADERS, with PRIORITY flag
                                self.assertTrue(flags & 0x20)
                                weight = payload[5 if flags & 8 else 4] + 1
                            elif kind == 0:  # Empty DATA closes a bodyless request.
                                self.assertEqual(payload, b"")
                            if kind in (0, 1) and flags & 1:
                                break
                        else:
                            self.fail("No HTTP/2 END_STREAM received")
                    self.assertEqual(frames[0], 4)
                    # After acknowledging a reduced HPACK limit, the encoder
                    # must signal the new table size before the first header.
                    headers = b"\x20\x88" if settings.get(1, 4096) < 4096 else b"\x88"
                    tls.sendall(struct.pack("!3sBBI", bytes(3), 4, 0, 0) +
                                struct.pack("!3sBBI", bytes(3), 4, 1, 0) +
                                struct.pack("!3sBBI", len(headers).to_bytes(3, "big"),
                                            1, 5, sid) + headers)
                    response = conn.getresponse()
                    self.assertEqual(response.status, 200, self.logs())
                    response.read()
        self.assertTrue(hellos)
        return Observed(*client_hello(hellos[0]), settings, window, frames, weight)

    def check_defaults(self, seen):
        self.assertEqual(seen.groups, [4588, 29, 23, 24])
        self.assertEqual(seen.versions, [0x0304, 0x0303])
        self.assertEqual(seen.window, 15728640)
        self.assertEqual(seen.weight, 256)
        self.assertEqual(seen.frames[-1], 1)
        regular = {k: v for k, v in seen.settings.items() if k & 0x0f0f != 0x0a0a}
        self.assertEqual(len(seen.settings), len(regular) + 1)
        self.assertEqual(regular, {1: 65536, 2: 0, 3: 1000, 4: 6291456, 6: 262144})

    def test_defaults(self):
        self.start()
        self.check_defaults(self.observe())

    def test_example_config(self):
        self.start(Path(__file__).resolve().parents[1] / "config.json")
        self.check_defaults(self.observe())

    def test_custom_tls_keeps_origin_verification(self):
        self.start('--ja3={"prefer-aes-256":true,"groups":[4588,29,24,23]}',
                   insecure=False)
        conn = self.connect(tls=True)
        conn.request("GET", "/")
        self.assertEqual(conn.getresponse().status, 502)

    def test_config_and_field_overrides(self):
        path = Path(self.tmp) / "fingerprint.json"
        path.write_text(json.dumps({
            "ja3": {"groups": [4588, 29, 24, 23], "prefer-aes-256": False},
            "h2": {"header-table-size": 8192, "max-concurrent-streams": 200,
                   "initial-window-size": 1048576, "connection-window": 4194304,
                   "max-header-list-size": 131072, "grease": True},
        }))
        self.start(path, '--ja3={"prefer-aes-256":true}',
                   '--h2={"grease":false,"max-concurrent-streams":128}')
        for dynamic in (False, True):
            with self.subTest(dynamic=dynamic):
                seen = self.observe(via_proxy=dynamic)
                self.assertEqual(seen.groups, [4588, 29, 24, 23])
                self.assertEqual(seen.ciphers[:3], [0x1302, 0x1301, 0x1303])
                self.assertEqual(seen.settings, {1: 8192, 2: 0, 3: 128, 4: 1048576, 6: 131072})
                self.assertEqual(seen.window, 4194304)

    def test_cli_and_protocol_defaults(self):
        self.start('--ja3={"groups":[4588,24,29,23],"tls13-only":true}',
                   '--h2={"grease":false,"max-concurrent-streams":null,"connection-window":65535,'
                   '"initial-window-size":65535,"header-table-size":4096,"end-stream-data":true,"request-priority":3}')
        seen = self.observe()
        self.assertEqual(seen.groups, [4588, 24, 29, 23])
        self.assertEqual(seen.versions, [0x0304])
        self.assertEqual(seen.settings, {2: 0, 6: 262144})
        self.assertNotIn(8, seen.frames)
        self.assertEqual(seen.weight, 183)
        self.assertEqual(seen.frames[-2:], [1, 0])

    def test_zero_h2_settings(self):
        self.start('--h2={"header-table-size":0,"max-concurrent-streams":0,'
                   '"grease":false,"request-priority":0}')
        seen = self.observe()
        self.assertEqual(seen.settings, {1: 0, 2: 0, 3: 0, 4: 6291456, 6: 262144})
        self.assertLess(seen.weight, 183)

    def test_reset(self):
        path = Path(self.tmp) / "reset.json"
        path.write_text('{"ja3":{"tls13-only":true},"h2":{"grease":false}}')
        self.start(path, "--ja3=default", "--h2=default")
        self.check_defaults(self.observe())

    def test_invalid_config(self):
        path = Path(self.tmp) / "invalid.json"
        for config in ({"ja3": "default"}, {"h2": []},
                       {"ja3": {"groups": [4588, 29, 23]}},
                       {"h2": {"connection-window": 0}}):
            with self.subTest(config=config):
                path.write_text(json.dumps(config))
                result = subprocess.run([BINARY, path], capture_output=True, timeout=3)
                self.assertEqual(result.returncode, 1)
                self.assertIn(b"Invalid config field", result.stderr)

    def test_invalid_options(self):
        for option in ('--ja3={', '--ja3=[]', '--ja3={"groups":[4588,29,23,23]}',
                       '--ja3={"groups":[4588,29,23,65560]}', '--ja3={"groups":[]}',
                       '--ja3={"tls13-only":1}', '--ja3={"unknown":true}',
                       '--h2={"grease":"false"}', '--h2={"header-table-size":65537}',
                       '--h2={"initial-window-size":0}', '--h2={"connection-window":65534}',
                       '--h2={"connection-window":2147483648}', '--h2={"max-header-list-size":-1}',
                       '--h2={"request-priority":6}', '--h2={"end-stream-data":0}',
                       '--h2={"max-concurrent-streams":1.2}', '--h2={"unknown":1}'):
            with self.subTest(option=option):
                result = subprocess.run([BINARY, option], capture_output=True, timeout=3)
                self.assertEqual(result.returncode, 1)
                self.assertIn(b"Invalid option", result.stderr)


if __name__ == "__main__":
    unittest.main(verbosity=2)
