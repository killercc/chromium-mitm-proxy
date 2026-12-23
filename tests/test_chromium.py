"""Exercise source pinning and failure paths without network access."""

import io
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from chromium import update


class PinTest(unittest.TestCase):
    release = '[{"channel":"Stable","platform":"Linux","version":"1.2.3.4"}]'
    archive = "chromium-1.2.3.4.tar.xz"
    digest = "a" * 64
    hashes = f"sha256  {digest}  {archive}\n"

    def test_metadata_only(self):
        with patch.object(update, "metadata", side_effect=[self.release, self.hashes]) as get:
            self.assertEqual(update.stable_pin(), f"{self.digest}  {self.archive}\n")
            self.assertEqual(get.call_args.args, (f"{update.ARCHIVES}/{self.archive}.hashes",))

    def test_wrong_or_ambiguous_pin(self):
        for hashes in ("", self.hashes.replace("1.2.3.4", "1.2.3.5"), self.hashes * 2):
            with patch.object(update, "metadata", side_effect=[self.release, hashes]):
                with self.assertRaises(ValueError):
                    update.stable_pin()

    def test_oversized_response(self):
        with patch.object(update, "urlopen", return_value=io.BytesIO(b"x" * 16385)):
            with self.assertRaises(ValueError):
                update.metadata(update.RELEASES)


class OfflineTest(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(self.enterContext(tempfile.TemporaryDirectory()))
        # Even if --offline regresses, never start a real download in tests.
        curl = self.tmp / "curl"
        curl.write_text('#!/bin/sh\necho "unexpected download" >&2\nexit 1\n')
        curl.chmod(0o755)
        self.env = dict(os.environ, PATH=f"{self.tmp}:{os.environ['PATH']}",
                        CHROMIUM_CACHE=str(self.tmp / "cache"), CHROMIUM_ARCHIVE="")

    def check_failure(self, message, *args):
        proc = subprocess.run(["./build.sh", *args, "--offline", "--prepare-only"],
                              env=self.env, capture_output=True, text=True, timeout=10)
        self.assertNotEqual(proc.returncode, 0)
        self.assertNotIn("unexpected download", proc.stderr)
        self.assertIn(message, proc.stderr)
        self.assertFalse(any(p.is_dir() for p in (self.tmp / "cache").iterdir()))

    def test_cache_miss(self):
        self.check_failure("No cache", "--upstream")

    def test_modified_archive(self):
        archive = self.tmp / "untrusted archive.tar.xz"
        archive.write_bytes(b"truncated")
        self.env["CHROMIUM_ARCHIVE"] = str(archive)
        self.check_failure("SHA-256 mismatch")
