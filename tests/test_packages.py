"""Test the SDK and source paths with byte-sized archives, entirely offline."""

import contextlib
import copy
import hashlib
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import tarfile
import tempfile
import unittest
from unittest.mock import patch

from chromium import packages, update


class PackageTest(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.local = self.root / "local archives"
        self.cache = self.root / "cache"
        self.local.mkdir()
        self.cache.mkdir()
        self.manifest = {"version": "1.2.3.4", "tag": "1.2.3.4-r1",
                         "source_sha256": "a" * 64, "packages": {}}
        for part in ("clang", "sdk", "source", "tools"):
            name = f"chromium-net-{part}-linux-x64.tar.xz"
            path = self.local / name
            with tarfile.open(path, "w:xz", preset=0) as archive:
                info = tarfile.TarInfo(part)
                info.size = len(part)
                archive.addfile(info, io.BytesIO(part.encode()))
            self.manifest["packages"][part] = {
                "name": name, "size": path.stat().st_size,
                "sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
            }

    def test_published_pin_checks_its_own_upstream_version(self):
        archive = "chromium-1.2.3.4.tar.xz"
        hashes = "sha256  " + "a" * 64 + "  " + archive + "\n"
        stable = "b" * 64 + "  chromium-2.0.0.0.tar.xz\n"
        with patch.object(update, "metadata", side_effect=[json.dumps(self.manifest), hashes]) as get:
            release, upstream = update.published_pin(stable)
        self.assertEqual(release, self.manifest)
        self.assertEqual(upstream, hashes.removeprefix("sha256  "))
        self.assertEqual(get.call_args.args, (f"{update.ARCHIVES}/{archive}.hashes",))

    def test_published_pin_rejects_wrong_source_digest(self):
        with patch.object(update, "metadata", return_value=json.dumps(self.manifest)):
            with self.assertRaisesRegex(ValueError, "differs"):
                update.published_pin("b" * 64 + "  chromium-1.2.3.4.tar.xz\n")

    def test_exact_selections_and_offline_reuse(self):
        for mode, expected in (("sdk", {"sdk", "clang"}), ("source", {"source", "clang", "tools"})):
            path = packages.prepare(self.manifest, mode, self.cache, local=self.local, offline=True)
            self.assertEqual({p.name for p in path.iterdir()}, expected)
            (path / "edit").write_text("local change")
            again = packages.prepare(self.manifest, mode, self.cache, offline=True)
            self.assertEqual((again / "edit").read_text(), "local change")

    def test_one_compiler_download_for_both_modes(self):
        calls = []
        run = subprocess.run

        def simulate(cmd, **kwargs):
            if cmd[0] != "curl":
                return run(cmd, **kwargs)
            source = self.local / cmd[-1].rsplit("/", 1)[1]
            calls.append(source.name)
            shutil.copyfile(source, cmd[cmd.index("-o") + 1])

        with contextlib.redirect_stderr(io.StringIO()), patch.object(
                packages.subprocess, "run", side_effect=simulate):
            for mode in ("sdk", "source"):
                packages.prepare(self.manifest, mode, self.cache)
        self.assertCountEqual(calls, [p.name for p in self.local.iterdir()])

    def test_offline_and_local_directory_never_download(self):
        with patch.object(packages.subprocess, "run") as run:
            with self.assertRaisesRegex(ValueError, "No cache"):
                packages.prepare(self.manifest, "sdk", self.cache, offline=True)
            with self.assertRaises(FileNotFoundError):
                packages.prepare(self.manifest, "source", self.cache, local=self.root)
            run.assert_not_called()
        self.assertFalse(list(self.cache.iterdir()))

    def test_invalid_second_archive_does_not_publish_partial_tree(self):
        path = self.local / self.manifest["packages"]["clang"]["name"]
        path.write_bytes(b"x" * path.stat().st_size)
        with self.assertRaisesRegex(ValueError, "SHA-256 mismatch"):
            packages.prepare(self.manifest, "sdk", self.cache, local=self.local)
        self.assertFalse(list(self.cache.iterdir()))

    def test_reject_mismatched_version_paths_sizes_and_digests(self):
        for key, value in (("tag", "2.0.0.0-r2"), ("version", "../1.2.3.4"), ("source_sha256", "")):
            with self.subTest(key=key), self.assertRaises(ValueError):
                packages.validate({**self.manifest, key: value})
        for key, value in (("name", "../other"), ("size", True), ("size", -1), ("sha256", "xyz")):
            bad = copy.deepcopy(self.manifest)
            bad["packages"]["sdk"][key] = value
            with self.subTest(key=key), self.assertRaises(ValueError):
                packages.validate(bad)

    def cli_fixture(self):
        checkout = self.root / "project"
        (checkout / "chromium").mkdir(parents=True)
        for path in ("build.sh", "chromium/packages.py", "chromium/sdk.ninja"):
            shutil.copy2(path, checkout / path)
        (checkout / "chromium/packages.json").write_text(json.dumps(self.manifest))
        curl = self.root / "curl"
        curl.write_text('#!/bin/sh\necho "unexpected download" >&2\nexit 1\n')
        curl.chmod(0o755)
        env = dict(os.environ, PATH=f"{self.root}:{os.environ['PATH']}",
                   CHROMIUM_CACHE=str(self.cache), CHROMIUM_PACKAGES="", CHROMIUM_ARCHIVE="")
        return checkout, env

    @unittest.skipUnless(shutil.which("ninja"), "optional system Ninja needed for dry run")
    def test_sdk_build_graph_without_a_compiler(self):
        checkout, env = self.cli_fixture()
        shutil.copytree("src", checkout / "src")
        sdk = packages.prepare(self.manifest, "sdk", self.cache, local=self.local, offline=True)
        (sdk / "lib").mkdir()
        (sdk / "lib/libchromium_net.a").touch()
        ninja = sdk / "third_party/ninja/ninja"
        ninja.parent.mkdir(parents=True)
        ninja.symlink_to(shutil.which("ninja"))
        proc = subprocess.run(["./build.sh", "--offline", "--prepare-only"], cwd=checkout,
                              env=env, capture_output=True, text=True, timeout=10, check=True)
        self.assertIn("[7/7] LINK", proc.stdout)
        self.assertFalse((sdk / "out/Release/cmitm").exists())

    def test_build_cli_does_not_fall_back_to_full_chromium(self):
        checkout, env = self.cli_fixture()
        for flags, part in (([], "sdk"), (["--source"], "source")):
            proc = subprocess.run(["./build.sh", *flags, "--offline", "--prepare-only"],
                                  cwd=checkout, env=env, capture_output=True, text=True, timeout=10)
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn(f"No cache for chromium-net-{part}", proc.stderr)
            self.assertNotIn("unexpected download", proc.stderr)


class PinnedReleaseTest(unittest.TestCase):
    def test_sdk_source_and_upstream_use_the_same_chromium(self):
        manifest = json.loads(packages.PIN.read_text())
        packages.validate(manifest)
        self.assertEqual(update.PIN.read_text().split(), [
            manifest["source_sha256"], f"chromium-{manifest['version']}.tar.xz",
        ])
