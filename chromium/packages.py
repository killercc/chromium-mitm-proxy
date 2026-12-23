"""Fetch only the pinned Chromium Net packages required for a Linux x64 build."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile

RELEASES = "https://github.com/killercc/chromium-net/releases"
PIN = Path(__file__).with_name("packages.json")
PARTS = {"sdk": ("sdk", "clang"), "source": ("source", "clang", "tools")}


def validate(manifest):
    """Check all paths and digests before using the release metadata."""
    version = manifest["version"]
    if not re.fullmatch(r"[0-9]+(?:\.[0-9]+){3}", version):
        raise ValueError("Invalid Chromium version")
    if not re.fullmatch(rf"{re.escape(version)}-r[1-9][0-9]*", manifest["tag"]):
        raise ValueError("Chromium Net tag does not match its version")
    if not re.fullmatch("[0-9a-f]{64}", manifest["source_sha256"]):
        raise ValueError("Invalid upstream checksum")
    packages = manifest["packages"]
    if not isinstance(packages, dict) or set(packages) != set().union(*PARTS.values()):
        raise ValueError("Unexpected Chromium Net package set")
    for kind, item in packages.items():
        if (item["name"] != f"chromium-net-{kind}-linux-x64.tar.xz"
                or not re.fullmatch("[0-9a-f]{64}", item["sha256"])
                or type(item["size"]) is not int or item["size"] <= 0):
            raise ValueError(f"Invalid {kind} package metadata")


def verify(path, item):
    if path.stat().st_size != item["size"]:
        raise ValueError(f"Size mismatch for {item['name']}")
    with path.open("rb") as archive:
        if hashlib.file_digest(archive, "sha256").hexdigest() != item["sha256"]:
            raise ValueError(f"SHA-256 mismatch for {item['name']}")


def get_archive(cache, local, offline, tag, item, tmp):
    name = item["name"]
    cached = cache / "archives" / item["sha256"] / name
    if cached.is_file():
        verify(cached, item)
        return cached
    if local:
        path = local / name
        verify(path, item)
        return path
    if offline:
        raise ValueError(f"No cache for {name}. Set CHROMIUM_PACKAGES to a local directory.")
    print(f"Downloading {name} ({item['size'] / 2**20:.1f} MiB)", file=sys.stderr)
    path = tmp / name
    subprocess.run([
        "curl", "--proto", "=https", "--proto-redir", "=https", "-fsSL", "--retry", "2",
        "--max-filesize", str(item["size"]), "-o", path, f"{RELEASES}/download/{tag}/{name}",
    ], check=True)
    verify(path, item)
    cached.parent.mkdir(parents=True, exist_ok=True)
    path.replace(cached)
    return cached


def prepare(manifest, mode, cache, *, local=None, offline=False):
    # build.sh holds the cache lock through the entire incremental build.
    validate(manifest)
    items = [manifest["packages"][kind] for kind in PARTS[mode]]
    key = hashlib.sha256("".join(item["sha256"] for item in items).encode()).hexdigest()
    tag = manifest["tag"]
    dest = cache / f"net-{tag}-{mode}-{key[:16]}"
    if dest.is_dir():
        return dest
    with tempfile.TemporaryDirectory(prefix=".prepare.", dir=cache) as tmp:
        stage = Path(tmp) / "tree"
        stage.mkdir()
        for item in items:
            archive = get_archive(cache, local, offline, tag, item, Path(tmp))
            subprocess.run(["tar", "-xJf", archive, "--no-same-owner", "-C", stage], check=True)
        stage.rename(dest)
    return dest


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=PARTS)
    parser.add_argument("cache", type=Path)
    parser.add_argument("--offline", action="store_true")
    args = parser.parse_args()
    directory = os.getenv("CHROMIUM_PACKAGES")
    try:
        print(prepare(json.loads(PIN.read_text()), args.mode, args.cache,
                      local=Path(directory) if directory else None, offline=args.offline))
    except (OSError, KeyError, TypeError, ValueError, subprocess.CalledProcessError) as error:
        parser.exit(1, f"Cannot prepare Chromium Net: {error}\n")
