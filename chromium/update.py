"""Compare Chromium Net and Linux Stable using release metadata only."""

import argparse
import json
from pathlib import Path
import re
from urllib.request import urlopen

if __package__:
    from . import packages
else:
    import packages

PIN = Path(__file__).with_name("source.sha256")
RELEASES = "https://chromiumdash.appspot.com/fetch_releases?channel=Stable&platform=Linux&num=1"
ARCHIVES = "https://commondatastorage.googleapis.com/chromium-browser-official"


def metadata(url):
    with urlopen(url, timeout=15) as response:
        data = response.read(16385)
    if len(data) > 16384:
        raise ValueError("Unexpectedly large metadata response")
    return data.decode()


def official_pin(version):
    if not re.fullmatch(r"[0-9]+(?:\.[0-9]+){3}", version):
        raise ValueError("Unexpected Chromium version")
    filename = f"chromium-{version}.tar.xz"
    hashes = metadata(f"{ARCHIVES}/{filename}.hashes")
    candidates = re.findall(
        rf"^sha256[ \t]+([0-9a-f]{{64}})[ \t]+{re.escape(filename)}$", hashes, re.M)
    if len(candidates) != 1:
        raise ValueError(f"Missing or ambiguous SHA-256 for {filename}")
    return f"{candidates[0]}  {filename}\n"


def stable_pin():
    release, = json.loads(metadata(RELEASES))
    if release["platform"] != "Linux" or release["channel"] != "Stable":
        raise ValueError("Unexpected Chromium release")
    return official_pin(release["version"])


def published_pin(stable):
    manifest = json.loads(metadata(f"{packages.RELEASES}/latest/download/manifest.json"))
    packages.validate(manifest)
    version = manifest["version"]
    official = stable if stable.endswith(f"  chromium-{version}.tar.xz\n") else official_pin(version)
    if manifest["source_sha256"] != official.split()[0]:
        raise ValueError("Chromium Net source digest differs from the official archive")
    return manifest, official


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true", help="pin the latest published Chromium Net release")
    args = parser.parse_args()
    try:
        current = json.loads(packages.PIN.read_text())
        stable = stable_pin()
        latest, upstream = published_pin(stable)
        print("Pinned Chromium Net:", current["tag"])
        print("Published Chromium Net:", latest["tag"])
        print("Chromium Stable:", stable.strip())
        if args.write:
            if current["tag"] == latest["tag"] and current != latest:
                raise ValueError("Published metadata changed without a new release tag")
            packages.PIN.write_text(json.dumps(latest, indent=2) + "\n")
            PIN.write_text(upstream)
    except (OSError, KeyError, TypeError, ValueError) as error:
        parser.exit(1, f"Cannot check Chromium versions: {error}\n")
