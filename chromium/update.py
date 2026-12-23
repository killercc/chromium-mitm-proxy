"""Check the Chromium Linux stable pin without downloading source archives."""

import argparse
import json
from pathlib import Path
import re
from urllib.request import urlopen

PIN = Path(__file__).with_name("source.sha256")
RELEASES = "https://chromiumdash.appspot.com/fetch_releases?channel=Stable&platform=Linux&num=1"
ARCHIVES = "https://commondatastorage.googleapis.com/chromium-browser-official"


def metadata(url):
    with urlopen(url, timeout=15) as response:
        data = response.read(16385)
    if len(data) > 16384:
        raise ValueError("Unexpectedly large metadata response")
    return data.decode()


def stable_pin():
    release, = json.loads(metadata(RELEASES))
    version = release["version"]
    if (release["platform"] != "Linux" or release["channel"] != "Stable"
            or not re.fullmatch(r"[0-9]+(?:\.[0-9]+){3}", version)):
        raise ValueError("Unexpected Chromium release")
    filename = f"chromium-{version}.tar.xz"
    hashes = metadata(f"{ARCHIVES}/{filename}.hashes")
    candidates = re.findall(
        rf"^sha256[ \t]+([0-9a-f]{{64}})[ \t]+{re.escape(filename)}$", hashes, re.M)
    if len(candidates) != 1:
        raise ValueError(f"Missing or ambiguous SHA-256 for {filename}")
    digest = candidates[0]
    return f"{digest}  {filename}\n"


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true", help="update source.sha256")
    args = parser.parse_args()
    try:
        current = PIN.read_text()
        latest = stable_pin()
    except (OSError, KeyError, TypeError, ValueError) as error:
        parser.exit(1, f"Cannot check Chromium Stable: {error}\n")
    print("Pinned:", current.strip())
    print("Stable:", latest.strip())
    if current != latest and args.write:
        PIN.write_text(latest)
