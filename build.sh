#!/usr/bin/env bash
set -euo pipefail

root=$(cd "$(dirname "$0")" && pwd)
config="$root/chromium"
jobs=${JOBS:-$(nproc)}
offline=false
prepare_only=false
for option in "$@"; do
  case "$option" in
    --offline) offline=true ;;
    --prepare-only) prepare_only=true ;;
    *) echo 'Usage: ./build.sh [--offline] [--prepare-only]' >&2; exit 2 ;;
  esac
done
if [[ $(uname -sm) != 'Linux x86_64' || ! $jobs =~ ^[1-9][0-9]*$ ]]; then
  echo 'Build requires Linux x86-64 and a positive JOBS value.' >&2
  exit 2
fi

read -r digest archive_name < "$config/source.sha256"
if [[ ! $digest =~ ^[0-9a-f]{64}$ || ! $archive_name =~ ^chromium-([0-9]+\.){3}[0-9]+\.tar\.xz$ ]]; then
  echo 'Invalid Chromium pin in chromium/source.sha256' >&2
  exit 2
fi
prefix=${archive_name%.tar.xz}
cache=${CHROMIUM_CACHE:-"$root/.chromium"}
mkdir -p "$cache"
cache=$(cd "$cache" && pwd)
key=$(cat "$config"/{source.sha256,files.txt,exclude.txt} | sha256sum)
src="$cache/$prefix-${key:0:16}"

# Keep concurrent preparations and incremental builds out of each other's tree.
exec 9>"$src.lock"
flock 9
if [[ ! -d "$src" ]]; then
  if $offline && [[ -z ${CHROMIUM_ARCHIVE:-} ]]; then
    echo "No cache for $prefix. Set CHROMIUM_ARCHIVE to a local $archive_name." >&2
    exit 1
  fi
  stage=$(mktemp -d "$cache/.prepare.XXXXXXXX")
  trap 'rm -r -- "$stage"' EXIT
  archive=${CHROMIUM_ARCHIVE:-"$stage/$archive_name"}
  if [[ -z ${CHROMIUM_ARCHIVE:-} ]]; then
    echo "Downloading $archive_name"
    curl -fsSL --retry 2 -o "$archive" \
      "https://commondatastorage.googleapis.com/chromium-browser-official/$archive_name"
  fi
  echo "Verifying $archive_name"
  actual=$(sha256sum < "$archive")
  if [[ ${actual%% *} != "$digest" ]]; then
    echo "SHA-256 mismatch for $archive_name" >&2
    exit 1
  fi
  mkdir "$stage/src"
  sed "s|^|$prefix/|" "$config/files.txt" > "$stage/files"
  tar -xJf "$archive" --no-same-owner --strip-components=1 -C "$stage/src" \
    --exclude-from="$config/exclude.txt" --files-from="$stage/files"

  # Some source releases leave this stamp empty. Recover the original from
  # the bundled Clang package so GN can check it against the pinned revision.
  llvm="$stage/src/third_party/llvm-build/Release+Asserts"
  if ! grep -q '[^[:space:]]' "$llvm/cr_build_revision"; then
    tar -xOJf "$llvm"/.Linux_x64_clang-*.tar.xz cr_build_revision > "$llvm/cr_build_revision"
  fi
  mv -T "$stage/src" "$src"
  rm -r -- "$stage"
  trap - EXIT
fi

cd "$src"
# Chromium's Linux verifier references the NSS factory even when it is
# disabled. Use its Chrome-only path and reject unexpected upstream changes.
trust_patch="$config/linux-trust-store.patch"
if ! patch -p1 --fuzz=0 --reverse --force --dry-run < "$trust_patch" >/dev/null; then
  patch -p1 --fuzz=0 --forward --batch --reject-file=- --no-backup-if-mismatch < "$trust_patch"
fi

mkdir -p net/tools/cmitm
for source in "$root"/src/net/tools/cmitm/*.{cc,h,gn}; do
  dest="net/tools/cmitm/${source##*/}"
  cmp -s "$source" "$dest" || cp "$source" "$dest"
done

echo "Configuring $prefix"
python3 "$config/gn.py" gen out/Release --fail-on-unused-args --args="$(cat "$config/args.gn")"
python3 "$config/gn.py" check out/Release '//net/tools/cmitm:*'
LICENSES_GN_PATH="$config/gn.py" python3 tools/licenses/licenses.py license_file \
  --gn-out-dir out/Release --gn-target //net/tools/cmitm:cmitm --target-os linux \
  --extra-third-party-dirs='["third_party/libc++", "third_party/libc++abi", "third_party/libunwind", "third_party/lss"]' \
  out/Release/THIRD_PARTY_NOTICES.txt
ninja=(third_party/ninja/ninja -C out/Release -j "$jobs" cmitm client_request_test)
if $prepare_only; then
  # Show the size of the pending build without listing thousands of tasks.
  NINJA_STATUS='[%f/%t] ' "${ninja[@]}" -n | tail -n 1
  exit
fi

echo "Building cmitm and client_request_test with $jobs parallel jobs"
if [[ ${CI:-} == true ]]; then
  ninja+=(--quiet)
fi
"${ninja[@]}"
out/Release/client_request_test
third_party/llvm-build/Release+Asserts/bin/llvm-strip -o out/Release/cmitm.stripped out/Release/cmitm
install -m 0755 out/Release/cmitm.stripped "$root/cmitm"
install -m 0755 out/Release/cmitm.stripped "$root/deploy/cmitm"
install -m 0644 out/Release/THIRD_PARTY_NOTICES.txt "$root/THIRD_PARTY_NOTICES.txt"
