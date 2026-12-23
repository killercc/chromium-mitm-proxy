#!/usr/bin/env bash
set -euo pipefail

root=$(cd "$(dirname "$0")" && pwd)
config="$root/chromium"
jobs=${JOBS:-$(nproc)}
offline=false
prepare_only=false
mode=sdk
usage() {
  echo 'Usage: ./build.sh [--source | --upstream] [--offline] [--prepare-only]'
}
for option in "$@"; do
  case "$option" in
    --offline) offline=true ;;
    --prepare-only) prepare_only=true ;;
    --source|--upstream)
      if [[ $mode != sdk ]]; then usage >&2; exit 2; fi
      mode=${option#--}
      ;;
    -h|--help) usage; exit ;;
    *) usage >&2; exit 2 ;;
  esac
done
if [[ $(uname -sm) != 'Linux x86_64' || ! $jobs =~ ^[1-9][0-9]*$ ]]; then
  echo 'Build requires Linux x86-64 and a positive JOBS value.' >&2
  exit 2
fi
# Preserve the original local archive override. Never fall back to an
# upstream download when a smaller package is missing or invalid.
if [[ -n ${CHROMIUM_ARCHIVE:-} ]]; then
  if [[ $mode == source ]]; then
    echo 'Use CHROMIUM_PACKAGES with --source, or unset CHROMIUM_ARCHIVE.' >&2
    exit 2
  fi
  mode=upstream
fi
cache=${CHROMIUM_CACHE:-"$root/.chromium"}
mkdir -p "$cache"
cache=$(cd "$cache" && pwd)
exec 9>"$cache/.build.lock"
flock 9

if [[ $mode == upstream ]]; then
  source "$config/upstream.sh"
else
  options=()
  if $offline; then options+=(--offline); fi
  src=$(python3 "$config/packages.py" "$mode" "$cache" "${options[@]}")
  cd "$src"
fi

echo "Using $mode in $src"
overlay=net/tools/cmitm
if [[ $mode == sdk ]]; then overlay="proxy/$overlay"; fi
mkdir -p "$overlay" out/Release
for source in "$root"/src/net/tools/cmitm/*.{cc,h,gn}; do
  dest="$overlay/${source##*/}"
  cmp -s "$source" "$dest" || cp "$source" "$dest"
done

if [[ $mode == sdk ]]; then
  cmp -s "$config/sdk.ninja" out/Release/build.ninja || cp "$config/sdk.ninja" out/Release/build.ninja
  notices=THIRD_PARTY_NOTICES.txt
else
  python3 "$config/gn.py" gen out/Release --fail-on-unused-args --args="$(cat "$config/args.gn")"
  python3 "$config/gn.py" check out/Release '//net/tools/cmitm:*'
  notices=out/Release/THIRD_PARTY_NOTICES.txt
  LICENSES_GN_PATH="$config/gn.py" python3 tools/licenses/licenses.py license_file \
    --gn-out-dir out/Release --gn-target //net/tools/cmitm:cmitm --target-os linux \
    --extra-third-party-dirs='["third_party/libc++", "third_party/libc++abi", "third_party/libunwind", "third_party/lss"]' \
    "$notices"
fi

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
install -m 0644 "$notices" "$root/THIRD_PARTY_NOTICES.txt"
