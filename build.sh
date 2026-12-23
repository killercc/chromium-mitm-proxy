#!/bin/bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
NAIVE_DIR="${NAIVE_DIR:-$SCRIPT_DIR/../naiveproxy}"
REV=$(cat "$SCRIPT_DIR/NAIVEPROXY_REV")
PROXY_SRC="$SCRIPT_DIR/src/net/tools/proxy_exit"

if [[ ! -e "$NAIVE_DIR" ]]; then
  git init -q "$NAIVE_DIR"
  git -C "$NAIVE_DIR" remote add origin https://github.com/klzgrad/naiveproxy.git
  git -C "$NAIVE_DIR" fetch --depth=1 origin "$REV"
  git -C "$NAIVE_DIR" checkout --detach FETCH_HEAD
fi
if [[ ! -d "$NAIVE_DIR/src/net" || "$(git -C "$NAIVE_DIR" rev-parse HEAD)" != "$REV" ]]; then
  echo "Expected NaiveProxy $REV. Set NAIVE_DIR to a fresh directory to build separately." >&2
  exit 1
fi
cd "$NAIVE_DIR/src"

echo "[1/5] Copy source..."
mkdir -p net/tools/proxy_exit
for source in "${PROXY_SRC}"/*.{cc,h,gn}; do
  target="net/tools/proxy_exit/${source##*/}"
  cmp -s "$source" "$target" || cp "$source" "$target"
done

if [[ ! -x gn/out/gn ]]; then
  echo "[2/5] Download GN..."
  GN_VER=$(grep "gn_version" DEPS | head -1 | grep -o "git_revision:[a-f0-9]*" | cut -d: -f2)
  mkdir -p gn/out
  curl -fsSL --retry 3 "https://chrome-infra-packages.appspot.com/dl/gn/gn/linux-amd64/+/git_revision:${GN_VER}" -o gn/out/gn.zip
  python3 -c "import zipfile; zipfile.ZipFile('gn/out/gn.zip').extract('gn','gn/out/')"
  chmod +x gn/out/gn
fi

[ -f "third_party/llvm-build/Release+Asserts/bin/clang" ] || {
  echo "[2/5] Download Clang..."; python3 tools/clang/scripts/update.py; }
[ -d "build/linux/debian_bullseye_amd64-sysroot" ] || {
  echo "[2/5] Download sysroot..."; python3 build/linux/sysroot_scripts/install-sysroot.py --arch=amd64; }

NINJA=$(command -v ninja || true)
if [[ -z "$NINJA" ]]; then
  NINJA="$PWD/gn/out/ninja"
  if [[ ! -x "$NINJA" ]]; then
    curl -fsSL --retry 3 -o gn/out/ninja.zip https://github.com/ninja-build/ninja/releases/download/v1.12.1/ninja-linux.zip
    python3 -c "import zipfile; zipfile.ZipFile('gn/out/ninja.zip').extract('ninja','gn/out/')"
    chmod +x "$NINJA"
  fi
fi

echo "[3/5] GN gen..."
./gn/out/gn gen out/Release --root-target=//net/tools/proxy_exit --args='
is_debug=false target_cpu="x64" is_clang=true use_sysroot=true
fatal_linker_warnings=false treat_warnings_as_errors=false
is_cronet_build=true use_udev=false use_aura=false use_ozone=false
use_gio=false use_platform_icu_alternatives=true use_glib=false
is_perfetto_embedder=true disable_file_support=true enable_websockets=false
use_kerberos=false disable_zstd_filter=false enable_mdns=false
enable_reporting=false include_transport_security_state_preload_list=false
enable_device_bound_sessions=false enable_bracketed_proxy_uris=true
enable_quic_proxy_support=true enable_disk_cache_sql_backend=false
use_nss_certs=false enable_backup_ref_ptr_support=false
enable_dangling_raw_ptr_checks=false symbol_level=0 use_clang_modules=false
'

# NaiveProxy forces a tunnel even for HTTP. URLRequest still sends proxy
# credentials on absolute-form HTTP requests, so restore Chromium's routing
# for this build only. Fail on drift and leave the checkout unchanged.
patch_file="$SCRIPT_DIR/patches/http-upstream.patch"
git apply --check "$patch_file"
git apply "$patch_file"
trap 'git apply --reverse "$patch_file"' EXIT
echo "[4/5] Build..."
"$NINJA" -C out/Release -j "${JOBS:-$(nproc)}" \
  net/tools/proxy_exit:proxy_exit net/tools/proxy_exit:client_request_test
out/Release/client_request_test

echo "[5/5] Strip..."
third_party/llvm-build/Release+Asserts/bin/llvm-strip -o "$SCRIPT_DIR/proxy_exit" out/Release/proxy_exit
install -m 0755 "$SCRIPT_DIR/proxy_exit" "$SCRIPT_DIR/deploy/proxy_exit"

echo ""
echo "Built: ${SCRIPT_DIR}/proxy_exit ($(du -h "${SCRIPT_DIR}/proxy_exit" | cut -f1))"
