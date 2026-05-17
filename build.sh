#!/bin/bash
set -e

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
NAIVE_SRC="${SCRIPT_DIR}/../naiveproxy/src"
PROXY_SRC="${SCRIPT_DIR}/src/net/tools/proxy_exit"

if [ ! -d "${NAIVE_SRC}/net" ]; then
  echo "naiveproxy 源码未找到。请先执行:"
  echo "  git clone --depth 1 https://github.com/klzgrad/naiveproxy.git ../naiveproxy"
  exit 1
fi

cd "${NAIVE_SRC}"

echo "[1/5] 复制源码..."
mkdir -p net/tools/proxy_exit
cp -f "${PROXY_SRC}"/main.cc "${PROXY_SRC}"/mitm_proxy.cc "${PROXY_SRC}"/mitm_proxy.h \
  net/tools/proxy_exit/

if ! grep -q 'proxy_exit' net/BUILD.gn; then
  cat >> net/BUILD.gn << 'EOF'

executable("proxy_exit") {
  sources = [
    "tools/proxy_exit/main.cc",
    "tools/proxy_exit/mitm_proxy.cc",
    "tools/proxy_exit/mitm_proxy.h",
  ]
  deps = [
    ":net",
    "//base",
    "//crypto",
    "//url",
  ]
}
EOF
fi

GN_BIN=""
if [ -f "./gn/out/gn" ]; then GN_BIN="./gn/out/gn"
else
  echo "[2/5] 下载 GN..."
  GN_VER=$(grep "gn_version" DEPS | head -1 | grep -o "git_revision:[a-f0-9]*" | cut -d: -f2)
  mkdir -p gn/out
  curl -sL "https://chrome-infra-packages.appspot.com/dl/gn/gn/linux-amd64/+/git_revision:${GN_VER}" -o gn/out/gn.zip
  python3 -c "import zipfile; zipfile.ZipFile('gn/out/gn.zip').extract('gn','gn/out/')"
  chmod +x gn/out/gn; GN_BIN="./gn/out/gn"
fi

[ -f "third_party/llvm-build/Release+Asserts/bin/clang" ] || {
  echo "[2/5] 下载 Clang..."; python3 tools/clang/scripts/update.py; }
[ -d "build/linux/debian_bullseye_amd64-sysroot" ] || {
  echo "[2/5] 下载 sysroot..."; python3 build/linux/sysroot_scripts/install-sysroot.py --arch=amd64; }

NINJA=""
command -v ninja &>/dev/null && NINJA=ninja
[ -z "$NINJA" ] && [ -f /tmp/ninja ] && NINJA=/tmp/ninja
[ -z "$NINJA" ] && {
  echo "[2/5] 下载 ninja..."
  curl -sL -o /tmp/n.zip "https://github.com/ninja-build/ninja/releases/download/v1.12.1/ninja-linux.zip"
  python3 -c "import zipfile,os;z=zipfile.ZipFile('/tmp/n.zip');z.extract('ninja','/tmp');os.chmod('/tmp/ninja',0o755)"
  NINJA=/tmp/ninja
}

echo "[3/5] GN gen..."
rm -rf out/Release
${GN_BIN} gen out/Release --args='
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

echo "[4/5] 编译..."
${NINJA} -C out/Release proxy_exit

echo "[5/5] Strip..."
third_party/llvm-build/Release+Asserts/bin/llvm-strip out/Release/proxy_exit
cp out/Release/proxy_exit "${SCRIPT_DIR}/"

echo ""
echo "完成: ${SCRIPT_DIR}/proxy_exit ($(du -h "${SCRIPT_DIR}/proxy_exit" | cut -f1))"
