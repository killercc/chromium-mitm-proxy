#!/usr/bin/env bash
# Sourced by build.sh only for explicit builds from the official Chromium archive.
read -r digest archive_name < "$config/source.sha256"
if [[ ! $digest =~ ^[0-9a-f]{64}$ || ! $archive_name =~ ^chromium-([0-9]+\.){3}[0-9]+\.tar\.xz$ ]]; then
  echo 'Invalid Chromium pin in chromium/source.sha256' >&2
  exit 2
fi
prefix=${archive_name%.tar.xz}
key=$(cat "$config"/{source.sha256,files.txt,exclude.txt} | sha256sum)
src="$cache/$prefix-${key:0:16}"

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
    curl --proto '=https' --proto-redir '=https' -fsSL --retry 2 -o "$archive" \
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
