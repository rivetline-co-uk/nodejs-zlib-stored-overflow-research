#!/usr/bin/env bash
# build-zlib.sh — fetch stock zlib 1.4 and build it with the upstream FORCE_STORED
# compile-time hook enabled (a test hook that has shipped in zlib's trees.c for decades;
# no source patch is applied). Disposable, loopback-only lab material. No target is
# launched by this script.
set -euo pipefail
cd "$(dirname "$0")"

Z=zlib-1.4
if [ ! -d "$Z" ]; then
  curl -fsSL "https://zlib.net/fossils/${Z}.tar.gz" -o "${Z}.tar.gz"
  tar xzf "${Z}.tar.gz"
fi
rm -rf zlib-force
cp -r "$Z" zlib-force
( cd zlib-force
  ./configure --prefix="$PWD/install"
  make -j"$(nproc)" CFLAGS="-O2 -fPIC -DFORCE_STORED" SFLAGS="-O2 -fPIC -DFORCE_STORED"
  make install )
grep -q FORCE_STORED zlib-force/trees.c   # confirm the upstream hook is present
echo "built library: $(dirname "$0")/zlib-force/install/lib/libz.so.1"
