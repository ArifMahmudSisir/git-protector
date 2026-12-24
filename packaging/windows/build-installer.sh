#!/bin/sh
# Build dist/GitProtector-Setup-<version>.exe with NSIS in Docker.
# Run `python packaging/build.py` on Windows first (it creates dist/GitProtector).
set -e
cd "$(dirname "$0")/../.."
SRC="${GP_DIST:-dist}/GitProtector"
VERSION=$(python -c "import gitprotector; print(gitprotector.__version__)")
test -f "$SRC/GitProtector.exe" || { echo "Build the Windows app first: python packaging/build.py"; exit 1; }
MSYS_NO_PATHCONV=1 docker run --rm -v "$(pwd -W 2>/dev/null || pwd):/src" debian:bookworm-slim bash -euc "
  apt-get update -qq >/dev/null && apt-get install -y -qq nsis >/dev/null
  cd /src/packaging/windows && makensis -V2 -DVERSION=$VERSION -DSRC=../../$SRC installer.nsi"
ls -la "dist/GitProtector-Setup-$VERSION.exe"
