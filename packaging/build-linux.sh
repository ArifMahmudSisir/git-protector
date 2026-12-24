#!/bin/sh
# Build the Linux version with Docker (from Windows or Linux), running all tests inside first.
# Debian bullseye (glibc 2.31) so the binaries run on Ubuntu 20.04+, Debian 11+, Fedora 32+ etc.
# Output: dist/GitProtector-linux-x86_64.tar.gz and dist/gitprotector_<version>_amd64.deb
set -e
cd "$(dirname "$0")/.."
mkdir -p dist
MSYS_NO_PATHCONV=1 docker run --rm -v "$(pwd -W 2>/dev/null || pwd):/src" python:3.12-bullseye bash -euc '
  mkdir /work && cd /src && tar --exclude=./.venv --exclude=./dist --exclude=./build --exclude=./.git -cf - . | tar -xf - -C /work
  cd /work
  pip install -q -r packaging/requirements.txt
  git --version
  python -m unittest discover -s tests -t .
  GP_DIST=/out GP_WORK=/tmp/build python packaging/build.py
  tar -czf /src/dist/GitProtector-linux-x86_64.tar.gz -C /out GitProtector
  VERSION=$(python -c "import gitprotector; print(gitprotector.__version__)")
  sh packaging/linux/build-deb.sh /out/GitProtector /src/dist "$VERSION"
  ls -la /src/dist/GitProtector-linux-x86_64.tar.gz /src/dist/*.deb
'
