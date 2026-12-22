#!/bin/sh
# Build GitProtector.app and a .dmg. Must run on a Mac (needs python3 with Tk, e.g. from python.org).
set -e
cd "$(dirname "$0")/../.."
python3 -c 'import sys, tkinter; assert sys.version_info >= (3, 10)' || {
  echo "Install Python 3.10 or newer from https://www.python.org/downloads/macos/ first."; exit 1; }
VENV="$(mktemp -d)/venv"
python3 -m venv "$VENV"
"$VENV/bin/python" -m pip install -q -r packaging/requirements.txt
"$VENV/bin/python" packaging/build.py
VERSION=$(python3 -c "import gitprotector; print(gitprotector.__version__)")
STAGE="$(mktemp -d)"
ditto dist/GitProtector/GitProtector.app "$STAGE/GitProtector.app"
ln -s /Applications "$STAGE/Applications"
DMG="dist/GitProtector-$VERSION-macos-$(uname -m).dmg"
hdiutil create -quiet -ov -volname "Git Protector" -srcfolder "$STAGE" -format UDZO "$DMG"
echo "Built $DMG. Open it and drag GitProtector to Applications."
