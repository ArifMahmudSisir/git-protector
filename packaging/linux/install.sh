#!/bin/sh
# Install Git Protector for the current user (no root needed).
set -e
HERE="$(cd "$(dirname "$0")" && pwd)"
DEST="${XDG_DATA_HOME:-$HOME/.local/share}/gitprotector/app"
BIN="$HOME/.local/bin"
APPS="${XDG_DATA_HOME:-$HOME/.local/share}/applications"
mkdir -p "$DEST" "$BIN" "$APPS"
rm -rf "$DEST/scanner"
cp -R "$HERE/scanner" "$DEST/"
cp "$HERE/GitProtector" "$HERE/FILES.sha256" "$DEST/"
chmod 755 "$DEST/scanner/gitprotector-cli" "$DEST/GitProtector"
ln -sf "$DEST/scanner/gitprotector-cli" "$BIN/gitprotector"
cat > "$APPS/gitprotector.desktop" <<DESK
[Desktop Entry]
Type=Application
Name=Git Protector
Comment=Blocks malware in git pushes and pulls
Exec=$DEST/GitProtector
Icon=security-high
Terminal=false
Categories=Development;Security;
DESK
"$DEST/scanner/gitprotector-cli" install
echo "Installed. Open 'Git Protector' from your app menu, or run: gitprotector status"
