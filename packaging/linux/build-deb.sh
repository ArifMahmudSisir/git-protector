#!/bin/sh
# Build a .deb from a Linux build. Usage: build-deb.sh <built GitProtector folder> <output dir> <version>
set -e
SRC="$1"; OUT="$2"; VERSION="$3"
HERE="$(cd "$(dirname "$0")" && pwd)"
PKG="$(mktemp -d)/gitprotector_${VERSION}_amd64"
mkdir -p "$PKG/DEBIAN" "$PKG/opt/gitprotector" "$PKG/usr/bin" "$PKG/usr/share/applications" \
         "$PKG/usr/share/icons/hicolor/256x256/apps" "$PKG/usr/share/doc/gitprotector"
cp -R "$SRC/scanner" "$SRC/GitProtector" "$SRC/FILES.sha256" "$PKG/opt/gitprotector/"
cp "$SRC/README.md" "$PKG/usr/share/doc/gitprotector/README.md"
cp "$HERE/../../gitprotector/assets/icon-256.png" "$PKG/usr/share/icons/hicolor/256x256/apps/gitprotector.png"
ln -s /opt/gitprotector/scanner/gitprotector-cli "$PKG/usr/bin/gitprotector"
ln -s /opt/gitprotector/GitProtector "$PKG/usr/bin/gitprotector-gui"
cat > "$PKG/usr/share/applications/gitprotector.desktop" <<DESK
[Desktop Entry]
Type=Application
Name=Git Protector
GenericName=Git malware blocker
Comment=Blocks malware in git pushes, pulls and clones
Exec=/opt/gitprotector/GitProtector
Icon=gitprotector
Terminal=false
Categories=Development;Security;
DESK
find "$PKG/opt" -type d -exec chmod 755 {} +
find "$PKG/opt" -type f -exec chmod 644 {} +
chmod 755 "$PKG/opt/gitprotector/GitProtector" "$PKG/opt/gitprotector/scanner/gitprotector-cli"
find "$PKG/opt/gitprotector/scanner/lib" -name "*.so*" -exec chmod 755 {} +
SIZE=$(du -sk "$PKG" | cut -f1)
cat > "$PKG/DEBIAN/control" <<CTRL
Package: gitprotector
Version: $VERSION
Section: devel
Priority: optional
Architecture: amd64
Depends: git (>= 1:2.28), libx11-6, libxcb1
Installed-Size: $SIZE
Maintainer: Arif Mahmud Sisir <noreply@localhost>
Description: Blocks malware in git pushes, pulls and clones
 Scans every git push, fetch, pull and clone of the user who turns it on and
 refuses commits that carry malware such as hidden VS Code auto-run tasks,
 blockchain-hosted payload loaders and obfuscated scripts. Includes a desktop
 app, a remote watcher and a folder scanner.
CTRL
cat > "$PKG/DEBIAN/postinst" <<'POST'
#!/bin/sh
set -e
command -v update-desktop-database >/dev/null && update-desktop-database -q /usr/share/applications || true
command -v gtk-update-icon-cache >/dev/null && gtk-update-icon-cache -q /usr/share/icons/hicolor || true
echo "Git Protector installed. Each user turns protection on once:"
echo "  open 'Git Protector' from the app menu and click 'Turn protection on', or run: gitprotector install"
POST
cat > "$PKG/DEBIAN/prerm" <<'PRE'
#!/bin/sh
set -e
if [ "$1" = remove ]; then
  echo "Git Protector: users who turned protection on should run 'gitprotector uninstall' first;"
  echo "otherwise git prints 'scanner not found' on push/fetch until they unset core.hooksPath."
fi
PRE
chmod 755 "$PKG/DEBIAN/postinst" "$PKG/DEBIAN/prerm"
dpkg-deb --root-owner-group --build "$PKG" "$OUT/gitprotector_${VERSION}_amd64.deb"
