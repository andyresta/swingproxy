#!/usr/bin/env bash
# Builds a .deb and a .tar.gz from already-compiled Linux binaries.
# Run from the repo root AFTER:
#   (cd swingproxy-client && cargo build --release -p swingproxy-app -p swingproxy-cli)
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
cd "$ROOT"

VER="$(grep -m1 '^version' swingproxy-client/Cargo.toml | sed -E 's/.*"([^"]+)".*/\1/')"
BIN="swingproxy-client/target/release"
ICON="swingproxy-client/app/assets/swingpro.png"
DESKTOP="packaging/linux/swingpro.desktop"
OUT="dist"
ARCH="amd64"

echo "==> SwingPRO $VER (linux/$ARCH)"
for f in swingpro swingpro-cli; do
  [ -x "$BIN/$f" ] || { echo "ERROR: $BIN/$f tidak ada. Build dulu."; exit 1; }
done
mkdir -p "$OUT"

# ---------- .tar.gz (portable) ----------
TGZ_DIR="$(mktemp -d)/SwingPRO-$VER-linux-x86_64"
mkdir -p "$TGZ_DIR"
cp "$BIN/swingpro" "$BIN/swingpro-cli" "$TGZ_DIR/"
cp "$ICON" "$TGZ_DIR/swingpro.png"
cp "$DESKTOP" "$TGZ_DIR/swingpro.desktop"
cat > "$TGZ_DIR/install.sh" <<'INNER'
#!/usr/bin/env bash
# Pasang SwingPRO untuk pengguna saat ini (butuh sudo untuk /usr/local).
set -euo pipefail
cd "$(dirname "$0")"
sudo install -Dm755 swingpro      /usr/local/bin/swingpro
sudo install -Dm755 swingpro-cli  /usr/local/bin/swingpro-cli
sudo install -Dm644 swingpro.png  /usr/share/icons/hicolor/512x512/apps/swingpro.png
sudo install -Dm644 swingpro.desktop /usr/share/applications/swingpro.desktop
echo "Terpasang. Jalankan:  swingpro        (mode proxy, tanpa root)"
echo "          atau:       sudo swingpro   (mode VPN penuh)"
INNER
chmod +x "$TGZ_DIR/install.sh"
cat > "$TGZ_DIR/README.txt" <<INNER
SwingPRO $VER — klien VPN (Linux x86_64)

Pasang:   ./install.sh
Jalankan: swingpro          (mode proxy, tanpa root)
          sudo swingpro     (mode VPN penuh / TUN — butuh root)

Hapus:    sudo rm /usr/local/bin/swingpro /usr/local/bin/swingpro-cli \
                  /usr/share/applications/swingpro.desktop \
                  /usr/share/icons/hicolor/512x512/apps/swingpro.png
INNER
tar -C "$(dirname "$TGZ_DIR")" -czf "$OUT/SwingPRO-$VER-linux-x86_64.tar.gz" "SwingPRO-$VER-linux-x86_64"
echo "==> $OUT/SwingPRO-$VER-linux-x86_64.tar.gz"

# ---------- .deb ----------
PKG="$(mktemp -d)/swingpro_${VER}_${ARCH}"
mkdir -p "$PKG/DEBIAN" \
         "$PKG/usr/bin" \
         "$PKG/usr/share/applications" \
         "$PKG/usr/share/icons/hicolor/512x512/apps" \
         "$PKG/usr/share/doc/swingpro"
install -Dm755 "$BIN/swingpro"     "$PKG/usr/bin/swingpro"
install -Dm755 "$BIN/swingpro-cli" "$PKG/usr/bin/swingpro-cli"
install -Dm644 "$DESKTOP"          "$PKG/usr/share/applications/swingpro.desktop"
install -Dm644 "$ICON"             "$PKG/usr/share/icons/hicolor/512x512/apps/swingpro.png"
SIZE_KB="$(du -sk "$PKG/usr" | cut -f1)"
cat > "$PKG/DEBIAN/control" <<INNER
Package: swingpro
Version: $VER
Section: net
Priority: optional
Architecture: $ARCH
Maintainer: SwingPRO <noreply@swingpro.local>
Installed-Size: $SIZE_KB
Depends: libc6, libgl1, libxkbcommon0
Description: SwingPRO VPN client
 Native VPN client (proxy mode without root, full TUN VPN with sudo).
INNER
dpkg-deb --build --root-owner-group "$PKG" "$OUT/swingpro_${VER}_${ARCH}.deb" >/dev/null
echo "==> $OUT/swingpro_${VER}_${ARCH}.deb"

echo "Selesai."
