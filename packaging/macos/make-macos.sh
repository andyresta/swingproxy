#!/usr/bin/env bash
# Builds a universal (Intel + Apple Silicon) .app and a .dmg.
# Run from the repo root on macOS AFTER building both targets:
#   cd swingproxy-client
#   cargo build --release --target x86_64-apple-darwin  -p swingproxy-app -p swingproxy-cli
#   cargo build --release --target aarch64-apple-darwin -p swingproxy-app -p swingproxy-cli
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
cd "$ROOT"

VER="$(grep -m1 '^version' swingproxy-client/Cargo.toml | sed -E 's/.*"([^"]+)".*/\1/')"
TD="swingproxy-client/target"
PNG="swingproxy-client/app/assets/swingpro.png"
OUT="dist"
APP="SwingPRO.app"
# Bundle versions are numbers only: 0.2.8-1 -> short 0.2.8, build 0.2.8.1.
SHORT_VER="${VER%%-*}"
BUNDLE_VER="${VER//-/.}"
echo "==> SwingPRO $VER (macOS universal)"
mkdir -p "$OUT"

WORK="$(mktemp -d)"
APPDIR="$WORK/$APP"
mkdir -p "$APPDIR/Contents/MacOS" "$APPDIR/Contents/Resources"

# ---------- universal binaries ----------
for f in swingpro swingpro-cli; do
  x="$TD/x86_64-apple-darwin/release/$f"
  a="$TD/aarch64-apple-darwin/release/$f"
  [ -x "$x" ] && [ -x "$a" ] || { echo "ERROR: $f belum di-build untuk kedua arch."; exit 1; }
  lipo -create -output "$APPDIR/Contents/MacOS/$f" "$x" "$a"
done
chmod +x "$APPDIR/Contents/MacOS/"*

# ---------- icon (.icns) ----------
ICONSET="$WORK/swingpro.iconset"
mkdir -p "$ICONSET"
sips -z 16 16   "$PNG" --out "$ICONSET/icon_16x16.png"      >/dev/null
sips -z 32 32   "$PNG" --out "$ICONSET/icon_16x16@2x.png"   >/dev/null
sips -z 32 32   "$PNG" --out "$ICONSET/icon_32x32.png"      >/dev/null
sips -z 64 64   "$PNG" --out "$ICONSET/icon_32x32@2x.png"   >/dev/null
sips -z 128 128 "$PNG" --out "$ICONSET/icon_128x128.png"    >/dev/null
sips -z 256 256 "$PNG" --out "$ICONSET/icon_128x128@2x.png" >/dev/null
sips -z 256 256 "$PNG" --out "$ICONSET/icon_256x256.png"    >/dev/null
sips -z 512 512 "$PNG" --out "$ICONSET/icon_256x256@2x.png" >/dev/null
sips -z 512 512 "$PNG" --out "$ICONSET/icon_512x512.png"    >/dev/null
cp "$PNG" "$ICONSET/icon_512x512@2x.png"
iconutil -c icns "$ICONSET" -o "$APPDIR/Contents/Resources/swingpro.icns"

# ---------- Info.plist ----------
cat > "$APPDIR/Contents/Info.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>CFBundleName</key><string>SwingPRO</string>
  <key>CFBundleDisplayName</key><string>SwingPRO</string>
  <key>CFBundleIdentifier</key><string>com.swingpro.app</string>
  <key>CFBundleVersion</key><string>$BUNDLE_VER</string>
  <key>CFBundleShortVersionString</key><string>$SHORT_VER</string>
  <key>CFBundleExecutable</key><string>swingpro</string>
  <key>CFBundleIconFile</key><string>swingpro</string>
  <key>CFBundlePackageType</key><string>APPL</string>
  <key>LSMinimumSystemVersion</key><string>11.0</string>
  <key>NSHighResolutionCapable</key><true/>
</dict></plist>
PLIST

# ---------- ad-hoc codesign (no Apple account; avoids "damaged" on first run) ----------
codesign --force --deep --sign - "$APPDIR" || echo "WARN: codesign ad-hoc gagal (lanjut)."

# ---------- .dmg ----------
STAGE="$WORK/dmg"
mkdir -p "$STAGE"
cp -R "$APPDIR" "$STAGE/"
ln -s /Applications "$STAGE/Applications"
hdiutil create -volname "SwingPRO $VER" -srcfolder "$STAGE" -ov -format UDZO \
  "$OUT/SwingPRO-$VER-macos.dmg" >/dev/null
echo "==> $OUT/SwingPRO-$VER-macos.dmg"
echo "Catatan: belum di-notarisasi. Pengguna buka dengan klik-kanan > Open,"
echo "atau:  xattr -dr com.apple.quarantine /Applications/SwingPRO.app"
echo "Selesai."
