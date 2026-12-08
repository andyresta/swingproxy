#!/usr/bin/env bash
# Pasang swingproxy-server sebagai service systemd (Ubuntu / Debian),
# atur nginx + HTTPS untuk domainnya, lalu tampilkan link koneksi pertama.
#
#   cargo build --release
#   sudo ./deploy/install.sh vpn.domainanda.com
#
# Aman dijalankan ulang (update): binary diganti, service di-restart,
# config dan daftar perangkat tetap.
set -euo pipefail
cd "$(dirname "$0")/.."

CONF=/etc/swingproxy/server.toml
SP="swingproxy-server --config $CONF"

say()  { printf '\n\033[1;34m==>\033[0m %s\n' "$*"; }
warn() { printf '\n\033[1;33m!!\033[0m %s\n' "$*"; }

if [[ $EUID -ne 0 ]]; then
  echo "Jalankan dengan sudo." >&2
  exit 1
fi
BIN=target/release/swingproxy-server
if [[ ! -x $BIN ]]; then
  echo "Build dulu: cargo build --release   (atau pakai deploy/setup.sh)" >&2
  exit 1
fi

# Domain: dari argumen (boleh "vpn.domain.com" atau "https://vpn.domain.com"),
# atau dari config yang sudah ada.
DOMAIN="${1:-}"
DOMAIN="${DOMAIN#*://}"
DOMAIN="${DOMAIN%%/*}"
if [[ -z $DOMAIN && -f $CONF ]]; then
  DOMAIN=$(sed -n 's/^public_url *= *"[a-z]*:\/\/\([^/:"]*\).*/\1/p' "$CONF")
fi
if [[ -z $DOMAIN ]]; then
  echo "Pemakaian: sudo $0 vpn.domainanda.com" >&2
  exit 1
fi

# ---------------------------------------------------------------- service
say "Memasang swingproxy-server"
id swingproxy >/dev/null 2>&1 || useradd --system --no-create-home --shell /usr/sbin/nologin swingproxy
install -m 0755 "$BIN" /usr/local/bin/swingproxy-server
# Direktori setgid: file baru (devices.toml) ikut grup swingproxy, jadi service
# bisa membacanya sementara hanya root yang bisa mengubah.
install -d -m 2750 -o root -g swingproxy /etc/swingproxy
if [[ ! -f $CONF ]]; then
  $SP init --public-url "https://$DOMAIN" >/dev/null
  chgrp swingproxy "$CONF"
  chmod 0640 "$CONF"
fi
install -m 0644 deploy/swingproxy-server.service /etc/systemd/system/swingproxy-server.service
systemctl daemon-reload
systemctl enable swingproxy-server >/dev/null 2>&1
systemctl restart swingproxy-server
sleep 1
if ! systemctl is-active --quiet swingproxy-server; then
  systemctl --no-pager --lines=20 status swingproxy-server || true
  echo "Service gagal jalan, lihat log di atas." >&2
  exit 1
fi

sp() { swingproxy-server --config "$CONF" "$@"; }
source deploy/common.sh
setup_nginx
show_first_link

cat <<EOF

Perintah lain:
  Link untuk perangkat lain : sudo swingproxy-server device add macbook --link-only
  Cabut perangkat           : sudo swingproxy-server device remove laptop
  Lihat log                 : journalctl -u swingproxy-server -f
EOF
