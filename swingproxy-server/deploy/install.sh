#!/usr/bin/env bash
# Pasang swingproxy-server sebagai service systemd (Ubuntu / Debian),
# atur nginx + HTTPS untuk domainnya, lalu tampilkan link koneksi pertama.
#
#   sudo bash deploy/install.sh vpn.domainanda.com
#
# Biasanya dijalankan dari folder build/service (deploy/package.sh, atau paket
# rilis swingproxy-server-service-<arch>.tar.gz), yang berisi binary siap pakai.
# Tanpa binary di folder itu: target/release, atau unduh rilis GitHub. Aman
# dijalankan ulang: binary diganti, service di-restart, config dan daftar
# perangkat tetap. Update berikutnya cukup: sudo swingproxy-update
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
if command -v docker >/dev/null && docker inspect swingproxy >/dev/null 2>&1; then
  echo "Container Docker 'swingproxy' masih ada dan memakai port yang sama." >&2
  echo "Mode Docker: update dengan 'sudo swingproxy-update'. Pindah ke systemd: hapus dulu dengan 'sudo docker rm -f swingproxy'." >&2
  exit 1
fi

# Binary: yang ada di folder ini (build/service), hasil build lokal, atau
# kalau tidak ada keduanya, unduh rilis dari GitHub.
BIN=""
for c in swingproxy-server target/release/swingproxy-server; do
  if [[ -f $c ]]; then BIN=$c; break; fi
done
if [[ -z $BIN ]]; then
  DL=$(mktemp -d)
  trap 'rm -rf "$DL"' EXIT
  bash deploy/update.sh --download "$DL"
  BIN=$DL/swingproxy-server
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
install -m 0755 deploy/update.sh /usr/local/sbin/swingproxy-update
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
  Password portal admin     : sudo swingproxy-server admin password
  Update ke rilis terbaru   : sudo swingproxy-update
EOF
