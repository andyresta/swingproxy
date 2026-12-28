#!/usr/bin/env bash
# Hapus swingproxy-server dari VPS.
#
#   sudo bash deploy/uninstall.sh                         # service, config, perangkat, nginx
#   sudo bash deploy/uninstall.sh --purge vpn.domain.com  # + situs nginx & sertifikat buatan setup
#
# Rust, swap, dan situs nginx lain tidak disentuh.
set -uo pipefail

if [[ $EUID -ne 0 ]]; then
  echo "Jalankan dengan sudo." >&2
  exit 1
fi
PURGE_DOMAIN=""
if [[ ${1:-} == --purge ]]; then
  PURGE_DOMAIN="${2:-}"
  PURGE_DOMAIN="${PURGE_DOMAIN#*://}"
  PURGE_DOMAIN="${PURGE_DOMAIN%%/*}"
  [[ -z $PURGE_DOMAIN ]] && { echo "Pemakaian: sudo bash $0 --purge vpn.domain.com" >&2; exit 1; }
fi

say() { printf '\n\033[1;34m==>\033[0m %s\n' "$*"; }

if command -v docker >/dev/null; then
  say "Menghapus container, data, dan image Docker"
  docker rm -f swingproxy >/dev/null 2>&1 && echo "container dihapus"
  docker volume rm swingproxy-data >/dev/null 2>&1 && echo "data (config + perangkat) dihapus"
  docker image rm swingproxy-server:local >/dev/null 2>&1 && echo "image build lokal dihapus"
  imgs=$(docker image ls --format '{{.Repository}}:{{.Tag}}' ghcr.io/andyresta/swingproxy-server 2>/dev/null)
  [[ -n $imgs ]] && docker image rm $imgs >/dev/null 2>&1 && echo "image rilis dihapus"
fi

say "Menghentikan service"
systemctl disable --now swingproxy-server 2>/dev/null
rm -f /etc/systemd/system/swingproxy-server.service
rm -rf /etc/systemd/system/swingproxy-server.service.d /var/lib/swingproxy
systemctl daemon-reload

say "Menghapus binary, config, dan daftar perangkat"
rm -f /usr/local/bin/swingproxy-server /usr/local/sbin/swingproxy-update
rm -rf /etc/swingproxy /usr/local/share/swingproxy
id swingproxy >/dev/null 2>&1 && userdel swingproxy

if [[ -d /etc/nginx ]]; then
  say "Membersihkan nginx"
  for f in $(grep -rl "snippets/swingproxy.conf" /etc/nginx/sites-enabled /etc/nginx/conf.d /etc/nginx/nginx.conf 2>/dev/null); do
    sed -i --follow-symlinks '/include[[:space:]]\+snippets\/swingproxy\.conf;/d' "$f"
    echo "Baris include dihapus dari $f"
  done
  rm -f /etc/nginx/snippets/swingproxy.conf
  if [[ -n $PURGE_DOMAIN ]]; then
    rm -f "/etc/nginx/sites-enabled/swingproxy-$PURGE_DOMAIN" "/etc/nginx/sites-available/swingproxy-$PURGE_DOMAIN" \
          "/etc/nginx/conf.d/swingproxy-$PURGE_DOMAIN.conf"
  fi
  # Blok location yang dulu ditempel manual (versi lama) tidak bisa dihapus otomatis.
  manual=$(grep -rl "proxy_pass http://127.0.0.1:9443" /etc/nginx 2>/dev/null)
  if [[ -n $manual ]]; then
    printf '\n\033[1;33m!!\033[0m Masih ada blok "location" SwingProxy yang ditempel manual di:\n%s\n' "$manual"
    echo "   Hapus blok location = /... { proxy_pass http://127.0.0.1:9443; ... } itu dengan: sudo nano <file>"
  fi
  if nginx -t >/dev/null 2>&1; then
    systemctl reload nginx
    echo "nginx OK dan sudah di-reload."
  else
    nginx -t
    printf '\n\033[1;33m!!\033[0m Config nginx bermasalah, periksa pesan di atas.\n'
  fi
fi

if [[ -n $PURGE_DOMAIN ]] && command -v certbot >/dev/null; then
  say "Menghapus sertifikat $PURGE_DOMAIN"
  certbot delete --non-interactive --cert-name "$PURGE_DOMAIN" 2>/dev/null || echo "(tidak ada sertifikat bernama $PURGE_DOMAIN)"
fi

rm -rf /var/backups/swingproxy
say "Selesai. SwingProxy sudah dihapus dari VPS ini. Semua link lama tidak berlaku lagi."
