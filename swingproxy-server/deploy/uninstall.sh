#!/usr/bin/env bash
# Hapus SwingPRO server (Docker) dari VPS: container, image, dan data
# (config, kunci perangkat, password admin, izin komputer).
#
#   sudo bash deploy/uninstall.sh
#
# nginx tidak disentuh: hapus sendiri blok "location = /path-rahasia { ... }"
# lalu sudo nginx -t && sudo systemctl reload nginx. Docker dan folder git clone juga tetap.
set -uo pipefail

if [[ $EUID -ne 0 ]]; then
  echo "Jalankan dengan sudo." >&2
  exit 1
fi

say() { printf '\n\033[1;34m==>\033[0m %s\n' "$*"; }

if command -v docker >/dev/null; then
  say "Menghapus container, data, dan image Docker"
  docker rm -f swingpro-server >/dev/null 2>&1 && echo "container dihapus"
  docker volume rm swingproxy-data >/dev/null 2>&1 && echo "data (config + perangkat) dihapus"
  docker image rm swingproxy-server:local >/dev/null 2>&1 && echo "image dihapus"
fi

# Sisa versi lama yang memakai service systemd.
if [[ -f /etc/systemd/system/swingproxy-server.service || -d /etc/swingproxy || -d /var/lib/swingproxy ]]; then
  say "Menghapus sisa versi lama (service systemd)"
  systemctl disable --now swingproxy-server 2>/dev/null
  rm -rf /etc/systemd/system/swingproxy-server.service /etc/systemd/system/swingproxy-server.service.d
  systemctl daemon-reload
  rm -f /usr/local/bin/swingproxy-server /usr/local/sbin/swingproxy-update
  rm -rf /etc/swingproxy /var/lib/swingproxy /usr/local/share/swingproxy /var/backups/swingproxy
  id swingproxy >/dev/null 2>&1 && userdel swingproxy
fi

say "Selesai. Semua link lama tidak berlaku lagi."
echo "Jangan lupa hapus blok location SwingPRO di nginx, lalu: sudo nginx -t && sudo systemctl reload nginx"
