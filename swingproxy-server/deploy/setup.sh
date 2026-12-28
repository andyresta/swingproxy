#!/usr/bin/env bash
# Satu perintah untuk VPS (Ubuntu / Debian), memakai Docker:
#   sudo bash deploy/setup.sh vpn.domainanda.com
#   sudo bash deploy/setup.sh vpn.domainanda.com --poinhost   # nginx diatur lewat poinhost
#   sudo bash deploy/setup.sh vpn.domainanda.com --path /jalur-saya   # path rahasia sendiri
#   sudo bash deploy/setup.sh vpn.domainanda.com --no-key             # tanpa kunci, cukup URL + path
#
# Dijalankan sekali, dari folder swingproxy-server hasil git clone. Docker dan
# Docker Compose harus sudah terpasang. Membuat image TANPA compile (Dockerfile
# mengunduh binary rilis GitHub Actions sesuai versi di Cargo.toml), membuat
# config, menjalankan container "swingproxy" (restart otomatis), mengatur nginx
# + HTTPS untuk domain, lalu menampilkan link koneksi pertama. Aman dijalankan ulang.
# Update berikutnya: git pull && sudo docker compose up -d --build
set -euo pipefail
cd "$(dirname "$0")/.."

if [[ $EUID -ne 0 ]]; then
  echo "Jalankan dengan sudo: sudo bash deploy/setup.sh vpn.domainanda.com" >&2
  exit 1
fi
if [[ ! -f docker-compose.yml || ! -f Dockerfile || ! -f Cargo.toml ]]; then
  echo "Jalankan dari folder swingproxy-server hasil git clone:" >&2
  echo "  git clone https://github.com/andyresta/swingproxy.git && cd swingproxy/swingproxy-server" >&2
  exit 1
fi
if ! command -v docker >/dev/null || ! docker compose version >/dev/null 2>&1; then
  echo "Docker dan Docker Compose (plugin 'docker compose') belum terpasang. Pasang dulu, lalu jalankan lagi." >&2
  exit 1
fi
DOMAIN=""
USE_POINHOST=0
CUSTOM_PATH=""
NO_KEY=0
while [[ $# -gt 0 ]]; do
  case $1 in
    --poinhost|--no-nginx) USE_POINHOST=1 ;;
    --no-key|--tanpa-kunci) NO_KEY=1 ;;
    --path) CUSTOM_PATH="${2:-}"; shift ;;
    --path=*) CUSTOM_PATH="${1#--path=}" ;;
    -*) echo "Opsi tidak dikenal: $1" >&2; exit 1 ;;
    *) DOMAIN=$1 ;;
  esac
  shift
done
DOMAIN="${DOMAIN#*://}"
DOMAIN="${DOMAIN%%/*}"
if [[ -z $DOMAIN ]]; then
  echo "Pemakaian: sudo bash deploy/setup.sh vpn.domainanda.com" >&2
  exit 1
fi

set_env() {  # set_env NAME VALUE -> .env (dibaca docker compose)
  touch .env
  sed -i "/^$1=/d" .env
  echo "$1=$2" >> .env
}
unset_env() { [[ -f .env ]] && sed -i "/^$1=/d" .env || true; }

# Path rahasia sendiri: simpan di .env (dibaca docker compose).
if [[ -n $CUSTOM_PATH ]]; then
  [[ $CUSTOM_PATH == /* ]] || CUSTOM_PATH="/$CUSTOM_PATH"
  if [[ ! $CUSTOM_PATH =~ ^/[A-Za-z0-9._~/-]+$ || $CUSTOM_PATH == *//* ]]; then
    echo "Path tidak valid: $CUSTOM_PATH (hanya huruf, angka, - . _ ~ /)" >&2
    exit 1
  fi
  set_env SWINGPROXY_PATH "$CUSTOM_PATH"
fi

if [[ $NO_KEY == 1 ]]; then
  set_env SWINGPROXY_AUTH path
  if [[ -n $CUSTOM_PATH && ${#CUSTOM_PATH} -lt 13 ]]; then
    echo "Tanpa kunci, path adalah password-nya: minimal 12 karakter setelah '/', misalnya /$(od -An -tx1 -N8 /dev/urandom | tr -dc 0-9a-f)" >&2
    exit 1
  fi
fi

sp() { docker exec swingproxy swingproxy-server "$@"; }
source deploy/common.sh

# Versi lama yang memakai service systemd memakai port yang sama: lepas dulu.
# Datanya (/etc/swingproxy, /var/lib/swingproxy) dibiarkan sebagai cadangan.
if [[ -f /etc/systemd/system/swingproxy-server.service ]]; then
  say "Menghapus versi lama (service systemd)"
  systemctl disable --now swingproxy-server 2>/dev/null || true
  rm -rf /etc/systemd/system/swingproxy-server.service /etc/systemd/system/swingproxy-server.service.d
  rm -rf /usr/local/bin/swingproxy-server /usr/local/sbin/swingproxy-update /usr/local/share/swingproxy
  systemctl daemon-reload
  echo "Data lama tetap ada di /etc/swingproxy (hapus sendiri kalau tidak perlu)."
fi

# ----------------------------------------------------------------- image
systemctl enable --now docker >/dev/null 2>&1 || true
unset_env COMPOSE_FILE   # setelan versi lama, tidak dipakai lagi
say "Membuat image dari binary rilis GitHub server-v$(sed -n 's/^version *= *"\(.*\)"/\1/p' Cargo.toml | head -n1 | tr -d '\r') (tanpa compile)"
docker compose build

if ! docker compose run --rm --no-deps --entrypoint test swingproxy -f /etc/swingproxy/server.toml; then
  say "Membuat config"
  docker compose run --rm --no-deps swingproxy init --public-url "https://$DOMAIN" --listen 127.0.0.1:9443 >/dev/null
fi

say "Menjalankan container"
docker compose up -d --no-build
sleep 2
if [[ $(docker inspect -f '{{.State.Running}}' swingproxy 2>/dev/null) != true ]]; then
  docker compose logs --tail 30
  echo "Container gagal jalan, lihat log di atas." >&2
  exit 1
fi

setup_nginx
show_first_link

cat <<EOF

Perintah lain:
  Link untuk perangkat lain : sudo docker exec swingproxy swingproxy-server device add macbook --link-only
  Daftar perangkat          : sudo docker exec swingproxy swingproxy-server device list
  Cabut perangkat           : sudo docker exec swingproxy swingproxy-server device remove laptop
  Lihat log                 : sudo docker logs -f swingproxy
  Restart                   : sudo docker restart swingproxy
  Password portal admin     : sudo docker exec -it swingproxy swingproxy-server admin password
  Update ke rilis terbaru   : cd $PWD && git pull && sudo docker compose up -d --build
  Uninstall                 : sudo bash deploy/uninstall.sh
EOF
