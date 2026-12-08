#!/usr/bin/env bash
# Satu perintah untuk VPS (Ubuntu / Debian), memakai Docker:
#   sudo bash deploy/setup.sh vpn.domainanda.com
#   sudo bash deploy/setup.sh vpn.domainanda.com --poinhost   # nginx diatur lewat poinhost
#   sudo bash deploy/setup.sh vpn.domainanda.com --path /jalur-saya   # path rahasia sendiri
#   sudo bash deploy/setup.sh vpn.domainanda.com --no-key             # tanpa kunci, cukup URL + path
#
# Memasang Docker bila belum ada, build image, menjalankan container
# "swingproxy" (restart otomatis), mengatur nginx + HTTPS untuk domain,
# lalu menampilkan link koneksi pertama. Aman dijalankan ulang untuk update.
set -euo pipefail
cd "$(dirname "$0")/.."

if [[ $EUID -ne 0 ]]; then
  echo "Jalankan dengan sudo: sudo bash deploy/setup.sh vpn.domainanda.com" >&2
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

# Path rahasia sendiri: simpan di .env (dibaca docker compose).
if [[ -n $CUSTOM_PATH ]]; then
  [[ $CUSTOM_PATH == /* ]] || CUSTOM_PATH="/$CUSTOM_PATH"
  if [[ ! $CUSTOM_PATH =~ ^/[A-Za-z0-9._~/-]+$ || $CUSTOM_PATH == *//* ]]; then
    echo "Path tidak valid: $CUSTOM_PATH (hanya huruf, angka, - . _ ~ /)" >&2
    exit 1
  fi
  set_env SWINGPROXY_PATH "$CUSTOM_PATH"
fi

set_env() {  # set_env NAME VALUE -> .env (dibaca docker compose)
  touch .env
  sed -i "/^$1=/d" .env
  echo "$1=$2" >> .env
}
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
if [[ -f /etc/systemd/system/swingproxy-server.service ]]; then
  say "Menghapus versi lama (service systemd)"
  systemctl disable --now swingproxy-server 2>/dev/null || true
  rm -f /etc/systemd/system/swingproxy-server.service /usr/local/bin/swingproxy-server
  systemctl daemon-reload
fi

# ----------------------------------------------------------------- docker
if ! command -v docker >/dev/null; then
  say "Memasang Docker"
  command -v curl >/dev/null || { apt-get update -qq && apt-get install -y -qq curl ca-certificates >/dev/null; }
  curl -fsSL https://get.docker.com | sh
fi
if ! docker compose version >/dev/null 2>&1; then
  say "Memasang Docker Compose"
  apt-get update -qq
  apt-get install -y -qq docker-compose-plugin >/dev/null 2>&1 || apt-get install -y -qq docker-compose-v2 >/dev/null
fi
systemctl enable --now docker >/dev/null 2>&1 || true

# RAM kecil (≤1.5 GB) tanpa swap: build bisa kehabisan memori.
mem_kb=$(awk '/^MemTotal/ {print $2}' /proc/meminfo)
swap_kb=$(awk '/^SwapTotal/ {print $2}' /proc/meminfo)
if (( mem_kb < 1500000 && swap_kb == 0 )); then
  say "RAM kecil, menambah swap 2 GB sementara untuk build"
  if [[ ! -f /swapfile ]]; then
    fallocate -l 2G /swapfile 2>/dev/null || dd if=/dev/zero of=/swapfile bs=1M count=2048 status=none
    chmod 600 /swapfile
    mkswap /swapfile >/dev/null
  fi
  swapon /swapfile 2>/dev/null || true
fi

say "Build image (pertama kali bisa 5-10 menit)"
docker compose build

if ! docker compose run --rm --no-deps --entrypoint test swingproxy -f /etc/swingproxy/server.toml; then
  say "Membuat config"
  docker compose run --rm --no-deps swingproxy init --public-url "https://$DOMAIN" --listen 127.0.0.1:9443 >/dev/null
fi

say "Menjalankan container"
docker compose up -d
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
  Uninstall                 : sudo bash deploy/uninstall.sh
EOF
