#!/usr/bin/env bash
# Satu perintah untuk VPS (Ubuntu / Debian), memakai Docker:
#   sudo bash deploy/setup.sh vpn.domainanda.com
#   sudo bash deploy/setup.sh vpn.domainanda.com --poinhost   # nginx diatur lewat poinhost
#   sudo bash deploy/setup.sh vpn.domainanda.com --path /jalur-saya   # path rahasia sendiri
#   sudo bash deploy/setup.sh vpn.domainanda.com --no-key             # tanpa kunci, cukup URL + path
#
# Dijalankan dari folder swingproxy-server hasil git clone, atau dari folder
# build/docker (deploy/package.sh / paket rilis swingproxy-server-docker-<arch>.tar.gz).
# Memasang Docker bila belum ada, membuat image TANPA compile (git clone: binary
# rilis CI diunduh sesuai versi di Cargo.toml; build/docker: binary di folder
# itu), menjalankan container "swingproxy" (restart otomatis), mengatur nginx +
# HTTPS untuk domain, lalu menampilkan link koneksi pertama. Aman dijalankan ulang.
# Update: git clone -> git pull && sudo docker compose up -d --build;
#         build/docker -> sudo swingproxy-update
set -euo pipefail
cd "$(dirname "$0")/.."

if [[ $EUID -ne 0 ]]; then
  echo "Jalankan dengan sudo: sudo bash deploy/setup.sh vpn.domainanda.com" >&2
  exit 1
fi
if [[ ! -f docker-compose.yml ]]; then
  echo "Jalankan dari folder swingproxy-server hasil git clone, atau dari folder build/docker"  >&2
  echo "(bash deploy/package.sh --release),"  >&2
  echo "atau unduh swingproxy-server-docker-<arch>.tar.gz dari github.com/andyresta/swingproxy/releases." >&2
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

unset_env COMPOSE_FILE   # setelan lama (build dari source), tidak dipakai lagi
if [[ -f swingproxy-server ]]; then
  # Binary yang sudah jadi di folder ini: image hanya membungkusnya.
  VER=$(./swingproxy-server --version 2>/dev/null | awk '{print $2}') ||
    { echo "Binary swingproxy-server di folder ini tidak bisa jalan di VPS ini (arsitektur lain?)." >&2; exit 1; }
  set_env SWINGPROXY_VERSION "$VER"
  say "Membuat image dari binary swingproxy-server $VER (tanpa compile)"
  docker compose build
elif [[ -f Cargo.toml && -f Dockerfile ]]; then
  # git clone: Dockerfile mengunduh binary rilis CI untuk versi di Cargo.toml.
  say "Membuat image dari binary rilis GitHub server-v$(sed -n 's/^version *= *"\(.*\)"/\1/p' Cargo.toml | head -n1) (tanpa compile)"
  docker compose build
else
  say "Mengunduh image rilis (ghcr.io/andyresta/swingproxy-server:$(sed -n 's/^SWINGPROXY_VERSION=//p' .env 2>/dev/null | grep . || echo latest))"
  if ! docker pull "ghcr.io/andyresta/swingproxy-server:$(sed -n 's/^SWINGPROXY_VERSION=//p' .env 2>/dev/null | grep . || echo latest)"; then
    echo "Image belum bisa diunduh. Cek ada rilis server-v* dan package ghcr-nya publik." >&2
    exit 1
  fi
fi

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
install -m 0755 deploy/update.sh /usr/local/sbin/swingproxy-update
if [[ -f Cargo.toml && ! -f swingproxy-server ]]; then
  UPDATE_HINT="cd $PWD && git pull && sudo docker compose up -d --build"
else
  UPDATE_HINT="sudo swingproxy-update"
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
  Update ke rilis terbaru   : $UPDATE_HINT
  Uninstall                 : sudo bash deploy/uninstall.sh
EOF
