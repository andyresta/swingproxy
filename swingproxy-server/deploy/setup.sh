#!/usr/bin/env bash
# Pasang SwingPRO server dengan Docker, sekali, dari folder swingproxy-server hasil git clone.
# Setelan ada di file .env di folder ini (tidak masuk git):
#   cp .env.example .env && nano .env        # isi SWINGPROXY_PUBLIC_URL, SWINGPROXY_PATH, ...
#   sudo bash deploy/setup.sh
# (Opsi lama masih bisa: setup.sh vpn.domainanda.com --path /jalur --no-key; nilainya ditulis ke .env.)
#
# Docker dan Docker Compose harus sudah terpasang. nginx (HTTPS + path rahasia)
# diatur sendiri: skrip ini TIDAK menyentuh nginx, hanya mencetak blok
# `location` yang perlu ditempel. Yang dikerjakan: membuat image TANPA compile
# (Dockerfile mengunduh binary rilis GitHub Actions sesuai versi di Cargo.toml),
# membuat config, menjalankan container "swingpro-server" (restart otomatis,
# mendengarkan di 127.0.0.1:9443), lalu menampilkan link koneksi pertama.
# Aman dijalankan ulang. Update berikutnya: git pull && sudo docker compose up -d --build
set -euo pipefail
cd "$(dirname "$0")/.."

say()  { printf '\n\033[1;34m==>\033[0m %s\n' "$*"; }

if [[ $EUID -ne 0 ]]; then
  echo "Jalankan dengan sudo: sudo bash deploy/setup.sh" >&2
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
CUSTOM_PATH=""
NO_KEY=0
while [[ $# -gt 0 ]]; do
  case $1 in
    --no-key|--tanpa-kunci) NO_KEY=1 ;;
    --path) CUSTOM_PATH="${2:-}"; shift ;;
    --path=*) CUSTOM_PATH="${1#--path=}" ;;
    -*) echo "Opsi tidak dikenal: $1" >&2; exit 1 ;;
    *) DOMAIN=$1 ;;
  esac
  shift
done

set_env() {  # set_env NAME VALUE -> .env (dibaca docker compose)
  touch .env
  sed -i "/^$1=/d" .env
  echo "$1=$2" >> .env
}
unset_env() { [[ -f .env ]] && sed -i "/^$1=/d" .env || true; }
get_env() {  # nilai NAME dari .env (tanpa kutip, tanpa spasi di ujung)
  [[ -f .env ]] || return 0
  sed -n "s/^[[:space:]]*$1[[:space:]]*=[[:space:]]*//p" .env | tail -n1 | tr -d '\r' \
    | sed -e 's/[[:space:]]*$//' -e 's/^"\(.*\)"$/\1/' -e "s/^'\(.*\)'$/\1/"
}

if [[ ! -f .env && -z $DOMAIN ]]; then
  echo "Belum ada file .env. Buat dari contoh, isi, lalu jalankan lagi:" >&2
  echo "  cp .env.example .env && nano .env" >&2
  exit 1
fi
touch .env
chmod 600 .env   # berisi path rahasia

# Opsi di baris perintah ditulis ke .env, supaya .env tetap satu-satunya sumber setelan.
if [[ -n $DOMAIN ]]; then
  DOMAIN="${DOMAIN#*://}"
  set_env SWINGPROXY_PUBLIC_URL "https://${DOMAIN%%/*}"
fi
[[ -n $CUSTOM_PATH ]] && set_env SWINGPROXY_PATH "$CUSTOM_PATH"
[[ $NO_KEY == 1 ]] && set_env SWINGPROXY_AUTH path

PUBLIC_URL=$(get_env SWINGPROXY_PUBLIC_URL)
PUBLIC_URL="${PUBLIC_URL%/}"
if [[ -z $PUBLIC_URL || $PUBLIC_URL == *domainanda.com* ]]; then
  echo "Isi SWINGPROXY_PUBLIC_URL di .env dengan alamat server Anda, contoh: SWINGPROXY_PUBLIC_URL=https://vpn.domain.com" >&2
  exit 1
fi
[[ $PUBLIC_URL == *://* ]] || PUBLIC_URL="https://$PUBLIC_URL"
DOMAIN="${PUBLIC_URL#*://}"
DOMAIN="${DOMAIN%%/*}"

SECRET_PATH=$(get_env SWINGPROXY_PATH)
if [[ -n $SECRET_PATH ]]; then
  [[ $SECRET_PATH == /* ]] || SECRET_PATH="/$SECRET_PATH"
  if [[ ! $SECRET_PATH =~ ^/[A-Za-z0-9._~/-]+$ || $SECRET_PATH == *//* ]]; then
    echo "SWINGPROXY_PATH tidak valid: $SECRET_PATH (hanya huruf, angka, - . _ ~ /)" >&2
    exit 1
  fi
  if [[ $SECRET_PATH == /jalur-rahasia-anda ]]; then
    echo "Ganti SWINGPROXY_PATH di .env dengan path rahasia Anda sendiri (jangan pakai contoh)." >&2
    exit 1
  fi
fi
ADMIN_PW=$(get_env SWINGPROXY_ADMIN_PASSWORD)
if [[ -n $ADMIN_PW && $ADMIN_PW != '$argon2'* && ${#ADMIN_PW} -lt 10 ]]; then
  echo "SWINGPROXY_ADMIN_PASSWORD di .env terlalu pendek: minimal 10 karakter." >&2
  exit 1
fi
unset ADMIN_PW

case "$(get_env SWINGPROXY_AUTH)" in
  path|none|open)
    if [[ -n $SECRET_PATH && ${#SECRET_PATH} -lt 13 ]]; then
      echo "Tanpa kunci (SWINGPROXY_AUTH=path), path adalah password-nya: minimal 12 karakter setelah '/', misalnya /$(od -An -tx1 -N8 /dev/urandom | tr -dc 0-9a-f)" >&2
      exit 1
    fi ;;
esac

sp() { docker exec swingpro-server swingproxy-server "$@"; }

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

# Container versi lama bernama "swingproxy" yang masih jalan memakai port yang
# sama (127.0.0.1:9443). Tidak dihapus otomatis: berhenti dan minta dihapus manual.
if [[ $(docker inspect -f '{{.State.Running}}' swingproxy 2>/dev/null) == true ]]; then
  echo "Container lama \"swingproxy\" masih jalan dan memakai port yang sama." >&2
  echo "Hapus dulu secara manual, lalu jalankan lagi:  sudo docker rm -f swingproxy" >&2
  exit 1
fi

# ----------------------------------------------------------------- image
unset_env COMPOSE_FILE   # setelan versi lama, tidak dipakai lagi
say "Membuat image dari binary rilis GitHub server-v$(sed -n 's/^version *= *"\(.*\)"/\1/p' Cargo.toml | head -n1 | tr -d '\r') (tanpa compile)"
docker compose build

if ! docker compose run --rm --no-deps --entrypoint test swingpro-server -f /etc/swingproxy/server.toml; then
  say "Membuat config"
  docker compose run --rm --no-deps swingpro-server init --public-url "$PUBLIC_URL" --listen 127.0.0.1:9443 >/dev/null
fi

say "Menjalankan container"
docker compose up -d --no-build
sleep 2
if [[ $(docker inspect -f '{{.State.Running}}' swingpro-server 2>/dev/null) != true ]]; then
  docker compose logs --tail 30
  echo "Container gagal jalan, lihat log di atas." >&2
  exit 1
fi

# ----------------------------------------------------------------- nginx (manual)
printf '\n\033[1;32m%s\033[0m\n' "================= ATUR NGINX (MANUAL) ================="
cat <<EOF

Server mendengarkan di 127.0.0.1:9443. Tempel blok di bawah ke DALAM blok HTTPS
domain Anda, yaitu server { listen 443 ssl; server_name $DOMAIN; ... },
lalu: sudo nginx -t && sudo systemctl reload nginx

EOF
sp nginx
cat <<EOF

Yang penting: "location =" (persis path itu), WebSocket (Upgrade/Connection),
timeout panjang, dan jangan memotong path (proxy_pass tanpa path di belakangnya).
Kalau path diganti (SWINGPROXY_PATH di .env), location di nginx ikut diganti.
EOF
printf '\033[1;32m%s\033[0m\n' "======================================================"

# ----------------------------------------------------------------- link pertama
show_link() {
  printf '\n\033[1;32m%s\033[0m\n' "=================== LINK KONEKSI ==================="
  echo
  echo "  $1"
  echo
  echo "$2"
  printf '\033[1;32m%s\033[0m\n' "===================================================="
}
if LINK=$(sp link 2>/dev/null); then
  # Mode tanpa kunci: link = alamat + path, tanpa membuat perangkat.
  show_link "$LINK" "Mode tanpa kunci: siapa pun yang tahu alamat + path ini bisa memakai VPS Anda. Rahasiakan path-nya."
elif sp device list | grep -q '^No devices'; then
  LINK=$(sp device add laptop --link-only)
  show_link "$LINK" "Tempel di aplikasi SwingPRO (ikon roda gigi). Rahasiakan seperti password; link hanya tampil sekali ini."
else
  say "Perangkat yang sudah terdaftar:"
  sp device list
fi

cat <<EOF

Perintah lain:
  Password portal admin     : isi SWINGPROXY_ADMIN_PASSWORD='...' di .env, lalu sudo docker compose up -d
  Link untuk perangkat lain : sudo docker exec swingpro-server swingproxy-server device add macbook --link-only
  Daftar perangkat          : sudo docker exec swingpro-server swingproxy-server device list
  Blok nginx (lagi)         : sudo docker exec swingpro-server swingproxy-server nginx
  Lihat log                 : sudo docker logs -f swingpro-server
  Update ke rilis terbaru   : cd $PWD && git pull && sudo docker compose up -d --build
  Uninstall                 : sudo bash deploy/uninstall.sh
EOF
