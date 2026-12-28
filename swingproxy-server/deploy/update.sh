#!/usr/bin/env bash
# Perbarui swingproxy-server ke rilis yang dibangun GitHub Actions (tag
# server-v*). VPS tidak perlu Rust atau compile. Mode dikenali sendiri:
#   - Docker  (container "swingproxy" dari setup.sh): pakai image ghcr.io rilis itu
#   - systemd (service dari install.sh): ganti /usr/local/bin/swingproxy-server
#
#   sudo swingproxy-update             # rilis server terbaru
#   sudo swingproxy-update 0.1.1       # versi tertentu (juga untuk turun versi)
#   sudo swingproxy-update --force     # pasang ulang walau versinya sama
#   swingproxy-update --check          # hanya cek, tanpa memasang
#
# Config, daftar perangkat, dan unit systemd tidak disentuh. Kalau server tidak
# mau jalan dengan versi baru, versi lama dipasang lagi.
set -euo pipefail

REPO=andyresta/swingproxy
IMAGE=ghcr.io/andyresta/swingproxy-server
BIN=/usr/local/bin/swingproxy-server
UNIT=/etc/systemd/system/swingproxy-server.service
SELF=/usr/local/sbin/swingproxy-update
SHARE=/usr/local/share/swingproxy
SVC=swingproxy-server
CTR=swingproxy

say()  { printf '\n\033[1;34m==>\033[0m %s\n' "$*"; }
warn() { printf '\n\033[1;33m!!\033[0m %s\n' "$*" >&2; }
die()  { printf '\n\033[1;31mGagal:\033[0m %s\n' "$*" >&2; exit 1; }

usage() { sed -n '2,13p' "$0" | sed 's/^# \{0,1\}//'; }

CHECK=0 FORCE=0 WANT="" DOWNLOAD=""
while [[ $# -gt 0 ]]; do
  case $1 in
    --check) CHECK=1 ;;
    --force) FORCE=1 ;;
    --download) DOWNLOAD=${2:-}; shift; [[ -n $DOWNLOAD ]] || die "--download butuh folder tujuan" ;;
    -h|--help) usage; exit 0 ;;
    -*) die "opsi tidak dikenal: $1 (lihat --help)" ;;
    *) WANT=${1#server-v}; WANT=${WANT#v} ;;
  esac
  shift
done

if [[ $CHECK = 0 && -z $DOWNLOAD && $EUID -ne 0 ]]; then
  die "Jalankan dengan sudo."
fi
for c in curl tar sha256sum; do
  command -v "$c" >/dev/null || die "$c belum terpasang (sudo apt install $c)."
done

case $(uname -m) in
  x86_64|amd64)  ARCH=x86_64 ;;
  aarch64|arm64) ARCH=aarch64 ;;
  *) die "Arsitektur $(uname -m) belum ada binary-nya." ;;
esac

# Rilis server bertag server-vX; rilis klien (vX) dilewati. Daftar dari API
# GitHub urut terbaru dulu, tanpa token (repo publik).
latest() {
  curl -fsSL --retry 3 -H 'Accept: application/vnd.github+json' \
    "https://api.github.com/repos/$REPO/releases?per_page=50" |
    grep -o '"tag_name": *"server-v[^"]*"' | head -n1 |
    sed 's/.*"server-v\([^"]*\)"/\1/'
}

if [[ -z $WANT ]]; then
  WANT=$(latest) || true
  [[ -n $WANT ]] || die "Tidak menemukan rilis server-v* di github.com/$REPO/releases."
fi
[[ $WANT =~ ^[0-9A-Za-z.+-]+$ ]] || die "Versi tidak valid: $WANT"

# ---------------------------------------------------------------- unduh + cek
# Juga di mode Docker: paketnya membawa update.sh terbaru, yang dipasang
# sebagai $SELF di akhir.
fetch() {  # fetch DIR -> DIR/{swingproxy-server,swingproxy-server.service,update.sh}
  local dir=$1 tmp asset url v
  tmp=$(mktemp -d)
  asset="swingproxy-server-$ARCH-linux.tar.gz"
  url="https://github.com/$REPO/releases/download/server-v$WANT"
  say "Mengunduh $asset (server-v$WANT)"
  curl -fL --retry 3 --proto '=https' -o "$tmp/$asset" "$url/$asset" ||
    { rm -rf "$tmp"; die "Unduhan gagal. Cek versinya ada di github.com/$REPO/releases."; }
  curl -fsSL --retry 3 --proto '=https' -o "$tmp/$asset.sha256" "$url/$asset.sha256" ||
    { rm -rf "$tmp"; die "File checksum tidak ada di rilis itu."; }
  (cd "$tmp" && sha256sum -c --quiet "$asset.sha256") ||
    { rm -rf "$tmp"; die "Checksum tidak cocok, unduhan rusak."; }
  mkdir -p "$dir"
  tar -xzf "$tmp/$asset" -C "$dir" swingproxy-server swingproxy-server.service update.sh
  rm -rf "$tmp"
  v=$("$dir/swingproxy-server" --version 2>/dev/null | awk '{print $2}') ||
    die "Binary baru tidak bisa jalan di mesin ini."
  [[ $v = "$WANT" ]] || die "Isi rilis versi $v, bukan $WANT."
}

# Dipakai install.sh: hanya unduh + cek ke folder, tanpa memasang apa pun.
if [[ -n $DOWNLOAD ]]; then
  fetch "$DOWNLOAD"
  exit 0
fi

# ---------------------------------------------------------------- mode
MODE=""
if command -v docker >/dev/null && docker inspect "$CTR" >/dev/null 2>&1; then
  MODE=docker
  HAVE=$(docker exec "$CTR" swingproxy-server --version 2>/dev/null | awk '{print $2}') || HAVE=""
elif [[ -f $UNIT ]]; then
  MODE=systemd
  HAVE=$("$BIN" --version 2>/dev/null | awk '{print $2}') || HAVE=""
else
  [[ $CHECK = 1 ]] || die "swingproxy-server belum terpasang. Pasang dulu: deploy/setup.sh (Docker) atau deploy/install.sh (systemd)."
  HAVE=""
fi

echo "Mode      : ${MODE:-(belum terpasang)}"
echo "Terpasang : ${HAVE:-(tidak diketahui)}"
echo "Rilis     : $WANT"
if [[ $CHECK = 1 ]]; then
  [[ $HAVE = "$WANT" ]] && echo "Sudah versi ini." || echo "Ada versi lain: sudo swingproxy-update"
  exit 0
fi
if [[ $HAVE = "$WANT" && $FORCE = 0 ]]; then
  echo "Sudah versi ini. Pakai --force untuk memasang ulang."
  exit 0
fi

TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT
fetch "$TMP/pkg"

# ---------------------------------------------------------------- systemd
update_systemd() {
  rollback() {
    warn "Service tidak jalan dengan versi $WANT. Mengembalikan versi ${HAVE:-lama}."
    journalctl -u "$SVC" --no-pager -n 20 >&2 || true
    [[ -f $BIN.old ]] && mv -f "$BIN.old" "$BIN"
    systemctl restart "$SVC" || true
    die "Update dibatalkan. Server kembali ke versi ${HAVE:-lama}."
  }

  say "Memasang swingproxy-server $WANT (systemd)"
  # Sejak 0.2.0 server menulis state-nya sendiri (izin komputer, total trafik)
  # di /var/lib/swingproxy. Unit lama belum punya StateDirectory: tambahkan
  # lewat drop-in, unit Anda sendiri tetap tidak diubah.
  if ! grep -qs '^StateDirectory=' "$UNIT" "$UNIT.d"/*.conf; then
    install -d -m 0755 "$UNIT.d"
    printf '[Service]\nStateDirectory=swingproxy\nStateDirectoryMode=0700\n' > "$UNIT.d/50-swingproxy-state.conf"
    systemctl daemon-reload
    echo "Ditambahkan: $UNIT.d/50-swingproxy-state.conf (folder state /var/lib/swingproxy)"
  fi
  [[ -x $BIN ]] && cp -a "$BIN" "$BIN.old"
  install -m 0755 "$TMP/pkg/swingproxy-server" "$BIN.new"
  mv -f "$BIN.new" "$BIN"

  # Restart=always bisa menutupi crash: hitung restart otomatis juga.
  local before after
  before=$(systemctl show -p NRestarts --value "$SVC" 2>/dev/null || echo 0)
  systemctl restart "$SVC" || rollback
  sleep 4
  after=$(systemctl show -p NRestarts --value "$SVC" 2>/dev/null || echo 0)
  if ! systemctl is-active --quiet "$SVC" || [[ ${after:-0} != "${before:-0}" ]]; then
    rollback
  fi
  rm -f "$BIN.old"

  # Unit tidak pernah ditimpa: bisa berisi setelan sendiri (mis.
  # SWINGPROXY_PATH). Kalau unit di rilis berbeda, simpan dan tunjukkan saja.
  if ! cmp -s "$TMP/pkg/swingproxy-server.service" "$UNIT"; then
    install -d -m 0755 "$SHARE"
    install -m 0644 "$TMP/pkg/swingproxy-server.service" "$SHARE/swingproxy-server.service"
    warn "Unit systemd di rilis ini berbeda dari $UNIT (file Anda tidak diubah):"
    diff -u "$UNIT" "$SHARE/swingproxy-server.service" || true
    echo "Salinannya: $SHARE/swingproxy-server.service"
  fi
}

# ---------------------------------------------------------------- docker
update_docker() {
  local dir old_img
  dir=$(docker inspect -f '{{index .Config.Labels "com.docker.compose.project.working_dir"}}' "$CTR" 2>/dev/null) || dir=""
  [[ -n $dir && -f $dir/docker-compose.yml ]] ||
    die "Container $CTR tidak dibuat dari docker-compose.yml (folder tidak ditemukan). Jalankan ulang deploy/setup.sh."
  if [[ -d $dir/.git || -d $dir/../.git ]] && [[ -f $dir/Cargo.toml ]]; then
    die "Server ini dipasang dari git clone ($dir). Update di folder itu: git pull && sudo docker compose up -d --build (binary rilis CI diunduh, tanpa compile)."
  fi
  grep -q "$IMAGE" "$dir/docker-compose.yml" ||
    die "$dir/docker-compose.yml masih versi lama (build dari source). Deploy ulang dari folder build/docker (deploy/setup.sh), lalu jalankan lagi."
  cd "$dir"

  set_env()     { touch .env; sed -i "/^$1=/d" .env; echo "$1=$2" >> .env; }
  unset_env()   { [[ -f .env ]] && sed -i "/^$1=/d" .env || true; }
  restore_env() { if [[ -f $TMP/env.old ]]; then cp -a "$TMP/env.old" .env; else rm -f .env; fi; }

  # Image yang sedang jalan diberi tag :previous, jadi selalu bisa kembali,
  # dari mana pun asalnya (rilis, latest, atau build lokal).
  old_img=$(docker inspect -f '{{.Image}}' "$CTR")
  docker tag "$old_img" "$IMAGE:previous"
  [[ -f .env ]] && cp -a .env "$TMP/env.old"

  rollback() {
    warn "Container tidak jalan dengan versi $WANT. Mengembalikan versi ${HAVE:-lama}."
    docker logs --tail 20 "$CTR" >&2 || true
    restore_env
    unset_env COMPOSE_FILE
    set_env SWINGPROXY_VERSION previous
    docker compose up -d --no-build --force-recreate >/dev/null 2>&1 || true
    die "Update dibatalkan. Server kembali ke versi ${HAVE:-lama} (image $IMAGE:previous, SWINGPROXY_VERSION=previous di $dir/.env)."
  }

  unset_env COMPOSE_FILE   # setelan lama (build dari source), tidak dipakai lagi
  set_env SWINGPROXY_VERSION "$WANT"

  say "Mengunduh image $IMAGE:$WANT"
  if ! docker pull "$IMAGE:$WANT"; then
    restore_env
    die "Image tidak bisa diunduh. Cek package ghcr.io sudah publik (lihat README), lalu coba lagi."
  fi
  local v
  v=$(docker run --rm "$IMAGE:$WANT" --version 2>/dev/null | awk '{print $2}') || v=""
  [[ $v = "$WANT" ]] || { restore_env; die "Image $IMAGE:$WANT berisi versi '${v:-?}', bukan $WANT."; }

  say "Menjalankan container versi $WANT (docker)"
  docker compose up -d --no-build --force-recreate || rollback
  sleep 4
  [[ $(docker inspect -f '{{.State.Running}} {{.RestartCount}}' "$CTR" 2>/dev/null) = "true 0" ]] || rollback
  cd - >/dev/null
}

"update_$MODE"
install -m 0755 "$TMP/pkg/update.sh" "$SELF"

say "Selesai ($MODE): swingproxy-server ${HAVE:-(lama)} -> $WANT"
if [[ $MODE = docker ]]; then
  echo "Log: docker logs -f $CTR"
else
  echo "Log: journalctl -u $SVC -f"
fi
echo "Update berikutnya cukup: sudo swingproxy-update"
