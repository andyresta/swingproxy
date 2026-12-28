#!/usr/bin/env bash
# Menyusun folder siap deploy dari binary swingproxy-server yang sudah jadi:
#
#   build/docker/   binary + Dockerfile + docker-compose.yml + deploy/setup.sh ...
#                   di VPS: sudo bash deploy/setup.sh vpn.domainanda.com
#   build/service/  binary + deploy/install.sh + unit systemd ...
#                   di VPS: sudo bash deploy/install.sh vpn.domainanda.com
#
# Binary-nya dari:
#   bash deploy/package.sh                    # hasil build lokal (target/*-linux-musl/release, target/release)
#   bash deploy/package.sh --bin PATH         # file binary tertentu (Linux)
#   bash deploy/package.sh --release [VER]    # unduh rilis GitHub server-v* (checksum dicek)
#   bash deploy/package.sh --out DIR          # folder hasil (default: build/)
#
# Folder build/ tidak masuk git. Binary harus untuk Linux (statis/musl paling aman).
set -euo pipefail
cd "$(dirname "$0")/.."

BIN="" REL="" FROM_RELEASE=0 OUT=build
while [[ $# -gt 0 ]]; do
  case $1 in
    --bin) BIN=${2:-}; shift ;;
    --release) FROM_RELEASE=1; [[ ${2:-} != -* && -n ${2:-} ]] && { REL=$2; shift; } ;;
    --out) OUT=${2:-}; shift ;;
    -h|--help) sed -n '2,17p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) echo "Opsi tidak dikenal: $1" >&2; exit 1 ;;
  esac
  shift
done

TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT

if [[ $FROM_RELEASE = 1 ]]; then
  bash deploy/update.sh --download "$TMP/rel" ${REL:+"$REL"}
  BIN=$TMP/rel/swingproxy-server
elif [[ -z $BIN ]]; then
  for c in target/x86_64-unknown-linux-musl/release/swingproxy-server \
           target/aarch64-unknown-linux-musl/release/swingproxy-server \
           target/release/swingproxy-server; do
    if [[ -f $c ]]; then BIN=$c; break; fi
  done
  [[ -n $BIN ]] || { echo "Binary belum ada: build dulu (cargo build --release) atau pakai --release / --bin." >&2; exit 1; }
fi
[[ -f $BIN ]] || { echo "Tidak ada file $BIN" >&2; exit 1; }
if command -v file >/dev/null && ! file -b "$BIN" | grep -q '^ELF'; then
  echo "$BIN bukan binary Linux (ELF). Untuk VPS butuh binary Linux: pakai --release atau build di Linux/CI." >&2
  exit 1
fi
VER=$(sed -n 's/^version *= *"\(.*\)"/\1/p' Cargo.toml | head -n1)
if [[ $(uname -s) = Linux ]] && v=$("$BIN" --version 2>/dev/null | awk '{print $2}') && [[ -n $v ]]; then VER=$v; fi

common=(deploy/common.sh deploy/nginx_include.awk deploy/uninstall.sh deploy/update.sh)

# ---------------------------------------------------------------- docker
D=$OUT/docker
rm -rf "$D"
mkdir -p "$D/deploy"
install -m 0755 "$BIN" "$D/swingproxy-server"
cp deploy/docker/Dockerfile deploy/docker/docker-compose.yml deploy/docker/.dockerignore "$D/"
cp deploy/setup.sh "${common[@]}" "$D/deploy/"
cat > "$D/PETUNJUK.txt" <<EOF
SwingPRO server $VER - deploy dengan Docker

Kirim folder ini ke VPS, lalu di dalam folder ini jalankan:

  sudo bash deploy/setup.sh vpn.domainanda.com

Image dibuat dari binary swingproxy-server di folder ini (beberapa detik, tanpa compile).
Lalu set password portal admin:

  sudo docker exec -it swingproxy swingproxy-server admin password

Update berikutnya: sudo swingproxy-update
EOF

# ---------------------------------------------------------------- service
S=$OUT/service
rm -rf "$S"
mkdir -p "$S/deploy"
install -m 0755 "$BIN" "$S/swingproxy-server"
cp deploy/install.sh deploy/swingproxy-server.service "${common[@]}" "$S/deploy/"
cat > "$S/PETUNJUK.txt" <<EOF
SwingPRO server $VER - deploy sebagai service systemd (tanpa Docker)

Kirim folder ini ke VPS, lalu di dalam folder ini jalankan:

  sudo bash deploy/install.sh vpn.domainanda.com

Lalu set password portal admin:

  sudo swingproxy-server admin password

Update berikutnya: sudo swingproxy-update
EOF

echo "swingproxy-server $VER:"
echo "  $D   (Docker)"
echo "  $S  (service systemd)"
