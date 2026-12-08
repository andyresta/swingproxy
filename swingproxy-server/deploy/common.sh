# Shared by install.sh (systemd) and setup.sh (Docker). Source it after
# defining DOMAIN and a function `sp` that runs `swingproxy-server <args>`.
# Must run as root, from the swingproxy-server folder.

say()  { printf '\n\033[1;34m==>\033[0m %s\n' "$*"; }
warn() { printf '\n\033[1;33m!!\033[0m %s\n' "$*"; }

find_site() {  # cetak file nginx yang punya blok 443 untuk $DOMAIN
  local f
  for f in /etc/nginx/sites-enabled/* /etc/nginx/conf.d/*.conf /etc/nginx/nginx.conf; do
    [[ -f $f ]] || continue
    local rc=0
    awk -v dom="$DOMAIN" -f deploy/nginx_include.awk "$f" >/dev/null || rc=$?
    if [[ $rc -eq 0 || $rc -eq 2 ]]; then echo "$f"; return 0; fi
  done
  return 1
}

has_server_name() {
  grep -rqsE "server_name[^;]*[[:space:]]$DOMAIN([[:space:];]|$)" /etc/nginx/sites-enabled /etc/nginx/conf.d /etc/nginx/nginx.conf
}

setup_https() {
  # Blok port 80 minimal supaya certbot punya tempat untuk dipasangi HTTPS.
  if ! has_server_name; then
    local site=/etc/nginx/sites-available/swingproxy-$DOMAIN
    local link=/etc/nginx/sites-enabled/swingproxy-$DOMAIN
    if [[ ! -d /etc/nginx/sites-enabled ]]; then
      site=/etc/nginx/conf.d/swingproxy-$DOMAIN.conf
      link=""
    fi
    cat >"$site" <<EOF
server {
    listen 80;
    listen [::]:80;
    server_name $DOMAIN;
    location / { return 404; }
}
EOF
    [[ -n $link ]] && ln -sf "$site" "$link"
    nginx -t >/dev/null 2>&1 && systemctl reload nginx
  fi
  if ! command -v certbot >/dev/null; then
    say "Memasang certbot (sertifikat HTTPS gratis dari Let's Encrypt)"
    apt-get update -qq && apt-get install -y -qq certbot python3-certbot-nginx >/dev/null
  fi
  say "Membuat sertifikat HTTPS untuk $DOMAIN (certbot mungkin menanyakan email)"
  certbot --nginx -d "$DOMAIN"
}

# Domain dikelola poinhost: jangan ubah vhost-nya (poinhost menulis ulang file itu),
# cukup tampilkan isian untuk aturan proxy di poinhost.
poinhost_hint() {
  local path
  path=$(sp nginx | awk '$1 == "location" {print $3; exit}')
  printf '\n\033[1;32m%s\033[0m\n' "============ ATUR PROXY DI POINHOST ============"
  cat <<EOF

  Buka poinhost -> server ini -> Website -> $DOMAIN -> tab Proxy -> tambah aturan:

    Path       : $path
    Target     : http://127.0.0.1:9443
    WebSocket  : AKTIF
    Strip path : MATI

  Pastikan SSL (HTTPS) untuk $DOMAIN aktif di poinhost.
  Situs lain di domain itu tidak terganggu, hanya path di atas yang diteruskan ke VPN.
EOF
  printf '\033[1;32m%s\033[0m\n' "================================================"
}

is_poinhost_domain() {
  grep -rqsE "^# poinhost-managed [a-z]+: $DOMAIN( |$)" /etc/nginx/sites-enabled /etc/nginx/sites-available /etc/nginx/conf.d
}

# Pasang snippet SwingProxy ke blok HTTPS domain di nginx (dan sertifikat bila belum ada).
setup_nginx() {
  NGINX_OK=0
  if [[ ${USE_POINHOST:-0} == 1 ]] || is_poinhost_domain; then
    poinhost_hint
    return 0
  fi
  if command -v nginx >/dev/null; then
    say "Mengatur nginx untuk $DOMAIN"
    mkdir -p /etc/nginx/snippets
    sp nginx >/etc/nginx/snippets/swingproxy.conf

    SITE=$(find_site) || true
    if [[ -z $SITE ]]; then
      setup_https || warn "certbot gagal. Pastikan DNS $DOMAIN sudah mengarah ke IP VPS ini, lalu jalankan ulang script ini."
      SITE=$(find_site) || true
    fi

    if [[ -n $SITE ]]; then
      rc=0
      tmp=$(mktemp)
      awk -v dom="$DOMAIN" -f deploy/nginx_include.awk "$SITE" >"$tmp" || rc=$?
      if [[ $rc -eq 0 ]]; then
        mkdir -p /var/backups/swingproxy
        backup=/var/backups/swingproxy/$(basename "$SITE").$(date +%Y%m%d-%H%M%S)
        cp -p "$SITE" "$backup"
        cat "$tmp" >"$SITE"   # tulis lewat symlink, bukan menggantinya
        if nginx -t >/dev/null 2>&1; then
          systemctl reload nginx
          NGINX_OK=1
          echo "Ditambahkan ke $SITE (cadangan: $backup)"
        else
          cat "$backup" >"$SITE"
          nginx -t || true
          warn "Config nginx ditolak, perubahan dibatalkan."
        fi
      elif [[ $rc -eq 2 ]]; then
        nginx -t >/dev/null 2>&1 && systemctl reload nginx && NGINX_OK=1
        echo "Sudah terpasang di $SITE"
      fi
      rm -f "$tmp"
    fi
  else
    warn "nginx tidak ditemukan. Pasang dulu: sudo apt install nginx, lalu jalankan ulang script ini."
  fi

  if [[ $NGINX_OK -ne 1 ]]; then
    warn "nginx belum bisa diatur otomatis. Tambahkan baris ini secara manual di dalam blok
     server { listen 443 ssl; server_name $DOMAIN; ... } lalu: sudo nginx -t && sudo systemctl reload nginx

      include snippets/swingproxy.conf;"
  fi
}

# Buat link untuk perangkat pertama (hanya bila belum ada perangkat).
show_first_link() {
  local LINK
  # Mode tanpa kunci: link = alamat + path, tanpa membuat perangkat.
  if LINK=$(sp link 2>/dev/null); then
    printf '\n\033[1;32m%s\033[0m\n' "=================== LINK KONEKSI ==================="
    echo
    echo "  $LINK"
    echo
    echo "Mode tanpa kunci: siapa pun yang tahu alamat + path ini bisa memakai VPS Anda."
    echo "Tempel di aplikasi SwingProxy (ikon roda gigi). Rahasiakan path-nya."
    printf '\033[1;32m%s\033[0m\n' "===================================================="
    return 0
  fi
  if sp device list | grep -q '^No devices'; then
    LINK=$(sp device add laptop --link-only)
    printf '\n\033[1;32m%s\033[0m\n' "=================== LINK KONEKSI ==================="
    echo
    echo "  $LINK"
    echo
    echo "Salin link di atas, lalu tempel di aplikasi SwingProxy (ikon roda gigi)."
    echo "Rahasiakan seperti password. Link hanya ditampilkan sekali ini."
    printf '\033[1;32m%s\033[0m\n' "===================================================="
  else
    say "Selesai (update). Perangkat yang terdaftar:"
    sp device list
  fi
}
